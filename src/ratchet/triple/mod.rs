//! Triple Ratchet — hybrid of classical Double Ratchet + SPQR.
//!
//! From the public Double Ratchet Revision 4 specification:
//! run classical DR and SPQR in parallel and combine message keys with
//! KDF_HYBRID. This feature remains experimental; hardening malformed-state
//! handling does not promote the current SPQR/Braid research implementation.

use crate::primitives::aead::{self, AeadKey};
use crate::primitives::error::PrimitiveError;
use crate::primitives::kdf::{hkdf_extract_expand, LABELS};
use crate::primitives::x25519::{X25519Public, X25519Secret};
use crate::ratchet::braid::rs::CHUNK_WIRE;
use crate::ratchet::braid::{sending_epoch, BraidMessage, BraidScka};
use crate::ratchet::spqr::{Direction, SpqrState};
use crate::ratchet::{take, DoubleRatchetState, Header, DEFAULT_MAX_SKIP};
use zeroize::{Zeroize, Zeroizing};

const MAX_TRIPLE_COMPONENT: usize = 1024 * 1024;
const MAX_TRIPLE_STATE: usize = 3 * MAX_TRIPLE_COMPONENT + 12;
const MAX_BRAID_STATE: usize = 256 * 1024;
const MAX_SCKA_HEADER_BLOB: usize = 9 + CHUNK_WIRE;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TripleHeader {
    pub classical: Header,
    /// Number of the message in its quantum-safe chain. The Braid message
    /// names the epoch of that chain.
    pub pq_n: u32,
    pub scka: BraidMessage,
}

impl TripleHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.classical.encode();
        out.extend_from_slice(&self.pq_n.to_le_bytes());
        out.extend_from_slice(&self.scka.encode());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, PrimitiveError> {
        if data.len() < 44 || data.len() > 44 + MAX_SCKA_HEADER_BLOB {
            return Err(PrimitiveError::InvalidLength);
        }
        let scka = BraidMessage::decode(&data[44..])?;
        sending_epoch(&scka)?;
        Ok(Self {
            classical: Header::decode(&data[..40])?,
            pq_n: u32::from_le_bytes(data[40..44].try_into().unwrap()),
            scka,
        })
    }
}

pub struct TripleRatchetState {
    pub classical: DoubleRatchetState,
    pub spqr: SpqrState,
    pub braid: BraidScka,
}

impl TripleRatchetState {
    fn split_sk(sk: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), PrimitiveError> {
        let mut okm = [0u8; 64];
        let result = hkdf_extract_expand(None, sk, LABELS::TRIPLE_HYBRID, &mut okm);
        if let Err(err) = result {
            okm.zeroize();
            return Err(err);
        }
        let mut sk_ec = [0u8; 32];
        let mut sk_pq = [0u8; 32];
        sk_ec.copy_from_slice(&okm[..32]);
        sk_pq.copy_from_slice(&okm[32..]);
        okm.zeroize();
        Ok((sk_ec, sk_pq))
    }

    pub fn init_alice(sk: &[u8; 32], bob_dh_public: &X25519Public) -> Result<Self, PrimitiveError> {
        let (mut sk_ec, mut sk_pq) = Self::split_sk(sk)?;
        let result = (|| {
            let classical =
                DoubleRatchetState::init_alice(&sk_ec, bob_dh_public, DEFAULT_MAX_SKIP)?;
            let spqr = SpqrState::init(&sk_pq, Direction::A2B, DEFAULT_MAX_SKIP)?;
            let braid = BraidScka::init_alice(&sk_pq)?;
            Ok(Self {
                classical,
                spqr,
                braid,
            })
        })();
        sk_ec.zeroize();
        sk_pq.zeroize();
        result
    }

    pub fn init_bob(sk: &[u8; 32], bob_dh_keypair: X25519Secret) -> Result<Self, PrimitiveError> {
        let (mut sk_ec, mut sk_pq) = Self::split_sk(sk)?;
        let result = (|| {
            let classical = DoubleRatchetState::init_bob(&sk_ec, bob_dh_keypair, DEFAULT_MAX_SKIP);
            let spqr = SpqrState::init(&sk_pq, Direction::B2A, DEFAULT_MAX_SKIP)?;
            let braid = BraidScka::init_bob(&sk_pq)?;
            Ok(Self {
                classical,
                spqr,
                braid,
            })
        })();
        sk_ec.zeroize();
        sk_pq.zeroize();
        result
    }

    /// Encrypt under the hybrid message key. State is unchanged on failure.
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        ad: &[u8],
    ) -> Result<(TripleHeader, Vec<u8>), PrimitiveError> {
        let mut next = self.clone_for_trial();
        let (scka, made) = next.braid.send()?;
        if let Some(output) = made {
            next.spqr.add_epoch(output.epoch, &output.key)?;
        }
        let (classical, ec_mk) = next.classical.send_message_key()?;
        let ec_mk = Zeroizing::new(ec_mk);
        let (pq_n, pq_mk) = next.spqr.send_key(sending_epoch(&scka)?)?;
        let pq_mk = Zeroizing::new(pq_mk);

        let header = TripleHeader {
            classical,
            pq_n,
            scka,
        };
        let hybrid_mk = Zeroizing::new(kdf_hybrid(&ec_mk, &pq_mk)?);
        let (key, nonce) = aead_from_hybrid(&hybrid_mk)?;
        let ciphertext = aead::seal(&key, &nonce, plaintext, &concat_triple_ad(ad, &header))?;
        *self = next;
        Ok((header, ciphertext))
    }

    /// Decrypt under the hybrid message key. State is unchanged on failure.
    pub fn decrypt(
        &mut self,
        header: &TripleHeader,
        ciphertext: &[u8],
        ad: &[u8],
    ) -> Result<Vec<u8>, PrimitiveError> {
        let mut next = self.clone_for_trial();
        let ec_mk = Zeroizing::new(next.classical.receive_message_key(&header.classical)?);
        // This message may complete the secret of a new epoch. Its own key
        // still belongs to the one before.
        if let Some(output) = next.braid.receive(&header.scka)? {
            next.spqr.add_epoch(output.epoch, &output.key)?;
        }
        let epoch = sending_epoch(&header.scka)?;
        let pq_mk = Zeroizing::new(next.spqr.receive_key(epoch, header.pq_n)?);
        let hybrid_mk = Zeroizing::new(kdf_hybrid(&ec_mk, &pq_mk)?);
        let (key, nonce) = aead_from_hybrid(&hybrid_mk)?;
        let plaintext = aead::open(&key, &nonce, ciphertext, &concat_triple_ad(ad, header))?;
        *self = next;
        Ok(plaintext)
    }

    pub fn last_header_len(header: &TripleHeader) -> usize {
        header.encode().len()
    }

    pub fn clone_for_trial(&self) -> Self {
        Self {
            classical: self.classical.clone_for_trial(),
            spqr: self.spqr.clone(),
            braid: self.braid.clone(),
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let classical = self.classical.serialize();
        let spqr = self.spqr.serialize();
        let braid = self.braid.serialize();
        let mut out = Vec::with_capacity(12 + classical.len() + spqr.len() + braid.len());
        write_component(&mut out, &classical);
        write_component(&mut out, &spqr);
        write_component(&mut out, &braid);
        out
    }

    pub fn deserialize(data: &[u8], max_skip: u32) -> Result<Self, PrimitiveError> {
        if data.len() < 12 || data.len() > MAX_TRIPLE_STATE {
            return Err(PrimitiveError::LimitExceeded);
        }
        let mut i = 0usize;
        let classical_blob = read_component(data, &mut i, MAX_TRIPLE_COMPONENT)?;
        let spqr_blob = read_component(data, &mut i, MAX_TRIPLE_COMPONENT)?;
        let braid_blob = read_component(data, &mut i, MAX_BRAID_STATE)?;
        if i != data.len() {
            return Err(PrimitiveError::InvalidLength);
        }
        Ok(Self {
            classical: DoubleRatchetState::deserialize(classical_blob, max_skip)?,
            spqr: SpqrState::deserialize(spqr_blob, max_skip)?,
            braid: BraidScka::deserialize(braid_blob)?,
        })
    }
}

fn write_component(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn read_component<'a>(
    data: &'a [u8],
    i: &mut usize,
    max: usize,
) -> Result<&'a [u8], PrimitiveError> {
    let len_bytes = take(data, i, 4)?;
    let len = u32::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
    if len > max {
        return Err(PrimitiveError::LimitExceeded);
    }
    take(data, i, len)
}

fn kdf_hybrid(classical_mk: &[u8; 32], pq_mk: &[u8; 32]) -> Result<[u8; 32], PrimitiveError> {
    let mut out = [0u8; 32];
    let result = hkdf_extract_expand(Some(pq_mk), classical_mk, LABELS::TRIPLE_HYBRID, &mut out);
    if let Err(err) = result {
        out.zeroize();
        return Err(err);
    }
    Ok(out)
}

fn aead_from_hybrid(mk: &[u8; 32]) -> Result<(AeadKey, [u8; 12]), PrimitiveError> {
    let salt = [0u8; 32];
    let mut okm = [0u8; 44];
    let result = hkdf_extract_expand(Some(&salt), mk, LABELS::DR_MESSAGE, &mut okm);
    if let Err(err) = result {
        okm.zeroize();
        return Err(err);
    }
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..]);
    okm.zeroize();
    Ok((AeadKey::from_bytes(key), nonce))
}

fn concat_triple_ad(ad: &[u8], header: &TripleHeader) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + ad.len() + header.encode().len());
    out.extend_from_slice(&(ad.len() as u64).to_le_bytes());
    out.extend_from_slice(ad);
    out.extend_from_slice(&header.encode());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_roundtrip() {
        let sk = [9u8; 32];
        let bob_dh = X25519Secret::generate().unwrap();
        let mut alice = TripleRatchetState::init_alice(&sk, &bob_dh.public_key()).unwrap();
        let mut bob = TripleRatchetState::init_bob(&sk, bob_dh).unwrap();
        let (header, ciphertext) = alice.encrypt(b"hybrid-hello", b"ad").unwrap();
        assert_eq!(
            bob.decrypt(&header, &ciphertext, b"ad").unwrap(),
            b"hybrid-hello"
        );
        let (header, ciphertext) = bob.encrypt(b"reply", b"ad").unwrap();
        assert_eq!(
            alice.decrypt(&header, &ciphertext, b"ad").unwrap(),
            b"reply"
        );
    }

    #[test]
    fn tamper_does_not_commit() {
        let sk = [3u8; 32];
        let bob_dh = X25519Secret::generate().unwrap();
        let mut alice = TripleRatchetState::init_alice(&sk, &bob_dh.public_key()).unwrap();
        let mut bob = TripleRatchetState::init_bob(&sk, bob_dh).unwrap();
        let (header, mut ciphertext) = alice.encrypt(b"secret", b"ad").unwrap();
        if let Some(byte) = ciphertext.last_mut() {
            *byte ^= 0xff;
        }
        assert!(bob.decrypt(&header, &ciphertext, b"ad").is_err());
    }

    #[test]
    fn header_encode_decode() {
        let sk = [1u8; 32];
        let bob_dh = X25519Secret::generate().unwrap();
        let mut alice = TripleRatchetState::init_alice(&sk, &bob_dh.public_key()).unwrap();
        let (header, _) = alice.encrypt(b"x", b"").unwrap();
        assert_eq!(TripleHeader::decode(&header.encode()).unwrap(), header);
    }

    #[test]
    fn header_length_and_epoch_are_strict() {
        let sk = [1u8; 32];
        let bob_dh = X25519Secret::generate().unwrap();
        let mut alice = TripleRatchetState::init_alice(&sk, &bob_dh.public_key()).unwrap();
        let encoded = alice.encrypt(b"x", b"").unwrap().0.encode();
        assert_eq!(encoded.len(), 44 + MAX_SCKA_HEADER_BLOB);
        assert!(TripleHeader::decode(&encoded[..encoded.len() - 1]).is_err());
        assert!(TripleHeader::decode(&[&encoded[..], &[0]].concat()).is_err());
        let mut epoch_zero = encoded;
        epoch_zero[44..52].fill(0);
        assert!(TripleHeader::decode(&epoch_zero).is_err());
    }

    /// A forged or damaged message must leave all three parts untouched, also
    /// when it claims to complete an epoch.
    #[test]
    fn a_refused_message_changes_nothing() {
        let sk = [2u8; 32];
        let bob_dh = X25519Secret::generate().unwrap();
        let mut alice = TripleRatchetState::init_alice(&sk, &bob_dh.public_key()).unwrap();
        let mut bob = TripleRatchetState::init_bob(&sk, bob_dh).unwrap();
        for i in 0..260 {
            let (from, to) = if i % 2 == 0 {
                (&mut alice, &mut bob)
            } else {
                (&mut bob, &mut alice)
            };
            let (header, mut ciphertext) = from.encrypt(b"text", b"ad").unwrap();
            let before = to.serialize();
            ciphertext[0] ^= 1;
            assert!(to.decrypt(&header, &ciphertext, b"ad").is_err());
            assert_eq!(to.serialize(), before);
            ciphertext[0] ^= 1;
            assert_eq!(to.decrypt(&header, &ciphertext, b"ad").unwrap(), b"text");
        }
        assert!(alice.spqr.newest() >= 2, "no epoch was completed");
    }

    #[test]
    fn serialize_reload_continues_conversation() {
        let sk = [5u8; 32];
        let bob_dh = X25519Secret::generate().unwrap();
        let mut alice = TripleRatchetState::init_alice(&sk, &bob_dh.public_key()).unwrap();
        let mut bob = TripleRatchetState::init_bob(&sk, bob_dh).unwrap();
        let (header, ciphertext) = alice.encrypt(b"before", b"ad").unwrap();
        assert_eq!(bob.decrypt(&header, &ciphertext, b"ad").unwrap(), b"before");
        let mut alice =
            TripleRatchetState::deserialize(&alice.serialize(), DEFAULT_MAX_SKIP).unwrap();
        let mut bob = TripleRatchetState::deserialize(&bob.serialize(), DEFAULT_MAX_SKIP).unwrap();
        let (header, ciphertext) = bob.encrypt(b"after", b"ad").unwrap();
        assert_eq!(
            alice.decrypt(&header, &ciphertext, b"ad").unwrap(),
            b"after"
        );
    }

    #[test]
    fn deserialize_rejects_oversized_component_before_slice() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&((MAX_TRIPLE_COMPONENT as u32) + 1).to_le_bytes());
        blob.extend_from_slice(&0u32.to_le_bytes());
        blob.extend_from_slice(&0u32.to_le_bytes());
        assert!(TripleRatchetState::deserialize(&blob, DEFAULT_MAX_SKIP).is_err());
    }
}
