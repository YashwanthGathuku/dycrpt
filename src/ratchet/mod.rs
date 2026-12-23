//! Classical Double Ratchet — implemented directly from the official
//! public specification (Double Ratchet Algorithm, Revision 4).
//!
//! No libsignal source was consulted. Algorithms follow the public
//! RatchetEncrypt / RatchetDecrypt / DHRatchet / SkipMessageKeys /
//! TrySkippedMessageKeys definitions exactly.

#[cfg(feature = "hybrid")]
pub mod braid;
#[cfg(feature = "header-encrypt")]
pub mod header_encrypt;
#[cfg(feature = "hybrid")]
pub mod scka;
pub(crate) mod skipped;
#[cfg(feature = "hybrid")]
pub mod spqr;
#[cfg(feature = "hybrid")]
pub mod triple;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::primitives::aead::{self, AeadKey};
use crate::primitives::error::PrimitiveError;
use crate::primitives::kdf::{hkdf_extract_expand, LABELS};
use crate::primitives::x25519::{X25519Public, X25519Secret};

pub use skipped::MAX_STORED as MAX_STORED_SKIPPED_KEYS;
use skipped::{Pending, SkippedKeys};

/// How many messages in a row may be lost. The keys of at most
/// [`MAX_STORED_SKIPPED_KEYS`] of them are kept for a late arrival.
///
/// Each step costs about 1 µs on a desktop CPU, so a forged message can cause
/// some 20 ms of work before it is refused.
pub const DEFAULT_MAX_SKIP: u32 = 20_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub dh: X25519Public,
    pub pn: u32,
    pub n: u32,
}

impl Header {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(40);
        out.extend_from_slice(&self.dh.to_bytes());
        out.extend_from_slice(&self.pn.to_le_bytes());
        out.extend_from_slice(&self.n.to_le_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, PrimitiveError> {
        if data.len() != 40 {
            return Err(PrimitiveError::InvalidLength);
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&data[..32]);
        Ok(Self {
            dh: X25519Public::from_bytes(pk)?,
            pn: u32::from_le_bytes(data[32..36].try_into().unwrap()),
            n: u32::from_le_bytes(data[36..40].try_into().unwrap()),
        })
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DoubleRatchetState {
    dhs: Option<X25519Secret>,
    #[zeroize(skip)]
    dhr: Option<X25519Public>,
    rk: [u8; 32],
    cks: Option<[u8; 32]>,
    ckr: Option<[u8; 32]>,
    ns: u32,
    nr: u32,
    pn: u32,
    /// Keyed by the peer's ratchet key.
    mkskipped: SkippedKeys<[u8; 32]>,
    max_skip: u32,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct RatchetScalarSnapshot {
    dhs: Option<X25519Secret>,
    #[zeroize(skip)]
    dhr: Option<X25519Public>,
    rk: [u8; 32],
    cks: Option<[u8; 32]>,
    ckr: Option<[u8; 32]>,
    ns: u32,
    nr: u32,
    pn: u32,
}

impl RatchetScalarSnapshot {
    fn capture(state: &DoubleRatchetState) -> Self {
        Self {
            dhs: state
                .dhs
                .as_ref()
                .map(|secret| X25519Secret::from_bytes(secret.to_bytes())),
            dhr: state.dhr,
            rk: state.rk,
            cks: state.cks,
            ckr: state.ckr,
            ns: state.ns,
            nr: state.nr,
            pn: state.pn,
        }
    }
}

pub(crate) fn checked_inc(n: u32) -> Result<u32, PrimitiveError> {
    n.checked_add(1).ok_or(PrimitiveError::LimitExceeded)
}

impl DoubleRatchetState {
    pub fn init_alice(
        sk: &[u8; 32],
        bob_dh_public: &X25519Public,
        max_skip: u32,
    ) -> Result<Self, PrimitiveError> {
        let dhs = X25519Secret::generate()?;
        let dh_out = Zeroizing::new(dhs.diffie_hellman_checked(bob_dh_public)?);
        let (rk, cks) = kdf_rk(sk, &dh_out)?;
        Ok(Self {
            dhs: Some(dhs),
            dhr: Some(*bob_dh_public),
            rk,
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            mkskipped: SkippedKeys::default(),
            max_skip,
        })
    }

    pub fn init_bob(sk: &[u8; 32], bob_dh_keypair: X25519Secret, max_skip: u32) -> Self {
        Self {
            dhs: Some(bob_dh_keypair),
            dhr: None,
            rk: *sk,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            mkskipped: SkippedKeys::default(),
            max_skip,
        }
    }

    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        ad: &[u8],
    ) -> Result<(Header, Vec<u8>), PrimitiveError> {
        let old_cks = self.cks;
        let old_ns = self.ns;
        let (ns, mut mk) = match self.ratchet_send_key() {
            Ok(value) => value,
            Err(error) => {
                self.cks = old_cks;
                self.ns = old_ns;
                return Err(error);
            }
        };
        let result = (|| {
            let dhs = self.dhs.as_ref().ok_or(PrimitiveError::Internal)?;
            let header = Header {
                dh: dhs.public_key(),
                pn: self.pn,
                n: ns,
            };
            let associated = concat_ad(ad, &header);
            let (key, nonce) = aead_from_mk(&mk)?;
            let ciphertext = aead::seal(&key, &nonce, plaintext, &associated)?;
            Ok((header, ciphertext))
        })();
        mk.zeroize();
        if result.is_err() {
            self.cks = old_cks;
            self.ns = old_ns;
        }
        result
    }

    pub fn decrypt(
        &mut self,
        header: &Header,
        ciphertext: &[u8],
        ad: &[u8],
    ) -> Result<Vec<u8>, PrimitiveError> {
        let snapshot = RatchetScalarSnapshot::capture(self);
        let result = self.receive_key(header).and_then(|(mk, pending)| {
            let mk = Zeroizing::new(mk);
            let (key, nonce) = aead_from_mk(&mk)?;
            let plaintext = aead::open(&key, &nonce, ciphertext, &concat_ad(ad, header))?;
            self.mkskipped.commit(pending)?;
            Ok(plaintext)
        });
        if result.is_err() {
            self.restore_scalars(&snapshot);
        }
        result
    }

    /// Derive a sending message key transactionally for Triple Ratchet.
    pub fn send_message_key(&mut self) -> Result<(Header, [u8; 32]), PrimitiveError> {
        let old_cks = self.cks;
        let old_ns = self.ns;
        let (ns, mut mk) = match self.ratchet_send_key() {
            Ok(value) => value,
            Err(error) => {
                self.cks = old_cks;
                self.ns = old_ns;
                return Err(error);
            }
        };
        let Some(dhs) = self.dhs.as_ref() else {
            self.cks = old_cks;
            self.ns = old_ns;
            mk.zeroize();
            return Err(PrimitiveError::Internal);
        };
        Ok((
            Header {
                dh: dhs.public_key(),
                pn: self.pn,
                n: ns,
            },
            mk,
        ))
    }

    /// Derive a receiving message key transactionally for Triple Ratchet.
    pub fn receive_message_key(&mut self, header: &Header) -> Result<[u8; 32], PrimitiveError> {
        let snapshot = RatchetScalarSnapshot::capture(self);
        let result = self.receive_key(header).and_then(|(mk, pending)| {
            self.mkskipped.commit(pending)?;
            Ok(mk)
        });
        if result.is_err() {
            self.restore_scalars(&snapshot);
        }
        result
    }

    fn ratchet_send_key(&mut self) -> Result<(u32, [u8; 32]), PrimitiveError> {
        let cks = self.cks.ok_or(PrimitiveError::Internal)?;
        let next_ns = checked_inc(self.ns)?;
        let (new_cks, mk) = kdf_ck(&cks)?;
        let ns = self.ns;
        self.cks = Some(new_cks);
        self.ns = next_ns;
        Ok((ns, mk))
    }

    /// Finds the key for a header that is not authenticated yet. The caller
    /// commits the pending keys, or restores the scalars on failure.
    fn receive_key(
        &mut self,
        header: &Header,
    ) -> Result<([u8; 32], Pending<[u8; 32]>), PrimitiveError> {
        let mut pending = Pending::new();
        let chain = header.dh.to_bytes();
        if let Some(mk) = self.mkskipped.find(chain, header.n, &mut pending) {
            return Ok((mk, pending));
        }
        if self.dhr.map(|dh| dh.to_bytes()) != Some(chain) {
            self.skip_message_keys(header.pn, &mut pending)?;
            self.dh_ratchet(header)?;
        } else if self.ckr.is_some() && header.n < self.nr {
            return Err(PrimitiveError::KeyUsed);
        }
        self.skip_message_keys(header.n, &mut pending)?;
        let ckr = self.ckr.ok_or(PrimitiveError::Internal)?;
        let next_nr = checked_inc(self.nr)?;
        let (new_ckr, mk) = kdf_ck(&ckr)?;
        self.ckr = Some(new_ckr);
        self.nr = next_nr;
        Ok((mk, pending))
    }

    fn skip_message_keys(
        &mut self,
        until: u32,
        pending: &mut Pending<[u8; 32]>,
    ) -> Result<(), PrimitiveError> {
        let limit = self
            .nr
            .checked_add(self.max_skip)
            .ok_or(PrimitiveError::LimitExceeded)?;
        if limit < until {
            return Err(PrimitiveError::LimitExceeded);
        }
        if let Some(mut ckr) = self.ckr {
            let chain = self.dhr.ok_or(PrimitiveError::Internal)?.to_bytes();
            while self.nr < until {
                let next_nr = checked_inc(self.nr)?;
                let (new_ckr, mk) = kdf_ck(&ckr)?;
                pending.push(chain, self.nr, mk);
                ckr = new_ckr;
                self.nr = next_nr;
            }
            self.ckr = Some(ckr);
        }
        Ok(())
    }

    /// Perform the two DH root-ratchet KDFs without committing any field until
    /// both peer DH operations have passed the all-zero contributory check and
    /// both KDFs have succeeded.
    fn dh_ratchet(&mut self, header: &Header) -> Result<(), PrimitiveError> {
        let current_dhs = self.dhs.as_ref().ok_or(PrimitiveError::Internal)?;
        let dh_out1 = Zeroizing::new(current_dhs.diffie_hellman_checked(&header.dh)?);
        let (rk1, ckr) = kdf_rk(&self.rk, &dh_out1)?;

        let new_dhs = X25519Secret::generate()?;
        let dh_out2 = Zeroizing::new(new_dhs.diffie_hellman_checked(&header.dh)?);
        let (rk2, cks) = kdf_rk(&rk1, &dh_out2)?;

        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dhr = Some(header.dh);
        self.rk = rk2;
        self.ckr = Some(ckr);
        self.cks = Some(cks);
        self.dhs = Some(new_dhs);
        Ok(())
    }

    fn restore_scalars(&mut self, snapshot: &RatchetScalarSnapshot) {
        self.dhs = snapshot
            .dhs
            .as_ref()
            .map(|secret| X25519Secret::from_bytes(secret.to_bytes()));
        self.dhr = snapshot.dhr;
        self.rk = snapshot.rk;
        self.cks = snapshot.cks;
        self.ckr = snapshot.ckr;
        self.ns = snapshot.ns;
        self.nr = snapshot.nr;
        self.pn = snapshot.pn;
    }

    pub fn clone_for_trial(&self) -> Self {
        Self {
            dhs: self
                .dhs
                .as_ref()
                .map(|secret| X25519Secret::from_bytes(secret.to_bytes())),
            dhr: self.dhr,
            rk: self.rk,
            cks: self.cks,
            ckr: self.ckr,
            ns: self.ns,
            nr: self.nr,
            pn: self.pn,
            mkskipped: self.mkskipped.clone(),
            max_skip: self.max_skip,
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match &self.dhs {
            Some(secret) => {
                out.push(1);
                out.extend_from_slice(&secret.to_bytes());
            }
            None => out.push(0),
        }
        match &self.dhr {
            Some(public) => {
                out.push(1);
                out.extend_from_slice(&public.to_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.rk);
        write_opt32(&mut out, self.cks.as_ref());
        write_opt32(&mut out, self.ckr.as_ref());
        out.extend_from_slice(&self.ns.to_le_bytes());
        out.extend_from_slice(&self.nr.to_le_bytes());
        out.extend_from_slice(&self.pn.to_le_bytes());
        out.extend_from_slice(&self.max_skip.to_le_bytes());
        self.mkskipped.write(&mut out);
        out
    }

    pub fn deserialize(data: &[u8], max_skip: u32) -> Result<Self, PrimitiveError> {
        let mut i = 0usize;
        let dhs = read_opt32(data, &mut i)?.map(X25519Secret::from_bytes);
        let dhr = match read_opt32(data, &mut i)? {
            Some(bytes) => Some(X25519Public::from_bytes(bytes)?),
            None => None,
        };
        let mut rk = [0u8; 32];
        rk.copy_from_slice(take(data, &mut i, 32)?);
        let cks = read_opt32(data, &mut i)?;
        let ckr = read_opt32(data, &mut i)?;
        let ns = read_u32(data, &mut i)?;
        let nr = read_u32(data, &mut i)?;
        let pn = read_u32(data, &mut i)?;
        let stored_max = read_u32(data, &mut i)?;
        if stored_max != max_skip {
            return Err(PrimitiveError::InvalidLength);
        }
        let mkskipped = SkippedKeys::read(data, &mut i)?;
        if i != data.len() {
            return Err(PrimitiveError::InvalidLength);
        }
        Ok(Self {
            dhs,
            dhr,
            rk,
            cks,
            ckr,
            ns,
            nr,
            pn,
            mkskipped,
            max_skip,
        })
    }

    pub fn skipped_count(&self) -> usize {
        self.mkskipped.len()
    }
}

pub(crate) fn take<'a>(
    data: &'a [u8],
    i: &mut usize,
    n: usize,
) -> Result<&'a [u8], PrimitiveError> {
    let end = i.checked_add(n).ok_or(PrimitiveError::LimitExceeded)?;
    if end > data.len() {
        return Err(PrimitiveError::InvalidLength);
    }
    let out = &data[*i..end];
    *i = end;
    Ok(out)
}

pub(crate) fn read_u32(data: &[u8], i: &mut usize) -> Result<u32, PrimitiveError> {
    Ok(u32::from_le_bytes(take(data, i, 4)?.try_into().unwrap()))
}

pub(crate) fn write_opt32(out: &mut Vec<u8>, value: Option<&[u8; 32]>) {
    match value {
        Some(value) => {
            out.push(1);
            out.extend_from_slice(value);
        }
        None => out.push(0),
    }
}

pub(crate) fn read_opt32(data: &[u8], i: &mut usize) -> Result<Option<[u8; 32]>, PrimitiveError> {
    match take(data, i, 1)?[0] {
        0 => Ok(None),
        1 => {
            let mut out = [0u8; 32];
            out.copy_from_slice(take(data, i, 32)?);
            Ok(Some(out))
        }
        _ => Err(PrimitiveError::InvalidLength),
    }
}

fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), PrimitiveError> {
    let mut okm = [0u8; 64];
    if let Err(error) = hkdf_extract_expand(Some(rk), dh_out, LABELS::DR_ROOT, &mut okm) {
        okm.zeroize();
        return Err(error);
    }
    let mut new_rk = [0u8; 32];
    let mut ck = [0u8; 32];
    new_rk.copy_from_slice(&okm[..32]);
    ck.copy_from_slice(&okm[32..]);
    okm.zeroize();
    Ok((new_rk, ck))
}

fn kdf_ck(ck: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), PrimitiveError> {
    let mk = crate::primitives::kdf::hmac_sha256(ck, &[0x01]);
    let new_ck = crate::primitives::kdf::hmac_sha256(ck, &[0x02]);
    Ok((new_ck, mk))
}

fn aead_from_mk(mk: &[u8; 32]) -> Result<(AeadKey, [u8; 12]), PrimitiveError> {
    let salt = [0u8; 32];
    let mut okm = [0u8; 44];
    if let Err(error) = hkdf_extract_expand(Some(&salt), mk, LABELS::DR_MESSAGE, &mut okm) {
        okm.zeroize();
        return Err(error);
    }
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..]);
    okm.zeroize();
    Ok((AeadKey::from_bytes(key), nonce))
}

fn concat_ad(ad: &[u8], header: &Header) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + ad.len() + 40);
    out.extend_from_slice(&(ad.len() as u64).to_le_bytes());
    out.extend_from_slice(ad);
    out.extend_from_slice(&header.encode());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_sk() -> [u8; 32] {
        let mut sk = [0u8; 32];
        crate::primitives::random::fill_random(&mut sk).unwrap();
        sk
    }

    fn low_order_public() -> X25519Public {
        let mut bytes = [0u8; 32];
        bytes[0] = 1;
        X25519Public::from_bytes(bytes).unwrap()
    }

    /// Two-party pair with an explicit `max_skip`, for the skip-bound tests.
    fn pair(max_skip: u32) -> (DoubleRatchetState, DoubleRatchetState) {
        let sk = fresh_sk();
        let bob_dh = X25519Secret::generate().unwrap();
        let bob_pub = bob_dh.public_key();
        let alice = DoubleRatchetState::init_alice(&sk, &bob_pub, max_skip).unwrap();
        let bob = DoubleRatchetState::init_bob(&sk, bob_dh, max_skip);
        (alice, bob)
    }

    // ---------------------------------------------------------------
    // Mutation-testing survivors, src/ratchet/mod.rs, 2026-08-28.
    //
    // Baseline 59 caught / 14 missed / 16 unviable = 80.8%, below the v1
    // bar of 85%. Every survivor was on a path the suite never observed:
    // wiping, counting, or an independent rejection bound. The tests below
    // kill twelve of the fourteen; the remaining two are `Drop` impls whose
    // only effect is zeroizing memory that is about to be freed, which
    // cannot be observed without reading freed memory. Those are excluded
    // in `.cargo/mutants.toml` with a justification rather than "killed"
    // by a test that would be undefined behaviour.
    // ---------------------------------------------------------------

    /// Kills five at once: the outer skip bound `limit < until` mutated to
    /// `==` or `<=`, plus `SkippedKeys::len -> 0/1` and
    /// `skipped_count -> 0/1`.
    ///
    /// `limit == nr + max_skip`, so skipping *exactly* `max_skip` messages
    /// is legal and must succeed. Both bound mutants reject it. The exact
    /// count assertion is what kills the accessor mutants — the previous
    /// test only checked `skipped_count() <= 5`, which 0 and 1 also satisfy.
    #[test]
    fn skipping_exactly_max_skip_is_allowed_and_counted_exactly() {
        const MAX_SKIP: u32 = 6;
        let (mut alice, mut bob) = pair(MAX_SKIP);

        let mut sent = Vec::new();
        for i in 0..=MAX_SKIP {
            sent.push(alice.encrypt(&[i as u8], b"ad").unwrap());
        }

        // Deliver only the last one: forces skipping exactly MAX_SKIP keys,
        // i.e. until == limit. Legal, and the boundary the mutants break.
        let (header, ct) = &sent[MAX_SKIP as usize];
        assert_eq!(
            bob.decrypt(header, ct, b"ad").unwrap(),
            vec![MAX_SKIP as u8]
        );
        assert_eq!(
            bob.skipped_count(),
            MAX_SKIP as usize,
            "exactly max_skip keys must be retained, not 0, not 1"
        );

        // Every skipped message must still open, from the store.
        for (i, (h, c)) in sent.iter().enumerate().take(MAX_SKIP as usize) {
            assert_eq!(bob.decrypt(h, c, b"ad").unwrap(), vec![i as u8]);
        }
        assert_eq!(bob.skipped_count(), 0, "store drains as keys are consumed");
    }

    /// One past the bound must still be refused, so the test above cannot be
    /// satisfied by simply removing the check.
    #[test]
    fn skipping_one_past_max_skip_is_refused() {
        const MAX_SKIP: u32 = 4;
        let (mut alice, mut bob) = pair(MAX_SKIP);
        let mut sent = Vec::new();
        for i in 0..=(MAX_SKIP + 1) {
            sent.push(alice.encrypt(&[i as u8], b"ad").unwrap());
        }
        let (header, ct) = &sent[(MAX_SKIP + 1) as usize];
        assert!(matches!(
            bob.decrypt(header, ct, b"ad"),
            Err(PrimitiveError::LimitExceeded)
        ));
        assert_eq!(bob.skipped_count(), 0, "refusal must not retain keys");
    }

    /// Kills: `SkippedKeys::iter -> empty()`.
    ///
    /// `iter` is used only by `serialize`. An empty iterator silently drops
    /// every skipped key from the serialized state, which no round-trip test
    /// noticed because none of them skipped a message first.
    #[test]
    fn serialize_round_trip_preserves_skipped_keys() {
        const MAX_SKIP: u32 = 5;
        let (mut alice, mut bob) = pair(MAX_SKIP);
        let m0 = alice.encrypt(b"zero", b"ad").unwrap();
        let m1 = alice.encrypt(b"one", b"ad").unwrap();
        let m2 = alice.encrypt(b"two", b"ad").unwrap();

        assert_eq!(bob.decrypt(&m2.0, &m2.1, b"ad").unwrap(), b"two");
        assert_eq!(bob.skipped_count(), 2);

        let blob = bob.serialize();
        let mut restored = DoubleRatchetState::deserialize(&blob, MAX_SKIP).unwrap();
        assert_eq!(
            restored.skipped_count(),
            2,
            "skipped keys must survive serialization"
        );

        // The real proof: the restored state can still open both skipped
        // messages, so the keys themselves round-tripped, not just a count.
        assert_eq!(restored.decrypt(&m0.0, &m0.1, b"ad").unwrap(), b"zero");
        assert_eq!(restored.decrypt(&m1.0, &m1.1, b"ad").unwrap(), b"one");
    }

    /// Kills: `deserialize`'s `count > max_skip` mutated to `==` or `>=`.
    ///
    /// A state holding exactly `max_skip` skipped keys is legal and must
    /// deserialize. Both mutants reject it.
    #[test]
    fn deserialize_accepts_count_equal_to_max_skip() {
        const MAX_SKIP: u32 = 3;
        let (mut alice, mut bob) = pair(MAX_SKIP);
        let mut sent = Vec::new();
        for i in 0..=MAX_SKIP {
            sent.push(alice.encrypt(&[i as u8], b"ad").unwrap());
        }
        let (h, c) = &sent[MAX_SKIP as usize];
        bob.decrypt(h, c, b"ad").unwrap();
        assert_eq!(bob.skipped_count(), MAX_SKIP as usize);

        let blob = bob.serialize();
        let restored = DoubleRatchetState::deserialize(&blob, MAX_SKIP)
            .expect("count == max_skip is within the ceiling and must deserialize");
        assert_eq!(restored.skipped_count(), MAX_SKIP as usize);
    }

    /// The other side of the ceiling. An honest state never holds more keys
    /// than the store allows, so this bound only guards a tampered state file.
    #[test]
    fn deserialize_rejects_declared_count_above_the_store_size() {
        let (mut alice, mut bob) = pair(DEFAULT_MAX_SKIP);
        alice.encrypt(b"lost", b"ad").unwrap();
        let (h, c) = alice.encrypt(b"arrives", b"ad").unwrap();
        bob.decrypt(&h, &c, b"ad").unwrap();
        assert_eq!(bob.skipped_count(), 1);

        // One entry is chain (32), number (4), age (8) and key (32).
        let mut blob = bob.serialize();
        let at = blob.len() - 76 - 4;
        assert_eq!(blob[at..at + 4], 1u32.to_le_bytes());
        for count in [MAX_STORED_SKIPPED_KEYS as u32 + 1, u32::MAX] {
            blob[at..at + 4].copy_from_slice(&count.to_le_bytes());
            assert!(matches!(
                DoubleRatchetState::deserialize(&blob, DEFAULT_MAX_SKIP),
                Err(PrimitiveError::LimitExceeded)
            ));
        }
    }

    /// A gap may be longer than the store. The newest keys are kept.
    #[test]
    fn a_long_gap_keeps_the_newest_keys() {
        let (mut alice, mut bob) = pair(DEFAULT_MAX_SKIP);
        let sent: Vec<_> = (0..3_000u32)
            .map(|i| alice.encrypt(&i.to_le_bytes(), b"ad").unwrap())
            .collect();
        let open =
            |bob: &mut DoubleRatchetState, i: usize| bob.decrypt(&sent[i].0, &sent[i].1, b"ad");
        open(&mut bob, 2_999).unwrap();
        assert_eq!(bob.skipped_count(), MAX_STORED_SKIPPED_KEYS);
        assert_eq!(open(&mut bob, 1_999).unwrap(), 1_999u32.to_le_bytes());
        assert!(matches!(
            open(&mut bob, 1_998),
            Err(PrimitiveError::KeyUsed)
        ));
    }

    /// Forged messages may claim any numbers. Not one stored key may go.
    #[test]
    fn a_forged_gap_cannot_push_out_real_keys() {
        let (mut alice, mut bob) = pair(DEFAULT_MAX_SKIP);
        let late = alice.encrypt(b"late", b"ad").unwrap();
        let next = alice.encrypt(b"next", b"ad").unwrap();
        bob.decrypt(&next.0, &next.1, b"ad").unwrap();
        let before = bob.serialize();
        let other = X25519Secret::generate().unwrap().public_key();
        for dh in [next.0.dh, other] {
            let header = Header {
                dh,
                pn: 9_000,
                n: 9_000,
            };
            assert!(bob.decrypt(&header, &next.1, b"ad").is_err());
            assert_eq!(bob.serialize(), before);
        }
        assert_eq!(bob.decrypt(&late.0, &late.1, b"ad").unwrap(), b"late");
    }

    #[test]
    fn a_repeated_message_is_named_as_such() {
        let (mut alice, mut bob) = pair(DEFAULT_MAX_SKIP);
        let (h, c) = alice.encrypt(b"once", b"ad").unwrap();
        bob.decrypt(&h, &c, b"ad").unwrap();
        let before = bob.serialize();
        assert_eq!(bob.decrypt(&h, &c, b"ad"), Err(PrimitiveError::KeyUsed));
        assert_eq!(bob.serialize(), before);
    }

    /// Kills: `receive_message_key -> Ok([0; 32])` and `-> Ok([1; 32])`.
    ///
    /// This is the Triple Ratchet export; `encrypt`/`decrypt` never call it,
    /// so the default suite never observed its output at all. A constant
    /// return would have passed everything.
    #[test]
    fn receive_message_key_derives_distinct_real_keys() {
        let (mut alice, mut bob) = pair(DEFAULT_MAX_SKIP);
        let (h0, _c0) = alice.encrypt(b"zero", b"ad").unwrap();
        let (h1, _c1) = alice.encrypt(b"one", b"ad").unwrap();

        let mk0 = bob.receive_message_key(&h0).unwrap();
        let mk1 = bob.receive_message_key(&h1).unwrap();

        assert_ne!(mk0, mk1, "consecutive message keys must differ");
        assert_ne!(mk0, [0u8; 32], "message key must not be a constant");
        assert_ne!(mk0, [1u8; 32], "message key must not be a constant");
        assert_ne!(mk1, [0u8; 32]);
        assert_ne!(mk1, [1u8; 32]);

        // Strongest assertion available: the exported key is the same one the
        // AEAD layer would use, so it actually opens Alice's ciphertext.
        let (mut fresh_alice, mut fresh_bob) = pair(DEFAULT_MAX_SKIP);
        let (h, c) = fresh_alice.encrypt(b"payload", b"ad").unwrap();
        let mk = fresh_bob.receive_message_key(&h).unwrap();
        let (key, nonce) = aead_from_mk(&mk).unwrap();
        let ad = concat_ad(b"ad", &h);
        assert_eq!(
            crate::primitives::aead::open(&key, &nonce, &c, &ad).unwrap(),
            b"payload"
        );
    }

    #[test]
    fn alice_init_rejects_noncontributory_peer_dh() {
        assert!(matches!(
            DoubleRatchetState::init_alice(&fresh_sk(), &low_order_public(), DEFAULT_MAX_SKIP),
            Err(PrimitiveError::InvalidPublicKey)
        ));
    }

    #[test]
    fn low_order_ratchet_header_fails_without_state_change() {
        let sk = fresh_sk();
        let bob_dh = X25519Secret::generate().unwrap();
        let mut bob = DoubleRatchetState::init_bob(&sk, bob_dh, DEFAULT_MAX_SKIP);
        let before = bob.serialize();
        let header = Header {
            dh: low_order_public(),
            pn: 0,
            n: 0,
        };
        assert!(matches!(
            bob.decrypt(&header, &[0u8; 16], b"ad"),
            Err(PrimitiveError::InvalidPublicKey)
        ));
        assert_eq!(before, bob.serialize());
    }

    #[test]
    fn sequence_a1_a2_a3_b1_b2_a4() {
        let sk = fresh_sk();
        let bob_dh = X25519Secret::generate().unwrap();
        let bob_pub = bob_dh.public_key();
        let mut alice = DoubleRatchetState::init_alice(&sk, &bob_pub, DEFAULT_MAX_SKIP).unwrap();
        let mut bob = DoubleRatchetState::init_bob(&sk, bob_dh, DEFAULT_MAX_SKIP);
        for message in [b"A1".as_slice(), b"A2", b"A3"] {
            let (header, ciphertext) = alice.encrypt(message, b"ad").unwrap();
            assert_eq!(bob.decrypt(&header, &ciphertext, b"ad").unwrap(), message);
        }
        for message in [b"B1".as_slice(), b"B2"] {
            let (header, ciphertext) = bob.encrypt(message, b"ad").unwrap();
            assert_eq!(alice.decrypt(&header, &ciphertext, b"ad").unwrap(), message);
        }
        let (header, ciphertext) = alice.encrypt(b"A4", b"ad").unwrap();
        assert_eq!(bob.decrypt(&header, &ciphertext, b"ad").unwrap(), b"A4");
    }

    #[test]
    fn tampered_message_leaves_state_unchanged() {
        let sk = fresh_sk();
        let bob_dh = X25519Secret::generate().unwrap();
        let mut alice =
            DoubleRatchetState::init_alice(&sk, &bob_dh.public_key(), DEFAULT_MAX_SKIP).unwrap();
        let mut bob = DoubleRatchetState::init_bob(&sk, bob_dh, DEFAULT_MAX_SKIP);
        let (header, mut ciphertext) = alice.encrypt(b"secret", b"ad").unwrap();
        let before = bob.serialize();
        if let Some(byte) = ciphertext.last_mut() {
            *byte ^= 0xff;
        }
        assert!(bob.decrypt(&header, &ciphertext, b"ad").is_err());
        assert_eq!(before, bob.serialize());
    }

    #[test]
    fn tampered_out_of_order_message_restores_skipped_map() {
        let sk = fresh_sk();
        let bob_dh = X25519Secret::generate().unwrap();
        let mut alice =
            DoubleRatchetState::init_alice(&sk, &bob_dh.public_key(), DEFAULT_MAX_SKIP).unwrap();
        let mut bob = DoubleRatchetState::init_bob(&sk, bob_dh, DEFAULT_MAX_SKIP);
        let (h1, c1) = alice.encrypt(b"1", b"ad").unwrap();
        let (h2, c2) = alice.encrypt(b"2", b"ad").unwrap();
        let (h3, mut c3) = alice.encrypt(b"3", b"ad").unwrap();
        assert_eq!(bob.decrypt(&h1, &c1, b"ad").unwrap(), b"1");
        let before = bob.serialize();
        c3[0] ^= 1;
        assert!(bob.decrypt(&h3, &c3, b"ad").is_err());
        assert_eq!(before, bob.serialize());
        assert_eq!(bob.decrypt(&h2, &c2, b"ad").unwrap(), b"2");
    }

    #[test]
    fn max_skip_protects_against_explosion() {
        let sk = fresh_sk();
        let bob_dh = X25519Secret::generate().unwrap();
        let mut alice = DoubleRatchetState::init_alice(&sk, &bob_dh.public_key(), 5).unwrap();
        let mut bob = DoubleRatchetState::init_bob(&sk, bob_dh, 5);
        let (h0, c0) = alice.encrypt(b"0", b"ad").unwrap();
        bob.decrypt(&h0, &c0, b"ad").unwrap();
        let (mut header, ciphertext) = alice.encrypt(b"far", b"ad").unwrap();
        header.n = 10_000;
        assert!(bob.decrypt(&header, &ciphertext, b"ad").is_err());
        assert!(bob.skipped_count() <= 5);
    }

    #[test]
    fn serialize_reload_preserves_session() {
        let sk = fresh_sk();
        let bob_dh = X25519Secret::generate().unwrap();
        let mut alice =
            DoubleRatchetState::init_alice(&sk, &bob_dh.public_key(), DEFAULT_MAX_SKIP).unwrap();
        let bob = DoubleRatchetState::init_bob(&sk, bob_dh, DEFAULT_MAX_SKIP);
        let (header, ciphertext) = alice.encrypt(b"before-reload", b"ad").unwrap();
        let mut bob2 = DoubleRatchetState::deserialize(&bob.serialize(), DEFAULT_MAX_SKIP).unwrap();
        assert_eq!(
            bob2.decrypt(&header, &ciphertext, b"ad").unwrap(),
            b"before-reload"
        );
        let (header2, ciphertext2) = bob2.encrypt(b"after-reload", b"ad").unwrap();
        assert_eq!(
            alice.decrypt(&header2, &ciphertext2, b"ad").unwrap(),
            b"after-reload"
        );
    }

    #[test]
    fn out_of_order_within_bound() {
        let sk = fresh_sk();
        let bob_dh = X25519Secret::generate().unwrap();
        let mut alice =
            DoubleRatchetState::init_alice(&sk, &bob_dh.public_key(), DEFAULT_MAX_SKIP).unwrap();
        let mut bob = DoubleRatchetState::init_bob(&sk, bob_dh, DEFAULT_MAX_SKIP);
        let (h1, c1) = alice.encrypt(b"1", b"ad").unwrap();
        let (h2, c2) = alice.encrypt(b"2", b"ad").unwrap();
        let (h3, c3) = alice.encrypt(b"3", b"ad").unwrap();
        assert_eq!(bob.decrypt(&h1, &c1, b"ad").unwrap(), b"1");
        assert_eq!(bob.decrypt(&h3, &c3, b"ad").unwrap(), b"3");
        assert_eq!(bob.decrypt(&h2, &c2, b"ad").unwrap(), b"2");
    }

    #[test]
    fn deserialize_rejects_noncanonical_presence_tag() {
        let sk = fresh_sk();
        let bob_dh = X25519Secret::generate().unwrap();
        let bob = DoubleRatchetState::init_bob(&sk, bob_dh, DEFAULT_MAX_SKIP);
        let mut blob = bob.serialize();
        blob[0] = 2;
        assert!(DoubleRatchetState::deserialize(&blob, DEFAULT_MAX_SKIP).is_err());
    }

    #[test]
    fn deserialize_rejects_max_skip_mismatch() {
        let sk = fresh_sk();
        let bob_dh = X25519Secret::generate().unwrap();
        let bob = DoubleRatchetState::init_bob(&sk, bob_dh, DEFAULT_MAX_SKIP);
        assert!(DoubleRatchetState::deserialize(&bob.serialize(), DEFAULT_MAX_SKIP - 1).is_err());
    }

    #[test]
    fn deserialize_rejects_trailing_bytes() {
        let sk = fresh_sk();
        let bob_dh = X25519Secret::generate().unwrap();
        let bob = DoubleRatchetState::init_bob(&sk, bob_dh, DEFAULT_MAX_SKIP);
        let mut blob = bob.serialize();
        blob.push(0);
        assert!(DoubleRatchetState::deserialize(&blob, DEFAULT_MAX_SKIP).is_err());
    }
}
