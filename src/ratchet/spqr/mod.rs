//! Sparse Post-Quantum Ratchet (SPQR), Double Ratchet Rev 4 §5.
//!
//! ML-KEM Braid (`crate::ratchet::braid`) hands over one secret per epoch.
//! Each epoch has two message-key chains, one per direction. Both ends learn a
//! new secret at different moments, and messages of the epoch before are still
//! under way at that time. So the Braid says which epoch to send in, and the
//! chains of the previous epoch stay until the one after it is in use.

use crate::primitives::error::PrimitiveError;
use crate::primitives::kdf::{hkdf_extract_expand, LABELS};
use crate::ratchet::skipped::{Pending, SkippedKeys};
use crate::ratchet::{checked_inc, read_opt32, read_u32, take, write_opt32};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAGIC: &[u8; 8] = b"VCSPQR02";
/// The previous and the current epoch, and one that only this end knows yet.
const MAX_EPOCHS: usize = 3;

/// Which of the two chains of an epoch this end sends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// The end that started the session.
    A2B,
    B2A,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct Chain {
    key: Option<[u8; 32]>,
    n: u32,
}

impl Chain {
    fn new(key: &[u8]) -> Self {
        Self {
            key: Some(key.try_into().unwrap()),
            n: 0,
        }
    }

    fn step(&mut self) -> Result<(u32, [u8; 32]), PrimitiveError> {
        let key = self.key.ok_or(PrimitiveError::KeyUsed)?;
        let next = checked_inc(self.n)?;
        let mut okm = Zeroizing::new([0u8; 64]);
        hkdf_extract_expand(None, &key, LABELS::DR_CHAIN, &mut *okm)?;
        self.key = Some(okm[..32].try_into().unwrap());
        let n = std::mem::replace(&mut self.n, next);
        Ok((n, okm[32..].try_into().unwrap()))
    }

    fn write(&self, out: &mut Vec<u8>) {
        write_opt32(out, self.key.as_ref());
        out.extend_from_slice(&self.n.to_le_bytes());
    }

    fn read(data: &[u8], i: &mut usize) -> Result<Self, PrimitiveError> {
        Ok(Self {
            key: read_opt32(data, i)?,
            n: read_u32(data, i)?,
        })
    }
}

#[derive(Clone)]
struct Epoch {
    number: u64,
    send: Chain,
    receive: Chain,
}

#[derive(Clone)]
pub struct SpqrState {
    root: [u8; 32],
    direction: Direction,
    /// Oldest first, without gaps. The last one is the newest known epoch.
    epochs: Vec<Epoch>,
    skipped: SkippedKeys<u64>,
    max_skip: u32,
}

impl Drop for SpqrState {
    fn drop(&mut self) {
        self.root.zeroize();
        self.skipped.zeroize();
    }
}

impl SpqrState {
    /// Epoch 0 comes from the handshake secret.
    pub fn init(
        shared: &[u8; 32],
        direction: Direction,
        max_skip: u32,
    ) -> Result<Self, PrimitiveError> {
        let mut state = Self {
            root: [0; 32],
            direction,
            epochs: Vec::with_capacity(MAX_EPOCHS + 1),
            skipped: SkippedKeys::default(),
            max_skip,
        };
        state.mix(0, shared)?;
        Ok(state)
    }

    /// Adds the epoch whose secret the Braid just produced.
    pub fn add_epoch(&mut self, number: u64, secret: &[u8; 32]) -> Result<(), PrimitiveError> {
        if self.newest().checked_add(1) != Some(number) {
            return Err(PrimitiveError::Internal);
        }
        self.mix(number, secret)
    }

    fn mix(&mut self, number: u64, secret: &[u8; 32]) -> Result<(), PrimitiveError> {
        let mut okm = Zeroizing::new([0u8; 96]);
        hkdf_extract_expand(Some(&self.root), secret, LABELS::SPQR_EPOCH, &mut *okm)?;
        self.root.copy_from_slice(&okm[..32]);
        let (a2b, b2a) = (Chain::new(&okm[32..64]), Chain::new(&okm[64..]));
        let (send, receive) = match self.direction {
            Direction::A2B => (a2b, b2a),
            Direction::B2A => (b2a, a2b),
        };
        self.epochs.push(Epoch {
            number,
            send,
            receive,
        });
        Ok(())
    }

    pub fn newest(&self) -> u64 {
        self.epochs.last().map_or(0, |e| e.number)
    }

    fn epoch(&mut self, number: u64) -> Result<&mut Epoch, PrimitiveError> {
        self.epochs
            .iter_mut()
            .find(|e| e.number == number)
            // Not known yet cannot happen between honest ends, see the Braid.
            .ok_or(PrimitiveError::KeyUsed)
    }

    /// The next key for a message in `number`, the epoch the Braid allows.
    pub fn send_key(&mut self, number: u64) -> Result<(u32, [u8; 32]), PrimitiveError> {
        let step = self.epoch(number)?.send.step()?;
        // Sending in this epoch means the peer has it. Nothing is ever sent
        // in an older one again, and only one older one can still arrive.
        for epoch in self.epochs.iter_mut().filter(|e| e.number < number) {
            epoch.send.key.zeroize();
        }
        let gone = |old: u64| old.saturating_add(1) < number;
        if self.epochs.iter().any(|e| gone(e.number)) {
            // Moved, not shifted, so that no copy of a chain stays behind.
            let mut kept = Vec::with_capacity(MAX_EPOCHS + 1);
            kept.extend(self.epochs.iter().filter(|e| !gone(e.number)).cloned());
            self.epochs = kept;
        }
        self.skipped.forget_chains(gone);
        Ok(step)
    }

    pub fn receive_key(&mut self, number: u64, n: u32) -> Result<[u8; 32], PrimitiveError> {
        let mut pending = Pending::new();
        if let Some(mk) = self.skipped.find(number, n, &mut pending) {
            self.skipped.commit(pending)?;
            return Ok(mk);
        }
        let max_skip = self.max_skip;
        let chain = &mut self.epoch(number)?.receive;
        if n < chain.n {
            return Err(PrimitiveError::KeyUsed);
        }
        if n - chain.n > max_skip {
            return Err(PrimitiveError::LimitExceeded);
        }
        while chain.n < n {
            let (n, mk) = chain.step()?;
            pending.push(number, n, mk);
        }
        let (_, mk) = chain.step()?;
        self.skipped.commit(pending)?;
        Ok(mk)
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&self.root);
        out.push(self.direction as u8);
        out.extend_from_slice(&self.max_skip.to_le_bytes());
        out.push(self.epochs.len() as u8);
        for epoch in &self.epochs {
            out.extend_from_slice(&epoch.number.to_le_bytes());
            epoch.send.write(&mut out);
            epoch.receive.write(&mut out);
        }
        self.skipped.write(&mut out);
        out
    }

    pub fn deserialize(data: &[u8], max_skip: u32) -> Result<Self, PrimitiveError> {
        let mut i = 0usize;
        if take(data, &mut i, 8)? != MAGIC {
            return Err(PrimitiveError::InvalidLength);
        }
        let root = take(data, &mut i, 32)?.try_into().unwrap();
        let direction = match take(data, &mut i, 1)?[0] {
            0 => Direction::A2B,
            1 => Direction::B2A,
            _ => return Err(PrimitiveError::InvalidLength),
        };
        let stored_max = read_u32(data, &mut i)?;
        let count = usize::from(take(data, &mut i, 1)?[0]);
        if stored_max != max_skip || count == 0 || count > MAX_EPOCHS {
            return Err(PrimitiveError::InvalidLength);
        }
        let mut epochs: Vec<Epoch> = Vec::with_capacity(MAX_EPOCHS + 1);
        for _ in 0..count {
            let number = u64::from_le_bytes(take(data, &mut i, 8)?.try_into().unwrap());
            if epochs
                .last()
                .is_some_and(|e| e.number.checked_add(1) != Some(number))
            {
                return Err(PrimitiveError::InvalidLength);
            }
            epochs.push(Epoch {
                number,
                send: Chain::read(data, &mut i)?,
                receive: Chain::read(data, &mut i)?,
            });
        }
        let skipped = SkippedKeys::read(data, &mut i)?;
        if i != data.len() {
            return Err(PrimitiveError::InvalidLength);
        }
        Ok(Self {
            root,
            direction,
            epochs,
            skipped,
            max_skip,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX_SKIP: u32 = 50;

    fn pair() -> (SpqrState, SpqrState) {
        let new = |direction| SpqrState::init(&[7; 32], direction, MAX_SKIP).unwrap();
        (new(Direction::A2B), new(Direction::B2A))
    }

    /// If the elliptic-curve part falls, these keys are all that is left. One
    /// key for both directions would then encrypt two messages.
    #[test]
    fn the_two_directions_never_share_a_key() {
        let (mut a, mut b) = pair();
        for epoch in 0..3 {
            if epoch > 0 {
                a.add_epoch(epoch, &[epoch as u8; 32]).unwrap();
                b.add_epoch(epoch, &[epoch as u8; 32]).unwrap();
            }
            for n in 0..3 {
                let (na, from_a) = a.send_key(epoch).unwrap();
                let (nb, from_b) = b.send_key(epoch).unwrap();
                assert_eq!((na, nb), (n, n));
                assert_ne!(from_a, from_b);
                assert_eq!(b.receive_key(epoch, n).unwrap(), from_a);
                assert_eq!(a.receive_key(epoch, n).unwrap(), from_b);
            }
        }
    }

    #[test]
    fn a_message_of_the_previous_epoch_still_opens() {
        let (mut a, mut b) = pair();
        let (n0, k0) = a.send_key(0).unwrap();
        let (n1, k1) = a.send_key(0).unwrap();
        for epoch in 1..=2 {
            a.add_epoch(epoch, &[9; 32]).unwrap();
            b.add_epoch(epoch, &[9; 32]).unwrap();
        }
        let (n2, k2) = a.send_key(1).unwrap();
        assert_eq!(b.receive_key(1, n2).unwrap(), k2);
        b.send_key(1).unwrap();
        assert_eq!(b.receive_key(0, n1).unwrap(), k1);
        assert_eq!(b.skipped_count(), 1);
        assert_eq!(b.receive_key(0, n0).unwrap(), k0);
    }

    #[test]
    fn older_epochs_are_deleted_and_not_sent_in_again() {
        let (mut a, mut b) = pair();
        b.receive_key(0, 5).unwrap();
        assert_eq!(b.skipped_count(), 5);
        for state in [&mut a, &mut b] {
            state.add_epoch(1, &[1; 32]).unwrap();
            state.add_epoch(2, &[2; 32]).unwrap();
            state.send_key(1).unwrap();
            assert!(matches!(state.send_key(0), Err(PrimitiveError::KeyUsed)));
            assert!(state.receive_key(0, 9).is_ok());
            state.send_key(2).unwrap();
            assert!(matches!(
                state.receive_key(0, 10),
                Err(PrimitiveError::KeyUsed)
            ));
            assert_eq!((state.epochs.len(), state.skipped_count()), (2, 0));
        }
    }

    #[test]
    fn only_the_next_epoch_can_be_added() {
        let (mut a, _) = pair();
        for number in [0, 2, u64::MAX] {
            assert!(a.add_epoch(number, &[1; 32]).is_err());
        }
        a.add_epoch(1, &[1; 32]).unwrap();
    }

    #[test]
    fn a_gap_is_bounded_and_a_key_works_once() {
        let (mut a, mut b) = pair();
        let keys: Vec<_> = (0..=MAX_SKIP).map(|_| a.send_key(0).unwrap().1).collect();
        assert!(matches!(
            b.receive_key(0, MAX_SKIP + 1),
            Err(PrimitiveError::LimitExceeded)
        ));
        assert_eq!(b.receive_key(0, MAX_SKIP).unwrap(), keys[MAX_SKIP as usize]);
        assert_eq!(b.receive_key(0, 3).unwrap(), keys[3]);
        for used in [3, MAX_SKIP] {
            assert!(matches!(
                b.receive_key(0, used),
                Err(PrimitiveError::KeyUsed)
            ));
        }
    }

    #[test]
    fn stored_form_is_strict() {
        let (mut a, mut b) = pair();
        a.receive_key(0, 2).unwrap();
        a.add_epoch(1, &[3; 32]).unwrap();
        b.add_epoch(1, &[3; 32]).unwrap();
        a.send_key(1).unwrap();
        let blob = a.serialize();
        let mut back = SpqrState::deserialize(&blob, MAX_SKIP).unwrap();
        assert_eq!(back.serialize(), blob);
        assert_eq!(back.send_key(1).unwrap(), a.send_key(1).unwrap());
        assert_eq!(back.skipped_count(), 2);

        assert!(SpqrState::deserialize(&blob, MAX_SKIP - 1).is_err());
        assert!(SpqrState::deserialize(&blob[..blob.len() - 1], MAX_SKIP).is_err());
        assert!(SpqrState::deserialize(&[&blob[..], &[0]].concat(), MAX_SKIP).is_err());
        // Magic, direction, epoch count, first epoch number.
        for (at, value) in [(0, 0), (40, 2), (45, 0), (45, 4), (46, 1)] {
            let mut bad = blob.clone();
            bad[at] = value;
            assert!(SpqrState::deserialize(&bad, MAX_SKIP).is_err(), "{at}");
        }
    }
}
