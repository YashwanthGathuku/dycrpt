//! Message keys kept for messages that have not arrived yet.
//!
//! Double Ratchet Rev 4 §8.4 asks for two bounds: a cap on the stored keys,
//! and deletion after a while, for example by counting events. Lost messages
//! never use their key. Without both bounds they fill the store, and a full
//! store used to end the chat for good.
//!
//! Nothing is stored before a message has been authenticated, so a forged
//! header can neither add keys nor push real ones out.

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::primitives::error::PrimitiveError;
use crate::ratchet::{read_u32, take};

/// Keys kept per session. When it is full, the oldest one makes room.
pub const MAX_STORED: usize = 1_000;
/// A key is deleted after this many further messages were received. By then
/// its message is lost, and the key would only help someone who steals the
/// device.
pub const LIFETIME: u64 = 2_000;

/// Names the chain that a key belongs to.
pub(crate) trait Chain: Copy + Eq + Ord + Zeroize {
    const LEN: usize;
    fn write(&self, out: &mut Vec<u8>);
    fn read(data: &[u8], i: &mut usize) -> Result<Self, PrimitiveError>;
}

impl Chain for [u8; 32] {
    const LEN: usize = 32;
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
    fn read(data: &[u8], i: &mut usize) -> Result<Self, PrimitiveError> {
        Ok(take(data, i, 32)?.try_into().unwrap())
    }
}

impl Chain for u64 {
    const LEN: usize = 8;
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
    fn read(data: &[u8], i: &mut usize) -> Result<Self, PrimitiveError> {
        Ok(u64::from_le_bytes(take(data, i, 8)?.try_into().unwrap()))
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct Entry<C: Chain> {
    chain: C,
    n: u32,
    /// Value of `received` when the key was stored.
    since: u64,
    mk: [u8; 32],
}

/// A `Vec` that grows or closes a gap leaves copies of its keys behind, so
/// both cases move to a new one and wipe the old.
fn replace<C: Chain>(
    entries: &mut Vec<Entry<C>>,
    more: usize,
    keep: impl Fn(usize, &Entry<C>) -> bool,
) {
    let kept = entries.iter().enumerate().filter(|(i, e)| keep(*i, e));
    let mut next = Vec::with_capacity(entries.len() + more);
    next.extend(kept.map(|(_, e)| e.clone()));
    entries.zeroize();
    *entries = next;
}

/// What one received message changes. Dropped without a trace on any failure.
pub(crate) struct Pending<C: Chain> {
    used: Option<(C, u32)>,
    /// The newest [`MAX_STORED`] overtaken messages. Once full it is a ring.
    fresh: Vec<Entry<C>>,
    overtaken: usize,
}

impl<C: Chain> Pending<C> {
    pub fn new() -> Self {
        Self {
            used: None,
            fresh: Vec::new(),
            overtaken: 0,
        }
    }

    pub fn push(&mut self, chain: C, n: u32, mk: [u8; 32]) {
        let entry = Entry {
            chain,
            n,
            since: 0,
            mk,
        };
        if self.fresh.len() == MAX_STORED {
            self.fresh[self.overtaken % MAX_STORED] = entry;
        } else {
            if self.fresh.len() == self.fresh.capacity() {
                let more = self.fresh.len().max(16);
                replace(&mut self.fresh, more, |_, _| true);
            }
            self.fresh.push(entry);
        }
        self.overtaken += 1;
    }
}

/// Oldest key first.
#[derive(Clone)]
pub(crate) struct SkippedKeys<C: Chain> {
    entries: Vec<Entry<C>>,
    received: u64,
}

impl<C: Chain> Default for SkippedKeys<C> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            received: 0,
        }
    }
}

impl<C: Chain> Zeroize for SkippedKeys<C> {
    fn zeroize(&mut self) {
        self.entries.zeroize();
        self.received = 0;
    }
}

impl<C: Chain> SkippedKeys<C> {
    /// The key of a stored message. It stays stored until [`Self::commit`].
    pub fn find(&self, chain: C, n: u32, pending: &mut Pending<C>) -> Option<[u8; 32]> {
        let entry = self.entries.iter().find(|e| e.n == n && e.chain == chain)?;
        pending.used = Some((chain, n));
        Some(entry.mk)
    }

    /// Applies an authenticated message: deletes the key it used and expired
    /// ones, then stores the keys of the messages it overtook.
    pub fn commit(&mut self, pending: Pending<C>) -> Result<(), PrimitiveError> {
        let Pending {
            used,
            fresh,
            overtaken,
        } = pending;
        self.received = self
            .received
            .checked_add(1)
            .ok_or(PrimitiveError::LimitExceeded)?;
        let received = self.received;
        let stays = |e: &Entry<C>| used != Some((e.chain, e.n)) && received - e.since <= LIFETIME;
        let staying = self.entries.iter().filter(|e| stays(e)).count();
        let mut excess = (staying + fresh.len()).saturating_sub(MAX_STORED);
        if staying < self.entries.len() || excess > 0 {
            let first = self.entries.iter().position(|e| {
                stays(e) && {
                    let kept = excess == 0;
                    excess = excess.saturating_sub(1);
                    kept
                }
            });
            let first = first.unwrap_or(self.entries.len());
            replace(&mut self.entries, fresh.len(), |i, e| {
                i >= first && stays(e)
            });
        } else if self.entries.len() + fresh.len() > self.entries.capacity() {
            let more = fresh.len() + self.entries.len() / 2;
            replace(&mut self.entries, more, |_, _| true);
        }
        let oldest = if fresh.len() == MAX_STORED {
            overtaken % MAX_STORED
        } else {
            0
        };
        for entry in fresh[oldest..].iter().chain(&fresh[..oldest]) {
            let mut entry = entry.clone();
            entry.since = received;
            self.entries.push(entry);
        }
        Ok(())
    }

    #[cfg(feature = "hybrid")]
    pub fn forget_chains(&mut self, gone: impl Fn(C) -> bool) {
        if self.entries.iter().any(|e| gone(e.chain)) {
            replace(&mut self.entries, 0, |_, e| !gone(e.chain));
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Every chain with a stored key, once.
    #[cfg(feature = "header-encrypt")]
    pub fn chains(&self) -> Vec<C> {
        let mut out: Vec<C> = self.entries.iter().map(|e| e.chain).collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.received.to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for e in &self.entries {
            e.chain.write(out);
            out.extend_from_slice(&e.n.to_le_bytes());
            out.extend_from_slice(&e.since.to_le_bytes());
            out.extend_from_slice(&e.mk);
        }
    }

    pub fn read(data: &[u8], i: &mut usize) -> Result<Self, PrimitiveError> {
        let received = u64::from_le_bytes(take(data, i, 8)?.try_into().unwrap());
        let count = read_u32(data, i)? as usize;
        if count > MAX_STORED {
            return Err(PrimitiveError::LimitExceeded);
        }
        if data.len() - *i < count * (C::LEN + 44) {
            return Err(PrimitiveError::InvalidLength);
        }
        let mut entries: Vec<Entry<C>> = Vec::with_capacity(count);
        for _ in 0..count {
            let entry = Entry {
                chain: C::read(data, i)?,
                n: read_u32(data, i)?,
                since: u64::from_le_bytes(take(data, i, 8)?.try_into().unwrap()),
                mk: take(data, i, 32)?.try_into().unwrap(),
            };
            let after = entries.last().map_or(0, |last| last.since);
            if entry.since < after || entry.since > received {
                return Err(PrimitiveError::InvalidLength);
            }
            entries.push(entry);
        }
        let mut names: Vec<_> = entries.iter().map(|e| (e.chain, e.n)).collect();
        names.sort_unstable();
        if names.windows(2).any(|w| w[0] == w[1]) {
            return Err(PrimitiveError::InvalidLength);
        }
        Ok(Self { entries, received })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(keys: impl IntoIterator<Item = u32>) -> Pending<u64> {
        let mut pending = Pending::new();
        for n in keys {
            pending.push(7, n, [n as u8; 32]);
        }
        pending
    }

    fn holds(store: &SkippedKeys<u64>, n: u32) -> bool {
        store.find(7, n, &mut Pending::new()).is_some()
    }

    #[test]
    fn a_full_store_drops_its_oldest_keys() {
        let mut store = SkippedKeys::default();
        store.commit(with(0..600)).unwrap();
        store.commit(with(600..1_200)).unwrap();
        assert_eq!(store.len(), MAX_STORED);
        assert!(!holds(&store, 199) && holds(&store, 200) && holds(&store, 1_199));
        // One message that overtakes more than the store can hold.
        store.commit(with(1_200..8_000)).unwrap();
        assert_eq!(store.len(), MAX_STORED);
        assert!(!holds(&store, 6_999) && holds(&store, 7_000) && holds(&store, 7_999));
        assert!(store.entries.windows(2).all(|w| w[0].n + 1 == w[1].n));
        // A used key makes its own room, so nothing else has to go.
        let mut pending = with([8_000]);
        store.find(7, 7_500, &mut pending).unwrap();
        store.commit(pending).unwrap();
        assert_eq!(store.len(), MAX_STORED);
        assert!(holds(&store, 7_000) && !holds(&store, 7_500) && holds(&store, 8_000));
    }

    #[test]
    fn a_key_is_used_once_and_only_after_commit() {
        let mut store = SkippedKeys::default();
        store.commit(with([3, 4])).unwrap();
        let mut pending = Pending::new();
        assert_eq!(store.find(7, 3, &mut pending), Some([3; 32]));
        assert_eq!(store.find(8, 3, &mut Pending::new()), None);
        assert!(holds(&store, 3));
        store.commit(pending).unwrap();
        assert!(!holds(&store, 3) && holds(&store, 4));
    }

    #[test]
    fn a_key_expires_after_its_lifetime() {
        let mut store = SkippedKeys::default();
        store.commit(with([1])).unwrap();
        for _ in 0..LIFETIME {
            store.commit(Pending::new()).unwrap();
        }
        assert!(holds(&store, 1));
        store.commit(Pending::new()).unwrap();
        assert!(!holds(&store, 1));
    }

    #[test]
    fn stored_form_is_strict() {
        let mut store = SkippedKeys::default();
        store.commit(with([1])).unwrap();
        store.commit(with([2])).unwrap();
        let mut blob = Vec::new();
        store.write(&mut blob);
        let read = |b: &[u8]| SkippedKeys::<u64>::read(b, &mut 0);
        let back = read(&blob).unwrap();
        assert!(holds(&back, 1) && holds(&back, 2) && back.received == 2);
        let entry = <u64 as Chain>::LEN + 44;
        assert_eq!(blob.len(), 12 + 2 * entry);

        assert!(read(&blob[..blob.len() - 1]).is_err());
        let mut repeated = blob.clone();
        repeated.copy_within(12..12 + 12, 12 + entry);
        assert!(read(&repeated).is_err());
        let mut disordered = blob.clone();
        disordered[24] = 2;
        disordered[24 + entry] = 1;
        assert!(read(&disordered).is_err());
        let mut from_the_future = blob.clone();
        from_the_future[24 + entry] = 3;
        assert!(read(&from_the_future).is_err());
        let mut huge = blob;
        huge[8..12].copy_from_slice(&(MAX_STORED as u32 + 1).to_le_bytes());
        assert!(matches!(read(&huge), Err(PrimitiveError::LimitExceeded)));
    }

    #[test]
    fn zeroize_empties_the_store() {
        let mut store = SkippedKeys::default();
        store.commit(with([1, 2])).unwrap();
        store.zeroize();
        assert_eq!(store.len(), 0);
    }
}
