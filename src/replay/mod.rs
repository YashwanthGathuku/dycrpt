//! First messages that this device has accepted.
//!
//! Later messages need no list. The ratchet deletes each message key when it
//! is used, so a repeated message finds none.
//!
//! A first message is different. PQXDH Rev 3 §4.2 warns that one sent without
//! a one-time prekey can be repeated, because the keys that open it stay in
//! use. It is therefore remembered for as long as those keys exist. Forgetting
//! it earlier, for example because the list is full, would let it in again.

use crate::prekeys::{EcPrekeyId, PqPrekeyId, PrekeyStore};
use crate::primitives::error::PrimitiveError;
use crate::ratchet::{read_u32, take};

/// First messages without a one-time prekey, per set of reusable prekeys. The
/// next one is refused until the device rotates them.
pub const MAX_OPEN: usize = 4_096;
/// First messages that no key can open any more. They are only kept to call a
/// repeated one by its name.
const MAX_CLOSED: usize = 256;
const MAGIC: &[u8; 8] = b"VCFIRST1";
const RECORD_LEN: usize = 73;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Hash of the whole message.
    pub whole: [u8; 32],
    /// Hash of the prekeys it used and its KEM ciphertext. Anything else in it
    /// that is not authenticated could be changed to get past `whole`.
    pub kem: [u8; 32],
    pub signed_prekey: EcPrekeyId,
    pub pq_prekey: PqPrekeyId,
    /// The keys that open it still exist.
    pub open: bool,
}

/// Oldest first.
#[derive(Clone, Default)]
pub struct InitiationLog {
    records: Vec<Record>,
}

impl InitiationLog {
    pub fn contains(&self, whole: &[u8; 32]) -> bool {
        self.records.iter().any(|r| r.whole == *whole)
    }

    pub fn contains_kem(&self, kem: &[u8; 32]) -> bool {
        self.records.iter().any(|r| r.kem == *kem)
    }

    pub fn has_room(&self) -> bool {
        self.records.iter().filter(|r| r.open).count() < MAX_OPEN
    }

    pub fn insert(&mut self, record: Record) -> Result<(), PrimitiveError> {
        if record.open && !self.has_room() {
            return Err(PrimitiveError::LimitExceeded);
        }
        self.records.push(record);
        self.trim();
        Ok(())
    }

    /// Call after prekeys were deleted.
    pub fn close_unusable(&mut self, prekeys: &PrekeyStore) {
        for record in &mut self.records {
            record.open &= prekeys.signed_prekey(record.signed_prekey).is_ok()
                && prekeys.is_last_resort_pq(record.pq_prekey);
        }
        self.trim();
    }

    fn trim(&mut self) {
        let closed = self.records.iter().filter(|r| !r.open).count();
        let mut excess = closed.saturating_sub(MAX_CLOSED);
        self.records.retain(|r| {
            let drop = !r.open && excess > 0;
            excess -= usize::from(drop);
            !drop
        });
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(self.records.len() as u32).to_le_bytes());
        for r in &self.records {
            out.extend_from_slice(&r.whole);
            out.extend_from_slice(&r.kem);
            out.extend_from_slice(&r.signed_prekey.to_le_bytes());
            out.extend_from_slice(&r.pq_prekey.to_le_bytes());
            out.push(u8::from(r.open));
        }
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, PrimitiveError> {
        let mut i = 0usize;
        if take(data, &mut i, 8)? != MAGIC {
            return Err(PrimitiveError::InvalidLength);
        }
        let count = read_u32(data, &mut i)? as usize;
        if count > MAX_OPEN + MAX_CLOSED {
            return Err(PrimitiveError::LimitExceeded);
        }
        if data.len() - i != count * RECORD_LEN {
            return Err(PrimitiveError::InvalidLength);
        }
        let mut log = Self::default();
        for _ in 0..count {
            let record = Record {
                whole: take(data, &mut i, 32)?.try_into().unwrap(),
                kem: take(data, &mut i, 32)?.try_into().unwrap(),
                signed_prekey: read_u32(data, &mut i)?,
                pq_prekey: read_u32(data, &mut i)?,
                open: match take(data, &mut i, 1)?[0] {
                    0 => false,
                    1 => true,
                    _ => return Err(PrimitiveError::InvalidLength),
                },
            };
            log.insert(record)?;
        }
        if log.len() != count {
            return Err(PrimitiveError::LimitExceeded);
        }
        Ok(log)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prekeys::IdentityKeyPair;

    fn record(i: u32, open: bool) -> Record {
        let mut whole = [0; 32];
        whole[..4].copy_from_slice(&i.to_le_bytes());
        let mut kem = whole;
        kem[31] = 1;
        Record {
            whole,
            kem,
            signed_prekey: 1,
            pq_prekey: 1,
            open,
        }
    }

    #[test]
    fn a_full_log_refuses_instead_of_forgetting() {
        let mut log = InitiationLog::default();
        for i in 0..MAX_OPEN as u32 {
            log.insert(record(i, true)).unwrap();
        }
        assert!(!log.has_room());
        assert!(matches!(
            log.insert(record(9_999, true)),
            Err(PrimitiveError::LimitExceeded)
        ));
        // Messages with a one-time key are not affected, and push out nothing.
        for i in 10_000..10_300 {
            log.insert(record(i, false)).unwrap();
        }
        assert_eq!(log.len(), MAX_OPEN + MAX_CLOSED);
        assert!(log.contains(&record(0, true).whole) && log.contains_kem(&record(0, true).kem));
        assert!(!log.contains(&record(10_000, false).whole));
        assert!(log.contains(&record(10_299, false).whole));
        let back = InitiationLog::deserialize(&log.serialize()).unwrap();
        assert_eq!(back.records, log.records);
    }

    #[test]
    fn a_record_stays_until_either_prekey_is_deleted() {
        let identity = IdentityKeyPair::generate().unwrap();
        for ec in [false, true] {
            let mut prekeys = PrekeyStore::new(&identity).unwrap();
            let mut log = InitiationLog::default();
            for i in 0..MAX_OPEN as u32 {
                log.insert(record(i, true)).unwrap();
            }
            let mut rotate = |retain| {
                if ec {
                    prekeys.rotate_signed_prekey(&identity, retain).unwrap();
                } else {
                    prekeys.rotate_last_resort_pq(&identity, retain).unwrap();
                }
                log.close_unusable(&prekeys);
                (log.has_room(), log.len())
            };
            assert_eq!(rotate(1), (false, MAX_OPEN), "the old key is retained");
            assert_eq!(rotate(0), (true, MAX_CLOSED));
        }
    }

    #[test]
    fn stored_form_is_strict() {
        let mut log = InitiationLog::default();
        log.insert(record(1, true)).unwrap();
        log.insert(record(2, false)).unwrap();
        let blob = log.serialize();
        assert_eq!(blob.len(), 12 + 2 * RECORD_LEN);
        assert!(InitiationLog::deserialize(&blob[..blob.len() - 1]).is_err());
        assert!(InitiationLog::deserialize(&[&blob[..], &[0]].concat()).is_err());
        for (at, value) in [(0, b'X'), (8, 1), (11, 1), (blob.len() - 1, 2)] {
            let mut bad = blob.clone();
            bad[at] = value;
            assert!(InitiationLog::deserialize(&bad).is_err(), "{at}");
        }
        assert!(InitiationLog::deserialize(b"VCREPL01").is_err());
    }
}
