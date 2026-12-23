//! What a chat must survive over its whole life: losses, bursts, long use and
//! old messages that come back. Every test here failed before 2026-12-23.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use voicechat_crypto::policy::available_profiles;
use voicechat_crypto::primitives::error::PrimitiveError;
use voicechat_crypto::storage::monotonic::MemoryCounter;
use voicechat_crypto::storage::{
    MemoryStorage, StateBlob, StorageEpoch, TransactionId, TransactionalStorage,
};
use voicechat_crypto::{
    CryptoEngineApi, CryptoError, CryptoProfile, DeviceConfig, InitiationPacket, SessionId,
    VoiceChatCryptoEngine,
};

fn device(profile: CryptoProfile) -> VoiceChatCryptoEngine {
    let device_id = b"device".to_vec();
    VoiceChatCryptoEngine::initialize_device(DeviceConfig { device_id, profile }).unwrap()
}

struct Chat {
    ends: [VoiceChatCryptoEngine; 2],
    ids: [SessionId; 2],
}

impl Chat {
    fn new(profile: CryptoProfile) -> Self {
        Self::between(device(profile), device(profile))
    }

    fn between(alice: VoiceChatCryptoEngine, bob: VoiceChatCryptoEngine) -> Self {
        let bundle = bob.generate_public_prekey_bundle(1).unwrap();
        let (a, first) = alice
            .establish_outbound_session(&bundle, b"chat", b"hello", b"")
            .unwrap();
        let (b, text) = bob.process_inbound_session(&first, b"chat", b"").unwrap();
        assert_eq!(text, b"hello");
        let chat = Self {
            ends: [alice, bob],
            ids: [a, b],
        };
        chat.say(1);
        chat.say(0);
        chat
    }

    /// Sends from one end and loses the message.
    fn lose(&self, from: usize) {
        self.ends[from]
            .encrypt(&self.ids[from], b"lost", b"")
            .unwrap();
    }

    fn try_say(&self, from: usize) -> Result<(), CryptoError> {
        let sealed = self.ends[from]
            .encrypt(&self.ids[from], b"text", b"")
            .unwrap();
        let text = self.ends[1 - from].decrypt(&self.ids[1 - from], &sealed, b"")?;
        assert_eq!(text, b"text");
        Ok(())
    }

    fn say(&self, from: usize) {
        self.try_say(from).unwrap();
    }
}

/// xorshift, so that a failure can be repeated.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

#[test]
fn a_chat_outlives_any_number_of_single_losses() {
    for profile in available_profiles() {
        let chat = Chat::new(profile);
        for turn in 0..2_500 {
            chat.lose(0);
            chat.try_say(0)
                .unwrap_or_else(|e| panic!("{profile:?} died after {turn} losses: {e:?}"));
            chat.say(1);
        }
    }
}

#[test]
fn a_chat_outlives_thousands_of_losses_in_a_row() {
    for profile in available_profiles() {
        let chat = Chat::new(profile);
        for _ in 0..5_000 {
            chat.lose(0);
        }
        chat.try_say(0)
            .unwrap_or_else(|e| panic!("{profile:?} is stuck: {e:?}"));
        chat.say(1);
        chat.say(0);
    }
}

#[test]
fn every_message_of_an_ordinary_chat_is_readable() {
    for profile in available_profiles() {
        for seed in 1..=3 {
            let chat = Chat::new(profile);
            let mut dice = Dice(seed);
            for i in 0..3_000 {
                chat.try_say(dice.below(2) as usize)
                    .unwrap_or_else(|e| panic!("{profile:?} seed {seed} message {i}: {e:?}"));
            }
        }
    }
}

/// Both ends write at once, each message arrives up to 20 messages late, and
/// the devices restart now and then.
#[test]
fn messages_that_cross_and_overtake_each_other_are_readable() {
    for profile in available_profiles() {
        let chat = Chat::new(profile);
        let mut dice = Dice(11);
        let mut flying: [Vec<(u32, _)>; 2] = [Vec::new(), Vec::new()];
        for i in 0..4_000u32 {
            if i % 97 == 0 {
                chat.ends[(i / 97) as usize % 2]
                    .simulate_crash_reload()
                    .unwrap();
            }
            let from = dice.below(2) as usize;
            let sealed = chat.ends[from]
                .encrypt(&chat.ids[from], &i.to_le_bytes(), b"")
                .unwrap();
            flying[from].push((i, sealed));
            for (from, queue) in flying.iter_mut().enumerate() {
                while queue.len() > 20 || (!queue.is_empty() && dice.below(3) == 0) {
                    let (i, sealed) = queue.remove(dice.below(queue.len() as u64) as usize);
                    let text = chat.ends[1 - from]
                        .decrypt(&chat.ids[1 - from], &sealed, b"")
                        .unwrap_or_else(|e| panic!("{profile:?} message {i}: {e:?}"));
                    assert_eq!(text, i.to_le_bytes());
                }
            }
        }
    }
}

#[derive(Clone, Default)]
struct Meter(Arc<AtomicU64>);

struct Metered(MemoryStorage, Meter);

impl TransactionalStorage for Metered {
    fn begin(&mut self) -> Result<TransactionId, PrimitiveError> {
        self.0.begin()
    }
    fn put(
        &mut self,
        tx: TransactionId,
        key: &[u8],
        value: &StateBlob,
    ) -> Result<(), PrimitiveError> {
        self.1 .0.fetch_add(value.0.len() as u64, Ordering::Relaxed);
        self.0.put(tx, key, value)
    }
    fn delete(&mut self, tx: TransactionId, key: &[u8]) -> Result<(), PrimitiveError> {
        self.0.delete(tx, key)
    }
    fn commit(&mut self, tx: TransactionId) -> Result<(), PrimitiveError> {
        self.0.commit(tx)
    }
    fn abort(&mut self, tx: TransactionId) -> Result<(), PrimitiveError> {
        self.0.abort(tx)
    }
    fn get(&self, key: &[u8]) -> Result<Option<StateBlob>, PrimitiveError> {
        self.0.get(key)
    }
    fn keys(&self) -> Result<Vec<Vec<u8>>, PrimitiveError> {
        TransactionalStorage::keys(&self.0)
    }
    fn epoch(&self) -> Result<StorageEpoch, PrimitiveError> {
        self.0.epoch()
    }
    fn advance_epoch(&mut self) -> Result<StorageEpoch, PrimitiveError> {
        self.0.advance_epoch()
    }
}

#[test]
fn receiving_a_message_costs_the_same_in_an_old_chat() {
    let meter = Meter::default();
    let config = DeviceConfig {
        device_id: b"metered".to_vec(),
        profile: CryptoProfile::ClassicalV1,
    };
    let bob = VoiceChatCryptoEngine::initialize_device_with_backends(
        config,
        Box::new(Metered(MemoryStorage::default(), meter.clone())),
        Box::new(MemoryCounter::default()),
    )
    .unwrap();
    let chat = Chat::between(device(CryptoProfile::ClassicalV1), bob);
    let mut costs = HashMap::new();
    for i in 0..5_000 {
        let before = meter.0.load(Ordering::Relaxed);
        chat.say(0);
        costs.insert(i, meter.0.load(Ordering::Relaxed) - before);
    }
    assert!(
        costs[&4_999] <= costs[&0],
        "{} then {}",
        costs[&0],
        costs[&4_999]
    );
    assert!(costs[&4_999] < 4 * 1024, "{} bytes", costs[&4_999]);
}

/// The first message of a chat, sent without any one-time key.
fn reusable_initiation(bob: &VoiceChatCryptoEngine) -> InitiationPacket {
    let bundle = bob.generate_public_prekey_bundle(0).unwrap();
    assert!(bundle.one_time_ec.is_none() && !bundle.is_pq_one_time);
    let (_, first) = device(CryptoProfile::ClassicalV1)
        .establish_outbound_session(&bundle, b"chat", b"pay 100", b"")
        .unwrap();
    first
}

#[test]
fn an_old_first_message_never_opens_again() {
    let bob = device(CryptoProfile::ClassicalV1);
    let first = reusable_initiation(&bob);
    let (id, text) = bob.process_inbound_session(&first, b"chat", b"").unwrap();
    assert_eq!(text, b"pay 100");
    bob.delete_session(&id).unwrap();

    let chat = Chat::between(device(CryptoProfile::ClassicalV1), bob);
    for _ in 0..4_200 {
        chat.say(0);
    }
    let bob = &chat.ends[1];
    for _ in 0..260 {
        let later = reusable_initiation(bob);
        bob.process_inbound_session(&later, b"chat", b"").unwrap();
    }
    for reload in [false, true] {
        if reload {
            bob.simulate_crash_reload().unwrap();
        }
        assert_eq!(
            bob.process_inbound_session(&first, b"chat", b"")
                .unwrap_err(),
            CryptoError::Replay
        );
        // X25519 ignores the top bit, so this key gives the same secrets.
        let mut disguised = first.clone();
        disguised.sender_ephemeral_public[31] ^= 0x80;
        assert!(bob
            .process_inbound_session(&disguised, b"chat", b"")
            .is_err());
    }
}
