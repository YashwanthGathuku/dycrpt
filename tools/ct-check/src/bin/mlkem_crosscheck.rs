//! Compare dycrpt's ML-KEM-1024 with libcrux-ml-kem, a formally verified,
//! independent implementation, on random inputs:
//!
//!     cargo +1.88.0 run --release --features crosscheck --bin mlkem_crosscheck -- 1000000
//!
//! dycrpt uses two implementations: its own incremental encapsulation
//! (`mlkem_inc`, used by the post-quantum ratchet) and the `ml-kem` crate (key
//! generation, decapsulation and the handshake). Both are checked here. Every
//! round is derived from its number, so a failure names the round that
//! reproduces it.

use std::sync::atomic::{AtomicU64, Ordering};

use libcrux_ml_kem::mlkem1024 as lc;
use voicechat_crypto::primitives::kem::{MlKemCiphertext, MlKemPublic, MlKemSecret};
use voicechat_crypto::primitives::mlkem_inc::{
    encaps1, encaps1_with_m, encaps2, header_from_ek, join_ct, parse_header,
};

const Q: u16 = 3329;

/// SplitMix64, seeded by the round number.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn bytes<const L: usize>(&mut self) -> [u8; L] {
        let mut out = [0u8; L];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes()[..chunk.len()]);
        }
        out
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Overwrite the 12-bit coefficient `index` of an encoded key.
fn set_coefficient(ek: &mut [u8], index: usize, value: u16) {
    let i = index / 2 * 3;
    if index & 1 == 0 {
        ek[i] = value as u8;
        ek[i + 1] = (ek[i + 1] & 0xf0) | ((value >> 8) as u8 & 0x0f);
    } else {
        ek[i + 1] = (ek[i + 1] & 0x0f) | ((value as u8 & 0x0f) << 4);
        ek[i + 2] = (value >> 4) as u8;
    }
}

#[derive(Default)]
struct Counts {
    rounds: AtomicU64,
    keys_refused: AtomicU64,
    keys_accepted: AtomicU64,
}

fn round(n: u64, counts: &Counts) -> Result<(), String> {
    let mut rng = Rng(n ^ 0x6463_7270_7420_2026);
    let seed: [u8; 64] = rng.bytes();
    let m: [u8; 32] = rng.bytes();

    // 1. Key generation from the same (d, z).
    let ours = MlKemSecret::from_seed_bytes(seed);
    let pk = ours
        .public_key()
        .map_err(|e| format!("public key: {e:?}"))?;
    let theirs = lc::generate_key_pair(seed);
    if pk.as_bytes() != theirs.pk() {
        return Err("public keys differ".into());
    }

    // 2. dycrpt's incremental encapsulation against libcrux's.
    let (header, t) = header_from_ek(pk.as_bytes());
    let (rho, hek) = parse_header(&header).map_err(|e| format!("header: {e:?}"))?;
    let (state, ct1, key) = encaps1_with_m(rho, hek, m).map_err(|e| format!("{e:?}"))?;
    let ct = join_ct(
        &ct1,
        &encaps2(&state, &t).map_err(|e| format!("encaps2: {e:?}"))?,
    );
    let (their_ct, their_key) = lc::encapsulate(theirs.public_key(), m);
    if &ct != their_ct.as_slice() || key != their_key {
        return Err("encapsulation differs".into());
    }

    // 3-5. Decapsulation of the valid ciphertext, one with a flipped bit, and
    // a random one. The last two exercise implicit rejection.
    let mut flipped = ct;
    let bit = rng.below(ct.len() as u64 * 8) as usize;
    flipped[bit / 8] ^= 1 << (bit % 8);
    for (name, c) in [("valid", ct), ("flipped", flipped), ("random", rng.bytes())] {
        let ours = ours
            .decapsulate(&MlKemCiphertext::from_bytes(&c).unwrap())
            .map_err(|e| format!("decapsulate {name}: {e:?}"))?;
        let theirs = lc::decapsulate(theirs.private_key(), &lc::MlKem1024Ciphertext::from(c));
        if ours != theirs {
            return Err(format!("decapsulation of the {name} ciphertext differs"));
        }
        if (name == "valid") != (ours == key) {
            return Err(format!("{name} ciphertext gave the wrong kind of key"));
        }
    }

    // 6. The modulus check, on a key with one coefficient pushed to q or above
    // in half the rounds. Both of dycrpt's key paths must agree with libcrux.
    let mut ek = *pk.as_bytes();
    if rng.below(2) == 0 {
        let value = Q + rng.below(u64::from(4096 - Q)) as u16;
        set_coefficient(&mut ek, rng.below(1024) as usize, value);
    }
    let valid = lc::validate_public_key(&lc::MlKem1024PublicKey::from(ek));
    let whole = MlKemPublic::from_bytes(&ek).is_ok();
    let (header, t) = header_from_ek(&ek);
    let (state, _, _) = encaps1(&header).map_err(|e| format!("{e:?}"))?;
    let split = encaps2(&state, &t).is_ok();
    if whole != valid || split != valid {
        return Err(format!(
            "key check: libcrux {valid}, ml-kem path {whole}, incremental path {split}"
        ));
    }
    let tally = if valid {
        &counts.keys_accepted
    } else {
        &counts.keys_refused
    };
    tally.fetch_add(1, Ordering::Relaxed);
    counts.rounds.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn main() {
    let rounds: u64 = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(10_000);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()) as u64;
    let counts = Counts::default();
    let failures = std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads)
            .map(|w| {
                let counts = &counts;
                s.spawn(move || {
                    (w..rounds)
                        .step_by(threads as usize)
                        .filter_map(|n| round(n, counts).err().map(|e| (n, e)))
                        .take(10)
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect::<Vec<_>>()
    });
    println!(
        "{{\"rounds\":{},\"keys_accepted\":{},\"keys_refused\":{},\"failures\":{}}}",
        counts.rounds.load(Ordering::Relaxed),
        counts.keys_accepted.load(Ordering::Relaxed),
        counts.keys_refused.load(Ordering::Relaxed),
        failures.len()
    );
    for (n, e) in &failures {
        eprintln!("round {n}: {e}");
    }
    std::process::exit(i32::from(!failures.is_empty()));
}
