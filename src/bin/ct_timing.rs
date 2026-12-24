//! Dudect-style statistical timing experiment (Reparaz, Balasch and
//! Verbauwhede, "Dude, is my code constant time?", 2017).
//!
//! This is an empirical leakage detector, not a proof of constant time. Run it
//! on quiet, pinned physical x86_64 and ARM64 cores in release mode. Each probe
//! times two classes of secret input under a common public input and fails when
//! the absolute Welch t statistic exceeds the configured threshold.
//!
//! - `x25519` (default): two fixed secret scalars.
//! - `mlkem-encaps`: dycrpt's own encapsulation, a fixed message against a
//!   fresh random message each time.
//! - `mlkem-decaps`: decapsulation of a valid ciphertext against random,
//!   invalid ones. A difference would tell an attacker whether a ciphertext was
//!   accepted, the oracle behind most chosen-ciphertext attacks on ML-KEM.

use std::hint::black_box;
use std::time::Instant;

use voicechat_crypto::primitives::kem::{MlKemCiphertext, MlKemSecret, MLKEM1024_CIPHERTEXT_LEN};
use voicechat_crypto::primitives::mlkem_inc::{
    encaps1_with_m, encaps2, header_from_ek, join_ct, parse_header,
};
use voicechat_crypto::primitives::x25519::{X25519Public, X25519Secret};

#[derive(Default)]
struct OnlineStats {
    n: u64,
    mean: f64,
    m2: f64,
}

impl OnlineStats {
    fn push(&mut self, value: f64) {
        self.n += 1;
        let delta = value - self.mean;
        self.mean += delta / self.n as f64;
        let delta2 = value - self.mean;
        self.m2 += delta * delta2;
    }

    fn variance(&self) -> f64 {
        if self.n > 1 {
            self.m2 / (self.n - 1) as f64
        } else {
            0.0
        }
    }
}

fn welch_t(a: &OnlineStats, b: &OnlineStats) -> f64 {
    let denom = (a.variance() / a.n as f64 + b.variance() / b.n as f64).sqrt();
    if denom == 0.0 {
        if a.mean == b.mean {
            0.0
        } else {
            f64::INFINITY
        }
    } else {
        (a.mean - b.mean) / denom
    }
}

fn arg_value(name: &str) -> Option<String> {
    let mut args = std::env::args();
    while let Some(arg) = args.next() {
        if arg == name {
            return args.next();
        }
    }
    None
}

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn random_bytes<const L: usize>(state: &mut u64) -> [u8; L] {
    let mut out = [0u8; L];
    for chunk in out.chunks_mut(8) {
        let word = xorshift(state).to_le_bytes();
        chunk.copy_from_slice(&word[..chunk.len()]);
    }
    out
}

/// Time `run` on inputs of two classes, in random order. Inputs are made before
/// the clock starts.
fn experiment<I>(
    samples: usize,
    warmup: usize,
    ops: usize,
    mut input: impl FnMut(usize, &mut u64) -> I,
    mut run: impl FnMut(&I),
) -> [OnlineStats; 2] {
    let mut prng = 0x9e37_79b9_7f4a_7c15u64;
    for i in 0..warmup {
        run(&input(i & 1, &mut prng));
    }
    let mut classes = [OnlineStats::default(), OnlineStats::default()];
    for _ in 0..samples {
        // Randomized class order reduces slow thermal/frequency drift from being
        // correlated with a particular secret class.
        let class = (xorshift(&mut prng) & 1) as usize;
        let inputs: Vec<I> = (0..ops).map(|_| input(class, &mut prng)).collect();
        let start = Instant::now();
        for item in &inputs {
            run(item);
        }
        let ns_per_op = start.elapsed().as_nanos() as f64 / ops as f64;
        classes[class].push(ns_per_op);
    }
    classes
}

fn x25519(samples: usize, warmup: usize) -> ([OnlineStats; 2], usize) {
    let secrets = [
        X25519Secret::from_bytes([0x00; 32]),
        X25519Secret::from_bytes([0xff; 32]),
    ];
    let mut base = [0u8; 32];
    base[0] = 9;
    let public = X25519Public::from_bytes(base).expect("X25519 basepoint must be valid");
    let ops = 16;
    let stats = experiment(
        samples,
        warmup,
        ops,
        |class, _| class,
        |&class| {
            let output = secrets[class]
                .diffie_hellman_checked(black_box(&public))
                .expect("basepoint DH must be contributory");
            black_box(output);
        },
    );
    (stats, ops)
}

fn mlkem_key() -> MlKemSecret {
    MlKemSecret::from_seed_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(29)))
}

fn mlkem_encaps(samples: usize, warmup: usize) -> ([OnlineStats; 2], usize) {
    let pk = mlkem_key().public_key().expect("public key");
    let (header, t) = header_from_ek(pk.as_bytes());
    let (rho, hek) = parse_header(&header).expect("header");
    let stats = experiment(
        samples,
        warmup,
        1,
        |class, prng| {
            if class == 0 {
                [0x5a; 32]
            } else {
                random_bytes::<32>(prng)
            }
        },
        |m| {
            let (state, ct1, key) = encaps1_with_m(rho, hek, black_box(*m)).expect("encaps1");
            let ct2 = encaps2(&state, &t).expect("encaps2");
            black_box((ct1, ct2, key));
        },
    );
    (stats, 1)
}

fn mlkem_decaps(samples: usize, warmup: usize) -> ([OnlineStats; 2], usize) {
    let sk = mlkem_key();
    let pk = sk.public_key().expect("public key");
    let (header, t) = header_from_ek(pk.as_bytes());
    let (rho, hek) = parse_header(&header).expect("header");
    let (state, ct1, _) = encaps1_with_m(rho, hek, [3; 32]).expect("encaps1");
    let valid = join_ct(&ct1, &encaps2(&state, &t).expect("encaps2"));
    let stats = experiment(
        samples,
        warmup,
        1,
        |class, prng| {
            let bytes = if class == 0 {
                valid
            } else {
                random_bytes::<MLKEM1024_CIPHERTEXT_LEN>(prng)
            };
            MlKemCiphertext::from_bytes(&bytes).expect("ciphertext length")
        },
        |ct| {
            black_box(sk.decapsulate(black_box(ct)).expect("decapsulate"));
        },
    );
    (stats, 1)
}

fn main() {
    let probe = arg_value("--probe").unwrap_or_else(|| "x25519".into());
    let samples: usize = arg_value("--samples")
        .and_then(|v| v.parse().ok())
        .unwrap_or(250_000);
    let max_t: f64 = arg_value("--max-t")
        .and_then(|v| v.parse().ok())
        .unwrap_or(10.0);
    let warmup: usize = arg_value("--warmup")
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000);

    if samples < 10_000 || !max_t.is_finite() || max_t <= 0.0 {
        eprintln!("invalid timing-test configuration");
        std::process::exit(2);
    }

    let (classes, ops_per_sample) = match probe.as_str() {
        "x25519" => x25519(samples, warmup),
        "mlkem-encaps" => mlkem_encaps(samples, warmup),
        "mlkem-decaps" => mlkem_decaps(samples, warmup),
        _ => {
            eprintln!("unknown probe; use x25519, mlkem-encaps or mlkem-decaps");
            std::process::exit(2);
        }
    };

    let t = welch_t(&classes[0], &classes[1]);
    let abs_t = t.abs();
    let passed = abs_t <= max_t;

    println!(
        concat!(
            "{{\"schema\":\"dycrpt-ct-v1\",",
            "\"arch\":\"{}\",\"os\":\"{}\",",
            "\"probe\":\"{}\",",
            "\"samples\":{},\"ops_per_sample\":{},",
            "\"class0_n\":{},\"class1_n\":{},",
            "\"class0_mean_ns\":{:.6},\"class1_mean_ns\":{:.6},",
            "\"welch_t\":{:.6},\"max_abs_t\":{:.6},\"passed\":{} }}"
        ),
        std::env::consts::ARCH,
        std::env::consts::OS,
        probe,
        samples,
        ops_per_sample,
        classes[0].n,
        classes[1].n,
        classes[0].mean,
        classes[1].mean,
        t,
        max_t,
        passed
    );

    if !passed {
        eprintln!(
            "timing-leak gate failed: |t|={abs_t:.3} > {max_t:.3}; repeat on a quiet pinned core before triage"
        );
        std::process::exit(1);
    }
}
