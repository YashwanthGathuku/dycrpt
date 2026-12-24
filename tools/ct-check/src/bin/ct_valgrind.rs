//! Run one ML-KEM operation with its secret inputs marked, under memcheck:
//!
//!     valgrind --error-exitcode=1 target/release/ct_valgrind encaps
//!
//! Every report is a place where a secret decides a branch or a memory
//! address. Outputs that are public by design (ciphertexts, public keys) are
//! marked public before anything looks at them, so they are not reported.

use std::hint::black_box;

use ct_check::{public, secret};
use voicechat_crypto::primitives::kem::{MlKemCiphertext, MlKemSecret};
use voicechat_crypto::primitives::mlkem_inc::{
    encaps1_with_m, encaps2, header_from_ek, join_ct, parse_header,
};

fn keypair() -> (MlKemSecret, [u8; 64]) {
    let mut seed = [0u8; 64];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(29).wrapping_add(7);
    }
    (MlKemSecret::from_seed_bytes(seed), seed)
}

/// dycrpt's own incremental encapsulation. The secret is the message `m`;
/// everything derived from it (coins, r, e1, e2, the shared key) follows.
fn encaps() {
    let (sk, _) = keypair();
    let pk = sk.public_key().expect("public key");
    let (header, t) = header_from_ek(pk.as_bytes());
    let (rho, hek) = parse_header(&header).expect("header");
    let mut m = [0x5au8; 32];
    secret(&mut m);
    let (state, ct1, key) = encaps1_with_m(rho, hek, m).expect("encaps1");
    public(&ct1);
    let ct2 = encaps2(&state, &t).expect("encaps2");
    public(&ct2);
    black_box((join_ct(&ct1, &ct2), key));
}

/// ml-kem 0.3.2 decapsulation, as dycrpt calls it: the key is rebuilt from
/// the stored seed every time. Both a valid and a tampered ciphertext.
fn decaps() {
    let (_, seed_bytes) = keypair();
    let pk = MlKemSecret::from_seed_bytes(seed_bytes)
        .public_key()
        .expect("public key");
    let (header, t) = header_from_ek(pk.as_bytes());
    let (rho, hek) = parse_header(&header).expect("header");
    let (state, ct1, _) = encaps1_with_m(rho, hek, [3u8; 32]).expect("encaps1");
    let valid = join_ct(&ct1, &encaps2(&state, &t).expect("encaps2"));
    let mut tampered = valid;
    tampered[100] ^= 1;

    let mut seed = seed_bytes;
    secret(&mut seed);
    let sk = MlKemSecret::from_seed_bytes(seed);
    for ct in [valid, tampered] {
        let ct = MlKemCiphertext::from_bytes(&ct).expect("length");
        black_box(sk.decapsulate(&ct).expect("decapsulate"));
    }
}

/// ml-kem 0.3.2 key generation from a secret seed.
fn keygen() {
    let (_, mut seed) = keypair();
    secret(&mut seed);
    let pk = MlKemSecret::from_seed_bytes(seed)
        .public_key()
        .expect("public key");
    public(pk.as_bytes());
    black_box(pk);
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("encaps") => encaps(),
        Some("decaps") => decaps(),
        Some("keygen") => keygen(),
        _ => {
            eprintln!("usage: ct_valgrind encaps|decaps|keygen");
            std::process::exit(2);
        }
    }
}
