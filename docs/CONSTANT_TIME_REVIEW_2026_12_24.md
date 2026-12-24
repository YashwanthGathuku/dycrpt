# Constant-time review of the ML-KEM code (2026-12-24)

Requested by Yashwanth (Ash). Branch `test/mlkem-constant-time-crosscheck`,
based on `fix/ratchet-replay-mlkem1024` (`e995433`). Not an audit, and not run on
a phone.

## Summary

dycrpt's ML-KEM code leaked secrets through timing in the builds it actually
ships, and so did the version of the `ml-kem` crate it used. Neither was visible
in the source. Both are fixed here, and four checks now look at what the compiler
produced rather than at what the source says.

| # | Finding | Where | Fixed by |
|---|---|---|---|
| 1 | A real branch on secret coefficients in `fq_sub`, about 4,500 per encapsulation, in dycrpt's own release build. Measurable from timing alone: t = −42 | `mlkem_inc.rs` | Branch-free reduction |
| 2 | `x % Q` on secret products compiled to a hardware divide at `-O0` and `-Oz`, on x86-64 and arm64 (KyberSlash class) | `mlkem_inc.rs` | Barrett reduction without division |
| 3 | `ml-kem` 0.3.2: a secret-indexed table lookup in noise sampling at every optimisation level, and a branch that the compiler made out of branch-free source in the inverse NTT | dependency | `ml-kem` 0.3.4 |
| 4 | The incremental encapsulation skipped the FIPS 203 modulus check on a received public key | `mlkem_inc.rs` | `coefficients_reduced` |
| 5 | Secret intermediates (r, e1, e2, products, μ) were not wiped | `mlkem_inc.rs` | `zeroize` |

After the fixes: no secret-dependent branch or address in 12 builds (36 runs),
no hardware division in 12 builds, one million rounds identical to libcrux-ml-kem, and the
timing test passes. Every fix except the wiping has a check that fails without
it.

## Scope

In scope: dycrpt's own incremental encapsulation (`src/primitives/mlkem_inc.rs`,
used by the post-quantum ratchet) and the `ml-kem` crate as dycrpt calls it (key
generation, decapsulation).

Not in scope: X25519, XEdDSA, AES-GCM, HKDF and SHA-3 internals, the rest of
dycrpt's secret-handling code, power and electromagnetic side channels,
speculative execution, and dynamic tracing on arm64 (see Limits).

## How each finding broke

### 1. `fq_sub` became a branch because of overflow checks

The source was

```rust
if a >= b { a - b } else { (u32::from(a) + Q - u32::from(b)) as u16 }
```

Written that way, the compiler usually emits a conditional move, which takes the
same time either way. dycrpt's release profile sets `overflow-checks = true`. The
`else` arm then contains a checked addition and subtraction, each of which can
panic. A conditional move must evaluate both arms, and an arm that can panic
cannot be evaluated speculatively, so LLVM kept a real jump:

```
cmp    %cx,%r14w
jae    ...            # a >= b, both secret
add    $0xd01,%r14d
cmp    %ecx,%r14d
jb     <panic_const_sub_overflow>
```

The inverse NTT runs `fq_sub` 7 × 128 times per polynomial and encapsulation
does five of them, so about 4,500 jumps per encapsulation depend on the secret.
With overflow checks off the same source was branch-free. Constant time depended
on a build flag.

dycrpt's own Android and iOS libraries are built with that profile. Dollop
desktop builds dycrpt with its own profile (`-O2`, no overflow checks), where
this finding does not occur. Finding 3 does.

### 2. `x % Q` became a hardware divide at `-O0` and `-Oz`

Division by a constant is normally compiled to a multiplication. LLVM keeps the
divide instruction when optimising for size (`-Oz`), because it is shorter, and
at `-O0`. Division time depends on its operands on most CPUs, which is the
mechanism of KyberSlash (Bernstein et al., 2024) and of RUSTSEC-2025-0144 /
CVE-2026-22705 in RustCrypto's ML-DSA. The scanner found 8 `divl` (x86-64) and 8
`udiv` (arm64) at `-Oz`, all from line 161, `barrett`. `-O1` to `-Os` were clean.

### 3. `ml-kem` 0.3.2

Two problems, both upstream, both fixed upstream on 2026-10-31 (ml-kem 0.3.4,
module-lattice 0.2.4, "Harden reduction using ctutils"). No advisory was filed,
so `cargo deny` could not flag it.

- `Eta::ONES[val.0 as usize]` in `sample_poly_cbd` reads a table at an address
  given by secret noise bits, at every optimisation level. The table is 16
  entries, so classic cache attacks probably cannot see it. Timing did not show
  it here (t = −0.6). It is still not constant-time.
- `small_reduce` in module-lattice 0.2.3 is written branch-free with a mask, and
  its comment says it stays branch-free at every optimisation level. At `-O3`
  without overflow checks, LLVM turned one instance back into
  `test $0x40,%sil; jne; add $0xd01`, a jump on the secret. Two instructions
  earlier the same pattern became a `cmovb`. This is the Clangover pattern
  (CVE-2024-37880): Clang 15 to 18 recognised the mask in the Kyber reference
  code and turned it into a branch.

Why it matters more in dycrpt: `MlKemSecret` stores only the 64-byte seed and
rebuilds the full key on every decapsulation. A leak in key generation therefore
repeats on every decapsulation, and repeated measurements are what a timing
attack needs.

### 4. Missing modulus check

FIPS 203 section 7.2 requires ML-KEM.Encaps to check that every 12-bit
coefficient of the public key is below q. `MlKemPublic::from_bytes` does this
through `ml-kem`. The ratchet's incremental path assembles the key from
erasure-coded pieces and calls `encaps2`, which only checked that the key matched
its hash. The hash is authenticated, so only the owner of the key could send a
malformed one, and that owner already holds the secret. The impact is small, but
the check is required and costs microseconds.

## Fixes

- **No division at run time.** Barrett reduction with `floor(2^32 / q)`: for
  x < q², the quotient estimate is short by at most one, so one conditional
  subtraction finishes it. Checked for all 11,082,241 such x against `%`. The
  twiddle tables are computed by the compiler (`const`), and index arithmetic
  uses shifts and masks.
- **No branch on a secret.** One helper, `reduce_once`, does every conditional
  subtraction. Its mask goes through `core::hint::black_box`, so the optimiser
  cannot see that it came from a comparison and turn it back into a jump.
  Today's compiler keeps the arithmetic branch-free even without the barrier
  (all 12 settings checked), so it guards against a future optimiser doing what
  LLVM already did to module-lattice 0.2.3. It costs about 20% of encapsulation
  time, roughly 25 µs, once per post-quantum ratchet step. The alternative is to
  drop it and rely on the Valgrind job to catch a regression.
- **Wrapping arithmetic** in the field operations, compression and noise
  sampling, so overflow checks add no branch.
- **Modulus check** in `encaps2`, with a test that tries the smallest bad value
  (q) and the largest (4095) in both positions of a packed pair.
- **Wiping** of r, e1, e2, the products, the accumulators and μ.
- **`ml-kem` 0.3.4, module-lattice 0.2.4, ctutils 0.4.9, keccak 0.2.2.** 0.3.4
  is the first release with the hardened reduction. 0.3.8 is newer, but adds
  AVX2 and NEON code released twelve days ago, and its NEON path, the one phones
  run, cannot be tested on this machine. keccak 0.2.3 and later only add speed
  and need Rust 1.89.
- **Rust 1.85 → 1.87**, because `ml-kem` 0.3.4 and ctutils need it. Pinned in
  `rust-toolchain.toml`, `Cargo.toml`, `crypto-parity`, CI and the codespace
  scripts. Dated reports keep the versions they were written with.

## The four checks

All four live in `scripts/ct_check.sh`, which CI runs in the `secret-tracing`
job of `.github/workflows/constant-time.yml`.

### Division scan (`scripts/ct_division_scan.py`)

Compiles the library for x86-64 and arm64 (`aarch64-linux-android`) at
`-O0`, `-O1`, `-O2`, `-O3`, `-Os` and `-Oz`, disassembles it with line tables, and
maps every `div`, `idiv`, `udiv` and `sdiv` to its source line. Inlined code keeps
its own file and line, so a divide from `barrett` is attributed to `barrett`
wherever it was inlined. It also reads the `ml-kem` crate's own compiled code.

### Secret tracing (`tools/ct-check`, Valgrind memcheck)

Marks the secret inputs as uninitialised and runs one operation: encapsulation
(secret: the message), decapsulation (secret: the stored seed, with a valid and a
tampered ciphertext) and key generation. Memcheck then reports every branch and
memory address that depends on the secret (Langley's ctgrind technique, 2010).

Calibrated on four known cases: a real branch and a table lookup are reported; a
conditional move and masked arithmetic are not.

Two kinds of report are not leaks and are handled by rule, not by judgement:

- The matrix A is expanded from ρ, which is part of the public key.
  `public-matrix.supp` excuses reports inside `sample_ntt` and `rej_uniform`.
- With overflow checks on, every checked operation is a conditional jump to a
  panic. It never fires on valid data, so it always goes the same way.
  `classify.py` reads the machine code at each reported jump, follows both ways
  out, resolving calls through the global offset table, and passes a jump only if
  one side reaches a panic. Calibrated on finding 1: it called line 174 a real
  branch and line 177 a check, as read by hand.

The harness is built with dycrpt's own compiler (1.87) at six levels, with
overflow checks on and off.

### Timing (`src/bin/ct_timing.rs`, dudect)

Welch's t-test between two classes of secret input (Reparaz, Balasch and
Verbauwhede, 2017). New probes: `mlkem-encaps` (fixed message against a fresh
random one) and `mlkem-decaps` (valid ciphertext against random invalid ones,
which would expose the oracle behind most chosen-ciphertext attacks). The
X25519 probe is unchanged and stays the default. CI runs each probe five times on
x86-64 and arm64.

### Comparison with libcrux-ml-kem (`tools/ct-check`, `mlkem_crosscheck`)

libcrux-ml-kem 0.0.13 (Cryspen, Apache-2.0) is formally verified and shares no
code with either of dycrpt's implementations. Each round, derived from its
number, checks: the public key from the same seed; dycrpt's incremental
encapsulation; decapsulation of the valid ciphertext, of one with a flipped bit,
and of a random one; and, in half the rounds, a key with one coefficient pushed
to q or above, which both of dycrpt's key paths must refuse exactly when libcrux
does. libcrux needs Rust 1.88, so it is an optional dependency used only by this
program. Neither it nor the Valgrind shim reaches the library's lockfile.

## Results

Measured on 2026-12-24, on a two-core x86-64 cloud machine. Rust 1.85.0 before,
1.87.0 after. Valgrind 3.22.0.

### Secret tracing: real branches and secret addresses (after the rules above)

| Build | Before: our encapsulation | Before: ml-kem 0.3.2 decapsulation | After: all three operations |
|---|---|---|---|
| `-O3`, overflow checks (dycrpt release) | 2 branches | 18 addresses | 0 |
| `-O3`, no checks | 0 | 40 branches, 34 addresses | 0 |
| `-O2`, overflow checks | 2 branches | 18 addresses | 0 |
| `-O2`, no checks (Dollop desktop) | 0 | 34 addresses | 0 |
| `-Oz`, overflow checks | 8 branches | 1 address | 0 |
| `-Oz`, no checks | 0 | 1 address | 0 |
| `-O0`, overflow checks | 101 branches | 103 branches, 1 address | 0 |
| `-O0`, no checks | 21 branches | 1 branch, 1 address | 0 |

Each count is a distinct call path reported by Valgrind. "After" covers `-O0`,
`-O1`, `-O2`, `-O3`, `-Os` and `-Oz`, each with and without overflow checks: 12
builds, three operations each, 36 runs.

### Division scan: hardware divides from `mlkem_inc.rs`

| | `-O0` | `-O1` | `-O2` | `-O3` | `-Os` | `-Oz` |
|---|---|---|---|---|---|---|
| x86-64 before | 3 (1 secret) | 0 | 0 | 0 | 0 | 10 (8 secret) |
| arm64 before | 13 (1 secret) | 0 | 0 | 0 | 0 | 10 (8 secret) |
| Both, after | 0 | 0 | 0 | 0 | 0 | 0 |

The "not secret" divides were in the twiddle tables and index arithmetic. They
are gone too, so the check can demand exactly zero.

### Timing (200,000 samples, pinned core, threshold |t| = 10)

| Probe | Before | After |
|---|---|---|
| `mlkem-encaps` | **t = −42.3** (fixed 190.6 µs, random 201.4 µs) | t = 1.1 |
| `mlkem-decaps` | t = −0.6 | t = 0.6 |

The probe saw finding 1 from timing alone: a repeated message runs 5.7% faster
because the branch predictor learns its pattern. It did not see finding 3 at
dycrpt's release settings, where 0.3.2's leak is a lookup inside one small table.
A cloud machine is noisy, so a pass here is weaker evidence than a pass on quiet,
pinned hardware. The CI job runs on dedicated runners.

### Cost

| | Before | After |
|---|---|---|
| Encapsulation, random message | 201.4 µs | 203.7 µs (+1%) |
| Decapsulation | 202.7 µs | 241.6 µs (+19%) |

Decapsulation pays for ml-kem 0.3.4's hardening. It includes rebuilding the key
from the seed. Absolute times vary between sessions on this shared machine, so
compare within a row: in a later session the new encapsulation took 141 to 147
µs with the `black_box` barrier and 115 to 117 µs without it.

In real use the message is always random, so the "random" column is what the old
code cost.

### Comparison with libcrux: 1,000,000 rounds, 0 differences

1,000,000 key generations, 1,000,000 encapsulations through the incremental
path, 3,000,000 decapsulations in each library, and 1,000,000 key decisions
(499,631 accepted, 500,369 refused) on both of dycrpt's key paths.

### Tests

`scripts/verify.sh` passes every stage on Rust 1.87 with ml-kem 0.3.4: 403
release tests, including the 70 NIST ACVP ML-KEM-1024 cases, plus the 10,000
randomized handshakes and the fuzz smoke run. New tests: Barrett reduction for
all 11,082,241 products, addition and subtraction for all 11,082,241 pairs, the
compile-time tables, and the modulus check.

## Deliberate breaks

Each check was shown to catch the kind of mistake it exists for, by re-introducing
one mistake at a time in a copy and running every check.

| Break | Unit tests | Division scan | Valgrind | libcrux comparison |
|---|---|---|---|---|
| `barrett` back to `x % Q` | missed | **caught** | missed | missed |
| `fq_sub` back to `if` | missed | missed | **caught**: 10 real branches at `-O3` with checks | missed |
| Message bit read from a two-entry table | missed | missed | **caught**: 2 secret addresses | missed |
| Modulus check removed | **caught** | missed | missed | **caught** |
| Mask inverted (wrong arithmetic) | **caught** | missed | missed | **caught** |
| `black_box` removed | missed | missed | missed, at all 12 settings | missed |

The first five are caught by the check built for that kind of mistake, and only
by it: Valgrind cannot see division, the division scan cannot see branches, and
neither notices a wrong answer. That is why all four checks are needed. The last
row is expected: the barrier does not change the code today's compiler emits
(see Fixes).

## Limits

- **No dynamic tracing on arm64.** `classify.py` reads x86-64 machine code. arm64
  is covered by the division scan and the timing runs only. Phones are arm64.
- **`black_box` is best effort.** Rust documents it as a hint, not a guarantee.
  It works with today's LLVM, and the checks would catch a compiler that stopped
  honouring it, but only for the compilers and settings they run.
- **Only what the checks run.** Valgrind sees the paths the harness executes, the
  division scan sees six levels on two targets, and the timing test sees this
  CPU. Other compilers, flags (`target-cpu`, LTO across crates) or CPUs need
  their own run. The scan builds with `lto = "off"`.
- **Not the whole library.** X25519, XEdDSA, AEAD and the rest of dycrpt were not
  traced. `ml-kem` 0.3.4 is still not independently audited.
- **No laboratory evaluation.** Power, electromagnetic and speculative-execution
  channels are out of reach of all four checks.
- **CI does not run.** GitHub refuses jobs on this account for billing reasons, so
  the new job has not run there.

## Sources

- Bernstein et al., "KyberSlash: Exploiting secret-dependent division timings in
  Kyber implementations", IACR ePrint 2024/1049, 2024-06-28.
- Purnal, "Compiler-introduced timing leak in Kyber reference implementation",
  NIST pqc-forum, 2024-06-03; CVE-2024-37880.
- RustSec RUSTSEC-2025-0144 / CVE-2026-22705, RustCrypto ML-DSA hardware
  division, published to NVD 2026-01-10.
- ml-kem 0.3.4 and module-lattice 0.2.4 changelogs, 2026-10-31; ctutils 0.4.4,
  2026-10-23.
- NIST FIPS 203, 2024-08-13, sections 7.2 and 7.3.
- Reparaz, Balasch and Verbauwhede, "Dude, is my code constant time?", DATE 2017.
- Langley, ctgrind, 2010.
- libcrux-ml-kem 0.0.13, Cryspen.

All retrieved 2026-12-24.
