# Vendored known-answer vectors

Downloaded 2026-09-08 from `C2SP/wycheproof` branch `main`, directory `testvectors_v1`:

- `x25519_test.json` (518 tests, curve25519)
- `hmac_sha256_test.json` (174 tests)
- `hmac_sha512_test.json` (174 tests)

Source: <https://github.com/C2SP/wycheproof>. License: Apache-2.0. These files are unmodified.

`mlkem1024_acvp.json` was taken on 2026-12-23 from NIST's `usnistgov/ACVP-Server`, commit `3adf0837732e`, directory `gen-val/json-files` (`ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`, file `internalProjection.json`). It holds only the ML-KEM-1024 cases: 25 key generations, 25 encapsulations, 10 decapsulations with valid and modified ciphertexts, and 10 public key checks. The hexadecimal values are unchanged apart from lower case. Source: <https://github.com/usnistgov/ACVP-Server>. NIST software and data are not subject to copyright in the United States.

RFC 7748 and RFC 5869 vectors are written into `tests/kat.rs` from the published RFC text. They are not in these JSON files.
