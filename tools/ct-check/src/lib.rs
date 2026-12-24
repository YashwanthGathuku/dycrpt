//! Mark bytes as secret or public for Valgrind's memcheck.
//!
//! Memcheck reports every branch and memory address that depends on bytes it
//! believes are uninitialised. Marking a secret as uninitialised therefore
//! makes it report every place where the secret decides what the CPU does,
//! which is what a timing attack measures (Langley, ctgrind, 2010).

extern "C" {
    fn ct_secret(p: *mut u8, n: usize);
    fn ct_public(p: *const u8, n: usize);
}

/// From here on, any branch or address that depends on `bytes` is reported.
pub fn secret(bytes: &mut [u8]) {
    // SAFETY: the client request only changes Valgrind's shadow memory.
    unsafe { ct_secret(bytes.as_mut_ptr(), bytes.len()) }
}

/// The value is meant to be public (a ciphertext or public key), so stop
/// tracking it.
pub fn public(bytes: &[u8]) {
    // SAFETY: as above.
    unsafe { ct_public(bytes.as_ptr(), bytes.len()) }
}
