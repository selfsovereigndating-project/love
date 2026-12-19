//! BLAKE3: plain, keyed and key-derivation modes.

/// Length of a BLAKE3 digest in bytes.
pub const DIGEST_LEN: usize = 32;

/// BLAKE3 digest of `data`.
#[must_use]
pub fn blake3(data: &[u8]) -> [u8; DIGEST_LEN] {
    *::blake3::hash(data).as_bytes()
}

/// Keyed BLAKE3 (a MAC/PRF) of `data` under `key`.
#[must_use]
pub fn blake3_keyed(key: &[u8; 32], data: &[u8]) -> [u8; DIGEST_LEN] {
    *::blake3::keyed_hash(key, data).as_bytes()
}

/// BLAKE3 key derivation: `context` must be a hard-coded, globally unique
/// string naming the purpose (for example `"love 2026 mailbox address"`).
#[must_use]
pub fn blake3_derive_key(context: &str, key_material: &[u8]) -> [u8; DIGEST_LEN] {
    ::blake3::derive_key(context, key_material)
}

/// Extendable output: fills `out` with BLAKE3 output of `data`.
pub fn blake3_xof(data: &[u8], out: &mut [u8]) {
    ::blake3::Hasher::new()
        .update(data)
        .finalize_xof()
        .fill(out);
}
