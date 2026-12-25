//! BLAKE3: plain, keyed and key-derivation modes; SHA-256 and SHA-1 only
//! where an outside format requires them.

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

/// SHA-256 of `data`, only for formats that require it, such as the data
/// group hashes of ICAO documents (LP-31 §6). Love's own hashes are BLAKE3.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(data).into()
}

/// SHA-1 of `data`, only for the addresses of the Mainline DHT
/// (BEP 5, BEP 44; LP-21 §5.4). SHA-1 is not collision resistant: never use
/// it where a collision would matter.
#[must_use]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    sha1_smol::Sha1::from(data).digest().bytes()
}

/// Extendable output: fills `out` with BLAKE3 output of `data`.
pub fn blake3_xof(data: &[u8], out: &mut [u8]) {
    ::blake3::Hasher::new()
        .update(data)
        .finalize_xof()
        .fill(out);
}
