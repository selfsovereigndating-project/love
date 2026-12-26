//! Cryptographic wrappers for Love (P1.DATA.2, ADR-0002).
//!
//! This crate adds no primitives. It wraps the `RustCrypto` and `hpke`
//! implementations behind small, typed interfaces:
//!
//! - [`sig`] holds ML-DSA-65 and ML-DSA-87, ECDSA over P-384 and P-256 (the
//!   classical halves, which may live in hardware), and composite signatures
//!   that are valid only if both halves verify, built as in
//!   draft-ietf-lamps-pq-composite-sigs.
//! - [`hpke`] holds HPKE (RFC 9180) with the hybrid KEM of ML-KEM-1024 and P-384
//!   (`MLKEM1024-P384`, draft-ietf-hpke-pq, CFRG hybrid-KEM combiner).
//! - [`aead`] holds ChaCha20-Poly1305 and AES-256-GCM.
//! - [`ed25519`] holds Ed25519, for the LP-20 endpoint key and BEP 44 items.
//! - [`hash`] holds BLAKE3, and SHA-256 and SHA-1 where outside formats need them.
//! - [`kdf`] holds SHA-384, HMAC and HKDF for MLS.
//! - [`random`] fills buffers from the system RNG.
//!
//! Secret keys are zeroized on drop. Poseidon lives with the circuits in
//! `love-zk`, not here.

pub mod aead;
pub mod ed25519;
pub mod hash;
pub mod hpke;
pub mod kdf;
pub mod random;
pub mod sig;

/// Every way an operation in this crate can fail. Deliberately coarse: callers
/// learn that something failed, not which check, so errors cannot serve as an
/// oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A key, signature or ciphertext had the wrong length or encoding.
    Encoding,
    /// A signature did not verify.
    BadSignature,
    /// Decryption or decapsulation failed.
    Decrypt,
    /// Signing or encryption failed (for example, the system RNG failed, or a
    /// context string was longer than 255 bytes).
    Operation,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Encoding => "malformed input",
            Self::BadSignature => "signature did not verify",
            Self::Decrypt => "decryption failed",
            Self::Operation => "cryptographic operation failed",
        })
    }
}

impl std::error::Error for Error {}
