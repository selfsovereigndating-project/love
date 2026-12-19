//! Authenticated encryption: ChaCha20-Poly1305 and AES-256-GCM (RFC 8439,
//! NIST SP 800-38D). Both take a 256-bit key and a 96-bit nonce, which must
//! never repeat under one key.

use ::aead::{Aead as _, KeyInit as _, Payload};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;

/// Key length in bytes for both ciphers.
pub const KEY_LEN: usize = 32;
/// Nonce length in bytes for both ciphers.
pub const NONCE_LEN: usize = 12;
/// Tag length in bytes for both ciphers.
pub const TAG_LEN: usize = 16;

/// Which AEAD to use. Named in every envelope, never implied (ADR-0002 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    /// ChaCha20-Poly1305 (RFC 8439).
    ChaCha20Poly1305,
    /// AES-256-GCM.
    Aes256Gcm,
}

/// A 256-bit AEAD key, zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key([u8; KEY_LEN]);

impl Key {
    /// Wraps raw key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key(..)")
    }
}

/// Encrypts `plaintext`, returning ciphertext with the tag appended.
///
/// # Errors
/// [`Error::Operation`] if the cipher refuses the input (too long).
pub fn seal(
    cipher: Cipher,
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    match cipher {
        Cipher::ChaCha20Poly1305 => {
            chacha20poly1305::ChaCha20Poly1305::new(&Zeroizing::new(key.0.into()))
                .encrypt(&(*nonce).into(), payload)
        }
        Cipher::Aes256Gcm => aes_gcm::Aes256Gcm::new(&Zeroizing::new(key.0.into()))
            .encrypt(&(*nonce).into(), payload),
    }
    .map_err(|_| Error::Operation)
}

/// Decrypts and authenticates `ciphertext` (tag appended).
///
/// # Errors
/// [`Error::Decrypt`] if authentication fails.
pub fn open(
    cipher: Cipher,
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    let payload = Payload {
        msg: ciphertext,
        aad,
    };
    match cipher {
        Cipher::ChaCha20Poly1305 => {
            chacha20poly1305::ChaCha20Poly1305::new(&Zeroizing::new(key.0.into()))
                .decrypt(&(*nonce).into(), payload)
        }
        Cipher::Aes256Gcm => aes_gcm::Aes256Gcm::new(&Zeroizing::new(key.0.into()))
            .decrypt(&(*nonce).into(), payload),
    }
    .map_err(|_| Error::Decrypt)
}
