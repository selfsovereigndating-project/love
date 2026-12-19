//! HPKE (RFC 9180) base mode with the hybrid KEM `MLKEM1024-P384`
//! (draft-ietf-hpke-pq, KEM ID `0x0051`), HKDF-SHA384, and either AEAD
//! (ADR-0002 §2, LP-10). Used for likes, media keys, mailboxes and telemetry.

use ::hpke::{
    Deserializable as _, Kem as _, OpModeR, OpModeS, Serializable as _,
    aead::{AesGcm256, ChaCha20Poly1305},
    kdf::HkdfSha384,
    kem::MlKem1024P384,
};
use zeroize::Zeroizing;

use crate::{Error, aead::Cipher};

type Kem = MlKem1024P384;

/// HPKE KEM identifier of `MLKEM1024-P384`: the draft-ietf-hpke-pq
/// codepoint, which the `hpke` crate puts in every key schedule's suite ID.
/// ADR-0002 §2 wants a private-use identifier announced in genesis until the
/// codepoint is final; LP-10 must settle which one goes on the wire before
/// any network ships (tracked with P1.DATA.7).
pub const KEM_ID: u16 = 0x0051;
/// HPKE KDF identifier of HKDF-SHA384.
pub const KDF_ID: u16 = 0x0002;

/// HPKE AEAD identifier for a [`Cipher`].
#[must_use]
pub fn aead_id(cipher: Cipher) -> u16 {
    match cipher {
        Cipher::Aes256Gcm => 0x0002,
        Cipher::ChaCha20Poly1305 => 0x0003,
    }
}

/// A recipient's public key (encoded ML-KEM-1024 key followed by the P-384
/// point).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey(<Kem as ::hpke::Kem>::PublicKey);

/// A recipient's private key: the 32-byte hybrid seed. Zeroized on drop by the
/// underlying implementation.
#[derive(Clone)]
pub struct PrivateKey(<Kem as ::hpke::Kem>::PrivateKey);

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

impl PublicKey {
    /// Encoded public key.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    /// Decodes a public key, checking both halves.
    ///
    /// # Errors
    /// [`Error::Encoding`] on a malformed key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        <Kem as ::hpke::Kem>::PublicKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| Error::Encoding)
    }
}

impl PrivateKey {
    /// Encoded private key (secret).
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let bytes = Zeroizing::new(self.0.to_bytes());
        Zeroizing::new(bytes.to_vec())
    }

    /// Decodes a private key.
    ///
    /// # Errors
    /// [`Error::Encoding`] on a malformed key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        <Kem as ::hpke::Kem>::PrivateKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| Error::Encoding)
    }

    /// The matching public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey(Kem::sk_to_pk(&self.0))
    }
}

/// Generates a fresh key pair from the system RNG.
#[must_use]
pub fn generate() -> (PrivateKey, PublicKey) {
    let (sk, pk) = Kem::gen_keypair();
    (PrivateKey(sk), PublicKey(pk))
}

/// Minimum length of input keying material for [`derive()`]: `Nsk`, the
/// 32-byte hybrid seed (RFC 9180 §7.1.3).
pub const MIN_IKM_LEN: usize = 32;

/// Derives a key pair deterministically from input keying material
/// (`DeriveKeyPair`, RFC 9180 §7.1.3). `ikm` must carry at least
/// [`MIN_IKM_LEN`] bytes of entropy.
///
/// # Errors
/// [`Error::Encoding`] if `ikm` is shorter than [`MIN_IKM_LEN`].
pub fn derive(ikm: &[u8]) -> Result<(PrivateKey, PublicKey), Error> {
    if ikm.len() < MIN_IKM_LEN {
        return Err(Error::Encoding);
    }
    let (sk, pk) = Kem::derive_keypair(ikm);
    Ok((PrivateKey(sk), PublicKey(pk)))
}

/// Encrypts to `recipient` in base mode. Returns `(enc, ciphertext)`.
///
/// # Errors
/// [`Error::Operation`] if encapsulation or encryption fails.
pub fn seal(
    cipher: Cipher,
    recipient: &PublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mode = OpModeS::Base;
    match cipher {
        Cipher::Aes256Gcm => ::hpke::single_shot_seal::<AesGcm256, HkdfSha384, Kem>(
            &mode,
            &recipient.0,
            info,
            plaintext,
            aad,
        ),
        Cipher::ChaCha20Poly1305 => ::hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha384, Kem>(
            &mode,
            &recipient.0,
            info,
            plaintext,
            aad,
        ),
    }
    .map(|(enc, ct)| (enc.to_bytes().to_vec(), ct))
    // Unreachable with a decoded key and an in-range plaintext; `or` keeps the
    // mapping free of a branch the tests cannot enter.
    .or(Err(Error::Operation))
}

/// Decrypts a base-mode message sealed to `recipient`'s public key.
///
/// # Errors
/// [`Error::Encoding`] if `enc` is malformed, [`Error::Decrypt`] if
/// decapsulation or authentication fails.
pub fn open(
    cipher: Cipher,
    recipient: &PrivateKey,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    let enc = <Kem as ::hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| Error::Encoding)?;
    let mode = OpModeR::Base;
    match cipher {
        Cipher::Aes256Gcm => ::hpke::single_shot_open::<AesGcm256, HkdfSha384, Kem>(
            &mode,
            &recipient.0,
            &enc,
            info,
            ciphertext,
            aad,
        ),
        Cipher::ChaCha20Poly1305 => ::hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha384, Kem>(
            &mode,
            &recipient.0,
            &enc,
            info,
            ciphertext,
            aad,
        ),
    }
    .map_err(|_| Error::Decrypt)
}
