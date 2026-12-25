//! Ed25519 (RFC 8032), only where an outside format requires it: the LP-20
//! endpoint key, and the BEP 44 items that carry the Mainline copy of an
//! endpoint record (LP-21 §5.4). Love's own records are signed with
//! composite ML-DSA ([`crate::sig`]).

use ed25519_dalek::Signer as _;

use crate::Error;

/// Length of a public key in bytes.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of a signature in bytes.
pub const SIGNATURE_LEN: usize = 64;

/// An Ed25519 signing key, kept as its 32-byte seed and zeroized on drop.
pub struct SigningKey(ed25519_dalek::SigningKey);

impl SigningKey {
    /// The key whose RFC 8032 private key is `seed`.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.verifying_key().to_bytes()
    }

    /// The signature of `msg`.
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.0.sign(msg).to_bytes()
    }
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SigningKey(..)")
    }
}

/// Verifies `sig` over `msg` under `public`, strictly: a public key of
/// small order or not in its canonical encoding, and a signature whose
/// scalar is not reduced, are refused.
///
/// # Errors
/// [`Error::Encoding`] for a public key that is not a point, and
/// [`Error::BadSignature`] for a signature that does not verify.
pub fn verify(
    public: &[u8; PUBLIC_KEY_LEN],
    msg: &[u8],
    sig: &[u8; SIGNATURE_LEN],
) -> Result<(), Error> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(public).or(Err(Error::Encoding))?;
    key.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
        .or(Err(Error::BadSignature))
}
