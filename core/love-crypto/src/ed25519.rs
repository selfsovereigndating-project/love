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

/// Whether `public` writes its `y` coordinate below the field prime
/// p = 2^255 - 19, as RFC 8032 §5.1.3 requires. Decoders that reduce `y`
/// modulo p would otherwise accept a second encoding of the same point.
/// (The other non-canonical encodings, with `x` = 0 and the sign bit set,
/// are points of small order, which [`verify`] refuses anyway.)
fn canonical(public: &[u8; PUBLIC_KEY_LEN]) -> bool {
    let at_least_p =
        public[0] >= 0xed && public[1..31].iter().all(|&b| b == 0xff) && public[31] & 0x7f == 0x7f;
    !at_least_p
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
    if !canonical(public) {
        return Err(Error::Encoding);
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(public).or(Err(Error::Encoding))?;
    key.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
        .or(Err(Error::BadSignature))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The field prime p = 2^255 - 19, little-endian.
    fn p() -> [u8; 32] {
        let mut p = [0xff; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        p
    }

    #[test]
    fn y_must_be_below_the_prime() {
        let p = p();
        assert!(!canonical(&p));
        let mut sign = p;
        sign[31] = 0xff;
        assert!(!canonical(&sign));
        let mut above = p;
        above[0] = 0xff;
        assert!(!canonical(&above));
        let mut below = p;
        below[0] = 0xec;
        assert!(canonical(&below));
        let mut middle = p;
        middle[15] = 0xfe;
        assert!(canonical(&middle));
        let mut top = p;
        top[31] = 0x7e;
        assert!(canonical(&top));
        assert!(canonical(&[0; 32]));
    }

    #[test]
    fn a_second_encoding_of_a_point_is_refused() {
        // y = p + k encodes the same point as y = k for small k; pick a k
        // that is a point of large order, which the decoder accepts.
        let (k, nc) = (3..=18u8)
            .map(|k| {
                let mut nc = p();
                nc[0] += k;
                (k, nc)
            })
            .find(|(k, _)| {
                let mut y = [0; 32];
                y[0] = *k;
                ed25519_dalek::VerifyingKey::from_bytes(&y).is_ok_and(|key| !key.is_weak())
            })
            .unwrap();
        assert!(ed25519_dalek::VerifyingKey::from_bytes(&nc).is_ok(), "{k}");
        assert_eq!(verify(&nc, b"", &[0; 64]), Err(Error::Encoding));
    }
}
