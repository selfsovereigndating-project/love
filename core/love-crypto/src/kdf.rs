//! HMAC and HKDF with SHA-384, and SHA-384 itself, for MLS (LP-52), whose
//! cipher suite fixes them. Love's own derivations use BLAKE3 ([`crate::hash`]).

use hkdf::Hkdf;
use sha2::{Digest as _, Sha384};
use zeroize::Zeroizing;

use crate::Error;

/// Length of SHA-384 and HMAC-SHA384 output in bytes.
pub const SHA384_LEN: usize = 48;

/// SHA-384 of `data`.
#[must_use]
pub fn sha384(data: &[u8]) -> [u8; SHA384_LEN] {
    Sha384::digest(data).into()
}

/// HMAC-SHA384 of `message` under `key`. HKDF-Extract is this same function
/// with the salt as key and the input keying material as message (RFC 5869 §2.2).
#[must_use]
pub fn hmac_sha384(key: &[u8], message: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut prk = Hkdf::<Sha384>::extract(Some(key), message).0;
    let out = Zeroizing::new(prk.to_vec());
    zeroize::Zeroize::zeroize(prk.as_mut_slice());
    out
}

/// HKDF-Expand with SHA-384 (RFC 5869 §2.3): `len` bytes from `prk` and `info`.
///
/// # Errors
/// [`Error::Operation`] if `prk` is shorter than [`SHA384_LEN`] or `len` is
/// over 255 × [`SHA384_LEN`].
pub fn hkdf_sha384_expand(
    prk: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let hk = Hkdf::<Sha384>::from_prk(prk).map_err(|_| Error::Operation)?;
    let mut okm = Zeroizing::new(vec![0; len]);
    hk.expand(info, &mut okm).map_err(|_| Error::Operation)?;
    Ok(okm)
}
