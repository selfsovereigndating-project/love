//! Signatures (ADR-0002 §3, §4).
//!
//! Love signs with composite ML-DSA: an ML-DSA signature and an ECDSA
//! signature over the same message representative, valid only if both verify.
//! The construction is the one in draft-ietf-lamps-pq-composite-sigs:
//!
//! ```text
//! M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)
//! s  = ML-DSA.Sign(sk, M', ctx = Label) || ECDSA.Sign(sk, M')   (DER)
//! pk = ML-DSA public key || uncompressed SEC1 point
//! ```
//!
//! The classical half is reached through [`ClassicalSigner`], so it can live
//! in secure hardware (P-256 where that is all a device offers, P-384
//! otherwise). ML-DSA keys are kept as their 32-byte seed.

use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, MlDsa87, MlDsaParams};
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::elliptic_curve::Generate as _;
use sha2::{Digest as _, Sha512};
use zeroize::Zeroizing;

use crate::Error;

/// Composite prefix, ASCII `CompositeAlgorithmSignatures2025`.
pub const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// Length of an ML-DSA seed (the private key Love stores).
pub const SEED_LEN: usize = 32;

/// ML-DSA parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaLevel {
    /// ML-DSA-65: records, key events, chat, receipts, labels.
    MlDsa65,
    /// ML-DSA-87: release signing, trust-list, network-policy and genesis
    /// signers.
    MlDsa87,
}

impl MlDsaLevel {
    /// Encoded public key length.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Encoded signature length.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }
}

/// Classical curve of a composite's ECDSA half.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    /// P-384 with SHA-384 (the default classical half).
    P384,
    /// P-256 with SHA-256, only for device keys on hardware that offers
    /// nothing else (ADR-0002 §4).
    P256,
}

impl Curve {
    /// Length of an uncompressed SEC1 point.
    #[must_use]
    pub const fn point_len(self) -> usize {
        match self {
            Self::P384 => 97,
            Self::P256 => 65,
        }
    }
}

/// A composite signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeAlg {
    /// `id-MLDSA65-ECDSA-P384-SHA512`.
    MlDsa65P384,
    /// `id-MLDSA87-ECDSA-P384-SHA512`.
    MlDsa87P384,
    /// `id-MLDSA65-ECDSA-P256-SHA512` (hardware that offers only P-256).
    MlDsa65P256,
}

impl CompositeAlg {
    /// The signature label bound into `M'` and passed as the ML-DSA context.
    #[must_use]
    pub const fn label(self) -> &'static [u8] {
        match self {
            Self::MlDsa65P384 => b"COMPSIG-MLDSA65-ECDSA-P384-SHA512",
            Self::MlDsa87P384 => b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
            Self::MlDsa65P256 => b"COMPSIG-MLDSA65-ECDSA-P256-SHA512",
        }
    }

    /// The ML-DSA half.
    #[must_use]
    pub const fn level(self) -> MlDsaLevel {
        match self {
            Self::MlDsa65P384 | Self::MlDsa65P256 => MlDsaLevel::MlDsa65,
            Self::MlDsa87P384 => MlDsaLevel::MlDsa87,
        }
    }

    /// The ECDSA half.
    #[must_use]
    pub const fn curve(self) -> Curve {
        match self {
            Self::MlDsa65P384 | Self::MlDsa87P384 => Curve::P384,
            Self::MlDsa65P256 => Curve::P256,
        }
    }

    /// The message representative `M'`.
    ///
    /// # Errors
    /// [`Error::Operation`] if `ctx` is longer than 255 bytes.
    pub fn message_representative(self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::Operation)?;
        let label = self.label();
        let mut m = Vec::with_capacity(PREFIX.len() + label.len() + 1 + ctx.len() + 64);
        m.extend_from_slice(PREFIX);
        m.extend_from_slice(label);
        m.push(ctx_len);
        m.extend_from_slice(ctx);
        m.extend_from_slice(&Sha512::digest(msg));
        Ok(m)
    }
}

// ---------------------------------------------------------------- ML-DSA

/// An ML-DSA signing key, held as its seed and zeroized on drop.
pub struct MlDsaSigningKey {
    level: MlDsaLevel,
    seed: Zeroizing<ml_dsa::Seed>,
}

impl core::fmt::Debug for MlDsaSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsaSigningKey")
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl MlDsaSigningKey {
    /// Key from a 32-byte seed (`ML-DSA.KeyGen_internal`, FIPS 204 Alg. 6).
    #[must_use]
    pub fn from_seed(level: MlDsaLevel, seed: &[u8; SEED_LEN]) -> Self {
        Self {
            level,
            seed: Zeroizing::new(ml_dsa::Seed::from(*seed)),
        }
    }

    /// Fresh key from the system RNG.
    ///
    /// # Errors
    /// [`Error::Operation`] if the system RNG fails.
    pub fn generate(level: MlDsaLevel) -> Result<Self, Error> {
        let mut seed = Zeroizing::new(ml_dsa::Seed::default());
        getrandom::fill(seed.as_mut())
            .or(Err(Error::Operation))
            .map(|()| Self { level, seed })
    }

    /// The parameter set.
    #[must_use]
    pub fn level(&self) -> MlDsaLevel {
        self.level
    }

    /// The seed (secret).
    #[must_use]
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed.0
    }

    /// Encoded public key.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        match self.level {
            MlDsaLevel::MlDsa65 => mldsa_public::<MlDsa65>(&self.seed),
            MlDsaLevel::MlDsa87 => mldsa_public::<MlDsa87>(&self.seed),
        }
    }

    /// Hedged (randomized) ML-DSA signature over `msg` with context `ctx`
    /// (FIPS 204 Alg. 2).
    ///
    /// # Errors
    /// [`Error::Operation`] if `ctx` exceeds 255 bytes or the RNG fails.
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        match self.level {
            MlDsaLevel::MlDsa65 => mldsa_sign::<MlDsa65>(&self.seed, msg, ctx),
            MlDsaLevel::MlDsa87 => mldsa_sign::<MlDsa87>(&self.seed, msg, ctx),
        }
    }
}

fn mldsa_public<P: MlDsaParams>(seed: &ml_dsa::Seed) -> Vec<u8> {
    let kp = ExpandedSigningKey::<P>::from_seed(seed);
    kp.verifying_key().encode().to_vec()
}

fn mldsa_sign<P: MlDsaParams>(
    seed: &ml_dsa::Seed,
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, Error> {
    let kp = ExpandedSigningKey::<P>::from_seed(seed);
    kp.sign_randomized(msg, ctx, &mut getrandom::SysRng)
        .map(|s| s.encode().to_vec())
        .or(Err(Error::Operation))
}

/// Verifies an ML-DSA signature with context `ctx`.
///
/// # Errors
/// [`Error::Encoding`] on malformed key or signature, [`Error::BadSignature`]
/// if it does not verify.
pub fn mldsa_verify(
    level: MlDsaLevel,
    public_key: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    let ok = match level {
        MlDsaLevel::MlDsa65 => mldsa_verify_p::<MlDsa65>(public_key, msg, ctx, sig)?,
        MlDsaLevel::MlDsa87 => mldsa_verify_p::<MlDsa87>(public_key, msg, ctx, sig)?,
    };
    if ok { Ok(()) } else { Err(Error::BadSignature) }
}

fn mldsa_verify_p<P: MlDsaParams>(
    public_key: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<bool, Error> {
    let enc = EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| Error::Encoding)?;
    let vk = ml_dsa::VerifyingKey::<P>::decode(&enc);
    let sig = ml_dsa::Signature::<P>::try_from(sig).map_err(|_| Error::Encoding)?;
    Ok(vk.verify_with_context(msg, ctx, &sig))
}

// ---------------------------------------------------------------- ECDSA

/// The classical half of a composite key. Implemented in software by
/// [`SoftwareEcdsa`], and by platform code for keys in secure hardware.
pub trait ClassicalSigner {
    /// Which curve (and hash) the key uses.
    fn curve(&self) -> Curve;

    /// Uncompressed SEC1 public point.
    fn public_key(&self) -> Vec<u8>;

    /// ECDSA signature over `msg`, hashed with SHA-384 on P-384 and SHA-256
    /// on P-256, DER-encoded (RFC 3279 `Ecdsa-Sig-Value`). Composite signing
    /// canonicalizes the result to low-S, so hardware need not.
    ///
    /// # Errors
    /// [`Error::Operation`] if the key or hardware refuses.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error>;
}

/// A software ECDSA key. Zeroized on drop by the underlying implementation.
pub enum SoftwareEcdsa {
    /// P-384 key.
    P384(p384::ecdsa::SigningKey),
    /// P-256 key.
    P256(p256::ecdsa::SigningKey),
}

impl core::fmt::Debug for SoftwareEcdsa {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SoftwareEcdsa({:?})", self.curve())
    }
}

impl SoftwareEcdsa {
    /// Key from a big-endian scalar (48 bytes on P-384, 32 on P-256).
    ///
    /// # Errors
    /// [`Error::Encoding`] if the scalar has the wrong length or is out of
    /// range.
    pub fn from_scalar(curve: Curve, scalar: &[u8]) -> Result<Self, Error> {
        match curve {
            Curve::P384 => p384::ecdsa::SigningKey::from_slice(scalar).map(Self::P384),
            Curve::P256 => p256::ecdsa::SigningKey::from_slice(scalar).map(Self::P256),
        }
        .map_err(|_| Error::Encoding)
    }

    /// Fresh key from the system RNG.
    ///
    /// # Errors
    /// [`Error::Operation`] if the RNG fails.
    pub fn generate(curve: Curve) -> Result<Self, Error> {
        let mut rng = getrandom::SysRng;
        match curve {
            Curve::P384 => p384::ecdsa::SigningKey::try_generate_from_rng(&mut rng).map(Self::P384),
            Curve::P256 => p256::ecdsa::SigningKey::try_generate_from_rng(&mut rng).map(Self::P256),
        }
        .or(Err(Error::Operation))
    }
}

impl ClassicalSigner for SoftwareEcdsa {
    fn curve(&self) -> Curve {
        match self {
            Self::P384(_) => Curve::P384,
            Self::P256(_) => Curve::P256,
        }
    }

    fn public_key(&self) -> Vec<u8> {
        match self {
            Self::P384(k) => k.verifying_key().to_sec1_bytes().into_vec(),
            Self::P256(k) => k.verifying_key().to_sec1_bytes().into_vec(),
        }
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(match self {
            Self::P384(k) => {
                let s: p384::ecdsa::Signature = k.sign(msg);
                s.normalize_s().to_der().as_bytes().to_vec()
            }
            Self::P256(k) => {
                let s: p256::ecdsa::Signature = k.sign(msg);
                s.normalize_s().to_der().as_bytes().to_vec()
            }
        })
    }
}

/// Verifies a DER ECDSA signature against an uncompressed SEC1 point.
///
/// Only the canonical form is accepted: low-S, in strict DER (the decoder
/// refuses trailing bytes and non-minimal lengths). Otherwise anyone could derive a second valid byte
/// string, `(r, n - s)`, and records that hash their signature would lose
/// their single byte form (LP-10).
///
/// # Errors
/// [`Error::Encoding`] on malformed or non-canonical input,
/// [`Error::BadSignature`] if it does not verify.
pub fn ecdsa_verify(
    curve: Curve,
    public_key: &[u8],
    msg: &[u8],
    der_sig: &[u8],
) -> Result<(), Error> {
    if public_key.len() != curve.point_len() {
        return Err(Error::Encoding);
    }
    match curve {
        Curve::P384 => {
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                .map_err(|_| Error::Encoding)?;
            let sig = p384::ecdsa::Signature::from_der(der_sig).map_err(|_| Error::Encoding)?;
            if sig.normalize_s() != sig {
                return Err(Error::Encoding);
            }
            vk.verify(msg, &sig)
        }
        Curve::P256 => {
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                .map_err(|_| Error::Encoding)?;
            let sig = p256::ecdsa::Signature::from_der(der_sig).map_err(|_| Error::Encoding)?;
            if sig.normalize_s() != sig {
                return Err(Error::Encoding);
            }
            vk.verify(msg, &sig)
        }
    }
    .map_err(|_| Error::BadSignature)
}

/// Re-encodes a DER ECDSA signature in canonical low-S form, so that
/// signatures from hardware that does not normalize still verify.
///
/// # Errors
/// [`Error::Operation`] if the signer returned malformed DER.
pub fn ecdsa_canonicalize(curve: Curve, der_sig: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(match curve {
        Curve::P384 => p384::ecdsa::Signature::from_der(der_sig)
            .map_err(|_| Error::Operation)?
            .normalize_s()
            .to_der()
            .as_bytes()
            .to_vec(),
        Curve::P256 => p256::ecdsa::Signature::from_der(der_sig)
            .map_err(|_| Error::Operation)?
            .normalize_s()
            .to_der()
            .as_bytes()
            .to_vec(),
    })
}

// ---------------------------------------------------------------- composite

/// A composite public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositePublicKey {
    alg: CompositeAlg,
    bytes: Vec<u8>,
}

impl CompositePublicKey {
    /// Decodes `mldsaPK || SEC1 point`, checking lengths.
    ///
    /// # Errors
    /// [`Error::Encoding`] on a wrong length.
    pub fn from_bytes(alg: CompositeAlg, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != alg.level().public_key_len() + alg.curve().point_len() {
            return Err(Error::Encoding);
        }
        Ok(Self {
            alg,
            bytes: bytes.to_vec(),
        })
    }

    /// The algorithm.
    #[must_use]
    pub fn alg(&self) -> CompositeAlg {
        self.alg
    }

    /// Encoded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Verifies a composite signature. Both halves must verify; both are
    /// always checked.
    ///
    /// # Errors
    /// [`Error::Encoding`] on malformed input, [`Error::BadSignature`] if
    /// either half fails.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        let level = self.alg.level();
        if sig.len() <= level.signature_len() {
            return Err(Error::Encoding);
        }
        let (mldsa_sig, trad_sig) = sig.split_at(level.signature_len());
        let (mldsa_pk, trad_pk) = self.bytes.split_at(level.public_key_len());
        let m = self.alg.message_representative(msg, ctx)?;
        let pq = mldsa_verify(level, mldsa_pk, &m, self.alg.label(), mldsa_sig);
        let classical = ecdsa_verify(self.alg.curve(), trad_pk, &m, trad_sig);
        pq.and(classical)
    }
}

/// A composite signing key: an ML-DSA seed plus a classical signer.
#[derive(Debug)]
pub struct CompositeSigningKey<C: ClassicalSigner> {
    alg: CompositeAlg,
    mldsa: MlDsaSigningKey,
    classical: C,
}

impl<C: ClassicalSigner> CompositeSigningKey<C> {
    /// Combines the halves.
    ///
    /// # Errors
    /// [`Error::Encoding`] if a half does not match `alg`.
    pub fn new(alg: CompositeAlg, mldsa: MlDsaSigningKey, classical: C) -> Result<Self, Error> {
        halves_match(alg, mldsa.level(), classical.curve()).map(|()| Self {
            alg,
            mldsa,
            classical,
        })
    }

    /// The algorithm.
    #[must_use]
    pub fn alg(&self) -> CompositeAlg {
        self.alg
    }

    /// The composite public key.
    #[must_use]
    pub fn public_key(&self) -> CompositePublicKey {
        let mut bytes = self.mldsa.public_key();
        bytes.extend_from_slice(&self.classical.public_key());
        CompositePublicKey {
            alg: self.alg,
            bytes,
        }
    }

    /// Signs `msg` under application context `ctx` (at most 255 bytes).
    ///
    /// # Errors
    /// [`Error::Operation`] if either half fails.
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        composite_sign(self.alg, &self.mldsa, &self.classical, msg, ctx)
    }
}

/// Checks that a composite's halves are the ones `alg` names.
fn halves_match(alg: CompositeAlg, level: MlDsaLevel, curve: Curve) -> Result<(), Error> {
    if level == alg.level() && curve == alg.curve() {
        Ok(())
    } else {
        Err(Error::Encoding)
    }
}

/// Composite signing, kept out of the generic type so there is one copy.
fn composite_sign(
    alg: CompositeAlg,
    mldsa: &MlDsaSigningKey,
    classical: &dyn ClassicalSigner,
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, Error> {
    let m = alg.message_representative(msg, ctx)?;
    let classical = ecdsa_canonicalize(alg.curve(), &classical.sign(&m)?)?;
    mldsa.sign(&m, alg.label()).map(|mut s| {
        s.extend_from_slice(&classical);
        s
    })
}
