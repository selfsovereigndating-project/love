//! Signature-verification cases shared by the SP1 and RISC Zero guests.
#![no_std]
extern crate alloc;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind { Sha256, Rsa, P256, P384, Bp384 }

/// One check: hash `msg` (Sha256) or verify `sig` over `msg` under `pk`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Check { pub kind: Kind, pub pk: Vec<u8>, pub msg: Vec<u8>, pub sig: Vec<u8> }

pub fn run(c: &Check) -> bool {
    use p256::ecdsa::signature::Verifier;
    match c.kind {
        Kind::Sha256 => { use sha2::Digest; core::hint::black_box(sha2::Sha256::digest(&c.msg)); true }
        Kind::Rsa => {
            use rsa::pkcs1::DecodeRsaPublicKey;
            let pk = rsa::RsaPublicKey::from_pkcs1_der(&c.pk).unwrap();
            let vk = rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(pk);
            let sig = rsa::pkcs1v15::Signature::try_from(c.sig.as_slice()).unwrap();
            vk.verify(&c.msg, &sig).is_ok()
        }
        Kind::P256 => {
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&c.pk).unwrap();
            let sig = p256::ecdsa::Signature::from_der(&c.sig).unwrap();
            vk.verify(&c.msg, &sig).is_ok()
        }
        Kind::P384 => {
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&c.pk).unwrap();
            let sig = p384::ecdsa::Signature::from_der(&c.sig).unwrap();
            vk.verify(&c.msg, &sig).is_ok()
        }
        #[cfg(feature = "brainpool")]
        Kind::Bp384 => {
            use ecdsa17::signature::Verifier as _;
            let vk = ecdsa17::VerifyingKey::<bp384::BrainpoolP384r1>::from_sec1_bytes(&c.pk).unwrap();
            let sig = bp384::r1::ecdsa::Signature::from_der(&c.sig).unwrap();
            vk.verify(&c.msg, &sig).is_ok()
        }
        #[cfg(not(feature = "brainpool"))]
        Kind::Bp384 => panic!("built without brainpool"),
    }
}

#[cfg(feature = "gen")]
pub mod gen {
    extern crate std;
    use super::*;
    use alloc::vec;

    /// Named workloads. Message sizes follow ICAO 9303 eMRTDs: signed
    /// attributes about 100 B, DS certificate TBS about 1 KB, eContent about 3 KB.
    pub fn case(name: &str) -> Vec<Check> {
        let mut rng = rand::thread_rng();
        let msg = vec![0x5au8; 104];
        let rsa = |bits: usize, msg: &[u8]| {
            use rsa::pkcs1::EncodeRsaPublicKey;
            use rsa::signature::{RandomizedSigner, SignatureEncoding};
            let sk = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), bits).unwrap();
            let pk = sk.to_public_key().to_pkcs1_der().unwrap().as_bytes().to_vec();
            let s = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(sk);
            let sig = s.sign_with_rng(&mut rand::thread_rng(), msg).to_vec();
            Check { kind: Kind::Rsa, pk, msg: msg.to_vec(), sig }
        };
        let p256c = |msg: &[u8]| {
            use p256::ecdsa::signature::Signer;
            let sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
            let sig: p256::ecdsa::Signature = sk.sign(msg);
            Check { kind: Kind::P256, pk: sk.verifying_key().to_sec1_bytes().to_vec(), msg: msg.to_vec(), sig: sig.to_der().as_bytes().to_vec() }
        };
        let p384c = |msg: &[u8]| {
            use p384::ecdsa::signature::Signer;
            let sk = p384::ecdsa::SigningKey::random(&mut rand::thread_rng());
            let sig: p384::ecdsa::Signature = sk.sign(msg);
            Check { kind: Kind::P384, pk: sk.verifying_key().to_sec1_bytes().to_vec(), msg: msg.to_vec(), sig: sig.to_der().as_bytes().to_vec() }
        };
        #[cfg(feature = "brainpool")]
        let bp384c = |msg: &[u8]| {
            use ecdsa17::signature::Signer;
            let sk = ecdsa17::SigningKey::<bp384::BrainpoolP384r1>::from_slice(&[0x11u8; 48]).unwrap();
            let sig: bp384::r1::ecdsa::Signature = sk.sign(msg);
            Check { kind: Kind::Bp384, pk: sk.verifying_key().to_sec1_bytes().to_vec(), msg: msg.to_vec(), sig: sig.to_der().as_bytes().to_vec() }
        };
        let _ = &mut rng;
        let hash = |n: usize| Check { kind: Kind::Sha256, pk: vec![], msg: vec![7u8; n], sig: vec![] };
        match name {
            "sha256-4k" => vec![hash(4096)],
            "rsa2048" => vec![rsa(2048, &msg)],
            "rsa4096" => vec![rsa(4096, &msg)],
            "p256" => vec![p256c(&msg)],
            "p384" => vec![p384c(&msg)],
            // DS RSA-2048 over signed attrs, CSCA RSA-4096 over 1 KB TBS, 3 KB eContent hash.
            "passport-rsa" => vec![hash(3072), rsa(2048, &msg), rsa(4096, &vec![1u8; 1024])],
            // DS P-256, CSCA P-384 (common in ECDSA-issuing states).
            "passport-ec" => vec![hash(3072), p256c(&msg), p384c(&vec![1u8; 1024])],
            #[cfg(feature = "brainpool")]
            "bp384" => vec![bp384c(&msg)],
            #[cfg(feature = "brainpool")]
            "passport-bp" => vec![hash(3072), bp384c(&msg), bp384c(&vec![1u8; 1024])],
            _ => panic!("unknown case {name}"),
        }
    }
}
