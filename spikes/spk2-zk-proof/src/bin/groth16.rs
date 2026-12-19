//! arkworks Groth16 (BN254) baselines: SHA-256 over N blocks, and an RLN-shaped
//! circuit (Poseidon Merkle path of depth 20 plus the share and nullifier hashes).
use std::time::Instant;

use ark_bn254::{Bn254, Fr};
use ark_crypto_primitives::crh::poseidon::constraints::{CRHGadget, CRHParametersVar};
use ark_crypto_primitives::crh::poseidon::CRH;
use ark_crypto_primitives::crh::sha256::constraints::Sha256Gadget;
use ark_crypto_primitives::crh::{CRHScheme, CRHSchemeGadget};
use ark_crypto_primitives::sponge::poseidon::{find_poseidon_ark_and_mds, PoseidonConfig};
use ark_ff::PrimeField;
use ark_groth16::Groth16;
use ark_r1cs_std::prelude::*;
use ark_r1cs_std::fields::fp::FpVar;
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, SynthesisError};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use ark_std::rand::{rngs::StdRng, SeedableRng};

#[derive(Clone)]
struct ShaCircuit { data: Vec<u8>, digest: Vec<u8> }

impl ConstraintSynthesizer<Fr> for ShaCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let data = UInt8::new_witness_vec(cs.clone(), &self.data)?;
        let out = Sha256Gadget::digest(&data)?;
        let expected = UInt8::new_input_vec(cs, &self.digest)?;
        out.0.enforce_equal(&expected)
    }
}

fn poseidon() -> PoseidonConfig<Fr> {
    let (ark, mds) = find_poseidon_ark_and_mds::<Fr>(Fr::MODULUS_BIT_SIZE as u64, 2, 8, 57, 0);
    PoseidonConfig::new(8, 57, 5, mds, ark, 2, 1)
}

#[derive(Clone)]
struct RlnCircuit { p: PoseidonConfig<Fr>, secret: Fr, path: Vec<Fr>, bits: Vec<bool>, root: Fr, x: Fr, y: Fr, nullifier: Fr, epoch: Fr }

impl ConstraintSynthesizer<Fr> for RlnCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let p = CRHParametersVar::new_constant(cs.clone(), &self.p)?;
        let root = FpVar::new_input(cs.clone(), || Ok(self.root))?;
        let x = FpVar::new_input(cs.clone(), || Ok(self.x))?;
        let y = FpVar::new_input(cs.clone(), || Ok(self.y))?;
        let nul = FpVar::new_input(cs.clone(), || Ok(self.nullifier))?;
        let epoch = FpVar::new_input(cs.clone(), || Ok(self.epoch))?;
        let a0 = FpVar::new_witness(cs.clone(), || Ok(self.secret))?;
        let mut node = CRHGadget::evaluate(&p, &[a0.clone()])?;
        for (sib, bit) in self.path.iter().zip(&self.bits) {
            let s = FpVar::new_witness(cs.clone(), || Ok(*sib))?;
            let b = Boolean::new_witness(cs.clone(), || Ok(*bit))?;
            let l = b.select(&s, &node)?;
            let r = b.select(&node, &s)?;
            node = CRHGadget::evaluate(&p, &[l, r])?;
        }
        node.enforce_equal(&root)?;
        let a1 = CRHGadget::evaluate(&p, &[a0.clone(), epoch])?;
        (a0 + a1.clone() * x).enforce_equal(&y)?;
        CRHGadget::evaluate(&p, &[a1])?.enforce_equal(&nul)
    }
}

fn rln(depth: usize) -> (RlnCircuit, Vec<Fr>) {
    let p = poseidon();
    let h = |v: &[Fr]| CRH::<Fr>::evaluate(&p, v.to_vec()).unwrap();
    let secret = Fr::from(42u64);
    let epoch = Fr::from(7u64);
    let x = Fr::from(1234u64);
    let path: Vec<Fr> = (0..depth).map(|i| Fr::from(1000 + i as u64)).collect();
    let bits: Vec<bool> = (0..depth).map(|i| i % 3 == 0).collect();
    let mut node = h(&[secret]);
    for (s, b) in path.iter().zip(&bits) { node = if *b { h(&[*s, node]) } else { h(&[node, *s]) }; }
    let a1 = h(&[secret, epoch]);
    let y = secret + a1 * x;
    let nullifier = h(&[a1]);
    let public = vec![node, x, y, nullifier, epoch];
    (RlnCircuit { p, secret, path, bits, root: node, x, y, nullifier, epoch }, public)
}

fn run<C: ConstraintSynthesizer<Fr> + Clone>(name: &str, c: C, public: Vec<Fr>) {
    let cs = ConstraintSystem::<Fr>::new_ref();
    c.clone().generate_constraints(cs.clone()).unwrap();
    assert!(cs.is_satisfied().unwrap());
    let n = cs.num_constraints();
    let mut rng = StdRng::seed_from_u64(1);
    let t = Instant::now();
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(c.clone(), &mut rng).unwrap();
    let tsetup = t.elapsed();
    let t = Instant::now();
    let proof = Groth16::<Bn254>::prove(&pk, c, &mut rng).unwrap();
    let tprove = t.elapsed();
    let pvk = Groth16::<Bn254>::process_vk(&vk).unwrap();
    let t = Instant::now();
    assert!(Groth16::<Bn254>::verify_with_processed_vk(&pvk, &public, &proof).unwrap());
    let tver = t.elapsed();
    println!(
        "{{\"system\":\"arkworks-groth16-bn254\",\"circuit\":\"{name}\",\"constraints\":{n},\"setup_ms\":{},\"prove_ms\":{},\"verify_ms\":{},\"proof_bytes\":{},\"pk_bytes\":{}}}",
        tsetup.as_millis(), tprove.as_millis(), tver.as_millis(), proof.compressed_size(), pk.compressed_size()
    );
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_else(|| "rln".into());
    if arg == "rln" {
        let (c, public) = rln(20);
        run("rln-depth20", c, public);
    } else {
        let blocks: usize = arg.parse().unwrap();
        let data = vec![0xabu8; blocks * 64 - 9];
        let digest = <ark_crypto_primitives::crh::sha256::Sha256 as CRHScheme>::evaluate(&(), data.as_slice()).unwrap();
        let public: Vec<Fr> = {
            use ark_r1cs_std::alloc::AllocVar;
            let cs = ConstraintSystem::<Fr>::new_ref();
            let v = UInt8::new_input_vec(cs.clone(), &digest).unwrap();
            drop(v);
            let a = cs.borrow().unwrap().instance_assignment().unwrap().to_vec();
            a[1..].to_vec()
        };
        run(&format!("sha256x{blocks}"), ShaCircuit { data, digest }, public);
    }
}
