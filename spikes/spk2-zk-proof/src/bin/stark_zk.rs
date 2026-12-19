//! Plonky3 uni-stark proof of N SHA-256 compressions in hiding (zero-knowledge) mode:
//! salted Merkle leaves (`MerkleTreeHidingMmcs`) and a randomised FRI PCS (`HidingFriPcs`).
//! Same AIR, hashes and FRI parameters as `stark`, so the two can be compared directly.
use std::time::Instant;

use p3_baby_bear::BabyBear;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_sha256_air::Sha256Air;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{prove, verify, StarkConfig};
use rand::rngs::StdRng;
use rand::SeedableRng;

type F = BabyBear;
type Challenge = BinomialExtensionField<F, 4>;

fn main() {
    let n: usize = std::env::args().nth(1).map_or(64, |s| s.parse().unwrap());
    let env = |k: &str, d: usize| std::env::var(k).ok().map_or(d, |v| v.parse().unwrap());
    let air = Sha256Air;
    let byte_hash = Keccak256Hash {};
    let u64_hash = PaddingFreeSponge::<KeccakF, 25, 17, 4>::new(KeccakF {});
    let field_hash = SerializingHasher::new(u64_hash);
    let compress = CompressionFunctionFromHasher::<_, 2, 4>::new(u64_hash);
    // Salts of 4 BabyBear elements (~124 bits) per leaf, seeded from the OS.
    let val_mmcs = MerkleTreeHidingMmcs::<
        [F; p3_keccak::VECTOR_LEN],
        [u64; p3_keccak::VECTOR_LEN],
        _,
        _,
        StdRng,
        2,
        4,
        4,
    >::new(field_hash, compress, 3, StdRng::from_rng(&mut rand::rng()));
    let challenge_mmcs = ExtensionMmcs::<F, Challenge, _>::new(val_mmcs.clone());
    let challenger = SerializingChallenger32::<F, HashChallenger<u8, _, 32>>::from_hasher(vec![], byte_hash);
    let mut fri_params = FriParameters::new_benchmark_high_arity(challenge_mmcs);
    fri_params.log_blowup = env("BLOWUP", 1);
    fri_params.num_queries = env("QUERIES", 100);
    let codewords = env("CODEWORDS", 4);
    let fri_desc = format!(
        "log_blowup={} queries={} pow_bits={} random_codewords={codewords} salt_elems=4",
        fri_params.log_blowup, fri_params.num_queries, fri_params.query_proof_of_work_bits
    );
    let log_blowup = fri_params.log_blowup;
    let pcs = HidingFriPcs::new(
        p3_dft::Radix2DitParallel::default(),
        val_mmcs,
        fri_params,
        codewords,
        StdRng::from_rng(&mut rand::rng()),
    );
    let config = StarkConfig::new(pcs, challenger);

    let t = Instant::now();
    // ZK mode commits the trace over a domain twice as large: reserve one more capacity bit.
    let trace = air.generate_trace_rows::<F>(n, log_blowup + 1);
    let tgen = t.elapsed();
    let t = Instant::now();
    let proof = prove(&config, &air, trace, &[]).unwrap();
    let tprove = t.elapsed();
    let size = postcard::to_allocvec(&proof).unwrap().len();
    let t = Instant::now();
    verify(&config, &air, &proof, &[]).expect("verify");
    let tver = t.elapsed();
    let threads = std::env::var("RAYON_NUM_THREADS").ok().map_or(String::new(), |t| format!(",\"threads\":{t}"));
    println!(
        "{{\"system\":\"plonky3-stark-zk\",\"circuit\":\"sha256x{n}\",\"trace_ms\":{},\"prove_ms\":{},\"verify_ms\":{},\"proof_bytes\":{size},\"params\":\"{fri_desc}\"{threads}}}",
        tgen.as_millis(),
        tprove.as_millis(),
        tver.as_millis()
    );
}
