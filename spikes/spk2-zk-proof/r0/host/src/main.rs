//! RISC Zero: execute or prove a named signature workload, print one JSON line.
//! Usage: host <case> [execute|composite|succinct]
use std::time::Instant;
use risc0_zkvm::{compute_image_id, default_executor, default_prover, ExecutorEnv, ProverOpts};

fn main() {
    let mut args = std::env::args().skip(1);
    let case = args.next().expect("case");
    let mode = args.next().unwrap_or_else(|| "execute".into());
    // Guest built on macOS (no aarch64-linux risc0 toolchain); path in SIG_ELF.
    let elf = std::fs::read(std::env::var("SIG_ELF").expect("SIG_ELF")).unwrap();
    let id = compute_image_id(&elf).unwrap();
    let checks = sigcase::gen::case(&case);
    let po2: u32 = std::env::var("SEG_PO2").ok().map_or(20, |v| v.parse().unwrap());
    let env = || ExecutorEnv::builder().segment_limit_po2(po2).write(&checks).unwrap().build().unwrap();
    let session = default_executor().execute(env(), &elf).unwrap();
    let cycles = session.cycles();
    let segments = session.segments.len();
    if mode == "execute" {
        println!("{{\"system\":\"risc0-3.2\",\"case\":\"{case}\",\"cycles\":{cycles},\"segments\":{segments}}}");
        return;
    }
    let opts = if mode == "succinct" { ProverOpts::succinct() } else { ProverOpts::composite() };
    let t = Instant::now();
    let info = default_prover().prove_with_opts(env(), &elf, &opts).unwrap();
    let tprove = t.elapsed();
    let size = bincode::serialize(&info.receipt).unwrap().len();
    let t = Instant::now();
    info.receipt.verify(id).unwrap();
    println!(
        "{{\"system\":\"risc0-3.2\",\"case\":\"{case}\",\"mode\":\"{mode}\",\"cycles\":{cycles},\"segments\":{segments},\"segment_po2\":{po2},\"prove_ms\":{},\"verify_ms\":{},\"proof_bytes\":{size}}}",
        tprove.as_millis(), t.elapsed().as_millis()
    );
}
