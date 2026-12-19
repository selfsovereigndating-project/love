//! SP1: execute or prove a named signature workload, print one JSON line.
//! Usage: sig-script <case> [execute|core|compressed]
use std::time::Instant;
use sp1_sdk::{blocking::{ProveRequest, Prover, ProverClient}, include_elf, Elf, ProvingKey, SP1Stdin};

const ELF: Elf = include_elf!("sig-program");

fn main() {
    let mut args = std::env::args().skip(1);
    let case = args.next().expect("case");
    let mode = args.next().unwrap_or_else(|| "execute".into());
    let checks = sigcase::gen::case(&case);
    let mut stdin = SP1Stdin::new();
    stdin.write(&checks);
    let client = ProverClient::builder().cpu().build();
    let (_, report) = client.execute(ELF, stdin.clone()).run().unwrap();
    let cycles = report.total_instruction_count();
    if mode == "execute" {
        println!("{{\"system\":\"sp1-6.10\",\"case\":\"{case}\",\"cycles\":{cycles}}}");
        return;
    }
    let pk = client.setup(ELF).unwrap();
    let t = Instant::now();
    let proof = if mode == "compressed" { client.prove(&pk, stdin).compressed().run() } else { client.prove(&pk, stdin).core().run() }.unwrap();
    let tprove = t.elapsed();
    let size = bincode::serialize(&proof).unwrap().len();
    let t = Instant::now();
    client.verify(&proof, pk.verifying_key(), None).unwrap();
    println!(
        "{{\"system\":\"sp1-6.10\",\"case\":\"{case}\",\"mode\":\"{mode}\",\"cycles\":{cycles},\"prove_ms\":{},\"verify_ms\":{},\"proof_bytes\":{size}}}",
        tprove.as_millis(), t.elapsed().as_millis()
    );
}
