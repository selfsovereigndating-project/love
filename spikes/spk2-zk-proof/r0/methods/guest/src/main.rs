use risc0_zkvm::guest::env;

fn main() {
    let checks: Vec<sigcase::Check> = env::read();
    let ok = checks.iter().all(sigcase::run);
    assert!(ok);
    env::commit(&ok);
}
