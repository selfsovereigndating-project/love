#![no_main]
sp1_zkvm::entrypoint!(main);

pub fn main() {
    let checks = sp1_zkvm::io::read::<Vec<sigcase::Check>>();
    let ok = checks.iter().all(sigcase::run);
    assert!(ok);
    sp1_zkvm::io::commit(&ok);
}
