//! `love-vectors [DIR] [--require-all]`: runs the spec's test vectors (LP-2).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let registry = love_vectors::Registry::with_builtins();
    ExitCode::from(love_vectors::cli(
        &args,
        &registry,
        &mut std::io::stdout().lock(),
    ))
}
