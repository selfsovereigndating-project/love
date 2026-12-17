//! `love-simnode --bind ADDR --peer HOST:PORT [--count N] [--interval-ms M] [--linger-ms L] [--deadline-ms D]`

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match love_simnode::Config::from_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("love-simnode: {e}");
            return ExitCode::from(2);
        }
    };
    match love_simnode::run(&config, &mut std::io::stdout().lock()) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("love-simnode: {e}");
            ExitCode::FAILURE
        }
    }
}
