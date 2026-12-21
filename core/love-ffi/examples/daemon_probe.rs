//! P0.SPK.5 headless host. Serve status requests on stdin until EOF.
//! Exercises the FreeBSD link and startup path before P1.OPS.2 ships loved.

use std::io::{self, BufRead, Write};

fn main() -> io::Result<()> {
    serve(io::stdin().lock(), io::stdout().lock())
}

fn serve(input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    for request in input.lines() {
        if request? == "status" {
            writeln!(
                output,
                "Love core {} (ABI {})",
                love_ffi::version(),
                love_ffi::love_ffi_abi_version()
            )?;
        } else {
            writeln!(output, "unknown request")?;
        }
        output.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::serve;

    #[test]
    fn responds_until_eof() -> std::io::Result<()> {
        let mut output = Vec::new();
        serve(&b"bad\nstatus\n"[..], &mut output)?;
        let expected = format!(
            "unknown request\nLove core {} (ABI 1)\n",
            love_ffi::version()
        );
        assert_eq!(output, expected.as_bytes());
        Ok(())
    }
}
