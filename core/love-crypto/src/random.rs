//! The system random number generator.

use crate::Error;

/// Fills `out` from the system RNG.
///
/// # Errors
/// [`Error::Operation`] if the system RNG fails.
pub fn fill(out: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(out).or(Err(Error::Operation))
}
