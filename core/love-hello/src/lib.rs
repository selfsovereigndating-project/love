//! Scaffold crate for the toolchain and quality gates (implementation plan, task P0.QA.1).
//!
//! It exists only so that formatting, lints, coverage, mutation testing and
//! documentation checks have real code to run on before the first protocol crate
//! lands. It is deleted then.

use core::fmt;

/// Longest name [`greet`] accepts, in characters.
pub const MAX_NAME_CHARS: usize = 64;

/// Why [`greet`] refused a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GreetError {
    /// The name was empty or only whitespace.
    Empty,
    /// The name was longer than [`MAX_NAME_CHARS`] characters.
    TooLong {
        /// Number of characters in the rejected name.
        chars: usize,
    },
}

impl fmt::Display for GreetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("name is empty"),
            Self::TooLong { chars } => {
                write!(
                    f,
                    "name has {chars} characters, at most {MAX_NAME_CHARS} allowed"
                )
            }
        }
    }
}

impl std::error::Error for GreetError {}

/// Greets someone by name, trimming surrounding whitespace.
///
/// # Errors
///
/// Returns [`GreetError::Empty`] for an empty or whitespace-only name, and
/// [`GreetError::TooLong`] for a name over [`MAX_NAME_CHARS`] characters.
///
/// # Examples
///
/// ```
/// assert_eq!(love_hello::greet("  Mila ").unwrap(), "Hello, Mila!");
/// assert!(love_hello::greet("   ").is_err());
/// ```
pub fn greet(name: &str) -> Result<String, GreetError> {
    let name = name.trim();
    let chars = name.chars().count();
    if chars == 0 {
        return Err(GreetError::Empty);
    }
    if chars > MAX_NAME_CHARS {
        return Err(GreetError::TooLong { chars });
    }
    Ok(format!("Hello, {name}!"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greets_trimmed_name() {
        assert_eq!(greet("  Mila ").unwrap(), "Hello, Mila!");
    }

    #[test]
    fn rejects_empty_and_blank() {
        assert_eq!(greet(""), Err(GreetError::Empty));
        assert_eq!(greet(" \t\n"), Err(GreetError::Empty));
    }

    #[test]
    fn accepts_exactly_the_limit_and_rejects_one_more() {
        let max = "a".repeat(MAX_NAME_CHARS);
        assert_eq!(greet(&max).unwrap(), format!("Hello, {max}!"));
        let over = "a".repeat(MAX_NAME_CHARS + 1);
        assert_eq!(
            greet(&over),
            Err(GreetError::TooLong {
                chars: MAX_NAME_CHARS + 1
            })
        );
    }

    #[test]
    fn counts_characters_not_bytes() {
        let max = "é".repeat(MAX_NAME_CHARS);
        assert!(greet(&max).is_ok());
    }

    #[test]
    fn errors_explain_themselves() {
        assert_eq!(GreetError::Empty.to_string(), "name is empty");
        assert_eq!(
            GreetError::TooLong { chars: 70 }.to_string(),
            "name has 70 characters, at most 64 allowed"
        );
    }
}
