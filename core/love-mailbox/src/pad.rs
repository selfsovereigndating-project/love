//! LP-51-R6, LP-51-R7: padding a message so that its ciphertext fills a
//! bucket. The padding is encrypted with the message, so an anchor sees
//! only the bucket.

use crate::{BUCKETS, MailboxError};

/// The smallest bucket that holds `len` bytes, if any.
#[must_use]
pub fn bucket(len: usize) -> Option<usize> {
    BUCKETS.into_iter().find(|&b| b >= len)
}

/// The plaintext to encrypt for `message` when encryption adds `overhead`
/// bytes: the message, one byte 0x80 and zero bytes, so that the
/// ciphertext fills the smallest bucket that holds it (LP-51-R6,
/// LP-51-R7).
///
/// # Errors
/// [`MailboxError::TooLarge`] if no bucket holds it.
pub fn pad(message: &[u8], overhead: usize) -> Result<Vec<u8>, MailboxError> {
    let size = bucket(message.len().saturating_add(1).saturating_add(overhead))
        .ok_or(MailboxError::TooLarge)?;
    let mut plain = message.to_vec();
    plain.push(0x80);
    plain.resize(size - overhead, 0);
    Ok(plain)
}

/// The message in a padded plaintext, or `None` if the padding is invalid
/// (LP-51-R7).
#[must_use]
pub fn unpad(plain: &[u8]) -> Option<&[u8]> {
    let end = plain.iter().rposition(|&b| b != 0)?;
    (plain[end] == 0x80).then(|| &plain[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets() {
        // spec: LP-51-R6
        assert_eq!(bucket(0), Some(2048));
        assert_eq!(bucket(2048), Some(2048));
        assert_eq!(bucket(2049), Some(8192));
        assert_eq!(bucket(8193), Some(32768));
        assert_eq!(bucket(32769), Some(131_072));
        assert_eq!(bucket(131_072), Some(131_072));
        assert_eq!(bucket(131_073), None);
    }

    #[test]
    fn pad_fills_the_smallest_bucket() {
        // spec: LP-51-R6, LP-51-R7
        let overhead = 16;
        let plain = pad(b"hello", overhead).unwrap();
        assert_eq!(plain.len() + overhead, 2048);
        assert_eq!(&plain[..6], b"hello\x80");
        assert!(plain[6..].iter().all(|&b| b == 0));
        assert_eq!(unpad(&plain), Some(&b"hello"[..]));
        // Exactly full: message, 0x80 and overhead make the bucket.
        let full = vec![1; 2048 - 1 - overhead];
        assert_eq!(pad(&full, overhead).unwrap().len(), 2048 - overhead);
        let over = vec![1; 2048 - overhead];
        assert_eq!(pad(&over, overhead).unwrap().len(), 8192 - overhead);
        // A message ending in zero bytes survives.
        let zeros = [0, 0x80, 0, 0];
        assert_eq!(unpad(&pad(&zeros, 0).unwrap()), Some(&zeros[..]));
        assert_eq!(pad(&[], 0).unwrap().len(), 2048);
    }

    #[test]
    fn too_large() {
        // spec: LP-51-R6
        assert_eq!(pad(&vec![0; 131_072], 0), Err(MailboxError::TooLarge));
        assert_eq!(pad(&[], usize::MAX), Err(MailboxError::TooLarge));
        assert_eq!(pad(&vec![0; 131_071], 0).unwrap().len(), 131_072);
    }

    #[test]
    fn invalid_padding() {
        // spec: LP-51-R7
        assert_eq!(unpad(&[]), None);
        assert_eq!(unpad(&[0, 0]), None);
        assert_eq!(unpad(&[1, 2, 0]), None);
        assert_eq!(unpad(&[0x80]), Some(&[][..]));
    }
}
