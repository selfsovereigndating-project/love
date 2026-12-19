//! Test-network names (LP-33 §4).
//!
//! On a test network nobody chooses a name: every client derives the same
//! first name, last name and tag from the AID and the style fixed in the
//! inception event. There is no API or record field that sets a name.

use std::sync::OnceLock;

use love_crypto::hash::{blake3, blake3_xof};
use love_proto::records::{Aid, InceptionEvent};

use crate::inception;

/// Domain-separation context of the derivation.
pub const CONTEXT: &[u8] = b"love/testnet/name/v1";

/// Candidates tried before giving up on the block-list (LP-33-R10).
pub const CANDIDATES: usize = 16;

const FEMININE: &str = include_str!("../names/feminine.txt");
const MASCULINE: &str = include_str!("../names/masculine.txt");
const NEUTRAL: &str = include_str!("../names/neutral.txt");
const SURNAMES: &str = include_str!("../names/surnames.txt");
const BLOCKED: &str = include_str!("../names/blocked.txt");

/// The pinned BLAKE3 digests of name lists v1, in the order feminine,
/// masculine, neutral, surnames, blocked (LP-33-R11), as hex. A test
/// checks that the embedded lists match.
pub const V1_DIGESTS: [&str; 5] = [
    "1ef013f5c0faed8b7feadcfebb504df2024e29dd9c45bd3065068b6d442d2f6a",
    "424ace1b884de084c07bf0bb0124647d967c4ec8a8e17f3d389ba2672a78099a",
    "67223626effd7114795a368fbd5414957c78391bd76a42cc7ccbe2da346ade94",
    "b4ce5f6b0bad84fbd4c2418dca5ce6a9a3b40ff15b00dad9668f2961fb0f3626",
    "814a5177fd26c4fd7dd9878138e6670c9ddfab094f744e2e09ef4804263e2aac",
];

/// BLAKE3 digests of the embedded lists, in the order of [`V1_DIGESTS`].
#[must_use]
pub fn list_digests() -> [[u8; 32]; 5] {
    [FEMININE, MASCULINE, NEUTRAL, SURNAMES, BLOCKED].map(|l| blake3(l.as_bytes()))
}

/// The name style chosen at creation, stored in the inception event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    /// `style` 0.
    Feminine,
    /// `style` 1.
    Masculine,
    /// `style` 2.
    Neutral,
}

impl Style {
    /// The style with record value `v`.
    #[must_use]
    pub const fn from_u64(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::Feminine),
            1 => Some(Self::Masculine),
            2 => Some(Self::Neutral),
            _ => None,
        }
    }

    fn list(self) -> &'static [&'static str] {
        static LISTS: OnceLock<[Vec<&'static str>; 3]> = OnceLock::new();
        let lists = LISTS.get_or_init(|| [FEMININE, MASCULINE, NEUTRAL].map(lines));
        match self {
            Self::Feminine => &lists[0],
            Self::Masculine => &lists[1],
            Self::Neutral => &lists[2],
        }
    }
}

fn lines(text: &'static str) -> Vec<&'static str> {
    text.lines().collect()
}

fn surnames() -> &'static [&'static str] {
    static LIST: OnceLock<Vec<&'static str>> = OnceLock::new();
    LIST.get_or_init(|| lines(SURNAMES))
}

fn is_blocked(full: &str) -> bool {
    static LIST: OnceLock<Vec<&'static str>> = OnceLock::new();
    LIST.get_or_init(|| lines(BLOCKED))
        .binary_search(&full)
        .is_ok()
}

/// A derived test-network name. It can only be built by [`derive()`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestName {
    first: &'static str,
    last: &'static str,
    tag: String,
}

impl TestName {
    /// The first name.
    #[must_use]
    pub fn first(&self) -> &str {
        self.first
    }

    /// The last name.
    #[must_use]
    pub fn last(&self) -> &str {
        self.last
    }

    /// The three-character tag shown next to the name.
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn tag(seed: &[u8]) -> String {
    let bits = u32::from(u16::from_be_bytes([seed[0], seed[1]]));
    [11, 6, 1]
        .iter()
        .map(|shift| char::from(BASE32[((bits >> shift) & 31) as usize]))
        .collect()
}

fn pick(list: &[&'static str], bytes: &[u8]) -> &'static str {
    let mut word = [0u8; 8];
    word.copy_from_slice(bytes);
    let len = list.len() as u64;
    // The index is below the list length, which is a usize.
    list[usize::try_from(u64::from_le_bytes(word) % len).unwrap_or(0)]
}

fn stream(aid: &Aid) -> [u8; 16 * CANDIDATES] {
    let mut input = aid.to_vec();
    input.extend_from_slice(CONTEXT);
    let mut out = [0u8; 16 * CANDIDATES];
    blake3_xof(&input, &mut out);
    out
}

/// The candidate names of `aid` in `style`, in order, before the
/// block-list is applied (LP-33-R9).
#[must_use]
pub fn candidates(aid: &Aid, style: Style) -> Vec<(&'static str, &'static str)> {
    let firsts = style.list();
    stream(aid)
        .chunks_exact(16)
        .map(|c| (pick(firsts, &c[..8]), pick(surnames(), &c[8..])))
        .collect()
}

/// Whether a full name ("first last") is on the block-list.
#[must_use]
pub fn blocked(full: &str) -> bool {
    is_blocked(full)
}

/// Derives the name of `aid` in `style`: the first candidate not on the
/// block-list, or the last candidate if all are (LP-33-R9, R10).
#[must_use]
pub fn derive(aid: &Aid, style: Style) -> TestName {
    let all = candidates(aid, style);
    let (first, last) = all
        .iter()
        .copied()
        .find(|(f, l)| !is_blocked(&format!("{f} {l}")))
        .unwrap_or(all[CANDIDATES - 1]);
    TestName {
        first,
        last,
        tag: tag(&stream(aid)),
    }
}

/// Why no name could be derived for an inception event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// The event has no `style`.
    MissingStyle,
    /// `style` is not 0, 1 or 2.
    BadStyle,
}

impl NameError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingStyle => "missing-style",
            Self::BadStyle => "bad-style",
        }
    }
}

impl core::fmt::Display for NameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for NameError {}

/// The name of the identity an inception event creates (LP-33-R8).
///
/// # Errors
/// [`NameError::MissingStyle`] or [`NameError::BadStyle`].
pub fn of(event: &InceptionEvent) -> Result<TestName, NameError> {
    let style = event.style.ok_or(NameError::MissingStyle)?;
    let style = Style::from_u64(style).ok_or(NameError::BadStyle)?;
    Ok(derive(&inception::aid(event), style))
}
