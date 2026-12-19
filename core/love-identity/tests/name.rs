//! Test-network names (LP-33 §4).

use love_identity::{
    inception,
    name::{self, CANDIDATES, NameError, Style},
};
use love_proto::records::{Header, InceptionEvent, NextKeys, WitnessSet};

#[cfg(test)]
fn find_blocked_first_candidate() -> [u8; 32] {
    (0u32..1_000_000)
        .map(|i| love_crypto::hash::blake3(&i.to_le_bytes()))
        .find(|aid| {
            let (f, l) = name::candidates(aid, Style::Masculine)[0];
            name::blocked(&format!("{f} {l}"))
        })
        .unwrap()
}

#[test]
fn names_are_deterministic_and_from_the_lists() {
    // spec: LP-33-R9, LP-33-R11
    let aid = [7u8; 32];
    for style in [Style::Feminine, Style::Masculine, Style::Neutral] {
        let a = name::derive(&aid, style);
        assert_eq!(a, name::derive(&aid, style));
        assert_eq!(a.tag().len(), 3);
        assert!(
            a.tag()
                .chars()
                .all(|c| "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".contains(c))
        );
        assert_eq!(name::candidates(&aid, style).len(), CANDIDATES);
    }
    assert_ne!(
        name::derive(&[1; 32], Style::Neutral),
        name::derive(&[2; 32], Style::Neutral)
    );
    // The tag does not depend on the style.
    assert_eq!(
        name::derive(&aid, Style::Feminine).tag(),
        name::derive(&aid, Style::Masculine).tag()
    );
}

#[test]
fn list_sizes_and_order() {
    // spec: LP-33-R11
    let digests = name::list_digests();
    assert_eq!(digests.len(), 5);
    assert!(name::blocked("Aaron Burr"));
    assert!(!name::blocked("Aaron Nobody-In-Particular"));
}

#[test]
fn blocked_candidates_are_skipped() {
    // spec: LP-33-R10
    let aid = find_blocked_first_candidate();
    let all = name::candidates(&aid, Style::Masculine);
    let n = name::derive(&aid, Style::Masculine);
    assert_ne!((n.first(), n.last()), all[0]);
    let first_ok = all
        .iter()
        .find(|(f, l)| !name::blocked(&format!("{f} {l}")))
        .unwrap();
    assert_eq!((n.first(), n.last()), *first_ok);
}

#[test]
fn names_of_inception_events() {
    // spec: LP-33-R8
    let mut ev = InceptionEvent {
        hdr: Header {
            v: 1,
            net: [0; 32],
            seq: 0,
            exp: None,
        },
        keys: vec![],
        th: 1,
        next: NextKeys {
            th: 1,
            keys: vec![],
        },
        wit: WitnessSet { th: 1, ws: vec![] },
        style: None,
    };
    assert_eq!(name::of(&ev), Err(NameError::MissingStyle));
    ev.style = Some(3);
    assert_eq!(name::of(&ev), Err(NameError::BadStyle));
    ev.style = Some(2);
    assert_eq!(
        name::of(&ev),
        Ok(name::derive(&inception::aid(&ev), Style::Neutral))
    );
    assert_eq!(Style::from_u64(0), Some(Style::Feminine));
    assert_eq!(Style::from_u64(1), Some(Style::Masculine));
    assert_eq!(NameError::MissingStyle.to_string(), "missing-style");
    assert_eq!(NameError::BadStyle.to_string(), "bad-style");
}

#[test]
fn known_answers() {
    // spec: LP-33-R9, LP-33-R11
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("names");
    let files = ["feminine", "masculine", "neutral", "surnames", "blocked"];
    let hex = |d: [u8; 32]| {
        use std::fmt::Write as _;
        d.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    };
    for ((f, d), pinned) in files.iter().zip(name::list_digests()).zip(name::V1_DIGESTS) {
        let bytes = std::fs::read(dir.join(format!("{f}.txt"))).unwrap();
        assert_eq!(d, love_crypto::hash::blake3(&bytes), "{f}");
        assert_eq!(
            hex(d),
            pinned,
            "{f} changed: a new list version needs new digests"
        );
        // Code point order, no duplicates, one name per line ending in LF:
        // the block-list lookup is a binary search (LP-33-R11).
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.ends_with('\n'), "{f}");
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines.windows(2).all(|w| w[0] < w[1]),
            "{f} is not strictly sorted"
        );
        assert!(lines.iter().all(|l| !l.is_empty() && l.trim() == *l), "{f}");
    }
    let aid = love_crypto::hash::blake3(&[0]);
    let n = name::derive(&aid, Style::Feminine);
    assert_eq!((n.first(), n.last(), n.tag()), ("Noreen", "Amaechi", "V5A"));
    let aid = love_crypto::hash::blake3(&[1]);
    assert_eq!(name::derive(&aid, Style::Feminine).tag(), "S5G");
}
