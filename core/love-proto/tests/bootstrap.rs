//! Seeds for the `bootstrap` fuzz target.

use love_proto::bootstrap::{AddressBook, Entry, invite_link, parse_invite};
use love_proto::dht::{self, Contact};
use love_proto::records::{BootstrapEntry, Invite};
use love_proto::schema::{Bytes, Record};

/// Seeds for the `bootstrap` fuzz target: an invite, its link and an address
/// book, all for the all-zero network the target checks against. Written
/// when `LOVE_WRITE_CORPUS` is set; otherwise checked to be current.
#[test]
fn fuzz_corpus_holds_every_sample() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/bootstrap");
    let write = std::env::var_os("LOVE_WRITE_CORPUS").is_some();
    let anchor = |n: u8| BootstrapEntry {
        node: [n; 32],
        ep: [n + 1; 32],
        quic: vec![Bytes(dht::sock_addr(
            format!("203.0.113.{n}:443").parse().unwrap(),
        ))],
        wt: vec![Bytes(dht::sock_addr(
            format!("198.51.100.{n}:443").parse().unwrap(),
        ))],
    };
    let invite = Invite {
        net: [0; 32],
        anchors: vec![anchor(1), anchor(2)],
        exp: Some(4_000_000_000),
    };
    let link = invite_link(&invite);
    assert_eq!(parse_invite(&link, &[0; 32], false, 0).unwrap().len(), 2);
    let mut book = AddressBook::new([0; 32], false);
    for n in 1..=3 {
        let contact = Contact {
            node: [n; 32],
            ep: [n + 1; 32],
            addrs: vec![format!("203.0.{n}.1:443").parse().unwrap()],
        };
        assert!(book.learn(Entry::from_contact(&contact, false).unwrap(), 10, &|_| None));
    }
    let samples = [
        ("invite.cbor", invite.encode()),
        ("invite-link.txt", link.into_bytes()),
        ("address-book.cbor", book.encode()),
    ];
    for (name, bytes) in samples {
        let path = dir.join(name);
        if write {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "{name}: run with LOVE_WRITE_CORPUS=1"
        );
    }
}
