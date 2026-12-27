//! Any input as an invite link, as an invite and as a stored address book
//! (LP-21 §6): parsing never panics; an invite that decodes is checked
//! through its own link against its own network, so the anchor and entry
//! checks run (LP-21-R47, R50); and a loaded book stores and loads back to
//! itself (LP-21-R51, R52).
#![no_main]

use std::net::IpAddr;

use libfuzzer_sys::fuzz_target;
use love_proto::bootstrap::{AddressBook, invite_link, parse_invite};
use love_proto::records::Invite;
use love_proto::schema::Record;

fuzz_target!(|data: &[u8]| {
    // Bits of the input pick devnet and the time, so both paths run.
    let devnet = data.first().is_some_and(|b| b & 1 == 1);
    let now = data.len() as u64 * 1_000_000;
    if let Ok(link) = std::str::from_utf8(data) {
        let _ = parse_invite(link, &[0; 32], devnet, now);
    }
    if let Ok(invite) = Invite::decode(data) {
        let link = invite_link(&invite);
        if let Ok(entries) = parse_invite(&link, &invite.net, devnet, 0) {
            assert!(entries.len() <= invite.anchors.len());
        }
    }
    let asn = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => Some(u32::from(v4.octets()[1])),
        IpAddr::V6(v6) => Some(u32::from(v6.octets()[2])),
    };
    let book = AddressBook::load(data, [0; 32], devnet, now, &asn);
    let again = AddressBook::load(&book.encode(), [0; 32], devnet, now, &asn);
    assert_eq!(again, book);
});
