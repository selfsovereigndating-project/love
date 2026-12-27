//! Bootstrap entries, invites and the address book (LP-21 §6).
//!
//! A node that knows no server yet starts from bootstrap entries: its
//! network's genesis list, its address book, an invite, its genesis's DNS
//! seeds and its rendezvous list on the Mainline DHT, in that order
//! (LP-21-R49). This module checks entries, invites, seed records and
//! rendezvous items and keeps the address book; `love-net` pings the
//! entries and joins the DHT.

use std::net::{IpAddr, SocketAddr};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use love_crypto::{ed25519, hash};

use crate::{
    Record,
    dht::{self, Contact, Groups},
    endpoint::{
        self, EndpointError, Host, Reach,
        mainline::{self, Item},
    },
    records::{
        AddressBook as StoredBook, BookEntry, BootstrapEntry, BootstrapList, Invite, NetworkId,
        NodeId, Timestamp,
    },
    schema::Bytes,
};

/// At most this many QUIC addresses in an entry (LP-21-R47), as many as a
/// DHT contact holds (LP-21-R10).
pub const MAX_QUIC: usize = dht::MAX_ADDRS;
/// At most this many `WebTransport` addresses in an entry (LP-21-R47).
pub const MAX_WT: usize = endpoint::MAX_WT;
/// At most this many entries in an invite (LP-21-R50).
pub const MAX_ANCHORS: usize = 8;
/// Every invite link starts with this (LP-21-R50).
pub const LINK: &str = "love://invite/";
/// An invite link has at most this many characters (LP-21-R50).
pub const MAX_LINK: usize = 2048;
/// A node tries an invite only while fewer entries of its genesis list and
/// address book than this have answered (LP-21-R49).
pub const MIN_ANSWERED: usize = 3;
/// The address book's version (LP-21-R52).
pub const BOOK_VERSION: u64 = 1;
/// At most this many entries in the address book (LP-21-R51).
pub const MAX_BOOK: usize = 64;
/// At most this many book entries in one prefix group (LP-21-R51).
pub const MAX_PER_PREFIX: usize = 2;
/// At most this many book entries in one ASN group (LP-21-R51).
pub const MAX_PER_ASN: usize = 4;
/// A book entry not seen for longer than this, in seconds, is dropped
/// (LP-21-R52).
pub const MAX_AGE: u64 = 30 * 86_400;
/// A genesis lists at most this many DNS seeds (LP-21-R53).
pub const MAX_SEEDS: usize = 8;
/// What a seed's TXT record holding an entry starts with (LP-21-R53).
pub const SEED_PREFIX: &str = "love-entry=";
/// A node takes at most this many entries from one seed (LP-21-R53).
pub const MAX_PER_SEED: usize = 16;
/// What the rendezvous item's salt starts with (LP-21-R54).
pub const SALT_PREFIX: &[u8; 9] = b"love/boot";
/// The length of the rendezvous salt: the prefix and a network ID.
pub const SALT_LEN: usize = 41;
/// A valid rendezvous list expires at most this many seconds after a
/// node's time (LP-21-R55).
pub const LIST_TTL: u64 = 30 * 86_400;

/// Why an entry or an invite was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapError {
    /// Not an invite link, or not canonical CBOR on the schema (LP-21-R50).
    Malformed,
    /// Breaks a rule on lists or sizes (LP-21-R47, R50).
    Invalid,
    /// Lists an address only a devnet may list (LP-21-R47).
    NonGlobal,
    /// An invite for another network (LP-21-R50).
    WrongNetwork,
    /// An invite whose `exp` has passed, or a rendezvous list not valid
    /// at the node's time (LP-21-R50, R55).
    Expired,
    /// A rendezvous item under another key (LP-21-R55).
    WrongKey,
    /// A rendezvous item whose signature fails (LP-21-R55).
    Signature,
}

impl BootstrapError {
    /// The error's code in test vectors.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Invalid => "invalid",
            Self::NonGlobal => "non-global",
            Self::WrongNetwork => "wrong-network",
            Self::Expired => "expired",
            Self::WrongKey => "wrong-node",
            Self::Signature => "signature",
        }
    }
}

impl core::fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for BootstrapError {}

/// A bootstrap entry that meets LP-21-R47.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The server's node ID, the pin of the binding (LP-21-R48).
    pub node: NodeId,
    /// Its LP-20 Ed25519 endpoint key.
    pub ep: [u8; 32],
    /// Direct QUIC addresses, for native nodes.
    pub quic: Vec<SocketAddr>,
    /// `WebTransport` addresses, for browsers.
    pub wt: Vec<SocketAddr>,
}

fn parse(list: &[Bytes]) -> Option<Vec<SocketAddr>> {
    list.iter().map(|a| dht::parse_sock_addr(&a.0)).collect()
}

fn encode(list: &[SocketAddr]) -> Vec<Bytes> {
    list.iter().map(|a| Bytes(dht::sock_addr(*a))).collect()
}

impl Entry {
    /// Checks `record` under LP-21-R47; `devnet` allows addresses only a
    /// devnet may list.
    ///
    /// # Errors
    /// [`BootstrapError::Invalid`] or [`BootstrapError::NonGlobal`].
    pub fn check(record: &BootstrapEntry, devnet: bool) -> Result<Self, BootstrapError> {
        let (Some(quic), Some(wt)) = (parse(&record.quic), parse(&record.wt)) else {
            return Err(BootstrapError::Invalid);
        };
        if quic.len() > MAX_QUIC {
            return Err(BootstrapError::Invalid);
        }
        let reach = Reach {
            ep: record.ep,
            relays: Vec::new(),
            quic,
            wt,
        };
        endpoint::check_reach(&reach, devnet).map_err(|e| match e {
            EndpointError::NonGlobal => BootstrapError::NonGlobal,
            _ => BootstrapError::Invalid,
        })?;
        Ok(Self {
            node: record.node,
            ep: record.ep,
            quic: reach.quic,
            wt: reach.wt,
        })
    }

    /// The entry for a server that answered at `contact`'s addresses
    /// (LP-21-R51), if it meets LP-21-R47.
    #[must_use]
    pub fn from_contact(contact: &Contact, devnet: bool) -> Option<Self> {
        let record = BootstrapEntry {
            node: contact.node,
            ep: contact.ep,
            quic: encode(&contact.addrs),
            wt: Vec::new(),
        };
        Self::check(&record, devnet).ok()
    }

    /// The entry as it travels.
    #[must_use]
    pub fn record(&self) -> BootstrapEntry {
        BootstrapEntry {
            node: self.node,
            ep: self.ep,
            quic: encode(&self.quic),
            wt: encode(&self.wt),
        }
    }

    /// The DHT contact a native node pings (LP-21-R48), if the entry lists
    /// a QUIC address.
    #[must_use]
    pub fn contact(&self) -> Option<Contact> {
        (!self.quic.is_empty()).then(|| Contact {
            node: self.node,
            ep: self.ep,
            addrs: self.quic.clone(),
        })
    }

    /// The groups of its first address (LP-21-R51), `None` if exempt.
    fn groups(&self, asn: &dyn Fn(IpAddr) -> Option<u32>) -> Option<Groups> {
        let first = self.quic.iter().chain(&self.wt).next();
        first.and_then(|a| dht::groups(a.ip(), asn(a.ip())))
    }
}

/// The entries of `list` that meet LP-21-R47, in order; the others are
/// ignored.
#[must_use]
pub fn entries(list: &[BootstrapEntry], devnet: bool) -> Vec<Entry> {
    list.iter()
        .filter_map(|e| Entry::check(e, devnet).ok())
        .collect()
}

/// The link of `invite` (LP-21-R50).
#[must_use]
pub fn invite_link(invite: &Invite) -> String {
    format!("{LINK}{}", URL_SAFE_NO_PAD.encode(invite.encode()))
}

/// Checks an invite link for network `net` at time `now` (LP-21-R50) and
/// returns the entries in it that meet LP-21-R47.
///
/// # Errors
/// [`BootstrapError::Malformed`], [`BootstrapError::WrongNetwork`],
/// [`BootstrapError::Expired`] or [`BootstrapError::Invalid`].
pub fn parse_invite(
    link: &str,
    net: &NetworkId,
    devnet: bool,
    now: Timestamp,
) -> Result<Vec<Entry>, BootstrapError> {
    let bytes = link
        .strip_prefix(LINK)
        .filter(|_| link.len() <= MAX_LINK)
        .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
        .ok_or(BootstrapError::Malformed)?;
    let invite = Invite::decode(&bytes).map_err(|_| BootstrapError::Malformed)?;
    if invite.net != *net {
        return Err(BootstrapError::WrongNetwork);
    }
    if invite.exp.is_some_and(|exp| exp <= now) {
        return Err(BootstrapError::Expired);
    }
    let anchors = &invite.anchors;
    let distinct = anchors
        .iter()
        .enumerate()
        .all(|(i, a)| anchors[..i].iter().all(|b| b.node != a.node));
    if anchors.len() > MAX_ANCHORS || !distinct {
        return Err(BootstrapError::Invalid);
    }
    Ok(entries(anchors, devnet))
}

/// A node's address book (LP-21-R51, R52): servers that answered it, the
/// latest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressBook {
    net: NetworkId,
    devnet: bool,
    entries: Vec<(Entry, Timestamp)>,
}

impl AddressBook {
    /// An empty book for network `net`.
    #[must_use]
    pub const fn new(net: NetworkId, devnet: bool) -> Self {
        Self {
            net,
            devnet,
            entries: Vec::new(),
        }
    }

    /// The book stored in `bytes`, checked under LP-21-R52 at time `now`
    /// with the node's IP-to-ASN table `asn`: empty if it is not a book of
    /// version 1 for `net`, and without the entries LP-21-R52 drops.
    #[must_use]
    pub fn load(
        bytes: &[u8],
        net: NetworkId,
        devnet: bool,
        now: Timestamp,
        asn: &dyn Fn(IpAddr) -> Option<u32>,
    ) -> Self {
        let mut book = Self::new(net, devnet);
        let Ok(stored) = StoredBook::decode(bytes) else {
            return book;
        };
        if stored.v != BOOK_VERSION || stored.net != net {
            return book;
        }
        for BookEntry { entry, seen } in &stored.entries {
            let fresh = *seen <= now && now - seen <= MAX_AGE;
            if let Ok(entry) = Entry::check(entry, devnet)
                && fresh
                && book.fits(&entry, asn)
            {
                book.insert(entry, *seen);
            }
        }
        book
    }

    /// The book as it is stored.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        StoredBook {
            v: BOOK_VERSION,
            net: self.net,
            entries: self
                .entries
                .iter()
                .map(|(entry, seen)| BookEntry {
                    entry: entry.record(),
                    seen: *seen,
                })
                .collect(),
        }
        .encode()
    }

    /// The entries, with when each was last seen, the latest first
    /// (LP-21-R52).
    #[must_use]
    pub fn entries(&self) -> &[(Entry, Timestamp)] {
        &self.entries
    }

    /// Whether the book is for a devnet, whose entries may list any
    /// address and which has no group limits.
    #[must_use]
    pub const fn devnet(&self) -> bool {
        self.devnet
    }

    /// How many entries the book holds.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the book is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether `entry` keeps within the limits of LP-21-R51 next to the
    /// entries already in the book: none of its node, and room for it.
    fn fits(&self, entry: &Entry, asn: &dyn Fn(IpAddr) -> Option<u32>) -> bool {
        !self.entries.iter().any(|(e, _)| e.node == entry.node)
            && self.competitors(entry, asn).is_none()
    }

    /// The entries `entry` competes with when adding it would break a limit
    /// of LP-21-R51, or `None` when it keeps within them: whichever entries
    /// one would have to remove to fix every limit it breaks.
    fn competitors(
        &self,
        entry: &Entry,
        asn: &dyn Fn(IpAddr) -> Option<u32>,
    ) -> Option<Vec<usize>> {
        let own = if self.devnet { None } else { entry.groups(asn) };
        let groups: Vec<Option<Groups>> = self
            .entries
            .iter()
            .map(|(e, _)| own.and(e.groups(asn)))
            .collect();
        let same_prefix =
            |g: &Option<Groups>| own.zip(*g).is_some_and(|(a, b)| a.prefix == b.prefix);
        let same_asn = |g: &Option<Groups>| own.zip(*g).is_some_and(|(a, b)| a.asn == b.asn);
        let full = self.entries.len() >= MAX_BOOK;
        let prefix = groups.iter().filter(|g| same_prefix(g)).count() >= MAX_PER_PREFIX;
        let asn_full = groups.iter().filter(|g| same_asn(g)).count() >= MAX_PER_ASN;
        (full || prefix || asn_full).then(|| {
            (0..groups.len())
                .filter(|&i| {
                    (!prefix || same_prefix(&groups[i])) && (!asn_full || same_asn(&groups[i]))
                })
                .collect()
        })
    }

    /// Adds `entry` in order of `seen`, the latest first.
    fn insert(&mut self, entry: Entry, seen: Timestamp) {
        let at = self.entries.partition_point(|(_, s)| *s >= seen);
        self.entries.insert(at, (entry, seen));
    }

    /// Adds a server that answered at time `seen` (LP-21-R51), replacing any
    /// entry of its node; when it would break a limit, it replaces the entry
    /// seen longest ago among those it competes with, if it was seen later.
    /// Returns whether it was added; if not, the book is as it was.
    pub fn learn(
        &mut self,
        entry: Entry,
        seen: Timestamp,
        asn: &dyn Fn(IpAddr) -> Option<u32>,
    ) -> bool {
        let old = self
            .entries
            .iter()
            .position(|(e, _)| e.node == entry.node)
            .map(|at| self.entries.remove(at));
        let room = match self.competitors(&entry, asn) {
            None => true,
            // Entries are kept latest first, so the last is the oldest.
            Some(competitors) => competitors
                .last()
                .filter(|&&oldest| self.entries[oldest].1 < seen)
                .map(|&oldest| self.entries.remove(oldest))
                .is_some(),
        };
        if room {
            self.insert(entry, seen);
        } else if let Some((old, at)) = old {
            // Rejected: the node keeps the entry it had.
            self.insert(old, at);
        }
        room
    }
}

/// The text of a seed's TXT record holding `entry` (LP-21-R53).
#[must_use]
pub fn seed(entry: &Entry) -> String {
    format!(
        "{SEED_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(entry.record().encode())
    )
}

/// The entries of a seed's TXT records, each the join of its character
/// strings, that meet LP-21-R47 (LP-21-R53): records that do not hold an
/// entry are ignored, and at most [`MAX_PER_SEED`] are taken.
#[must_use]
pub fn seed_entries<T: AsRef<[u8]>>(records: &[T], devnet: bool) -> Vec<Entry> {
    records
        .iter()
        .filter_map(|r| {
            let text = std::str::from_utf8(r.as_ref())
                .ok()?
                .strip_prefix(SEED_PREFIX)?;
            let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
            Entry::check(&BootstrapEntry::decode(&bytes).ok()?, devnet).ok()
        })
        .take(MAX_PER_SEED)
        .collect()
}

/// The seeds of a genesis a node uses (LP-21-R53): none when the genesis
/// lists more than [`MAX_SEEDS`], and only DNS names written as a relay
/// host is that are not local.
#[must_use]
pub fn seeds(listed: &[String]) -> Vec<String> {
    if listed.len() > MAX_SEEDS {
        return Vec::new();
    }
    listed
        .iter()
        // A bare name: no port, even 443, which a relay URL may carry.
        .filter(|s| !s.contains(':'))
        .filter(|s| {
            matches!(endpoint::relay(&format!("https://{s}/")),
                Some((host @ Host::Name(_), 443)) if !endpoint::local_host(&host))
        })
        .cloned()
        .collect()
}

/// The salt of the rendezvous item on `net` (LP-21-R54).
#[must_use]
pub fn salt(net: &NetworkId) -> [u8; SALT_LEN] {
    let mut salt = [0; SALT_LEN];
    salt[..SALT_PREFIX.len()].copy_from_slice(SALT_PREFIX);
    salt[SALT_PREFIX.len()..].copy_from_slice(net);
    salt
}

/// The Mainline target of the rendezvous item of `key` on `net`: SHA-1
/// of the key and the salt (BEP 44).
#[must_use]
pub fn target(key: &[u8; 32], net: &NetworkId) -> [u8; 20] {
    let mut data = key.to_vec();
    data.extend_from_slice(&salt(net));
    hash::sha1(&data)
}

/// A valid rendezvous list (LP-21-R55).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    /// The item's sequence number.
    pub seq: u64,
    /// When the list expires.
    pub exp: Timestamp,
    /// Its anchors that meet LP-21-R47.
    pub anchors: Vec<Entry>,
}

/// Whether a list of `anchors` and an item of `seq` holding `v` keep to
/// the forms and sizes of LP-21-R54.
fn list_fits(anchors: &[BootstrapEntry], seq: u64, v: &[u8]) -> bool {
    let distinct = anchors
        .iter()
        .enumerate()
        .all(|(i, a)| anchors[..i].iter().all(|b| b.node != a.node));
    !anchors.is_empty()
        && distinct
        && anchors.iter().all(|a| a.wt.is_empty())
        && seq <= mainline::MAX_SEQ
        && mainline::bencode(v).len() <= mainline::MAX_VALUE
}

/// Signs, with the rendezvous key `key`, the item on `net` listing
/// `anchors` with sequence number `seq` and expiry `exp` (LP-21-R54); the
/// anchors' `WebTransport` addresses are left out. The caller keeps `seq`
/// increasing and `exp` within [`LIST_TTL`] of every reader's time.
///
/// # Errors
/// [`BootstrapError::Invalid`] for a list or item that breaks LP-21-R54.
pub fn sign_list(
    key: &ed25519::SigningKey,
    net: &NetworkId,
    anchors: &[Entry],
    seq: u64,
    exp: Timestamp,
) -> Result<Item, BootstrapError> {
    let list = BootstrapList {
        exp,
        anchors: anchors
            .iter()
            .map(|a| BootstrapEntry {
                wt: Vec::new(),
                ..a.record()
            })
            .collect(),
    };
    let v = list.encode();
    if !list_fits(&list.anchors, seq, &v) {
        return Err(BootstrapError::Invalid);
    }
    let sig = key.sign(&mainline::signable(&salt(net), seq, &mainline::bencode(&v)));
    Ok(Item {
        k: key.public_key(),
        seq,
        v,
        sig,
    })
}

/// Checks an item found under the target of rendezvous key `key` on `net`
/// at time `now` (LP-21-R54, R55); `devnet` as for [`Entry::check`]. The
/// cheap checks run before the signature.
///
/// # Errors
/// [`BootstrapError::WrongKey`] for an item of another key,
/// [`BootstrapError::Malformed`] for a value that is not a canonical
/// `bootstrap-list`, [`BootstrapError::Invalid`] for one that breaks
/// LP-21-R54, [`BootstrapError::Expired`] for an `exp` not after `now` or
/// more than [`LIST_TTL`] after it, and [`BootstrapError::Signature`].
pub fn check_list(
    item: &Item,
    key: &[u8; 32],
    net: &NetworkId,
    devnet: bool,
    now: Timestamp,
) -> Result<List, BootstrapError> {
    if item.k != *key {
        return Err(BootstrapError::WrongKey);
    }
    let list = BootstrapList::decode(&item.v).or(Err(BootstrapError::Malformed))?;
    if !list_fits(&list.anchors, item.seq, &item.v) {
        return Err(BootstrapError::Invalid);
    }
    if list.exp <= now || list.exp - now > LIST_TTL {
        return Err(BootstrapError::Expired);
    }
    ed25519::verify(
        key,
        &mainline::signable(&salt(net), item.seq, &mainline::bencode(&item.v)),
        &item.sig,
    )
    .or(Err(BootstrapError::Signature))?;
    Ok(List {
        seq: item.seq,
        exp: list.exp,
        anchors: entries(&list.anchors, devnet),
    })
}

/// The list a node takes from the items a lookup returned (LP-21-R55):
/// the valid one with the highest `seq`, with its item for putting again.
#[must_use]
pub fn best_list(
    items: &[Item],
    key: &[u8; 32],
    net: &NetworkId,
    devnet: bool,
    now: Timestamp,
) -> Option<(List, Item)> {
    items
        .iter()
        .filter_map(|i| {
            check_list(i, key, net, devnet, now)
                .ok()
                .map(|l| (l, i.clone()))
        })
        .max_by_key(|(l, _)| l.seq)
}

#[cfg(test)]
mod tests;
