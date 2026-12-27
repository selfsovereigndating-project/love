//! LP-21 §6: what a node starts from. Bootstrap entries, invites and
//! their text form, DNS TXT seeds, the rendezvous item on the Mainline DHT
//! and the stored address book.
//!
//! Every source gives bootstrap entries, servers a node dials as it dials
//! a DHT contact, so the binding authenticates whoever answers (LP-20-R3).
//! Fetching the sources, dialing and the address book's limits live in
//! `love-net`.

use std::net::SocketAddr;

use love_crypto::{ed25519, hash};

use crate::{
    Record,
    dht::{self, Contact},
    endpoint::{
        self, Host,
        mainline::{self, Item},
    },
    records::{BootstrapEntry, BootstrapList, Invite, NetworkId, NodeId, Timestamp},
    schema::Bytes,
};

/// The version of invites, bootstrap lists and stored books.
pub const VERSION: u64 = 1;
/// Most QUIC addresses of an entry (LP-21-R47).
pub const MAX_ADDRS: usize = 4;
/// Most `WebTransport` addresses of an entry (LP-21-R47).
pub const MAX_WT: usize = 4;
/// Most anchors an invite carries (LP-21-R49).
pub const MAX_INVITE: usize = 4;
/// What the text form of an invite starts with (LP-21-R49).
pub const INVITE_PREFIX: &str = "LOVE:I/";
/// What a seed's TXT record starts with (LP-21-R51).
pub const SEED_PREFIX: &str = "LOVE:B/";
/// Most seeds a genesis lists (LP-21-R51).
pub const MAX_SEEDS: usize = 8;
/// Most entries taken from one seed (LP-21-R51).
pub const MAX_PER_SEED: usize = 16;
/// What the rendezvous item's salt starts with (LP-21-R52).
pub const SALT_PREFIX: &[u8; 9] = b"love/boot";
/// Length of the rendezvous salt: the prefix and a network ID.
pub const SALT_LEN: usize = 41;
/// Longest a bootstrap list lasts ahead of a reader's time, in seconds
/// (LP-21-R53).
pub const LIST_TTL: u64 = 30 * 24 * 3600;

/// Why a bootstrap input was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapError {
    /// Not the text form, not base32, or not a canonical record.
    Malformed,
    /// Breaks a rule of LP-21 §6 on sizes, versions or forms.
    Invalid,
    /// Lists an address a record could not list outside a devnet
    /// (LP-21-R47), or a non-exempt address found on the LAN (LP-21-R54).
    NonGlobal,
    /// Past its `exp`, or a list expiring too far ahead (LP-21-R53).
    Expired,
    /// An item of another key (LP-21-R53).
    WrongKey,
    /// A signature that fails (LP-21-R53).
    Signature,
}

impl BootstrapError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Invalid => "invalid",
            Self::NonGlobal => "non-global",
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

/// Where an entry comes from, which decides the addresses it may list
/// (LP-21-R47, R54).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Outside a devnet: only addresses a record could list (LP-21-R33).
    Global,
    /// On a devnet: any address.
    Devnet,
    /// Found on the LAN: only addresses exempt from the limits
    /// (LP-21-R54).
    Lan,
}

impl Scope {
    /// [`Scope::Devnet`] when `devnet`, [`Scope::Global`] otherwise.
    #[must_use]
    pub const fn of(devnet: bool) -> Self {
        if devnet { Self::Devnet } else { Self::Global }
    }
}

/// A checked bootstrap entry (LP-21-R47).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The server's node ID, the pin of the binding.
    pub node: NodeId,
    /// Its LP-20 endpoint key.
    pub ep: [u8; 32],
    /// Its QUIC addresses, 1 to [`MAX_ADDRS`].
    pub addrs: Vec<SocketAddr>,
    /// Its `WebTransport` addresses, at most [`MAX_WT`].
    pub wt: Vec<SocketAddr>,
}

impl Entry {
    /// The entry as a DHT contact, for a native node to dial at its QUIC
    /// addresses (LP-21-R47).
    #[must_use]
    pub fn contact(&self) -> Contact {
        Contact {
            node: self.node,
            ep: self.ep,
            addrs: self.addrs.clone(),
        }
    }

    /// The entry as a contact for a browser to dial at its `WebTransport`
    /// addresses (LP-21-R47), or `None` when it lists none.
    #[must_use]
    pub fn browser_contact(&self) -> Option<Contact> {
        (!self.wt.is_empty()).then(|| Contact {
            node: self.node,
            ep: self.ep,
            addrs: self.wt.clone(),
        })
    }

    /// The record form of the entry.
    #[must_use]
    pub fn to_record(&self) -> BootstrapEntry {
        let wire = |list: &[SocketAddr]| list.iter().map(|a| Bytes(dht::sock_addr(*a))).collect();
        BootstrapEntry {
            node: self.node,
            ep: self.ep,
            addrs: wire(&self.addrs),
            wt: wire(&self.wt),
        }
    }

    /// Checks a record form under `scope` (LP-21-R47, R54).
    ///
    /// # Errors
    /// [`BootstrapError::Invalid`] for addresses that are not 1 to 4 distinct
    /// QUIC and at most 4 distinct `WebTransport` `sock-addr`s, and
    /// [`BootstrapError::NonGlobal`] for an address `scope` refuses.
    pub fn check(record: &BootstrapEntry, scope: Scope) -> Result<Self, BootstrapError> {
        let parse = |list: &[Bytes], max: usize| {
            list.iter()
                .map(|a| dht::parse_sock_addr(&a.0))
                .collect::<Option<Vec<_>>>()
                .filter(|l| l.len() <= max && distinct(l))
                .ok_or(BootstrapError::Invalid)
        };
        let addrs = parse(&record.addrs, MAX_ADDRS)?;
        let wt = parse(&record.wt, MAX_WT)?;
        if addrs.is_empty() {
            return Err(BootstrapError::Invalid);
        }
        let mut ips = addrs.iter().chain(&wt).map(SocketAddr::ip);
        let allowed = match scope {
            Scope::Global => ips.all(|ip| !endpoint::non_global(ip)),
            Scope::Devnet => true,
            Scope::Lan => ips.all(|ip| dht::groups(ip, None).is_none()),
        };
        if !allowed {
            return Err(BootstrapError::NonGlobal);
        }
        Ok(Self {
            node: record.node,
            ep: record.ep,
            addrs,
            wt,
        })
    }
}

fn distinct<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .all(|(i, a)| !items[..i].contains(a))
}

/// The entries of `records` that meet LP-21-R47 under `scope`; the others
/// are skipped.
#[must_use]
pub fn entries(records: &[BootstrapEntry], scope: Scope) -> Vec<Entry> {
    records
        .iter()
        .filter_map(|r| Entry::check(r, scope).ok())
        .collect()
}

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// `bytes` in base32 (RFC 4648 §6), upper case, without padding.
#[must_use]
pub fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Decodes base32 without padding, in upper or lower case. Refuses a
/// length no encoding has and trailing bits that are not zero, so that
/// each byte string has one upper-case text.
#[must_use]
pub fn from_base32(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let c = c.to_ascii_uppercase();
        let (v, _) = (0u8..).zip(ALPHABET).find(|(_, a)| **a == c)?;
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            // At most 12 bits are held, so this is the byte just completed.
            out.push((acc >> bits).to_le_bytes()[0]);
            acc &= (1 << bits) - 1;
        }
    }
    // A whole encoding leaves 0 to 4 bits, all zero; 5 or more mean a
    // character too many.
    (bits < 5 && acc & ((1 << bits) - 1) == 0).then_some(out)
}

/// Strips `prefix` from `text` in any case.
fn strip<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// A checked invite (LP-21-R49, R50).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// The network it brings a node into.
    pub net: NetworkId,
    /// Its anchors.
    pub anchors: Vec<Entry>,
    /// When it expires, if it does.
    pub exp: Option<Timestamp>,
}

/// The text form of an invite to `net` carrying `anchors` (LP-21-R49).
///
/// # Errors
/// [`BootstrapError::Invalid`] for no anchors or more than [`MAX_INVITE`].
pub fn invite(
    net: &NetworkId,
    anchors: &[Entry],
    exp: Option<Timestamp>,
) -> Result<String, BootstrapError> {
    if !(1..=MAX_INVITE).contains(&anchors.len()) {
        return Err(BootstrapError::Invalid);
    }
    let record = Invite {
        v: VERSION,
        net: *net,
        anchors: anchors.iter().map(Entry::to_record).collect(),
        exp,
    };
    Ok(format!("{INVITE_PREFIX}{}", base32(&record.encode())))
}

/// Reads the text form of an invite at time `now` (LP-21-R50); `devnet`
/// when the reader holds no genesis for its network or one of a devnet,
/// which the caller learns from [`invite_net`].
///
/// # Errors
/// [`BootstrapError::Malformed`] for text that is not the form of a
/// canonical `invite`, [`BootstrapError::Expired`] past its `exp`, and
/// otherwise as [`Entry::check`] or for a version or anchor count that
/// breaks LP-21-R49.
pub fn read_invite(text: &str, now: Timestamp, devnet: bool) -> Result<Checked, BootstrapError> {
    let record = decode_invite(text)?;
    if record.v != VERSION || record.anchors.len() > MAX_INVITE {
        return Err(BootstrapError::Invalid);
    }
    if record.exp.is_some_and(|exp| exp < now) {
        return Err(BootstrapError::Expired);
    }
    let anchors = record
        .anchors
        .iter()
        .map(|a| Entry::check(a, Scope::of(devnet)))
        .collect::<Result<_, _>>()?;
    Ok(Checked {
        net: record.net,
        anchors,
        exp: record.exp,
    })
}

fn decode_invite(text: &str) -> Result<Invite, BootstrapError> {
    let bytes = strip(text, INVITE_PREFIX)
        .and_then(from_base32)
        .ok_or(BootstrapError::Malformed)?;
    Invite::decode(&bytes).or(Err(BootstrapError::Malformed))
}

/// The network an invite names, so that the reader can tell whether it
/// holds its genesis before [`read_invite`].
///
/// # Errors
/// [`BootstrapError::Malformed`] as [`read_invite`].
pub fn invite_net(text: &str) -> Result<NetworkId, BootstrapError> {
    decode_invite(text).map(|i| i.net)
}

/// The text of a seed's TXT record holding `entry` (LP-21-R51).
#[must_use]
pub fn seed(entry: &Entry) -> String {
    format!("{SEED_PREFIX}{}", base32(&entry.to_record().encode()))
}

/// The entries of a seed's TXT records, each given as the concatenation
/// of its character strings, under `scope` (LP-21-R51): records without
/// the prefix and those holding no valid entry are skipped, and at most
/// [`MAX_PER_SEED`] are taken.
#[must_use]
pub fn seed_entries<T: AsRef<[u8]>>(records: &[T], scope: Scope) -> Vec<Entry> {
    records
        .iter()
        .filter_map(|r| {
            let text = std::str::from_utf8(r.as_ref()).ok()?;
            let bytes = from_base32(strip(text, SEED_PREFIX)?)?;
            Entry::check(&BootstrapEntry::decode(&bytes).ok()?, scope).ok()
        })
        .take(MAX_PER_SEED)
        .collect()
}

/// Whether `seeds` is a list a genesis may carry (LP-21-R51): at most
/// [`MAX_SEEDS`] DNS names, written as a relay host is, none local.
#[must_use]
pub fn seeds_valid(seeds: &[String]) -> bool {
    seeds.len() <= MAX_SEEDS
        && seeds.iter().all(|s| {
            matches!(endpoint::relay(&format!("https://{s}/")),
                Some((host @ Host::Name(_), 443)) if !endpoint::local_host(&host))
        })
}

/// The salt of the rendezvous item on `net` (LP-21-R52).
#[must_use]
pub fn salt(net: &NetworkId) -> [u8; SALT_LEN] {
    let mut salt = [0; SALT_LEN];
    salt[..SALT_PREFIX.len()].copy_from_slice(SALT_PREFIX);
    salt[SALT_PREFIX.len()..].copy_from_slice(net);
    salt
}

/// The Mainline target of the rendezvous item of key `key` on `net`.
#[must_use]
pub fn target(key: &[u8; 32], net: &NetworkId) -> [u8; 20] {
    let mut data = key.to_vec();
    data.extend_from_slice(&salt(net));
    hash::sha1(&data)
}

/// A valid rendezvous item (LP-21-R53).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    /// The item's sequence number.
    pub seq: u64,
    /// When the list expires.
    pub exp: Timestamp,
    /// Its anchors.
    pub anchors: Vec<Entry>,
}

fn fits(seq: u64, v: &[u8]) -> Result<(), BootstrapError> {
    if seq <= mainline::MAX_SEQ && mainline::bencode(v).len() <= mainline::MAX_VALUE {
        Ok(())
    } else {
        Err(BootstrapError::Invalid)
    }
}

/// Signs, with the rendezvous key `key`, the item on `net` listing
/// `anchors` with sequence number `seq` and expiry `exp` (LP-21-R52). The
/// anchors' `WebTransport` addresses are left out. The caller keeps `seq`
/// increasing and `exp` within [`LIST_TTL`] of every reader's time.
///
/// # Errors
/// [`BootstrapError::Invalid`] for no anchors, an item over 1000 bytes or
/// a `seq` over 2^63 − 1.
pub fn sign_list(
    key: &ed25519::SigningKey,
    net: &NetworkId,
    anchors: &[Entry],
    seq: u64,
    exp: Timestamp,
) -> Result<Item, BootstrapError> {
    if anchors.is_empty() {
        return Err(BootstrapError::Invalid);
    }
    let v = BootstrapList {
        v: VERSION,
        exp,
        anchors: anchors
            .iter()
            .map(|a| BootstrapEntry {
                wt: Vec::new(),
                ..a.to_record()
            })
            .collect(),
    }
    .encode();
    fits(seq, &v)?;
    let sig = key.sign(&mainline::signable(&salt(net), seq, &mainline::bencode(&v)));
    Ok(Item {
        k: key.public_key(),
        seq,
        v,
        sig,
    })
}

/// Checks an item found under the target of rendezvous key `key` on `net`
/// at time `now` (LP-21-R52, R53); `devnet` as for [`Scope::of`]. The
/// cheap checks run before the signature.
///
/// # Errors
/// [`BootstrapError::WrongKey`] for another key's item,
/// [`BootstrapError::Malformed`] for a value that is not a canonical
/// `bootstrap-list`, [`BootstrapError::Expired`] for an `exp` not after
/// `now` or more than [`LIST_TTL`] after it, [`BootstrapError::Signature`],
/// and otherwise as [`Entry::check`] or for sizes and forms that break
/// LP-21-R52.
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
    fits(item.seq, &item.v)?;
    let list = BootstrapList::decode(&item.v).or(Err(BootstrapError::Malformed))?;
    if list.v != VERSION || list.anchors.iter().any(|a| !a.wt.is_empty()) {
        return Err(BootstrapError::Invalid);
    }
    if list.exp <= now || list.exp - now > LIST_TTL {
        return Err(BootstrapError::Expired);
    }
    let anchors = list
        .anchors
        .iter()
        .map(|a| Entry::check(a, Scope::of(devnet)))
        .collect::<Result<_, _>>()?;
    ed25519::verify(
        key,
        &mainline::signable(&salt(net), item.seq, &mainline::bencode(&item.v)),
        &item.sig,
    )
    .or(Err(BootstrapError::Signature))?;
    Ok(List {
        seq: item.seq,
        exp: list.exp,
        anchors,
    })
}

/// The list a node takes from the items a lookup returned (LP-21-R53):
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
