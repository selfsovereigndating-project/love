//! LP-21 §2.5: the values a server keeps.

use std::collections::HashMap;

use love_proto::dht::{Id, MAX_VALUES};

/// Longest a server keeps a value, in seconds (LP-21-R19).
const MAX_TTL: u64 = 24 * 60 * 60;

/// What the rules of a record type say about a value they accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// The value's slot within its key: one value per slot.
    pub slot: [u8; 32],
    /// Its sequence number: a higher one replaces the slot's value.
    pub seq: u64,
    /// When it expires, in seconds since 1970-01-01T00:00:00Z.
    pub expires: u64,
}

/// The DHT storage rules of the record types a server carries (LP-21-R18).
/// The LP of each record type defines them.
pub trait Rules {
    /// Whether `value` may be stored under `key` at time `now`, in seconds
    /// since 1970-01-01T00:00:00Z, and how.
    fn check(&self, key: &Id, value: &[u8], now: u64) -> Option<Accepted>;
}

/// No record types: every put is refused.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoRules;

impl Rules for NoRules {
    fn check(&self, _: &Id, _: &[u8], _: u64) -> Option<Accepted> {
        None
    }
}

/// The rules of two sets of record types together, for a server that
/// carries both: a value is stored as the first rules that accept it say.
/// Pairs nest for more types.
impl<A: Rules, B: Rules> Rules for (A, B) {
    fn check(&self, key: &Id, value: &[u8], now: u64) -> Option<Accepted> {
        self.0
            .check(key, value, now)
            .or_else(|| self.1.check(key, value, now))
    }
}

#[derive(Clone, Debug)]
struct Item {
    slot: [u8; 32],
    seq: u64,
    expires: u64,
    value: Vec<u8>,
}

/// Most values a server keeps over all keys, by default.
const MAX_STORED: usize = 16_384;

/// Values by key, at most [`MAX_VALUES`] per key, one per slot, and at most
/// a cap over all keys, in values and in bytes.
#[derive(Clone, Debug)]
pub struct Store {
    keys: HashMap<Id, Vec<Item>>,
    cap: usize,
    max_bytes: u64,
    /// The bytes of the values held.
    held: u64,
}

/// The size of `value`, in bytes.
fn size(value: &[u8]) -> u64 {
    u64::try_from(value.len()).unwrap_or(u64::MAX)
}

/// Drop the values in `items` that expired by `now`; returns their bytes.
fn drop_expired(items: &mut Vec<Item>, now: u64) -> u64 {
    let mut freed = 0;
    items.retain(|i| {
        let live = i.expires > now;
        if !live {
            freed += size(&i.value);
        }
        live
    });
    freed
}

impl Default for Store {
    fn default() -> Self {
        Self::with_cap(MAX_STORED)
    }
}

impl Store {
    /// An empty store that keeps at most `cap` values over all keys.
    #[must_use]
    pub fn with_cap(cap: usize) -> Self {
        Self {
            keys: HashMap::new(),
            cap,
            max_bytes: u64::MAX,
            held: 0,
        }
    }

    /// Hold at most `bytes` of values: the operator's storage cap
    /// (LP-21-R68). Values already held stay, even above it.
    pub const fn set_max_bytes(&mut self, bytes: u64) {
        self.max_bytes = bytes;
    }

    /// Store `value` under `key` if `rules` accept it (LP-21-R18,
    /// LP-21-R19). Returns whether it was stored.
    pub fn put(&mut self, rules: &dyn Rules, key: Id, value: Vec<u8>, now: u64) -> bool {
        let Some(a) = rules.check(&key, &value, now) else {
            return false;
        };
        if a.expires <= now || a.expires - now > MAX_TTL {
            return false;
        }
        // Drop expired values under every key before a cap can refuse a
        // value (LP-21-R19). Below the caps, expired values left in the
        // count cannot make it full.
        let added = size(&value);
        if self.len() >= self.cap || self.held.saturating_add(added) > self.max_bytes {
            self.expire(now);
        }
        let total = self.len();
        let items = self.keys.entry(key).or_default();
        self.held -= drop_expired(items, now);
        let (held, max_bytes) = (self.held, self.max_bytes);
        // Whether the value fits in place of `freed` bytes (LP-21-R68).
        let fits = |freed: u64| held - freed + added <= max_bytes;
        let full = items.len() == MAX_VALUES || total >= self.cap;
        let item = Item {
            slot: a.slot,
            seq: a.seq,
            expires: a.expires,
            value,
        };
        let stored = match items.iter_mut().find(|i| i.slot == a.slot) {
            Some(old) if a.seq > old.seq && fits(size(&old.value)) => {
                self.held = held - size(&old.value) + added;
                *old = item;
                true
            }
            None if !full && fits(0) => {
                self.held = held + added;
                items.push(item);
                true
            }
            _ => false,
        };
        if items.is_empty() {
            self.keys.remove(&key);
        }
        stored
    }

    /// The unexpired values under `key`.
    pub fn get(&mut self, key: &Id, now: u64) -> Vec<Vec<u8>> {
        let Some(items) = self.keys.get_mut(key) else {
            return Vec::new();
        };
        self.held -= drop_expired(items, now);
        let values = items.iter().map(|i| i.value.clone()).collect();
        if items.is_empty() {
            self.keys.remove(key);
        }
        values
    }

    /// Drop every value that has expired (LP-21-R19).
    pub fn expire(&mut self, now: u64) {
        let mut freed = 0;
        self.keys.retain(|_, items| {
            freed += drop_expired(items, now);
            !items.is_empty()
        });
        self.held -= freed;
    }

    /// The number of values held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.values().map(Vec::len).sum()
    }

    /// The bytes of the values held.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.held
    }

    /// Whether the store holds no value.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
