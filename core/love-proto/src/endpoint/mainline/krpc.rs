//! Bencode (BEP 3) and the KRPC messages of BEP 5, BEP 32 and BEP 44 that
//! a read-only Mainline client (BEP 43) sends and reads. Datagrams come from
//! any host on the Internet, so the decoder is fuzzed
//! (`fuzz/fuzz_targets/krpc.rs`).

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
};

use super::Item;

/// Deepest nesting a decoded value may have; KRPC needs three levels.
pub const MAX_DEPTH: usize = 4;
/// Length of a compact IPv4 node entry: a node ID, an address and a port.
pub const NODE_LEN: usize = 26;
/// Length of a compact IPv6 node entry (BEP 32 `nodes6`).
pub const NODE6_LEN: usize = 38;

/// A bencoded value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// An integer.
    Int(i64),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A list.
    List(Vec<Self>),
    /// A dictionary, keys in byte order.
    Dict(BTreeMap<Vec<u8>, Self>),
}

impl Value {
    /// The value under `key` of a dictionary.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<&Self> {
        match self {
            Self::Dict(d) => d.get(key),
            _ => None,
        }
    }

    /// The bytes of a byte string.
    #[must_use]
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// The bytes under `key`, if exactly `N` of them.
    pub fn fixed<const N: usize>(&self, key: &[u8]) -> Option<[u8; N]> {
        self.get(key)
            .and_then(Self::bytes)
            .and_then(|b| b.try_into().ok())
    }

    /// The integer under `key`.
    #[must_use]
    pub fn int(&self, key: &[u8]) -> Option<i64> {
        match self.get(key)? {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }
}

/// A dictionary of byte-string keys.
#[must_use]
pub fn dict<const N: usize>(entries: [(&[u8], Value); N]) -> Value {
    Value::Dict(entries.into_iter().map(|(k, v)| (k.to_vec(), v)).collect())
}

/// The bencoding of `value`; dictionaries come out with sorted keys.
#[must_use]
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write(value, &mut out);
    out
}

fn write(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Int(n) => out.extend_from_slice(format!("i{n}e").as_bytes()),
        Value::Bytes(b) => {
            out.extend_from_slice(format!("{}:", b.len()).as_bytes());
            out.extend_from_slice(b);
        }
        Value::List(items) => {
            out.push(b'l');
            for v in items {
                write(v, out);
            }
            out.push(b'e');
        }
        Value::Dict(entries) => {
            out.push(b'd');
            for (k, v) in entries {
                write(&Value::Bytes(k.clone()), out);
                write(v, out);
            }
            out.push(b'e');
        }
    }
}

/// The value `input` bencodes, if it bencodes exactly one in canonical
/// form: integers and lengths without leading zeros or `-0`, dictionary
/// keys strictly increasing, at most [`MAX_DEPTH`] levels deep.
#[must_use]
pub fn decode(input: &[u8]) -> Option<Value> {
    let mut reader = Reader { input, pos: 0 };
    let value = reader.value(0)?;
    (reader.pos == input.len()).then_some(value)
}

struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        let first = self.peek().filter(|_| depth < MAX_DEPTH)?;
        if first.is_ascii_digit() {
            return self.bytes().map(Value::Bytes);
        }
        self.pos += 1;
        match first {
            b'i' => self.number(b'e').map(Value::Int),
            b'l' => {
                let mut items = Vec::new();
                while self.peek()? != b'e' {
                    items.push(self.value(depth + 1)?);
                }
                self.pos += 1;
                Some(Value::List(items))
            }
            b'd' => {
                let mut entries = BTreeMap::new();
                while self.peek()? != b'e' {
                    let key = self.bytes()?;
                    if entries
                        .last_key_value()
                        .is_some_and(|(last, _)| *last >= key)
                    {
                        return None;
                    }
                    let value = self.value(depth + 1)?;
                    entries.insert(key, value);
                }
                self.pos += 1;
                Some(Value::Dict(entries))
            }
            _ => None,
        }
    }

    /// A decimal integer ending at `end`, in its one written form.
    fn number(&mut self, end: u8) -> Option<i64> {
        let len = self.input[self.pos..].iter().position(|&b| b == end)?;
        let text = std::str::from_utf8(&self.input[self.pos..self.pos + len]).ok()?;
        let digits = text.strip_prefix('-').unwrap_or(text);
        let canonical = digits.bytes().all(|b| b.is_ascii_digit())
            && !(digits.starts_with('0') && text.len() > 1);
        let n = text.parse().ok().filter(|_| canonical)?;
        self.pos += len + 1;
        Some(n)
    }

    fn bytes(&mut self) -> Option<Vec<u8>> {
        let len = usize::try_from(self.number(b':')?).ok()?;
        let bytes = self
            .input
            .get(self.pos..self.pos.saturating_add(len))?
            .to_vec();
        self.pos += len;
        Some(bytes)
    }
}

/// A query from a read-only node (BEP 43) with transaction ID `tid`.
fn query(tid: [u8; 2], q: &str, args: Value) -> Vec<u8> {
    encode(&dict([
        (b"a", args),
        (b"q", Value::Bytes(q.as_bytes().to_vec())),
        (b"ro", Value::Int(1)),
        (b"t", Value::Bytes(tid.to_vec())),
        (b"y", Value::Bytes(b"q".to_vec())),
    ]))
}

/// A BEP 44 `get` of `target` from node `id`.
#[must_use]
pub fn get(tid: [u8; 2], id: &[u8; 20], target: &[u8; 20]) -> Vec<u8> {
    let args = dict([
        (b"id", Value::Bytes(id.to_vec())),
        (b"target", Value::Bytes(target.to_vec())),
    ]);
    query(tid, "get", args)
}

/// A BEP 44 `put` of `item` with `salt`, from node `id` with the write
/// `token` that node handed out.
#[must_use]
pub fn put(tid: [u8; 2], id: &[u8; 20], token: &[u8], salt: &[u8], item: &Item) -> Vec<u8> {
    let args = dict([
        (b"id", Value::Bytes(id.to_vec())),
        (b"k", Value::Bytes(item.k.to_vec())),
        (b"salt", Value::Bytes(salt.to_vec())),
        // MAX_SEQ keeps every seq of a signed item within i64.
        (
            b"seq",
            Value::Int(i64::try_from(item.seq).unwrap_or(i64::MAX)),
        ),
        (b"sig", Value::Bytes(item.sig.to_vec())),
        (b"token", Value::Bytes(token.to_vec())),
        (b"v", Value::Bytes(item.v.clone())),
    ]);
    query(tid, "put", args)
}

/// The useful part of a response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    /// The responder's node ID.
    pub id: [u8; 20],
    /// Its write token, if it handed one out.
    pub token: Option<Vec<u8>>,
    /// The nodes it listed: the IPv4 ones (`nodes`), then the IPv6 ones
    /// (BEP 32 `nodes6`), each closest to the target first. A node answers
    /// with those of the query's address family unless asked otherwise.
    pub nodes: Vec<([u8; 20], SocketAddr)>,
    /// The item it holds, if it holds one in a well-formed shape.
    pub item: Option<Item>,
}

/// The response to the query with transaction ID `tid` that `message`
/// carries, or `None` for anything else, errors included.
pub fn reply(message: &Value, tid: [u8; 2]) -> Option<Reply> {
    let is = |key: &[u8], want: &[u8]| message.get(key).and_then(Value::bytes) == Some(want);
    if !(is(b"y", b"r") && is(b"t", &tid)) {
        return None;
    }
    let r = message.get(b"r")?;
    let nodes = compact(r, b"nodes", NODE_LEN)
        .chain(compact(r, b"nodes6", NODE6_LEN))
        .collect();
    Some(Reply {
        id: r.fixed(b"id")?,
        token: r.get(b"token").and_then(Value::bytes).map(<[u8]>::to_vec),
        nodes,
        item: item(r),
    })
}

/// The entries of the compact node list under `key`, each `len` bytes: a
/// node ID, an IPv4 or IPv6 address and a port. A trailing partial entry
/// is dropped.
fn compact<'a>(
    r: &'a Value,
    key: &[u8],
    len: usize,
) -> impl Iterator<Item = ([u8; 20], SocketAddr)> + 'a {
    let list = r.get(key).and_then(Value::bytes).unwrap_or_default();
    list.chunks_exact(len).map(|n| {
        let (id, rest) = n.split_at(20);
        let (ip, port) = rest.split_at(rest.len() - 2);
        let ip = <[u8; 4]>::try_from(ip).map_or_else(
            |_| {
                let mut v6 = [0; 16];
                v6.copy_from_slice(ip);
                IpAddr::from(v6)
            },
            IpAddr::from,
        );
        let mut node = [0; 20];
        node.copy_from_slice(id);
        (
            node,
            SocketAddr::new(ip, u16::from_be_bytes([port[0], port[1]])),
        )
    })
}

fn item(r: &Value) -> Option<Item> {
    Some(Item {
        k: r.fixed(b"k")?,
        seq: u64::try_from(r.int(b"seq")?).ok()?,
        v: r.get(b"v")?.bytes()?.to_vec(),
        sig: r.fixed(b"sig")?,
    })
}
