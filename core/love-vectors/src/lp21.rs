//! LP-21 operations, run against `love_proto::dht`.
//!
//! - `dht.node_id`: input `{"key_hex"}`, a canonical `composite-key`;
//!   output `{"node_hex"}`.
//! - `dht.key`: input `{"net_hex", "type", "name_hex"}`; output `{"key_hex"}`.
//! - `dht.distance`: input `{"a_hex", "b_hex"}`; output `{"distance_hex",
//!   "bucket"}`, the bucket `null` for equal IDs.
//! - `dht.groups`: input `{"ip"}` and an optional `{"asn"}` from the IP-to-ASN
//!   table; output `{"exempt": true}`, or `{"exempt": false, "prefix_hex"}`
//!   with `"asn"` or, without a table entry, `"asn_prefix_hex"`.
//! - `dht.request`: input `{"request_hex"}`; output `{"op"}` with `"key_hex"`
//!   and `"value_hex"` where the operation has them.
//! - `dht.response`: input `{"op", "response_hex"}`; output `{}` for ping,
//!   `{"nodes"}` for find-node, `{"nodes", "values"}` for get, values as hex strings, and
//!   `{"stored"}` for put. Each node is `{"node_hex", "ep_hex", "addrs"}`
//!   with addresses written as `203.0.113.1:443` or `[2001:db8::1]:443`.
//!
//! - `endpoint.check`: input `{"net_hex", "devnet", "now", "node_hex",
//!   "record_hex"}`; output `{"key_hex", "seq", "exp", "ep_hex", "relays",
//!   "quic", "wt"}` for a record valid for that node (LP-21 §5), addresses
//!   written as for `dht.response`.
//! - `endpoint.relay`: input `{"relay"}`; output `{"host", "port"}` for a
//!   relay URL (LP-21-R32), an IPv6 host without its brackets.
//!
//! - `mainline.check`: input `{"net_hex", "devnet", "now", "ep_hex",
//!   "k_hex", "seq", "v_hex", "sig_hex"}`, a BEP 44 item found under the
//!   target of endpoint key `ep` with `v_hex` the bytes its value holds;
//!   output `{"target_hex", "signed_hex", "seq", "exp", "relays", "quic"}`
//!   for a copy valid for that key (LP-21 §5.4), `signed_hex` being the
//!   buffer BEP 44 signs.
//!
//! - `bootstrap.entry`: input `{"devnet", "entry_hex"}`, a
//!   `bootstrap-entry`; output `{"node_hex", "ep_hex", "quic", "wt"}` for an
//!   entry that meets LP-21-R47, addresses written as for `dht.response`.
//! - `bootstrap.invite`: input `{"net_hex", "devnet", "now", "link"}`;
//!   output `{"anchors"}`, the entries of a valid invite (LP-21-R50) that
//!   meet LP-21-R47, each as `bootstrap.entry` outputs it.
//! - `bootstrap.book`: input `{"net_hex", "devnet", "now", "book_hex"}`, a
//!   stored `address-book`; output `{"entries"}`, those LP-21-R52 keeps,
//!   latest first, each as `bootstrap.entry` outputs it with its `"seen"`.
//! - `bootstrap.seed`: input `{"devnet", "records"}`, the TXT records of
//!   one seed as text strings; output `{"entries"}`, those LP-21-R53 takes,
//!   each as `bootstrap.entry` outputs it.
//! - `bootstrap.list`: input `{"net_hex", "devnet", "now", "key_hex",
//!   "k_hex", "seq", "v_hex", "sig_hex"}`, a BEP 44 item found under the
//!   target of rendezvous key `key`; output `{"target_hex", "signed_hex",
//!   "seq", "exp", "anchors"}` for a valid item (LP-21-R54, R55), the
//!   anchors as `bootstrap.entry` outputs them.
//!
//! - `anchor.uptime`: input `{"window", "now", "observations"}`, pairs
//!   `[t, up]`; output `{"up", "permille"}` (LP-21-R63).
//! - `anchor.reach`: input `{"devnet", "now", "events"}`, each
//!   `{"t", "kind": "sent", "ip"}` or `{"t", "kind": "accepted", "ip",
//!   "direct"}` with an optional `"asn"`; output `{"counted", "sources",
//!   "reachable"}`, `counted` holding, for each accepted connection, whether
//!   it was evidence (LP-21-R64).
//! - `anchor.month`: input `{"now"}`; output `{"start", "end"}` (LP-21-R68).
//! - `anchor.fits`: input `{"storage", "held", "more"}`; output `{"fits"}`.
//! - `anchor.usage`: input `{"rate", "monthly", "start", "charges"}`, each
//!   `{"t", "service": "relay" | "other", "bytes"}`; output `{"results"}`
//!   (`ok`, `rate`, `relay` or `monthly` for each), `"total"` and
//!   `"relayed"` (LP-21-R68).
//! - `anchor.role`: input `{"any", "min_uptime", "listed", "steps"}`, each
//!   `{"t", "consent", "mains", "uptime", "reachable", "full"}`, with
//!   optional devnet `"timing"` `{"window", "probation", "grace", "hold"}`;
//!   output `{"changes"}`, each `{"t", "from", "to", "reason"}`, and
//!   `"hold_until"` (LP-21 §7).
//!
//! Errors are `malformed` and `invalid` (LP-21 §2.2), the codes of
//! [`EndpointError::code`] (LP-21 §5) and [`BootstrapError::code`]
//! (LP-21 §6), `invalid-timing` (LP-21-R71), or `invalid-input`.

use std::net::{IpAddr, SocketAddr};

use love_proto::{
    Record,
    anchor::{self, Caps, Machine, Policy, Reach, Refusal, Service, Status, Timing, Uptime, Usage},
    bootstrap::{self, AddressBook, BootstrapError, Entry},
    dht::{self, Asn, Contact, Error, Op, Prefix, Request, Response},
    endpoint::{
        self, EndpointError, Host,
        mainline::{self, Item},
    },
    records::{BootstrapEntry, CompositeKey},
};
use serde_json::{Value, json};

use crate::Registry;

/// Adds the LP-21 operations to `registry`.
pub fn register(registry: &mut Registry) {
    registry.register("dht.node_id", node_id);
    registry.register("dht.key", key);
    registry.register("dht.distance", distance);
    registry.register("dht.groups", groups);
    registry.register("dht.request", request);
    registry.register("dht.response", response);
    registry.register("endpoint.check", endpoint_check);
    registry.register("endpoint.relay", endpoint_relay);
    registry.register("endpoint.local", endpoint_local);
    registry.register("mainline.check", mainline_check);
    registry.register("bootstrap.entry", bootstrap_entry);
    registry.register("bootstrap.invite", bootstrap_invite);
    registry.register("bootstrap.book", bootstrap_book);
    registry.register("bootstrap.seed", bootstrap_seed);
    registry.register("bootstrap.list", bootstrap_list);
    registry.register("anchor.uptime", anchor_uptime);
    registry.register("anchor.reach", anchor_reach);
    registry.register("anchor.month", anchor_month);
    registry.register("anchor.fits", anchor_fits);
    registry.register("anchor.usage", anchor_usage);
    registry.register("anchor.role", anchor_role);
}

const INVALID: &str = "invalid-input";

fn invalid() -> String {
    INVALID.to_owned()
}

fn code(e: Error) -> String {
    match e {
        Error::Malformed => "malformed",
        Error::Invalid => "invalid",
    }
    .to_owned()
}

fn text<'a>(input: &'a Value, name: &str) -> Result<&'a str, String> {
    input.get(name).and_then(Value::as_str).ok_or_else(invalid)
}

fn bytes(input: &Value, name: &str) -> Result<Vec<u8>, String> {
    hex::decode(text(input, name)?).map_err(|_| invalid())
}

fn id(input: &Value, name: &str) -> Result<[u8; 32], String> {
    <[u8; 32]>::try_from(bytes(input, name)?).map_err(|_| invalid())
}

fn node_id(input: &Value) -> Result<Value, String> {
    let key =
        CompositeKey::decode(&bytes(input, "key_hex")?).map_err(|_| code(Error::Malformed))?;
    Ok(json!({ "node_hex": hex::encode(dht::node_id(&key)) }))
}

fn key(input: &Value) -> Result<Value, String> {
    let k = dht::key(
        &id(input, "net_hex")?,
        text(input, "type")?,
        &bytes(input, "name_hex")?,
    );
    Ok(json!({ "key_hex": hex::encode(k) }))
}

fn distance(input: &Value) -> Result<Value, String> {
    let (a, b) = (id(input, "a_hex")?, id(input, "b_hex")?);
    Ok(json!({
        "distance_hex": hex::encode(dht::distance(&a, &b)),
        "bucket": dht::bucket(&a, &b),
    }))
}

fn groups(input: &Value) -> Result<Value, String> {
    let ip: IpAddr = text(input, "ip")?.parse().map_err(|_| invalid())?;
    let asn = match input.get("asn") {
        None => None,
        Some(n) => Some(
            n.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(invalid)?,
        ),
    };
    let Some(g) = dht::groups(ip, asn) else {
        return Ok(json!({ "exempt": true }));
    };
    let prefix = match g.prefix {
        Prefix::V4(p) => hex::encode(p),
        Prefix::V6(p) => hex::encode(p),
    };
    Ok(match g.asn {
        Asn::Number(n) => json!({ "exempt": false, "prefix_hex": prefix, "asn": n }),
        Asn::V4(p) => {
            json!({ "exempt": false, "prefix_hex": prefix, "asn_prefix_hex": hex::encode(p) })
        }
        Asn::V6(p) => {
            json!({ "exempt": false, "prefix_hex": prefix, "asn_prefix_hex": hex::encode(p) })
        }
    })
}

fn request(input: &Value) -> Result<Value, String> {
    Ok(
        match Request::decode(&bytes(input, "request_hex")?).map_err(code)? {
            Request::Ping => json!({ "op": "ping" }),
            Request::FindNode(k) => json!({ "op": "find-node", "key_hex": hex::encode(k) }),
            Request::Get(k) => json!({ "op": "get", "key_hex": hex::encode(k) }),
            Request::Put(k, v) => {
                json!({ "op": "put", "key_hex": hex::encode(k), "value_hex": hex::encode(v) })
            }
        },
    )
}

fn contact(c: &Contact) -> Value {
    json!({
        "node_hex": hex::encode(c.node),
        "ep_hex": hex::encode(c.ep),
        "addrs": c.addrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
    })
}

fn nodes(list: &[Contact]) -> Vec<Value> {
    list.iter().map(contact).collect()
}

fn response(input: &Value) -> Result<Value, String> {
    let op = match text(input, "op")? {
        "ping" => Op::Ping,
        "find-node" => Op::FindNode,
        "get" => Op::Get,
        "put" => Op::Put,
        _ => return Err(invalid()),
    };
    Ok(
        match Response::decode(op, &bytes(input, "response_hex")?).map_err(code)? {
            Response::Pong => json!({}),
            Response::Nodes(list) => json!({ "nodes": nodes(&list) }),
            Response::Values(list, values) => json!({
                "nodes": nodes(&list),
                "values": values.iter().map(hex::encode).collect::<Vec<_>>(),
            }),
            Response::Stored(stored) => json!({ "stored": stored }),
        },
    )
}

fn written(addrs: &[SocketAddr]) -> Vec<String> {
    addrs.iter().map(ToString::to_string).collect()
}

fn endpoint_code(e: EndpointError) -> String {
    e.code().to_owned()
}

fn endpoint_check(input: &Value) -> Result<Value, String> {
    let (net, node) = (id(input, "net_hex")?, id(input, "node_hex")?);
    let devnet = input
        .get("devnet")
        .and_then(Value::as_bool)
        .ok_or_else(invalid)?;
    let now = input
        .get("now")
        .and_then(Value::as_u64)
        .ok_or_else(invalid)?;
    let record = bytes(input, "record_hex")?;
    let r = endpoint::check_for(&record, &node, &net, devnet, now).map_err(endpoint_code)?;
    Ok(json!({
        "key_hex": hex::encode(endpoint::key(&net, &node)),
        "seq": r.seq,
        "exp": r.exp,
        "ep_hex": hex::encode(r.reach.ep),
        "relays": r.reach.relays,
        "quic": written(&r.reach.quic),
        "wt": written(&r.reach.wt),
    }))
}

fn endpoint_relay(input: &Value) -> Result<Value, String> {
    let (host, port) = endpoint::relay(text(input, "relay")?)
        .ok_or_else(|| endpoint_code(EndpointError::Invalid))?;
    let host = match host {
        Host::Ip(ip) => ip.to_string(),
        Host::Name(name) => name,
    };
    Ok(json!({ "host": host, "port": port }))
}

fn endpoint_local(input: &Value) -> Result<Value, String> {
    let ip: IpAddr = text(input, "ip")?.parse().map_err(|_| invalid())?;
    Ok(json!({ "local": endpoint::non_global(ip) }))
}

fn mainline_check(input: &Value) -> Result<Value, String> {
    let (net, ep) = (id(input, "net_hex")?, id(input, "ep_hex")?);
    let devnet = input
        .get("devnet")
        .and_then(Value::as_bool)
        .ok_or_else(invalid)?;
    let number = |name| input.get(name).and_then(Value::as_u64).ok_or_else(invalid);
    let item = Item {
        k: id(input, "k_hex")?,
        seq: number("seq")?,
        v: bytes(input, "v_hex")?,
        sig: <[u8; 64]>::try_from(bytes(input, "sig_hex")?).map_err(|_| invalid())?,
    };
    let copy = mainline::check(&item, &ep, &net, devnet, number("now")?).map_err(endpoint_code)?;
    let signed = mainline::signable(&mainline::salt(&net), item.seq, &mainline::bencode(&item.v));
    Ok(json!({
        "target_hex": hex::encode(mainline::target(&ep, &net)),
        "signed_hex": hex::encode(signed),
        "seq": copy.seq,
        "exp": copy.exp,
        "relays": copy.reach.relays,
        "quic": written(&copy.reach.quic),
    }))
}

fn bootstrap_code(e: BootstrapError) -> String {
    e.code().to_owned()
}

fn flag(input: &Value, name: &str) -> Result<bool, String> {
    input.get(name).and_then(Value::as_bool).ok_or_else(invalid)
}

fn number(input: &Value, name: &str) -> Result<u64, String> {
    input.get(name).and_then(Value::as_u64).ok_or_else(invalid)
}

fn entry(e: &Entry) -> Value {
    json!({
        "node_hex": hex::encode(e.node),
        "ep_hex": hex::encode(e.ep),
        "quic": written(&e.quic),
        "wt": written(&e.wt),
    })
}

fn bootstrap_entry(input: &Value) -> Result<Value, String> {
    let devnet = flag(input, "devnet")?;
    let record = BootstrapEntry::decode(&bytes(input, "entry_hex")?)
        .map_err(|_| bootstrap_code(BootstrapError::Malformed))?;
    let e = Entry::check(&record, devnet).map_err(bootstrap_code)?;
    Ok(entry(&e))
}

fn bootstrap_invite(input: &Value) -> Result<Value, String> {
    let anchors = bootstrap::parse_invite(
        text(input, "link")?,
        &id(input, "net_hex")?,
        flag(input, "devnet")?,
        number(input, "now")?,
    )
    .map_err(bootstrap_code)?;
    Ok(json!({ "anchors": anchors.iter().map(entry).collect::<Vec<_>>() }))
}

fn bootstrap_book(input: &Value) -> Result<Value, String> {
    let book = AddressBook::load(
        &bytes(input, "book_hex")?,
        id(input, "net_hex")?,
        flag(input, "devnet")?,
        number(input, "now")?,
        &|_| None,
    );
    let entries = book.entries().iter().map(|(e, seen)| {
        let mut v = entry(e);
        v["seen"] = json!(seen);
        v
    });
    Ok(json!({ "entries": entries.collect::<Vec<_>>() }))
}

fn bootstrap_seed(input: &Value) -> Result<Value, String> {
    let records = input
        .get("records")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?
        .iter()
        .map(|r| r.as_str().map(str::as_bytes).ok_or_else(invalid))
        .collect::<Result<Vec<_>, _>>()?;
    let found = bootstrap::seed_entries(&records, flag(input, "devnet")?);
    Ok(json!({ "entries": found.iter().map(entry).collect::<Vec<_>>() }))
}

fn bootstrap_list(input: &Value) -> Result<Value, String> {
    let (net, key) = (id(input, "net_hex")?, id(input, "key_hex")?);
    let item = Item {
        k: id(input, "k_hex")?,
        seq: number(input, "seq")?,
        v: bytes(input, "v_hex")?,
        sig: <[u8; 64]>::try_from(bytes(input, "sig_hex")?).map_err(|_| invalid())?,
    };
    let list = bootstrap::check_list(
        &item,
        &key,
        &net,
        flag(input, "devnet")?,
        number(input, "now")?,
    )
    .map_err(bootstrap_code)?;
    let signed = mainline::signable(
        &bootstrap::salt(&net),
        item.seq,
        &mainline::bencode(&item.v),
    );
    Ok(json!({
        "target_hex": hex::encode(bootstrap::target(&key, &net)),
        "signed_hex": hex::encode(signed),
        "seq": list.seq,
        "exp": list.exp,
        "anchors": list.anchors.iter().map(entry).collect::<Vec<_>>(),
    }))
}

fn list<'a>(input: &'a Value, name: &str) -> Result<&'a Vec<Value>, String> {
    input
        .get(name)
        .and_then(Value::as_array)
        .ok_or_else(invalid)
}

fn address(input: &Value) -> Result<IpAddr, String> {
    text(input, "ip")?.parse().map_err(|_| invalid())
}

fn anchor_uptime(input: &Value) -> Result<Value, String> {
    let now = number(input, "now")?;
    let mut uptime = Uptime::new(number(input, "window")?);
    for o in list(input, "observations")? {
        let (Some(t), Some(up)) = (
            o.get(0).and_then(Value::as_u64),
            o.get(1).and_then(Value::as_bool),
        ) else {
            return Err(invalid());
        };
        uptime.observe(t, up);
    }
    Ok(json!({"up": uptime.up(now), "permille": uptime.permille(now)}))
}

fn anchor_reach(input: &Value) -> Result<Value, String> {
    let now = number(input, "now")?;
    let mut reach = Reach::new(flag(input, "devnet")?);
    let mut counted = Vec::new();
    for e in list(input, "events")? {
        let (t, ip) = (number(e, "t")?, address(e)?);
        match text(e, "kind")? {
            "sent" => reach.sent(ip, t),
            "accepted" => {
                let asn = match e.get("asn") {
                    None => None,
                    Some(a) => Some(
                        a.as_u64()
                            .and_then(|a| u32::try_from(a).ok())
                            .ok_or_else(invalid)?,
                    ),
                };
                counted.push(reach.accepted(ip, flag(e, "direct")?, asn, t));
            }
            _ => return Err(invalid()),
        }
    }
    Ok(
        json!({"counted": counted, "sources": reach.sources(now), "reachable": reach.reachable(now)}),
    )
}

fn anchor_month(input: &Value) -> Result<Value, String> {
    let now = number(input, "now")?;
    Ok(json!({"start": anchor::month_start(now), "end": anchor::month_end(now)}))
}

fn anchor_fits(input: &Value) -> Result<Value, String> {
    let caps = Caps {
        storage: number(input, "storage")?,
        rate: 0,
        monthly: 0,
    };
    Ok(json!({"fits": caps.fits(number(input, "held")?, number(input, "more")?)}))
}

fn anchor_usage(input: &Value) -> Result<Value, String> {
    let caps = Caps {
        storage: 0,
        rate: number(input, "rate")?,
        monthly: number(input, "monthly")?,
    };
    let mut usage = Usage::new(number(input, "start")?);
    let mut results = Vec::new();
    for c in list(input, "charges")? {
        let service = match text(c, "service")? {
            "relay" => Service::Relay,
            "other" => Service::Other,
            _ => return Err(invalid()),
        };
        let result = match usage.charge(&caps, service, number(c, "bytes")?, number(c, "t")?) {
            Ok(()) => "ok",
            Err(Refusal::Rate) => "rate",
            Err(Refusal::Relay) => "relay",
            Err(Refusal::Monthly) => "monthly",
        };
        results.push(result);
    }
    Ok(json!({"results": results, "total": usage.total(), "relayed": usage.relayed()}))
}

fn anchor_role(input: &Value) -> Result<Value, String> {
    let timing = match input.get("timing") {
        None => Timing::NETWORK,
        Some(t) => Timing::devnet(
            number(t, "window")?,
            number(t, "probation")?,
            number(t, "grace")?,
            number(t, "hold")?,
        )
        .ok_or_else(|| "invalid-timing".to_owned())?,
    };
    let policy = Policy {
        any: flag(input, "any")?,
        min_uptime: u16::try_from(number(input, "min_uptime")?).map_err(|_| invalid())?,
        listed: flag(input, "listed")?,
        timing,
    };
    let mut machine = Machine::new(policy);
    let mut changes = Vec::new();
    for s in list(input, "steps")? {
        let t = number(s, "t")?;
        let status = Status {
            consent: flag(s, "consent")?,
            mains: flag(s, "mains")?,
            uptime: u16::try_from(number(s, "uptime")?).map_err(|_| invalid())?,
            sources: if flag(s, "reachable")? {
                anchor::GROUPS
            } else {
                0
            },
            full: flag(s, "full")?,
        };
        if let Some(c) = machine.step(t, &status) {
            changes.push(json!({"t": t, "from": c.from.name(), "to": c.to.name(), "reason": c.reason.name()}));
        }
    }
    Ok(json!({"changes": changes, "hold_until": machine.hold_until()}))
}
