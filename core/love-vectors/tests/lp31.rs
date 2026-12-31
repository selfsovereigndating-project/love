//! LP-31 registry vectors: every vector in `spec/vectors/LP-31` passes, and
//! malformed inputs are rejected. `LOVE_WRITE_VECTORS=1` regenerates
//! `registry.json` from the inputs below.

use std::path::PathBuf;

use love_crypto::hash::blake3;
use love_proto::{
    Record,
    records::{Header, Proof, Registration, RegistryRequest, RegistryResponse},
    schema::Bytes,
};
use love_vectors::{Registry, Verdict, load_dir, lp31, run_vector};
use serde_json::{Value, json};

const R18: &[&str] = &["LP-31-R18"];
const R19: &[&str] = &["LP-31-R19"];
const R20: &[&str] = &["LP-31-R20"];
const R21: &[&str] = &["LP-31-R21"];
const R22: &[&str] = &["LP-31-R22"];
const R23: &[&str] = &["LP-31-R23"];
const R24: &[&str] = &["LP-31-R24"];
const R25: &[&str] = &["LP-31-R25"];
const R28: &[&str] = &["LP-31-R26", "LP-31-R28"];

/// The 90-day cooldown in seconds.
const COOLDOWN: u64 = 7_776_000;

#[cfg(test)]
fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-31")
}

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp31::register(&mut r);
    r
}

#[cfg(test)]
fn d(seed: u8) -> String {
    hex::encode(blake3(&[seed]))
}

/// An entry for document `n` with commitment `c` in `epoch`, without expiry.
#[cfg(test)]
fn e(n: u8, c: u8, epoch: u64) -> Value {
    json!({"n_doc_hex": d(n), "c_hex": d(c), "epoch": epoch})
}

#[cfg(test)]
fn exp(mut entry: Value, t: u64) -> Value {
    entry["exp"] = json!(t);
    entry
}

#[cfg(test)]
fn input(epoch_len: u64, epoch: u64, entries: &[Value]) -> Value {
    json!({"epoch_len": epoch_len, "epoch": epoch, "entries": entries})
}

/// A vector whose expected result is what the reference gives today.
#[cfg(test)]
fn vector(id: &str, description: &str, spec: &[&str], op: &str, input: &Value) -> Value {
    let expected = match registry().get(op).unwrap()(input) {
        Ok(output) => json!({"outcome": "accept", "output": output}),
        Err(error) => json!({"outcome": "reject", "error": error}),
    };
    json!({
        "id": format!("LP-31/{id}"),
        "description": description,
        "spec": spec,
        "operation": op,
        "input": input,
        "expected": expected,
    })
}

/// The smaller and the larger of the commitments `d(1)` and `d(2)`.
#[cfg(test)]
fn ordered_commitments() -> (u8, u8) {
    if d(1) < d(2) { (1, 2) } else { (2, 1) }
}

/// A `registry.root` vector.
#[cfg(test)]
type RootCase<'a> = (&'a str, &'a str, &'a [&'a str], u64, u64, Vec<Value>);

#[cfg(test)]
fn root_vector((id, description, spec, len, epoch, entries): RootCase<'_>) -> Value {
    vector(
        id,
        description,
        spec,
        "registry.root",
        &input(len, epoch, &entries),
    )
}

#[cfg(test)]
fn root_vectors() -> Vec<Value> {
    let small = vec![
        e(1, 11, 0),
        e(2, 12, 0),
        e(3, 13, 1),
        e(4, 14, 2),
        e(5, 15, 2),
    ];
    let reversed = small.iter().rev().cloned().collect::<Vec<_>>();
    let (lo, hi) = ordered_commitments();
    let cases: Vec<RootCase<'_>> = vec![
        (
            "root-empty",
            "An empty tree has the zero root",
            R21,
            15,
            0,
            vec![],
        ),
        (
            "root-one-leaf",
            "One leaf: the root is its leaf hash",
            R21,
            15,
            0,
            vec![e(1, 2, 0)],
        ),
        (
            "root-small",
            "Five documents registered over three epochs",
            R21,
            15,
            2,
            small.clone(),
        ),
        (
            "root-small-reversed",
            "The same registrations in reverse order",
            &["LP-31-R19", "LP-31-R21"],
            15,
            2,
            reversed,
        ),
        (
            "root-before-later-epochs",
            "Later registrations are not in an earlier tree",
            R19,
            15,
            1,
            small,
        ),
        (
            "tie-smaller-commitment",
            "Two registrations in one epoch: the smaller c wins",
            R19,
            15,
            3,
            vec![e(7, hi, 3), e(7, lo, 3)],
        ),
        (
            "tie-smaller-commitment-alone",
            "Only the smaller c, for comparison",
            R19,
            15,
            3,
            vec![e(7, lo, 3)],
        ),
    ];
    let mut vs = cases.into_iter().map(root_vector).collect::<Vec<_>>();
    vs.extend(edge_vectors());
    vs.extend(cooldown_vectors());
    vs
}

#[cfg(test)]
/// Epochs at the end of the range, and expiry at an epoch's start.
fn edge_vectors() -> Vec<Value> {
    let start = 4 * 15;
    let last = u64::MAX / 15;
    let cases: Vec<RootCase<'_>> = vec![
        (
            "epoch-length-zero",
            "A zero epoch length is refused",
            R18,
            0,
            0,
            vec![],
        ),
        (
            "entry-epoch-range",
            "An entry naming an epoch whose start overflows",
            R18,
            15,
            0,
            vec![e(1, 1, last + 1)],
        ),
        (
            "epoch-range",
            "A tree for an epoch whose start overflows",
            R18,
            15,
            last + 1,
            vec![],
        ),
        (
            "epoch-last",
            "The last epoch that has a start time",
            R18,
            15,
            last,
            vec![e(1, 1, last)],
        ),
        (
            "expiry-at-start",
            "A document expiring at the epoch's start leaves the tree",
            R20,
            15,
            4,
            vec![exp(e(1, 1, 0), start)],
        ),
        (
            "expiry-after-start",
            "A document expiring a second after the start stays",
            R20,
            15,
            4,
            vec![exp(e(1, 1, 0), start + 1)],
        ),
        (
            "expired-holds-cooldown",
            "An expired registration still holds the cooldown",
            R20,
            15,
            4,
            vec![exp(e(1, 1, 0), start), e(1, 2, 3)],
        ),
    ];
    cases.into_iter().map(root_vector).collect()
}

#[cfg(test)]
fn cooldown_vectors() -> Vec<Value> {
    let mut vs = Vec::new();
    for len in [1, 15, 3600] {
        let due = COOLDOWN / len;
        let entries = vec![e(1, 1, 10), e(1, 2, 10 + due - 1), e(1, 3, 10 + due)];
        for (id, description, epoch, entries) in [
            (
                "short",
                "a replacement one epoch short of 90 days is ignored",
                10 + due - 1,
                entries.clone(),
            ),
            (
                "due",
                "a replacement exactly 90 days later wins",
                10 + due,
                entries,
            ),
            (
                "due-alone",
                "only the replacement, for comparison",
                10 + due,
                vec![e(1, 3, 10 + due)],
            ),
        ] {
            let id = format!("cooldown-{len}-{id}");
            let description = format!("Epochs of {len} s: {description}");
            vs.push(root_vector((&id, &description, R19, len, epoch, entries)));
        }
    }
    vs
}

/// A `registry.prove` input for `key` over `entries` in epoch 0.
#[cfg(test)]
fn prove_input(entries: &[Value], key: &str) -> Value {
    let mut i = input(15, 0, entries);
    i["key_hex"] = json!(key);
    i
}

#[cfg(test)]
fn prove(input: &Value) -> Value {
    registry().get("registry.prove").unwrap()(input).unwrap()
}

/// The `smt.verify` input that checks the proof `registry.prove` gives for
/// `input`.
#[cfg(test)]
fn check_of(input: &Value) -> Value {
    let out = prove(input);
    json!({
        "root_hex": out["root_hex"],
        "key_hex": input["key_hex"],
        "siblings": out["siblings"],
        "end": out["end"],
    })
}

/// The proofs to check: a member, non-members ending in a leaf and in an
/// empty subtree, and a member 256 levels deep.
#[cfg(test)]
fn proof_inputs() -> Vec<(&'static str, &'static str, Value)> {
    let entries = (0..20).map(|i| e(i, 100 + i, 0)).collect::<Vec<_>>();
    let a = "00".repeat(32);
    let b = format!("{}01", "00".repeat(31));
    let pair = [
        json!({"n_doc_hex": a, "c_hex": d(1), "epoch": 0}),
        json!({"n_doc_hex": b, "c_hex": d(2), "epoch": 0}),
    ];
    let non_members = (20..60)
        .map(|i| prove_input(&entries, &d(i)))
        .collect::<Vec<_>>();
    let ends_empty = |p: &&Value| prove(p)["end"].is_null();
    let leaf_end = non_members.iter().find(|p| !ends_empty(p)).unwrap().clone();
    let empty_end = non_members.iter().find(ends_empty).unwrap().clone();
    vec![
        ("member", "a member", prove_input(&entries, &d(3))),
        (
            "non-member-leaf",
            "a non-member whose path ends in another leaf",
            leaf_end,
        ),
        (
            "non-member-empty",
            "a non-member whose path ends in an empty subtree",
            empty_end,
        ),
        (
            "deep",
            "two keys that differ only in their last bit (256 hashes)",
            prove_input(&pair, &b),
        ),
    ]
}

#[cfg(test)]
fn proof_vectors() -> Vec<Value> {
    let mut vs = Vec::new();
    for (id, what, p) in proof_inputs() {
        vs.push(vector(
            &format!("prove-{id}"),
            &format!("A proof for {what}"),
            R22,
            "registry.prove",
            &p,
        ));
        let check = check_of(&p);
        vs.push(vector(
            &format!("verify-{id}"),
            &format!("The proof for {what} verifies"),
            R22,
            "smt.verify",
            &check,
        ));
        let mut changed = check.clone();
        let first = changed["siblings"][0].as_str().unwrap().to_owned();
        let flipped = if first.starts_with('0') { "1" } else { "0" };
        changed["siblings"][0] = json!(format!("{flipped}{}", &first[1..]));
        let mut long = check.clone();
        long["siblings"]
            .as_array_mut()
            .unwrap()
            .push(json!("00".repeat(32)));
        let mut short = check;
        short["siblings"].as_array_mut().unwrap().pop();
        for (bad, description, input) in [
            ("changed-hash", "A changed hash fails", changed),
            ("extra-hash", "A hash too many fails", long),
            ("missing-hash", "A hash too few fails", short),
        ] {
            vs.push(vector(
                &format!("verify-{id}-{bad}"),
                description,
                R22,
                "smt.verify",
                &input,
            ));
        }
    }
    vs.extend(forged_vectors());
    vs
}

/// Proofs for a member, altered.
#[cfg(test)]
fn forged_vectors() -> Vec<Value> {
    let entries = (0..20).map(|i| e(i, 100 + i, 0)).collect::<Vec<_>>();
    let base = check_of(&prove_input(&entries, &d(3)));
    let mut other_key = base.clone();
    other_key["key_hex"] = json!(d(4));
    let mut off_path = base.clone();
    off_path["end"] = json!({"key_hex": d(4), "value_hex": d(104)});
    let mut value = base.clone();
    value["end"]["value_hex"] = json!(d(99));
    let mut too_many = base;
    too_many["siblings"] = json!(vec!["00".repeat(32); 257]);
    let empty = json!({"root_hex": "00".repeat(32), "key_hex": d(1), "siblings": [], "end": null});
    [
        (
            "verify-other-key",
            "A member's proof checked against another key fails",
            other_key,
        ),
        (
            "verify-off-path",
            "A proof ending in a leaf off the key's path fails",
            off_path,
        ),
        (
            "verify-changed-value",
            "A proof with a changed value fails",
            value,
        ),
        ("verify-too-many", "A proof of 257 hashes fails", too_many),
        ("verify-empty-tree", "Nothing is in the empty tree", empty),
    ]
    .iter()
    .map(|(id, description, input)| vector(id, description, R22, "smt.verify", input))
    .collect()
}

/// An entry with issuer `i`.
#[cfg(test)]
fn with_issuer(mut entry: Value, i: u8) -> Value {
    entry["issuer_hex"] = json!(d(i));
    entry
}

#[cfg(test)]
fn revoked(mut input: Value, list: &[(u8, u64)]) -> Value {
    input["revoked"] = json!(
        list.iter()
            .map(|(i, epoch)| json!({"issuer_hex": d(*i), "epoch": epoch}))
            .collect::<Vec<_>>()
    );
    input
}

#[cfg(test)]
fn issuer_vectors() -> Vec<Value> {
    let entries = [
        with_issuer(e(1, 1, 0), 50),
        with_issuer(e(2, 2, 0), 50),
        with_issuer(e(3, 3, 0), 51),
        e(4, 4, 0),
    ];
    let point = love_zk::synthetic::test_csca_key().unwrap();
    let point = love_crypto::sig::ClassicalSigner::public_key(&point);
    let mut vs = vec![
        vector(
            "dsc-key-hash",
            "The key hash of the test CSCA's P-256 key",
            R23,
            "dsc.key-hash",
            &json!({"point_hex": hex::encode(&point)}),
        ),
        vector(
            "revoke-none",
            "Four entries, three issuers and one without",
            R24,
            "registry.root",
            &input(15, 6, &entries),
        ),
        vector(
            "revoke-before",
            "Revoked from epoch 6: epoch 5 keeps every entry",
            R24,
            "registry.root",
            &revoked(input(15, 5, &entries), &[(50, 6)]),
        ),
        vector(
            "revoke-from",
            "Revoked from epoch 6: exactly the issuer's two entries leave",
            R24,
            "registry.root",
            &revoked(input(15, 6, &entries), &[(50, 6)]),
        ),
        vector(
            "revoke-from-alone",
            "The two remaining entries, for comparison",
            R24,
            "registry.root",
            &input(15, 6, &entries[2..]),
        ),
        vector(
            "revoke-twice",
            "Two records of one revocation: the earlier epoch binds",
            R24,
            "registry.root",
            &revoked(input(15, 5, &entries), &[(50, 9), (50, 5)]),
        ),
        vector(
            "revoke-holds-cooldown",
            "A revoked registration still blocks a replacement",
            R24,
            "registry.root",
            &revoked(
                input(
                    15,
                    6,
                    &[with_issuer(e(1, 1, 0), 50), with_issuer(e(1, 9, 3), 52)],
                ),
                &[(50, 6)],
            ),
        ),
        vector(
            "revoke-epoch-range",
            "A revocation for an epoch whose start overflows",
            R24,
            "registry.root",
            &revoked(input(15, 6, &entries), &[(50, u64::MAX / 15 + 1)]),
        ),
    ];
    vs.extend(first_epoch_vectors());
    vs
}

#[cfg(test)]
fn first_epoch_vectors() -> Vec<Value> {
    let mut vs = Vec::new();
    for (id, description, len, effective, logged) in [
        (
            "first-epoch-boundary",
            "Logged an epoch before a boundary, effective on it",
            15,
            120,
            105,
        ),
        (
            "first-epoch-logged-late",
            "Logged a second late: the next epoch",
            15,
            120,
            106,
        ),
        (
            "first-epoch-effective-late",
            "Effective a second after a boundary: the next epoch",
            15,
            121,
            90,
        ),
        (
            "first-epoch-hour",
            "Hourly epochs, logged and effective at an hour",
            3600,
            7200,
            7200,
        ),
        (
            "first-epoch-range",
            "No epoch starts late enough",
            16,
            u64::MAX,
            0,
        ),
    ] {
        vs.push(vector(
            id,
            description,
            R25,
            "registry.first-epoch",
            &json!({"epoch_len": len, "effective": effective, "logged": logged}),
        ));
    }
    vs
}

/// Writes `vectors` to `name` under `LOVE_WRITE_VECTORS` and checks the
/// file holds exactly what the inputs give today.
#[cfg(test)]
fn pin(name: &str, vectors: &[Value]) {
    let file = json!({"format": "love-vector/1", "lp": 31, "vectors": vectors});
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(dir()).unwrap();
        std::fs::write(dir().join(name), &text).unwrap();
    }
    assert_eq!(std::fs::read_to_string(dir().join(name)).unwrap(), text);
}

type Anchor = love_crypto::sig::CompositeSigningKey<love_crypto::sig::SoftwareEcdsa>;

#[cfg(test)]
fn anchor(seed: u8) -> Anchor {
    use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
    let alg = CompositeAlg::MlDsa65P384;
    let mut scalar = [seed; 48];
    scalar[0] = 1;
    CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[seed; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
    )
    .unwrap()
}

#[cfg(test)]
fn anchor_hex(k: &Anchor) -> String {
    use love_proto::Record;
    let key = love_proto::records::CompositeKey {
        alg: love_proto::cose::sig_alg_id(k.alg()),
        pk: love_proto::schema::Bytes(k.public_key().as_bytes().to_vec()),
    };
    hex::encode(key.encode())
}

/// A signed root of epoch 9 by `k`, on network `net`, for root byte `b`.
#[cfg(test)]
fn root_by(k: &Anchor, net: u8, b: u8) -> String {
    root_on(k, net, b, None)
}

/// As [`root_by`], building on the final epoch `base` (LP-31-R40).
#[cfg(test)]
fn root_on(k: &Anchor, net: u8, b: u8, base: Option<u64>) -> String {
    root_in(k, net, b, base, [b; 32])
}

/// As [`root_on`], with the state digest `state` (LP-31-R42).
#[cfg(test)]
fn root_in(k: &Anchor, net: u8, b: u8, base: Option<u64>, state: [u8; 32]) -> String {
    let r = love_zk::epoch::Root {
        root: [b; 32],
        state,
        count: u64::from(b),
        trust: 3,
        base,
    };
    hex::encode(love_zk::epoch::sign(k, &[net; 32], 9, r).unwrap())
}

/// Finality vectors (LP-31-R28). ML-DSA signatures are randomized, so the
/// file changes each time it is written; it is written only on request.
#[cfg(test)]
fn finality_vectors() -> Vec<Value> {
    let keys = (1..=5).map(anchor).collect::<Vec<_>>();
    let set = |n: usize| keys[..n].iter().map(anchor_hex).collect::<Vec<_>>();
    finality_cases(&keys)
        .into_iter()
        .chain(base_cases(&keys))
        .map(|(id, description, n, roots)| {
            let started = if id == "final-early" { 8 } else { 9 };
            let trust = if id == "final-other-trust" { 4 } else { 3 };
            let input = json!({"net_hex": hex::encode([5u8; 32]), "anchors": set(n), "epoch": 9, "started": started, "trust": trust, "roots": roots});
            vector(id, description, R28, "epoch.final", &input)
        })
        .chain(certificate_vectors(&keys))
        .collect()
}

/// A certificate case: id, description, votes and records sent together.
#[cfg(test)]
type Certificate = (&'static str, &'static str, Vec<String>, Vec<Vec<String>>);

/// Certificates received whole after an equivocation (LP-31-R28, R36):
/// id, description, the votes taken one at a time, and the records sent
/// together, for four anchors and epoch 9.
#[cfg(test)]
fn certificate_vectors(keys: &[Anchor]) -> Vec<Value> {
    let by = |i: usize, b: u8| root_by(&keys[i], 5, b);
    let seen = vec![by(0, 1), by(1, 1), by(2, 2)];
    let cases: Vec<Certificate> = vec![
        (
            "final-certificate",
            "A certificate sent whole is final though one of its signers was seen signing another root",
            seen.clone(),
            vec![vec![by(0, 1), by(1, 1), by(2, 1)]],
        ),
        (
            "final-certificate-short",
            "Two records sent together are no certificate of four anchors",
            seen.clone(),
            vec![vec![by(0, 1), by(1, 1)]],
        ),
        (
            "final-certificate-mixed",
            "Records of two roots sent together make no certificate for either",
            seen,
            vec![vec![by(0, 1), by(1, 1), by(2, 2)]],
        ),
        (
            "final-certificate-twice",
            "One anchor twice in a certificate counts once",
            vec![],
            vec![vec![by(0, 1), by(0, 1), by(1, 1)]],
        ),
    ];
    let set: Vec<String> = keys[..4].iter().map(anchor_hex).collect();
    cases
        .into_iter()
        .map(|(id, description, roots, certificates)| {
            let input = json!({"net_hex": hex::encode([5u8; 32]), "anchors": set, "epoch": 9, "started": 9, "trust": 3, "roots": roots, "certificates": certificates});
            vector(id, description, R28, "epoch.final", &input)
        })
        .collect()
}

/// The cases of [`finality_vectors`]: id, description, n and the signed
/// roots, all for epoch 9.
#[cfg(test)]
fn finality_cases(keys: &[Anchor]) -> Vec<(&'static str, &'static str, usize, Vec<String>)> {
    let by = |i: usize, b: u8| root_by(&keys[i], 5, b);
    vec![
        (
            "final-n1",
            "One anchor: its signature is final",
            1,
            vec![by(0, 1)],
        ),
        (
            "final-n2-short",
            "Two anchors, one signature: not final",
            2,
            vec![by(0, 1)],
        ),
        (
            "final-n2",
            "Two anchors, both sign",
            2,
            vec![by(0, 1), by(1, 1)],
        ),
        (
            "final-n3-short",
            "Three anchors, two sign: not final, as two quorums must share more than one anchor",
            3,
            vec![by(0, 1), by(2, 1)],
        ),
        (
            "final-n3",
            "Three anchors, all three sign",
            3,
            vec![by(0, 1), by(1, 1), by(2, 1)],
        ),
        (
            "final-n4-short",
            "Four anchors, two sign: not final",
            4,
            vec![by(0, 1), by(1, 1)],
        ),
        (
            "final-n4",
            "Four anchors, three sign",
            4,
            vec![by(0, 1), by(1, 1), by(3, 1)],
        ),
        (
            "final-twice",
            "One anchor sending its vote twice counts once",
            4,
            vec![by(0, 1), by(0, 1), by(1, 1)],
        ),
        (
            "final-equivocation",
            "An anchor seen signing two roots before a quorum counts for neither",
            4,
            vec![by(0, 1), by(1, 1), by(2, 2), by(2, 1)],
        ),
        (
            "final-equivocation-late",
            "A quorum stands after one of its signers signs another root",
            4,
            vec![by(0, 1), by(1, 1), by(2, 1), by(2, 2)],
        ),
        (
            "final-split",
            "Votes that disagree on the root",
            4,
            vec![by(0, 1), by(1, 1), by(2, 2)],
        ),
        (
            "final-stranger",
            "A key outside the set does not count",
            4,
            vec![by(0, 1), by(1, 1), by(4, 1)],
        ),
        (
            "final-other-network",
            "A record for another network does not count",
            4,
            vec![by(0, 1), by(1, 1), root_by(&keys[2], 6, 1)],
        ),
        (
            "final-garbage",
            "A malformed record is ignored",
            1,
            vec!["a0".to_owned(), by(0, 1)],
        ),
        (
            "final-other-trust",
            "A quorum on a root naming another reference trust-list state is not final",
            1,
            vec![by(0, 1)],
        ),
        (
            "final-early",
            "A record for an epoch that has not started is ignored",
            1,
            vec![by(0, 1)],
        ),
    ]
}

/// State-digest vectors (LP-31-R42): two entries alone and together, so
/// that the lane-wise sum can be checked, the empty sum, and an issuer.
#[cfg(test)]
fn state_vectors() -> Vec<Value> {
    let a = e(1, 11, 3);
    let b = exp(e(2, 12, 4), 1);
    let mut c = e(3, 13, 5);
    c["issuer_hex"] = json!(d(9));
    let cases = [
        ("state-empty", "No entries: the sum is all zeros", vec![]),
        (
            "state-one",
            "One entry: the sum is its lanes",
            vec![a.clone()],
        ),
        (
            "state-other",
            "Another entry, expired: the sum is its lanes",
            vec![b.clone()],
        ),
        (
            "state-two",
            "Both: each lane is the sum of theirs modulo 2^16",
            vec![a.clone(), b.clone()],
        ),
        (
            "state-two-reversed",
            "Both in the other order: the same sum",
            vec![b, a],
        ),
        ("state-issuer", "An entry with an issuer", vec![c]),
    ];
    cases
        .into_iter()
        .map(|(id, description, entries)| {
            vector(
                id,
                description,
                &["LP-31-R42"],
                "registry.state",
                &json!({ "entries": entries }),
            )
        })
        .collect()
}

#[test]
fn state_lanes_add_up() {
    // spec: LP-31-R42
    // The sum of two entries is the lane-wise sum of their own, modulo
    // 2^16, and does not depend on their order.
    let reg = Registry::reference();
    let op = reg.get("registry.state").unwrap();
    let sum = |entries: Vec<Value>| -> Vec<u16> {
        let out = op(&json!({ "entries": entries })).unwrap();
        hex::decode(out["sum_hex"].as_str().unwrap())
            .unwrap()
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect()
    };
    let (a, b) = (e(1, 11, 3), exp(e(2, 12, 4), 1));
    let (one, other) = (sum(vec![a.clone()]), sum(vec![b.clone()]));
    assert_eq!(one.len(), 1024);
    let both: Vec<u16> = one
        .iter()
        .zip(&other)
        .map(|(x, y)| x.wrapping_add(*y))
        .collect();
    assert_eq!(sum(vec![a.clone(), b.clone()]), both);
    assert_eq!(sum(vec![b, a]), both);
    assert_eq!(sum(vec![]), vec![0; 1024]);
    assert!(op(&json!({})).is_err());
}

#[test]
fn every_lp31_vector_passes() {
    // spec: LP-31-R18, LP-31-R19, LP-31-R20, LP-31-R21, LP-31-R22, LP-31-R23, LP-31-R24, LP-31-R25, LP-31-R26, LP-31-R28, LP-31-R31, LP-31-R32, LP-31-R34, LP-31-R42
    let mut all = root_vectors();
    all.extend(proof_vectors());
    all.extend(state_vectors());
    pin("registry.json", &all);
    pin("issuer.json", &issuer_vectors());
    pin("carriage.json", &carriage_vectors());
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        let file = json!({"format": "love-vector/1", "lp": 31, "vectors": finality_vectors()});
        let mut text = serde_json::to_string_pretty(&file).unwrap();
        text.push('\n');
        std::fs::write(dir().join("finality.json"), text).unwrap();
    }
    let (vectors, problems) = load_dir(&dir());
    assert!(problems.is_empty(), "{problems:?}");
    assert!(vectors.len() >= 60);
    let reg = Registry::reference();
    for v in &vectors {
        assert_eq!(run_vector(&reg, v), Verdict::Passed, "{}", v.id);
    }
}

#[test]
fn malformed_inputs_are_invalid() {
    let r = registry();
    let z = "00".repeat(32);
    let ok_root = json!({"epoch_len": 15, "epoch": 0, "entries": [{"n_doc_hex": z, "c_hex": z, "epoch": 0, "exp": 9}]});
    assert!(r.get("registry.root").unwrap()(&ok_root).is_ok());
    // A proof needs the epoch, and a state sum well-formed entries.
    let mut no_epoch = ok_root.clone();
    no_epoch.as_object_mut().unwrap().remove("epoch");
    no_epoch["key_hex"] = json!(z);
    assert_eq!(
        r.get("registry.prove").unwrap()(&no_epoch).err().as_deref(),
        Some("invalid-input")
    );
    assert_eq!(
        r.get("registry.state").unwrap()(&json!({"entries": [{"n_doc_hex": "00"}]}))
            .err()
            .as_deref(),
        Some("invalid-input")
    );
    let mut bad_roots = Vec::new();
    for field in ["epoch_len", "epoch", "entries"] {
        let mut v = ok_root.clone();
        v.as_object_mut().unwrap().remove(field);
        bad_roots.push(v);
    }
    for (field, value) in [
        ("n_doc_hex", json!("00")),
        ("c_hex", json!(5)),
        ("epoch", json!("x")),
        ("exp", json!(-1)),
        ("n_doc_hex", json!("zz".repeat(32))),
    ] {
        let mut v = ok_root.clone();
        v["entries"][0][field] = value;
        bad_roots.push(v);
    }
    for revoked in [json!({}), json!([{"epoch": 1}]), json!([{"issuer_hex": z}])] {
        let mut v = ok_root.clone();
        v["revoked"] = revoked;
        bad_roots.push(v);
    }
    let mut v = ok_root.clone();
    v["entries"][0]["issuer_hex"] = json!("00");
    bad_roots.push(v);
    let mut v = ok_root.clone();
    v["revoked"] = json!([{"issuer_hex": z, "epoch": 0}]);
    v["entries"][0]["issuer_hex"] = json!(z);
    assert_eq!(
        r.get("registry.root").unwrap()(&v).unwrap()["count"],
        json!(0)
    );
    for v in &bad_roots {
        assert_eq!(
            r.get("registry.root").unwrap()(v),
            Err("invalid-input".to_owned()),
            "{v}"
        );
    }
    let mut prove = ok_root.clone();
    assert_eq!(
        r.get("registry.prove").unwrap()(&prove),
        Err("invalid-input".to_owned())
    );
    prove["key_hex"] = json!(z);
    assert!(r.get("registry.prove").unwrap()(&prove).is_ok());
    let mut no_entries = prove.clone();
    no_entries["entries"] = json!({});
    assert_eq!(
        r.get("registry.prove").unwrap()(&no_entries),
        Err("invalid-input".to_owned())
    );
    let ok_verify = json!({"root_hex": z, "key_hex": z, "siblings": [], "end": null});
    assert_eq!(
        r.get("smt.verify").unwrap()(&ok_verify),
        Ok(json!({"member": false}))
    );
    let mut bad_verifies = Vec::new();
    for field in ["root_hex", "key_hex", "siblings", "end"] {
        let mut v = ok_verify.clone();
        v.as_object_mut().unwrap().remove(field);
        bad_verifies.push(v);
    }
    for (field, value) in [
        ("siblings", json!(["00"])),
        ("siblings", json!("00")),
        ("end", json!({"key_hex": z})),
        ("end", json!({"value_hex": z})),
    ] {
        let mut v = ok_verify.clone();
        v[field] = value;
        bad_verifies.push(v);
    }
    for v in &bad_verifies {
        assert_eq!(
            r.get("smt.verify").unwrap()(v),
            Err("invalid-input".to_owned()),
            "{v}"
        );
    }
}

#[test]
fn malformed_issuer_inputs_are_invalid() {
    let r = registry();
    let first = r.get("registry.first-epoch").unwrap();
    let ok = json!({"epoch_len": 15, "effective": 0, "logged": 0});
    assert_eq!(first(&ok), Ok(json!({"epoch": 1})));
    for field in ["epoch_len", "effective", "logged"] {
        let mut v = ok.clone();
        v.as_object_mut().unwrap().remove(field);
        assert_eq!(first(&v), Err("invalid-input".to_owned()));
    }
    let mut v = ok.clone();
    v["epoch_len"] = json!(0);
    assert_eq!(first(&v), Err("epoch-length".to_owned()));
    let hash = r.get("dsc.key-hash").unwrap();
    for bad in [
        json!({}),
        json!({"point_hex": 4}),
        json!({"point_hex": "zz"}),
        json!({"point_hex": "04"}),
    ] {
        assert_eq!(hash(&bad), Err("invalid-input".to_owned()), "{bad}");
    }
}

#[test]
fn malformed_finality_inputs_are_invalid() {
    let r = registry();
    let fin = r.get("epoch.final").unwrap();
    let k = anchor(1);
    let ok = json!({"net_hex": hex::encode([5u8; 32]), "anchors": [anchor_hex(&k)], "epoch": 9, "started": 9, "trust": 3, "roots": [root_by(&k, 5, 1)]});
    assert_eq!(fin(&ok).unwrap()["final"]["count"], json!(1));
    let mut cases = Vec::new();
    for field in ["net_hex", "anchors", "epoch", "started", "trust", "roots"] {
        let mut v = ok.clone();
        v.as_object_mut().unwrap().remove(field);
        cases.push(v);
    }
    for (field, bad) in [
        ("anchors", json!(["zz"])),
        ("anchors", json!(["a0"])),
        ("anchors", json!([4])),
        ("roots", json!([4])),
        ("roots", json!(["zz"])),
        ("net_hex", json!("05")),
        ("certificates", json!({})),
        ("certificates", json!([4])),
        ("certificates", json!([["zz"]])),
    ] {
        let mut v = ok.clone();
        v[field] = bad;
        cases.push(v);
    }
    for v in cases {
        assert_eq!(fin(&v), Err("invalid-input".to_owned()), "{v}");
    }
}

/// A registration for the carriage vectors.
#[cfg(test)]
fn registration(n: u8) -> Registration {
    Registration {
        hdr: Header {
            v: 1,
            net: [5; 32],
            seq: 0,
            exp: None,
        },
        epoch: 7,
        n_doc: [n; 32],
        c: [n.wrapping_add(1); 32],
        issuer: None,
        reg: Proof {
            sys: 0,
            pi: Bytes(vec![n; 4]),
        },
    }
}

#[cfg(test)]
fn request(op: u64) -> RegistryRequest {
    RegistryRequest {
        op,
        reg: None,
        epoch: None,
        prefix: None,
        bits: None,
        after: None,
        as_of: None,
        vote: None,
        key: None,
    }
}

#[cfg(test)]
fn response(status: u64) -> RegistryResponse {
    RegistryResponse {
        status,
        count: None,
        sum: None,
        regs: None,
        more: None,
        votes: None,
        siblings: None,
        leaf_key: None,
        leaf_value: None,
    }
}

/// Registration IDs, range sums, and which requests and responses are
/// well formed (LP-31-R31, R32, R34).
#[cfg(test)]
fn carriage_vectors() -> Vec<Value> {
    let mut vs = Vec::new();
    for n in [1, 2] {
        let input = json!({"registration_hex": hex::encode(registration(n).encode())});
        vs.push(vector(
            &format!("id-{n}"),
            "the ID of a registration",
            &["LP-31-R32"],
            "registry.id",
            &input,
        ));
    }
    let ids: Vec<String> = [3u8, 1, 2].iter().map(|n| d(*n)).collect();
    for (id, description, set) in [
        ("sum-empty", "the sum of an empty range", vec![]),
        ("sum-one", "the sum of one ID", vec![ids[0].clone()]),
        (
            "sum-three",
            "IDs are summed in ascending order",
            ids.clone(),
        ),
    ] {
        vs.push(vector(
            id,
            description,
            &["LP-31-R34"],
            "registry.sum",
            &json!({"ids": set}),
        ));
    }
    vs.extend(request_vectors());
    vs.extend(response_vectors());
    vs
}

/// A prefix whose first byte is `first`, the rest zero.
#[cfg(test)]
fn prefix(first: u8) -> [u8; 32] {
    let mut p = [0; 32];
    p[0] = first;
    p
}

/// Valid and invalid requests (LP-31-R31).
#[cfg(test)]
fn request_vectors() -> Vec<Value> {
    let r31 = &["LP-31-R31"][..];
    let mut vs = Vec::new();
    let range = |op, bits, prefix: [u8; 32]| RegistryRequest {
        epoch: Some(7),
        prefix: Some(prefix),
        bits: Some(bits),
        ..request(op)
    };
    let (odd, high) = (prefix(0x40), prefix(0xc0));
    let requests = [
        (
            "request-submit",
            "a submit",
            RegistryRequest {
                reg: Some(registration(1)),
                ..request(0)
            },
        ),
        (
            "request-sum",
            "a sum of the whole range",
            range(1, 0, [0; 32]),
        ),
        (
            "request-fetch-after",
            "a fetch resuming after an ID",
            RegistryRequest {
                after: Some([9; 32]),
                as_of: None,
                ..range(2, 2, high)
            },
        ),
        (
            "request-roots",
            "roots",
            RegistryRequest {
                epoch: Some(7),
                ..request(3)
            },
        ),
        (
            "request-vote",
            "a vote",
            RegistryRequest {
                vote: Some(Bytes(vec![1, 2])),
                ..request(4)
            },
        ),
        (
            "request-prove",
            "a prove",
            RegistryRequest {
                epoch: Some(7),
                key: Some([4; 32]),
                ..request(5)
            },
        ),
        (
            "request-submit-empty",
            "a submit without a registration",
            request(0),
        ),
        (
            "request-sum-after",
            "a sum with a field of a fetch",
            RegistryRequest {
                after: Some([9; 32]),
                as_of: None,
                ..range(1, 0, [0; 32])
            },
        ),
        ("request-bits", "more than 256 bits", range(1, 257, [0; 32])),
        (
            "request-free-bits",
            "a prefix with bits set after the range",
            range(1, 1, odd),
        ),
        (
            "request-roots-key",
            "roots with a key",
            RegistryRequest {
                epoch: Some(7),
                key: Some([4; 32]),
                ..request(3)
            },
        ),
    ];
    for (id, description, r) in requests.into_iter().chain(as_of_requests()) {
        let input = json!({"request_hex": hex::encode(r.encode())});
        vs.push(vector(id, description, r31, "registry.request", &input));
    }
    let input = json!({"request_hex": "a1626f701801"});
    vs.push(vector(
        "request-not-canonical",
        "an integer not in its shortest form",
        r31,
        "registry.request",
        &input,
    ));
    vs
}

/// Well-formed and malformed responses (LP-31-R31).
#[cfg(test)]
fn response_vectors() -> Vec<Value> {
    let r31 = &["LP-31-R31"][..];
    let mut vs = Vec::new();
    let ok = response(0);
    let responses = [
        (
            "response-sum",
            "a sum",
            1,
            RegistryResponse {
                count: Some(2),
                sum: Some([1; 32]),
                ..ok.clone()
            },
        ),
        (
            "response-fetch",
            "a fetch",
            2,
            RegistryResponse {
                regs: Some(vec![registration(1)]),
                more: Some(false),
                ..ok.clone()
            },
        ),
        (
            "response-roots",
            "roots",
            3,
            RegistryResponse {
                votes: Some(vec![]),
                ..ok.clone()
            },
        ),
        (
            "response-prove-leaf",
            "a proof ending in a leaf",
            5,
            RegistryResponse {
                votes: Some(vec![]),
                siblings: Some(vec![[2; 32]]),
                leaf_key: Some([3; 32]),
                leaf_value: Some([4; 32]),
                ..ok.clone()
            },
        ),
        ("response-submit", "a submit taken", 0, ok.clone()),
        ("response-busy", "busy", 1, response(2)),
        ("response-not-final", "not final", 5, response(3)),
        (
            "response-sum-no-digest",
            "a sum without its digest",
            1,
            RegistryResponse {
                count: Some(2),
                ..ok.clone()
            },
        ),
        (
            "response-busy-fields",
            "busy with fields",
            1,
            RegistryResponse {
                count: Some(2),
                sum: Some([1; 32]),
                ..response(2)
            },
        ),
        (
            "response-half-leaf",
            "a proof with half a leaf",
            5,
            RegistryResponse {
                votes: Some(vec![]),
                siblings: Some(vec![]),
                leaf_key: Some([3; 32]),
                ..ok.clone()
            },
        ),
        (
            "response-vote-fields",
            "a vote answer with votes",
            4,
            RegistryResponse {
                votes: Some(vec![]),
                ..ok
            },
        ),
    ];
    for (id, description, op, r) in responses {
        let input = json!({"op": op, "response_hex": hex::encode(r.encode())});
        vs.push(vector(id, description, r31, "registry.response", &input));
    }
    vs
}

#[test]
fn malformed_carriage_inputs_are_invalid() {
    let r = registry();
    for (op, input) in [
        ("registry.id", json!({})),
        ("registry.id", json!({"registration_hex": "a0"})),
        ("registry.sum", json!({})),
        ("registry.sum", json!({"ids": ["00"]})),
        ("registry.request", json!({"request_hex": 5})),
        ("registry.response", json!({"response_hex": "a0"})),
        ("registry.response", json!({"op": 1})),
    ] {
        assert_eq!(
            r.get(op).unwrap()(&input),
            Err("invalid-input".to_owned()),
            "{op} {input}"
        );
    }
}

/// Requests with `as-of` (LP-31-R31, R41).
fn as_of_requests() -> [(&'static str, &'static str, RegistryRequest); 3] {
    let range = |op, as_of| RegistryRequest {
        epoch: Some(7),
        prefix: Some([0; 32]),
        bits: Some(0),
        as_of: Some(as_of),
        ..request(op)
    };
    [
        (
            "request-fetch-as-of",
            "a fetch of what an anchor held when it signed a later epoch",
            range(2, 8),
        ),
        (
            "request-fetch-as-of-earlier",
            "a fetch as of an epoch before the one it names",
            range(2, 6),
        ),
        ("request-sum-as-of", "a sum with as-of", range(1, 8)),
    ]
}

/// The cases of [`finality_vectors`] about `base` (LP-31-R40).
#[cfg(test)]
fn base_cases(keys: &[Anchor]) -> Vec<(&'static str, &'static str, usize, Vec<String>)> {
    let by = |i: usize, b: u8| root_by(&keys[i], 5, b);
    vec![
        (
            "final-split-base",
            "Votes that agree on the root but build on different final epochs",
            4,
            vec![by(0, 1), by(1, 1), root_on(&keys[2], 5, 1, Some(7))],
        ),
        (
            "final-base",
            "Four anchors, three sign a root building on final epoch 7",
            4,
            vec![
                root_on(&keys[0], 5, 1, Some(7)),
                root_on(&keys[1], 5, 1, Some(7)),
                root_on(&keys[3], 5, 1, Some(7)),
            ],
        ),
        (
            "final-split-state",
            "Votes that agree on root, count, trust and base but not on the state",
            4,
            vec![by(0, 1), by(1, 1), root_in(&keys[2], 5, 1, None, [2; 32])],
        ),
        (
            "final-base-ahead",
            "Records naming their own epoch as their base are malformed and ignored",
            4,
            (0..3).map(|i| root_on(&keys[i], 5, 1, Some(9))).collect(),
        ),
    ]
}
