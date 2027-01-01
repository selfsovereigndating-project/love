//! LP-31 agreement vectors (ADR-0012): every vector in
//! `spec/vectors/LP-31/agreement.json` passes, and malformed inputs are
//! rejected. `LOVE_WRITE_VECTORS=1` regenerates the file; ML-DSA signatures
//! are randomized, so it changes each time it is written and is written only
//! on request.

use std::path::PathBuf;

use love_crypto::{
    hash::blake3,
    sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa},
};
use love_proto::{
    Record, cose,
    dht::node_id,
    records::{CompositeKey, EpochHeader, Header, RegistryProposal},
    schema::Bytes,
};
use love_vectors::{Registry, Verdict, load_dir, lp31, run_vector};
use love_zk::{
    agreement::{self, History, Kind, history_prove, sign_vote, value_id},
    smt::{End, Tree},
};
use serde_json::{Value, json};

type Anchor = CompositeSigningKey<SoftwareEcdsa>;

const NET: [u8; 32] = [5; 32];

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
fn vector(id: &str, description: &str, spec: &[&str], op: &str, input: &Value) -> Value {
    let expected = match registry().get(op).unwrap()(input) {
        Ok(output) => json!({"outcome": "accept", "output": output}),
        Err(error) => json!({"outcome": "reject", "error": error}),
    };
    json!({
        "id": format!("LP-31/agreement-{id}"),
        "description": description,
        "spec": spec,
        "operation": op,
        "input": input,
        "expected": expected,
    })
}

#[cfg(test)]
fn anchor(seed: u8) -> Anchor {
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
    let key = CompositeKey {
        alg: cose::sig_alg_id(k.alg()),
        pk: Bytes(k.public_key().as_bytes().to_vec()),
    };
    hex::encode(key.encode())
}

#[cfg(test)]
fn d(seed: u8) -> [u8; 32] {
    blake3(&[seed])
}

#[cfg(test)]
fn h(bytes: [u8; 32]) -> String {
    hex::encode(bytes)
}

#[cfg(test)]
fn header(epoch: u64) -> EpochHeader {
    EpochHeader {
        epoch,
        prev: Some(d(1)),
        history: d(2),
        trust: 3,
        policy: 0,
        set: d(4),
        taken: 5,
        root: d(6),
        count: 7,
        state: d(8),
    }
}

#[cfg(test)]
fn header_hex(header: &EpochHeader) -> String {
    hex::encode(header.encode())
}

const R43: &[&str] = &["LP-31-R43"];
const R53: &[&str] = &["LP-31-R53", "LP-31-R18"];
const R49: &[&str] = &["LP-31-R49"];
const R45: &[&str] = &["LP-31-R45"];
const R27: &[&str] = &["LP-31-R27"];
const R28: &[&str] = &["LP-31-R26", "LP-31-R28"];
const R38: &[&str] = &["LP-31-R38"];

#[cfg(test)]
fn header_vectors() -> Vec<Value> {
    let first = EpochHeader {
        prev: None,
        ..header(0)
    };
    vec![
        vector(
            "header-id",
            "The value ID of a header naming its predecessor",
            R43,
            "header.id",
            &json!({"header_hex": header_hex(&header(9))}),
        ),
        vector(
            "header-id-first",
            "The value ID of the first epoch's header, without prev",
            R43,
            "header.id",
            &json!({"header_hex": header_hex(&first)}),
        ),
    ]
}

#[cfg(test)]
fn first_epoch_vectors() -> Vec<Value> {
    [
        (
            "first-at-start",
            "Created exactly at an epoch start: that epoch",
            100,
            10,
        ),
        (
            "first-after-start",
            "Created a second after an epoch start: the next",
            101,
            10,
        ),
        (
            "first-zero-length",
            "Epochs of no length: no first epoch",
            100,
            0,
        ),
        (
            "first-overflow",
            "A first epoch whose start does not fit in 64 bits does not exist",
            u64::MAX,
            2,
        ),
    ]
    .into_iter()
    .map(|(id, description, created, len)| {
        vector(
            id,
            description,
            R53,
            "epoch.first",
            &json!({"created": created, "epoch_len": len}),
        )
    })
    .collect()
}

#[cfg(test)]
fn history_vectors() -> Vec<Value> {
    let ids: Vec<[u8; 32]> = (10..17).map(d).collect();
    let mut out: Vec<Value> = [0, 1, 2, 3, 7]
        .into_iter()
        .map(|m| {
            vector(
                &format!("history-root-{m}"),
                &format!("The history root over {m} value IDs"),
                R49,
                "history.root",
                &json!({"ids": ids[..m].iter().map(|i| h(*i)).collect::<Vec<_>>()}),
            )
        })
        .collect();
    let mut history = History::new();
    for i in &ids {
        history.push(i);
    }
    let root = history.root();
    let verify = |j: u64, value: [u8; 32], proof: &[[u8; 32]]| json!({"value_hex": h(value), "index": j, "count": 7, "proof": proof.iter().map(|p| h(*p)).collect::<Vec<_>>(), "root_hex": h(root)});
    let first = history_prove(&ids, 0).unwrap();
    let last = history_prove(&ids, 6).unwrap();
    let mut bad = first.clone();
    bad[1][0] ^= 1;
    for (id, description, input) in [
        (
            "history-first",
            "The first of seven value IDs is proved",
            verify(0, ids[0], &first),
        ),
        (
            "history-last",
            "The last of seven value IDs is proved",
            verify(6, ids[6], &last),
        ),
        (
            "history-bad-hash",
            "A proof with a hash changed does not verify",
            verify(0, ids[0], &bad),
        ),
        (
            "history-wrong-position",
            "A proof for another position does not verify",
            verify(1, ids[0], &first),
        ),
        (
            "history-short",
            "A proof one hash short does not verify",
            verify(0, ids[0], &first[..first.len() - 1]),
        ),
    ] {
        out.push(vector(id, description, R49, "history.verify", &input));
    }
    out
}

#[cfg(test)]
fn proposer_vectors(keys: &[Anchor]) -> Vec<Value> {
    let set: Vec<String> = keys[..4].iter().map(anchor_hex).collect();
    let mut out = Vec::new();
    for epoch in 0..4 {
        for round in 0..2 {
            out.push(vector(
                &format!("proposer-{epoch}-{round}"),
                &format!("The proposer of round {round} of epoch {epoch} among four keys"),
                R45,
                "round.proposer",
                &json!({"net_hex": h(NET), "anchors": set, "epoch": epoch, "round": round}),
            ));
        }
    }
    out.push(vector(
        "proposer-empty",
        "An empty set has no proposer",
        R45,
        "round.proposer",
        &json!({"net_hex": h(NET), "anchors": [], "epoch": 0, "round": 0}),
    ));
    out
}

#[cfg(test)]
fn set_vectors(keys: &[Anchor]) -> Vec<Value> {
    let set: Vec<String> = keys[..4].iter().map(anchor_hex).collect();
    vec![
        vector(
            "set-genesis",
            "Policy 0: the genesis set, in node ID order, with its quorum",
            R27,
            "epoch.set",
            &json!({"anchors": set, "policy": 0}),
        ),
        vector(
            "set-unknown-policy",
            "Any other policy is refused until anchor-set policies exist",
            R27,
            "epoch.set",
            &json!({"anchors": set, "policy": 1}),
        ),
    ]
}

/// A certificate case: id, description, the number of keys and the records.
#[cfg(test)]
type CertCase = (&'static str, &'static str, usize, Vec<String>);

/// A vote by anchor `i` of `keys` in epoch 9.
#[cfg(test)]
fn cert_vote(
    keys: &[Anchor],
    i: usize,
    kind: Kind,
    net: [u8; 32],
    round: u64,
    value: Option<[u8; 32]>,
    policy: u64,
) -> String {
    hex::encode(sign_vote(&keys[i], &net, kind, 9, round, value, policy).unwrap())
}

/// A precommit by anchor `i` for the header of epoch 9 in `round`.
#[cfg(test)]
fn cert_by(keys: &[Anchor], i: usize, round: u64) -> String {
    cert_vote(
        keys,
        i,
        Kind::Precommit,
        NET,
        round,
        Some(value_id(&header(9))),
        0,
    )
}

/// Records that make a certificate (LP-31-R28).
#[cfg(test)]
fn certified_cases(keys: &[Anchor]) -> Vec<CertCase> {
    let by = |i, round| cert_by(keys, i, round);
    let conflict = cert_vote(keys, 2, Kind::Precommit, NET, 0, Some(d(99)), 0);
    vec![
        (
            "cert-exact",
            "A quorum reached exactly",
            4,
            vec![by(0, 0), by(1, 0), by(2, 0)],
        ),
        (
            "cert-after-conflict",
            "A certificate received after a conflicting precommit of one of its signers",
            4,
            vec![conflict, by(0, 0), by(1, 0), by(2, 0)],
        ),
        ("cert-n1", "One key: a quorum of one", 1, vec![by(0, 0)]),
        (
            "cert-n2",
            "Two keys: a quorum of two",
            2,
            vec![by(0, 0), by(1, 0)],
        ),
        (
            "cert-n3",
            "Three keys: a quorum of three",
            3,
            vec![by(0, 0), by(1, 0), by(2, 0)],
        ),
        (
            "cert-n4",
            "Four keys: a quorum of three",
            4,
            vec![by(3, 0), by(1, 0), by(2, 0)],
        ),
    ]
}

/// Records that do not (LP-31-R26, R28).
#[cfg(test)]
fn uncertified_cases(keys: &[Anchor]) -> Vec<CertCase> {
    let by = |i, round| cert_by(keys, i, round);
    let id = Some(value_id(&header(9)));
    let third = |kind, net, value, policy| {
        vec![
            by(0, 0),
            by(1, 0),
            cert_vote(keys, 2, kind, net, 0, value, policy),
        ]
    };
    let mut forged = hex::decode(by(2, 0)).unwrap();
    *forged.last_mut().unwrap() ^= 1;
    let other_epoch = sign_vote(&keys[2], &NET, Kind::Precommit, 8, 0, id, 0).unwrap();
    vec![
        (
            "cert-bad-signature",
            "A precommit whose signature does not verify does not count",
            4,
            vec![by(0, 0), by(1, 0), hex::encode(forged)],
        ),
        (
            "cert-other-epoch",
            "A precommit for the same value in another epoch does not count",
            4,
            vec![by(0, 0), by(1, 0), hex::encode(other_epoch)],
        ),
        (
            "cert-short",
            "One precommit short",
            4,
            vec![by(0, 0), by(1, 0)],
        ),
        (
            "cert-short-three",
            "One precommit short of three keys",
            3,
            vec![by(0, 0), by(1, 0)],
        ),
        (
            "cert-twice",
            "A key signing the same precommit twice counts once",
            4,
            vec![by(0, 0), by(1, 0), by(1, 0)],
        ),
        (
            "cert-equivocator-short",
            "An equivocating key's other value leaves its value one short",
            4,
            third(Kind::Precommit, NET, Some(d(99)), 0),
        ),
        (
            "cert-stranger",
            "A key outside the set does not count",
            4,
            vec![by(0, 0), by(1, 0), by(4, 0)],
        ),
        (
            "cert-other-network",
            "A precommit for another network does not count",
            4,
            third(Kind::Precommit, [6; 32], id, 0),
        ),
        (
            "cert-prevote",
            "A prevote does not count as a precommit",
            4,
            third(Kind::Prevote, NET, id, 0),
        ),
        (
            "cert-other-policy",
            "A precommit naming another policy does not count",
            4,
            third(Kind::Precommit, NET, id, 1),
        ),
        (
            "cert-rounds",
            "Precommits of one value in different rounds do not add up",
            4,
            vec![by(0, 0), by(1, 0), by(2, 1)],
        ),
    ]
}

#[cfg(test)]
fn certificate_vectors(keys: &[Anchor]) -> Vec<Value> {
    let hd = header_hex(&header(9));
    certified_cases(keys)
        .into_iter()
        .chain(uncertified_cases(keys))
        .map(|(cid, description, n, records)| {
            let set: Vec<String> = keys[..n].iter().map(anchor_hex).collect();
            let input = json!({"net_hex": h(NET), "anchors": set, "policy": 0, "header_hex": hd, "records": records});
            vector(cid, description, R28, "epoch.certificate", &input)
        })
        .collect()
}

/// The first epoch of the prove vectors' chain.
const FIRST: u64 = 100;

/// The tree of every epoch of the prove vectors' chain.
#[cfg(test)]
fn prove_tree() -> Tree {
    let mut tree = Tree::new();
    tree.insert(d(1), d(11));
    tree.insert(d(2), d(12));
    tree
}

/// Four decided headers from [`FIRST`], each naming the last and the
/// history before it.
#[cfg(test)]
fn prove_chain() -> Vec<EpochHeader> {
    let mut headers: Vec<EpochHeader> = Vec::new();
    let mut history = History::new();
    for epoch in FIRST..FIRST + 4 {
        let mut hd = header(epoch);
        hd.prev = headers.last().map(value_id);
        hd.history = history.root();
        hd.root = prove_tree().root();
        history.push(&value_id(&hd));
        headers.push(hd);
    }
    headers
}

/// A `prove.check` input for `key` in the epoch at position `asked` of
/// the chain, as an honest anchor answers it.
#[cfg(test)]
fn prove_answer(asked: usize, key: [u8; 32]) -> Value {
    let headers = prove_chain();
    let ids: Vec<[u8; 32]> = headers.iter().map(value_id).collect();
    let proof = prove_tree().prove(&key);
    let end = match proof.end {
        End::Empty => Value::Null,
        End::Leaf { key, value } => json!({"key_hex": h(key), "value_hex": h(value)}),
    };
    let position = u64::try_from(asked).unwrap();
    let hist: Vec<String> = if asked == 3 {
        vec![]
    } else {
        history_prove(&ids[..3], position)
            .unwrap()
            .into_iter()
            .map(h)
            .collect()
    };
    json!({
        "first": FIRST, "epoch": FIRST + position, "key_hex": h(key),
        "certified_hex": header_hex(&headers[3]),
        "value_hex": header_hex(&headers[asked]), "latest_hex": header_hex(&headers[3]),
        "history": hist,
        "siblings": proof.siblings.into_iter().map(h).collect::<Vec<_>>(), "end": end,
    })
}

#[cfg(test)]
fn prove_vectors() -> Vec<Value> {
    let with = |mut v: Value, field: &str, value: Value| {
        v[field] = value;
        v
    };
    let latest = prove_chain()[3].clone();
    let forged = EpochHeader {
        trust: latest.trust + 1,
        ..latest.clone()
    };
    let other = EpochHeader {
        state: d(77),
        ..latest
    };
    let member = || prove_answer(1, d(1));
    let cases = [
        (
            "prove-member",
            "A member proved in an earlier epoch",
            member(),
        ),
        (
            "prove-absent",
            "A key the tree does not hold",
            prove_answer(1, d(3)),
        ),
        (
            "prove-latest",
            "The latest epoch itself, with an empty history proof",
            prove_answer(3, d(2)),
        ),
        (
            "prove-first",
            "The first epoch, at position 0",
            prove_answer(0, d(1)),
        ),
        (
            "prove-other-epoch",
            "A value naming another epoch than the one asked",
            with(member(), "epoch", json!(102)),
        ),
        (
            "prove-uncertified",
            "A latest header that is not the certified one",
            with(member(), "certified_hex", json!(header_hex(&forged))),
        ),
        (
            "prove-before-first",
            "An epoch before the first",
            with(prove_answer(0, d(1)), "first", json!(101)),
        ),
        (
            "prove-empty-history",
            "An empty history proof for an earlier epoch",
            with(member(), "history", json!([])),
        ),
        (
            "prove-bad-history",
            "A history proof with a hash changed",
            with(member(), "history", json!([h(d(5)), h(d(6))])),
        ),
        (
            "prove-latest-padded",
            "A non-empty history proof at the latest epoch",
            with(prove_answer(3, d(2)), "history", json!([h(d(5))])),
        ),
        (
            "prove-latest-other",
            "At the latest epoch, a value other than the latest header",
            with(
                prove_answer(3, d(2)),
                "value_hex",
                json!(header_hex(&other)),
            ),
        ),
        (
            "prove-bad-tree",
            "A tree proof that does not reach the value's root",
            with(member(), "siblings", json!([h(d(9))])),
        ),
        (
            "prove-after-latest",
            "An epoch after the latest certified header",
            with(
                with(member(), "epoch", json!(FIRST + 4)),
                "value_hex",
                json!(header_hex(&header(FIRST + 4))),
            ),
        ),
    ];
    cases
        .into_iter()
        .map(|(id, description, input)| vector(id, description, R38, "prove.check", &input))
        .collect()
}

const R26: &[&str] = &["LP-31-R26", "LP-31-R44"];
const R48: &[&str] = &["LP-31-R48"];
const R52: &[&str] = &["LP-31-R52"];

/// A proposal by `k` in epoch 9, signed as is, whatever it says.
#[cfg(test)]
fn raw_proposal(k: &Anchor, round: u64, valid_round: Option<u64>, value: EpochHeader) -> String {
    let key = CompositeKey {
        alg: cose::sig_alg_id(k.alg()),
        pk: Bytes(k.public_key().as_bytes().to_vec()),
    };
    let r = RegistryProposal {
        hdr: Header {
            v: agreement::VERSION,
            net: NET,
            seq: 0,
            exp: None,
        },
        epoch: 9,
        round,
        valid_round,
        value,
        anchor: node_id(&key),
    };
    hex::encode(cose::sign(k, &NET, &r).unwrap())
}

#[cfg(test)]
fn proposal_vectors(keys: &[Anchor]) -> Vec<Value> {
    let set: Vec<String> = keys[..4].iter().map(anchor_hex).collect();
    let cases = [
        (
            "proposal-new",
            "A proposal of a new value",
            raw_proposal(&keys[0], 0, None, header(9)),
        ),
        (
            "proposal-again",
            "A re-proposal of the polka of an earlier round",
            raw_proposal(&keys[1], 2, Some(1), header(9)),
        ),
        (
            "proposal-other-epoch",
            "A proposal whose header names another epoch",
            raw_proposal(&keys[0], 0, None, header(8)),
        ),
        (
            "proposal-same-round",
            "A valid-round equal to the round",
            raw_proposal(&keys[0], 1, Some(1), header(9)),
        ),
        (
            "proposal-later-round",
            "A valid-round after the round",
            raw_proposal(&keys[0], 1, Some(2), header(9)),
        ),
        (
            "proposal-stranger",
            "A proposal by a key outside the set",
            raw_proposal(&keys[4], 0, None, header(9)),
        ),
    ];
    cases
        .into_iter()
        .map(|(id, description, record)| {
            let input = json!({"net_hex": h(NET), "anchors": set, "record_hex": record});
            vector(id, description, R26, "proposal.check", &input)
        })
        .collect()
}

/// The records of the first key's restart vectors, in epoch 9: a prevote
/// and precommit for d(1) in round 0 that it holds, then what peers show.
#[cfg(test)]
fn restart_records(keys: &[Anchor]) -> [String; 6] {
    let v = |kind, round, value| cert_vote(keys, 0, kind, NET, round, value, 0);
    [
        v(Kind::Prevote, 0, Some(d(1))),
        v(Kind::Precommit, 0, Some(d(1))),
        v(Kind::Prevote, 0, Some(d(2))),
        v(Kind::Precommit, 1, Some(d(2))),
        v(Kind::Prevote, 2, None),
        v(Kind::Prevote, 3, None),
    ]
}

#[cfg(test)]
fn restart_vectors(keys: &[Anchor]) -> Vec<Value> {
    let [pre0, com0, conflict, com1, pre2, pre3] = restart_records(keys);
    let held = vec![pre0.clone(), com0.clone()];
    let stored = vec![pre0.clone(), com0.clone(), com1.clone(), pre2.clone()];
    let stranger = cert_vote(keys, 1, Kind::Prevote, NET, 5, None, 0);
    let policy1 = cert_vote(keys, 0, Kind::Prevote, NET, 4, None, 1);
    let old = sign_vote(&keys[0], &NET, Kind::Precommit, 8, 3, Some(d(8)), 0).unwrap();
    let [_, _, conflict_again, com1_again, pre2_own, _] = restart_records(keys);
    let stored_again = stored.clone();
    let cases = [
        (
            "restart-nothing-newer",
            "Peers show only what the anchor holds: the check passes",
            held.clone(),
            vec![pre0, com0],
        ),
        (
            "restart-newer",
            "A peer shows a newer record of its own key: the check fails",
            held.clone(),
            vec![com1.clone()],
        ),
        (
            "restart-conflict",
            "A peer shows a record of its own key at a position it holds, with another value: the check fails",
            held.clone(),
            vec![conflict],
        ),
        (
            "restart-shown-again",
            "Records stored as not its own, shown again at a later start: the check passes",
            stored.clone(),
            vec![com1, pre2],
        ),
        (
            "restart-other-key",
            "A newer record of another key is ignored",
            held.clone(),
            vec![stranger],
        ),
        (
            "override-then-newer",
            "After an override, a peer shows a record newer than every record held: the override does not apply",
            stored,
            vec![pre3],
        ),
        (
            "restart-older-precommit",
            "An older precommit of its own key it does not hold passes the check but is stored",
            held.clone(),
            vec![hex::encode(old)],
        ),
        (
            "restart-same-height",
            "An older precommit of its own key it does not hold, in the epoch of its newest record: the check fails",
            vec![held[0].clone(), held[1].clone(), pre2_own.clone()],
            vec![com1_again.clone()],
        ),
        (
            "override-then-conflict",
            "After an override, a peer shows a record of its own key at a position it holds, with another value: the override does not apply",
            stored_again,
            vec![conflict_again],
        ),
        (
            "restart-other-policy",
            "A newer record of its own key under another policy counts: the check fails",
            held,
            vec![policy1],
        ),
    ];
    let key = anchor_hex(&keys[0]);
    cases
        .into_iter()
        .map(|(id, description, held, shown)| {
            let input = json!({"net_hex": h(NET), "key_hex": key, "held": held, "shown": shown});
            vector(id, description, R48, "restart.check", &input)
        })
        .collect()
}

/// The node ID of `k`.
#[cfg(test)]
fn node_hex(k: &Anchor) -> String {
    h(node_id(
        &CompositeKey::decode(&hex::decode(anchor_hex(k)).unwrap()).unwrap(),
    ))
}

#[cfg(test)]
fn override_vectors(keys: &[Anchor]) -> Vec<Value> {
    let [pre0, com0, _, com1, pre2, _] = restart_records(keys);
    let key = anchor_hex(&keys[0]);
    let input = |node: String, named: Value| json!({"net_hex": h(NET), "key_hex": key, "signed": [pre0, com0], "not_own": [com1, pre2], "node_hex": node, "named": named});
    let newest = json!({"epoch": 9, "round": 2, "step": "prevote"});
    vec![
        vector(
            "override-resume",
            "An override after peers showed a later nil prevote and, as the key's newest precommit for a value, an earlier one: it resumes after the prevote and takes the precommit's lock",
            R48,
            "restart.override",
            &input(node_hex(&keys[0]), newest.clone()),
        ),
        vector(
            "override-other-record",
            "An override naming another record than the newest shown is refused",
            R48,
            "restart.override",
            &input(
                node_hex(&keys[0]),
                json!({"epoch": 9, "round": 1, "step": "precommit"}),
            ),
        ),
        vector(
            "override-other-node",
            "An override naming another anchor's node ID is refused",
            R48,
            "restart.override",
            &input(node_hex(&keys[1]), newest),
        ),
    ]
}

#[cfg(test)]
fn inclusion_vectors() -> Vec<Value> {
    let earlier = [h(d(2)), h(d(3))];
    [
        ("inclusion-taken", "The leaf holds the client's own c: taken", json!(h(d(1)))),
        ("inclusion-no-leaf", "No leaf: not taken", Value::Null),
        (
            "inclusion-replacement-censored",
            "A replacement not taken, whose leaf holds the client's earlier c: not taken, so it submits again",
            json!(h(d(3))),
        ),
        (
            "inclusion-other",
            "A leaf with a c the client did not make: another registration of its document is active",
            json!(h(d(4))),
        ),
    ]
    .into_iter()
    .map(|(id, description, leaf)| {
        let input = json!({"c_hex": h(d(1)), "earlier": earlier, "leaf": leaf});
        vector(id, description, R52, "inclusion.check", &input)
    })
    .collect()
}

#[cfg(test)]
fn agreement_vectors() -> Vec<Value> {
    let keys: Vec<Anchor> = (1..=5).map(anchor).collect();
    let mut all = header_vectors();
    all.extend(first_epoch_vectors());
    all.extend(history_vectors());
    all.extend(proposer_vectors(&keys));
    all.extend(set_vectors(&keys));
    all.extend(certificate_vectors(&keys));
    all.extend(prove_vectors());
    all.extend(proposal_vectors(&keys));
    all.extend(restart_vectors(&keys));
    all.extend(override_vectors(&keys));
    all.extend(inclusion_vectors());
    all
}

#[test]
fn every_agreement_vector_passes() {
    // spec: LP-31-R18, LP-31-R26, LP-31-R27, LP-31-R28, LP-31-R38, LP-31-R43, LP-31-R44, LP-31-R45, LP-31-R48, LP-31-R49, LP-31-R52, LP-31-R53
    let path = dir().join("agreement.json");
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        let file = json!({"format": "love-vector/1", "lp": 31, "vectors": agreement_vectors()});
        let mut text = serde_json::to_string_pretty(&file).unwrap();
        text.push('\n');
        std::fs::write(&path, text).unwrap();
    }
    let (vectors, problems) = load_dir(&dir());
    assert!(problems.is_empty(), "{problems:?}");
    let ours: Vec<_> = vectors
        .iter()
        .filter(|v| {
            [
                "header.id",
                "epoch.first",
                "history.root",
                "history.verify",
                "round.proposer",
                "epoch.set",
                "epoch.certificate",
                "prove.check",
                "proposal.check",
                "restart.check",
                "restart.override",
                "inclusion.check",
            ]
            .contains(&v.operation.as_str())
        })
        .collect();
    assert!(ours.len() >= 50, "{}", ours.len());
    let reg = Registry::reference();
    for v in ours {
        assert_eq!(run_vector(&reg, v), Verdict::Passed, "{}", v.id);
    }
}

#[test]
fn the_agreement_vectors_say_what_the_spec_requires() {
    // spec: LP-31-R28
    // Certificates: exactly those with a quorum of valid precommits.
    let reg = registry();
    let certified = |v: &Value| {
        !reg.get("epoch.certificate").unwrap()(&v["input"]).unwrap()["certificate"].is_null()
    };
    let keys: Vec<Anchor> = (1..=5).map(anchor).collect();
    for v in certificate_vectors(&keys) {
        let id = v["id"].as_str().unwrap();
        let expected = [
            "LP-31/agreement-cert-exact",
            "LP-31/agreement-cert-after-conflict",
            "LP-31/agreement-cert-n1",
            "LP-31/agreement-cert-n2",
            "LP-31/agreement-cert-n3",
            "LP-31/agreement-cert-n4",
        ]
        .contains(&id);
        assert_eq!(certified(&v), expected, "{id}");
    }
    // spec: LP-31-R38
    // Prove answers: the first four accepted, the others refused.
    for (i, v) in prove_vectors().iter().enumerate() {
        assert_eq!(v["expected"]["outcome"] == "accept", i < 4, "{}", v["id"]);
    }
    // spec: LP-31-R26
    // Proposals: the first two accepted, the others refused.
    let keys: Vec<Anchor> = (1..=5).map(anchor).collect();
    for (i, v) in proposal_vectors(&keys).iter().enumerate() {
        assert_eq!(v["expected"]["outcome"] == "accept", i < 2, "{}", v["id"]);
    }
    // spec: LP-31-R48
    let passed: Vec<bool> = restart_vectors(&keys)
        .iter()
        .map(|v| v["expected"]["output"]["passed"].as_bool().unwrap())
        .collect();
    assert_eq!(
        passed,
        [
            true, false, false, true, true, false, true, false, false, false
        ]
    );
    assert_eq!(
        restart_vectors(&keys)[6]["expected"]["output"]["store"],
        json!([0])
    );
    let overrides = override_vectors(&keys);
    assert_eq!(
        overrides[0]["expected"]["output"],
        json!({"after": {"epoch": 9, "round": 2, "step": "prevote"}, "lock": {"epoch": 9, "round": 1, "value_hex": h(d(2))}})
    );
    assert_eq!(overrides[1]["expected"]["error"], "wrong-override");
    assert_eq!(overrides[2]["expected"]["error"], "wrong-override");
    // spec: LP-31-R52
    let outcomes: Vec<Value> = inclusion_vectors()
        .iter()
        .map(|v| v["expected"]["output"]["inclusion"].clone())
        .collect();
    assert_eq!(
        outcomes,
        [
            json!("taken"),
            json!("not-taken"),
            json!("not-taken"),
            json!("other")
        ]
    );
    // spec: LP-31-R49
    for v in history_vectors()
        .iter()
        .filter(|v| v["operation"] == "history.verify")
    {
        let valid = v["expected"]["output"]["valid"].as_bool().unwrap();
        let id = v["id"].as_str().unwrap();
        assert_eq!(
            valid,
            id == "LP-31/agreement-history-first" || id == "LP-31/agreement-history-last",
            "{id}"
        );
    }
}

#[test]
fn malformed_agreement_inputs_are_invalid() {
    let r = registry();
    let invalid = |op: &str, input: Value| {
        assert_eq!(
            r.get(op).unwrap()(&input).err().as_deref(),
            Some("invalid-input"),
            "{op} {input}"
        );
    };
    let z = h([0; 32]);
    let hd = header_hex(&header(1));
    let key = anchor_hex(&anchor(1));
    // Each operation, with each field missing or malformed in turn.
    let ok: Vec<(&str, Value)> = vec![
        ("header.id", json!({"header_hex": hd})),
        ("epoch.first", json!({"created": 1, "epoch_len": 1})),
        ("history.root", json!({"ids": [z]})),
        (
            "history.verify",
            json!({"value_hex": z, "index": 0, "count": 1, "proof": [], "root_hex": z}),
        ),
        (
            "round.proposer",
            json!({"net_hex": z, "anchors": [key], "epoch": 0, "round": 0}),
        ),
        ("epoch.set", json!({"anchors": [key], "policy": 0})),
        (
            "epoch.certificate",
            json!({"net_hex": z, "anchors": [key], "policy": 0, "header_hex": hd, "records": []}),
        ),
        (
            "prove.check",
            json!({"first": 0, "epoch": 1, "key_hex": z, "certified_hex": hd, "value_hex": hd, "latest_hex": hd, "history": [], "siblings": [], "end": null}),
        ),
        (
            "proposal.check",
            json!({"net_hex": z, "anchors": [key], "record_hex": "a0"}),
        ),
        (
            "restart.check",
            json!({"net_hex": z, "key_hex": key, "held": [], "shown": []}),
        ),
        (
            "restart.override",
            json!({"net_hex": z, "key_hex": key, "signed": [], "not_own": [], "node_hex": z, "named": {"epoch": 0, "round": 0, "step": "proposal"}}),
        ),
        (
            "inclusion.check",
            json!({"c_hex": z, "earlier": [], "leaf": null}),
        ),
    ];
    for (op, input) in &ok {
        let _ = r.get(op).unwrap()(input);
        for field in input.as_object().unwrap().keys() {
            let mut missing = input.clone();
            missing.as_object_mut().unwrap().remove(field);
            invalid(op, missing);
            let mut wrong = input.clone();
            wrong[field] = json!({"x": "zz"});
            invalid(op, wrong);
        }
    }
    // Lists of malformed items, and malformed CBOR.
    invalid("history.root", json!({"ids": ["00"]}));
    invalid("header.id", json!({"header_hex": "a0"}));
    invalid("epoch.set", json!({"anchors": ["a0"], "policy": 0}));
    invalid(
        "epoch.certificate",
        json!({"net_hex": z, "anchors": [key], "policy": 0, "header_hex": hd, "records": [5]}),
    );
    let mut p = ok[7].1.clone();
    p["end"] = json!({"key_hex": z});
    invalid("prove.check", p);
    // A well-formed end that is a leaf is read as one.
    let mut leaf = ok[7].1.clone();
    leaf["end"] = json!({"key_hex": z, "value_hex": z});
    assert!(r.get("prove.check").unwrap()(&leaf).is_err());
    // A key that is no key, records that are not hex, and positions with a
    // step but no epoch or round, or an unknown step.
    invalid(
        "restart.check",
        json!({"net_hex": z, "key_hex": "a0", "held": [], "shown": []}),
    );
    invalid(
        "restart.check",
        json!({"net_hex": z, "key_hex": key, "held": [5], "shown": []}),
    );
    for named in [
        json!({"round": 0, "step": "prevote"}),
        json!({"epoch": 0, "step": "prevote"}),
        json!({"epoch": 0, "round": 0, "step": "vote"}),
    ] {
        invalid(
            "restart.override",
            json!({"net_hex": z, "key_hex": key, "signed": [], "not_own": [], "node_hex": z, "named": named}),
        );
    }
}
