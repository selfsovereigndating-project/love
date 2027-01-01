//! LP-31 operations, run against `love-zk`.
//!
//! - `registry.root`: input `{"epoch_len", "epoch", "entries": [{"n_doc_hex",
//!   "c_hex", "epoch", "exp"?}]}`; output `{"root_hex", "count",
//!   "state_hex"}`, the root and leaf count of the tree of `epoch` and its
//!   state digest (LP-31-R42).
//! - `registry.state`: input `{"entries"}` as for `registry.root`; output
//!   `{"sum_hex", "state_hex"}`, the lane sum of exactly those entries and
//!   its digest (LP-31-R42).
//! - `registry.prove`: as `registry.root`, plus `key_hex`; output
//!   `{"root_hex", "siblings", "end"}`, with `end` `null` or
//!   `{"key_hex", "value_hex"}`.
//! - `smt.verify`: input `{"root_hex", "key_hex", "siblings", "end"}`;
//!   output `{"member"}`, plus `value_hex` for a member.
//! - `registry.first-epoch`: input `{"epoch_len", "effective", "logged"}`;
//!   output `{"epoch"}`.
//! - `dsc.key-hash`: input `{"point_hex"}`; output `{"key_hash_hex"}`.
//! - `epoch.final`: input `{"net_hex", "anchors": [key_hex], "epoch",
//!   "roots": [envelope_hex]}`, the encoded `composite-key`s of the anchor
//!   set and signed `epoch-root` records in arrival order (records that do
//!   not check are ignored); output `{"final"}`, `null` or `{"root_hex",
//!   "state_hex", "count", "trust", "base"}`, `base` `null` when the root
//!   builds on no final epoch (LP-31-R40).
//! - `registry.id`: input `{"registration_hex"}`, a canonical
//!   `registration`; output `{"id_hex"}`.
//! - `registry.sum`: input `{"ids": [id_hex]}`, a set of registration IDs
//!   in any order; output `{"count", "sum_hex"}`.
//! - `registry.request`: input `{"request_hex"}`; output `{"op"}` for a
//!   valid `registry-request`, else the error `invalid-request`.
//! - `registry.response`: input `{"op", "response_hex"}`; output
//!   `{"status"}` for a well-formed answer to a request of `op`, else the
//!   error `invalid-response`.
//!
//! - `header.id`: input `{"header_hex"}`, a canonical `epoch-header`;
//!   output `{"id_hex"}`, its value ID (LP-31-R43).
//! - `epoch.first`: input `{"created", "epoch_len"}`; output `{"epoch"}`,
//!   the network's first epoch, else the error `no-epoch` (LP-31-R53).
//! - `history.root`: input `{"ids": [id_hex]}`, value IDs in epoch order;
//!   output `{"root_hex", "peaks": [hex]}` (LP-31-R49).
//! - `history.verify`: input `{"value_hex", "index", "count", "proof":
//!   [hex], "root_hex"}`; output `{"valid"}` (LP-31-R49).
//! - `round.proposer`: input `{"net_hex", "anchors", "epoch", "round"}`;
//!   output `{"proposer_hex"}`, else the error `empty-set` (LP-31-R45).
//! - `epoch.set`: input `{"anchors", "policy"}`; output `{"nodes": [hex],
//!   "quorum"}`, else the error `other-policy` (LP-31-R27).
//! - `epoch.certificate`: input `{"net_hex", "anchors", "policy",
//!   "header_hex", "records": [envelope_hex]}`, signed votes in any order;
//!   output `{"certificate"}`, `null` or `{"round", "signers": [hex]}`
//!   (LP-31-R28).
//! - `prove.check`: input `{"first", "epoch", "key_hex", "certified_hex",
//!   "value_hex", "latest_hex", "history": [hex], "siblings", "end"}`,
//!   headers as canonical `epoch-header`s; output `{"member"}`, plus
//!   `value_hex` for a member, else the codes of [`AgreementError::code`]
//!   (LP-31-R38).
//! - `proposal.check`: input `{"net_hex", "anchors", "record_hex"}`, a
//!   signed `registry-proposal`; output `{"epoch", "round", "valid_round",
//!   "value_hex", "anchor_hex"}`, `valid_round` `null` for a new value and
//!   `value_hex` the header's value ID, else the codes of
//!   [`AgreementError::code`] (LP-31-R26).
//! - `restart.check`: input `{"net_hex", "key_hex", "held": [hex], "shown":
//!   [hex]}`, the anchor's own key and the records of it it holds durably
//!   and is shown; output `{"passed", "failing": [index], "store":
//!   [index]}`, the positions in `shown` of the records that fail the peer
//!   vote check and of those of its key it does not hold (LP-31-R48).
//! - `restart.override`: input `{"net_hex", "key_hex", "signed": [hex],
//!   "not_own": [hex], "node_hex", "named": {"epoch", "round", "step"}}`, `step` one
//!   of `proposal`, `prevote` and `precommit`; output `{"after": {"epoch",
//!   "round", "step"}, "lock"}`, `lock` `null` or `{"epoch", "round",
//!   "value_hex"}`, else the error `wrong-override` (LP-31-R48).
//! - `inclusion.check`: input `{"c_hex", "earlier": [hex], "leaf"}`,
//!   `leaf` a hex value, `null` for no leaf; output `{"inclusion"}`, one of
//!   `taken`, `not-taken` and `other` (LP-31-R52).
//!
//! Entries may carry `issuer_hex`, and `registry.root` and `registry.prove`
//! may carry `revoked`: `[{"issuer_hex", "epoch"}]`.
//!
//! Errors: the codes of [`RegistryError::code`] and [`ProofError::code`],
//! and `invalid-input`.

use love_proto::{
    Record,
    records::{CompositeKey, EpochHeader, Registration, RegistryRequest, RegistryResponse},
};
use love_zk::{
    agreement::{self, AgreementError, History, Position, ProveAnswer, Step},
    carriage,
    epoch::{AnchorSet, Finality},
    registry::{Entry, NEVER, Registry, RegistryError},
    smt::{End, Proof, ProofError, Tree},
    state::State,
    synthetic,
};
use serde_json::{Value, json};

use crate::Registry as Ops;

/// Adds the LP-31 operations to `registry`.
pub fn register(registry: &mut Ops) {
    registry.register("registry.root", registry_root);
    registry.register("registry.state", registry_state);
    registry.register("registry.prove", registry_prove);
    registry.register("smt.verify", smt_verify);
    registry.register("registry.first-epoch", first_epoch);
    registry.register("dsc.key-hash", dsc_key_hash);
    registry.register("epoch.final", epoch_final);
    registry.register("registry.id", registration_id);
    registry.register("registry.sum", registry_sum);
    registry.register("registry.request", registry_request);
    registry.register("registry.response", registry_response);
    registry.register("header.id", header_id);
    registry.register("epoch.first", agreement_first_epoch);
    registry.register("history.root", history_root);
    registry.register("history.verify", history_verify);
    registry.register("round.proposer", round_proposer);
    registry.register("epoch.set", epoch_set);
    registry.register("epoch.certificate", epoch_certificate);
    registry.register("prove.check", prove_check);
    registry.register("proposal.check", proposal_check);
    registry.register("restart.check", restart_check);
    registry.register("restart.override", restart_override);
    registry.register("inclusion.check", inclusion_check);
}

const INVALID: &str = "invalid-input";

fn invalid() -> String {
    INVALID.to_owned()
}

fn uint(input: &Value, name: &str) -> Result<u64, String> {
    input.get(name).and_then(Value::as_u64).ok_or_else(invalid)
}

fn hex32(v: &Value) -> Result<[u8; 32], String> {
    v.as_str()
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(invalid)
}

fn digest(input: &Value, name: &str) -> Result<[u8; 32], String> {
    input.get(name).ok_or_else(invalid).and_then(hex32)
}

fn entry(v: &Value) -> Result<Entry, String> {
    let exp = match v.get("exp") {
        None => NEVER,
        Some(e) => e.as_u64().ok_or_else(invalid)?,
    };
    let issuer = v.get("issuer_hex").map(hex32).transpose()?;
    Ok(Entry {
        n_doc: digest(v, "n_doc_hex")?,
        c: digest(v, "c_hex")?,
        epoch: uint(v, "epoch")?,
        exp,
        issuer,
    })
}

fn code(e: RegistryError) -> String {
    e.code().to_owned()
}

fn tree(input: &Value) -> Result<Tree, String> {
    registry(input)?.tree(uint(input, "epoch")?).map_err(code)
}

fn registry(input: &Value) -> Result<Registry, String> {
    let mut reg = Registry::new(uint(input, "epoch_len")?).map_err(code)?;
    let entries = input
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    for e in entries {
        reg.insert(entry(e)?).map_err(code)?;
    }
    let revoked = match input.get("revoked") {
        None => &[][..],
        Some(r) => r.as_array().ok_or_else(invalid)?,
    };
    for r in revoked {
        reg.revoke(digest(r, "issuer_hex")?, uint(r, "epoch")?)
            .map_err(code)?;
    }
    Ok(reg)
}

fn registry_root(input: &Value) -> Result<Value, String> {
    let reg = registry(input)?;
    let epoch = uint(input, "epoch")?;
    let t = reg.tree(epoch).map_err(code)?;
    // An epoch with a tree has a start, so it has a state digest too.
    let state = reg.state(epoch).unwrap_or_default();
    Ok(json!({
        "root_hex": hex::encode(t.root()),
        "count": t.len(),
        "state_hex": hex::encode(state),
    }))
}

fn registry_state(input: &Value) -> Result<Value, String> {
    let mut state = State::new();
    for e in input
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?
    {
        state.add(&entry(e)?);
    }
    Ok(json!({
        "sum_hex": hex::encode(state.sum()),
        "state_hex": hex::encode(state.digest()),
    }))
}

fn registry_prove(input: &Value) -> Result<Value, String> {
    let t = tree(input)?;
    let p = t.prove(&digest(input, "key_hex")?);
    let end = match p.end {
        End::Empty => Value::Null,
        End::Leaf { key, value } => {
            json!({ "key_hex": hex::encode(key), "value_hex": hex::encode(value) })
        }
    };
    Ok(json!({
        "root_hex": hex::encode(t.root()),
        "siblings": p.siblings.iter().map(hex::encode).collect::<Vec<_>>(),
        "end": end,
    }))
}

fn smt_verify(input: &Value) -> Result<Value, String> {
    let siblings = input
        .get("siblings")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?
        .iter()
        .map(hex32)
        .collect::<Result<Vec<_>, _>>()?;
    let proof = Proof {
        siblings,
        end: end(input)?,
    };
    match proof.verify(&digest(input, "root_hex")?, &digest(input, "key_hex")?) {
        Ok(Some(v)) => Ok(json!({ "member": true, "value_hex": hex::encode(v) })),
        Ok(None) => Ok(json!({ "member": false })),
        Err(e @ ProofError::Invalid) => Err(e.code().to_owned()),
    }
}

fn first_epoch(input: &Value) -> Result<Value, String> {
    let reg = Registry::new(uint(input, "epoch_len")?).map_err(code)?;
    reg.first_epoch(uint(input, "effective")?, uint(input, "logged")?)
        .map(|epoch| json!({ "epoch": epoch }))
        .map_err(code)
}

fn dsc_key_hash(input: &Value) -> Result<Value, String> {
    input
        .get("point_hex")
        .and_then(Value::as_str)
        .and_then(|h| hex::decode(h).ok())
        .and_then(|p| synthetic::dsc_key_hash(&p))
        .map(|h| json!({ "key_hash_hex": hex::encode(h) }))
        .ok_or_else(invalid)
}

fn bytes(v: &Value) -> Result<Vec<u8>, String> {
    v.as_str()
        .and_then(|h| hex::decode(h).ok())
        .ok_or_else(invalid)
}

fn list<'a>(input: &'a Value, name: &str) -> Result<&'a Vec<Value>, String> {
    input
        .get(name)
        .and_then(Value::as_array)
        .ok_or_else(invalid)
}

fn anchors(input: &Value) -> Result<Vec<CompositeKey>, String> {
    list(input, "anchors")?
        .iter()
        .map(|k| bytes(k).and_then(|b| CompositeKey::decode(&b).map_err(|_| invalid())))
        .collect()
}

fn epoch_final(input: &Value) -> Result<Value, String> {
    let keys = anchors(input)?;
    let mut f = Finality::new(AnchorSet::new(&keys), digest(input, "net_hex")?);
    let epoch = uint(input, "epoch")?;
    let started = uint(input, "started")?;
    for r in list(input, "roots")? {
        // Records that do not check are ignored (LP-31-R28).
        let _ = f.add(&bytes(r)?, started);
    }
    // Records sent together, as in a roots answer (LP-31-R28, R36).
    if let Some(certs) = input.get("certificates") {
        for cert in certs.as_array().ok_or_else(invalid)? {
            let records = cert
                .as_array()
                .ok_or_else(invalid)?
                .iter()
                .map(bytes)
                .collect::<Result<Vec<_>, _>>()?;
            f.certify(epoch, &records, started);
        }
    }
    let out = f
        .final_root(epoch, uint(input, "trust")?)
        .map_or(Value::Null, |r| {
            json!({
                "root_hex": hex::encode(r.root),
                "state_hex": hex::encode(r.state),
                "count": r.count,
                "trust": r.trust,
                "base": r.base,
            })
        });
    Ok(json!({ "final": out }))
}

fn hex_field(input: &Value, name: &str) -> Result<Vec<u8>, String> {
    input.get(name).ok_or_else(invalid).and_then(bytes)
}

fn registration_id(input: &Value) -> Result<Value, String> {
    let reg =
        Registration::decode(&hex_field(input, "registration_hex")?).map_err(|_| invalid())?;
    Ok(json!({ "id_hex": hex::encode(carriage::registration_id(&reg)) }))
}

fn registry_sum(input: &Value) -> Result<Value, String> {
    let mut ids = list(input, "ids")?
        .iter()
        .map(hex32)
        .collect::<Result<Vec<_>, _>>()?;
    ids.sort_unstable();
    ids.dedup();
    Ok(json!({ "count": ids.len(), "sum_hex": hex::encode(carriage::sum(&ids)) }))
}

fn registry_request(input: &Value) -> Result<Value, String> {
    RegistryRequest::decode(&hex_field(input, "request_hex")?)
        .ok()
        .filter(carriage::valid_request)
        .map(|r| json!({ "op": r.op }))
        .ok_or_else(|| "invalid-request".to_owned())
}

fn registry_response(input: &Value) -> Result<Value, String> {
    let op = uint(input, "op")?;
    RegistryResponse::decode(&hex_field(input, "response_hex")?)
        .ok()
        .filter(|r| carriage::valid_response(op, r))
        .map(|r| json!({ "status": r.status }))
        .ok_or_else(|| "invalid-response".to_owned())
}

fn epoch_header(input: &Value, name: &str) -> Result<EpochHeader, String> {
    EpochHeader::decode(&hex_field(input, name)?).map_err(|_| invalid())
}

fn digests(input: &Value, name: &str) -> Result<Vec<[u8; 32]>, String> {
    list(input, name)?.iter().map(hex32).collect()
}

fn header_id(input: &Value) -> Result<Value, String> {
    let h = epoch_header(input, "header_hex")?;
    Ok(json!({ "id_hex": hex::encode(agreement::value_id(&h)) }))
}

fn agreement_first_epoch(input: &Value) -> Result<Value, String> {
    agreement::first_epoch(uint(input, "created")?, uint(input, "epoch_len")?)
        .map(|epoch| json!({ "epoch": epoch }))
        .ok_or_else(|| "no-epoch".to_owned())
}

fn history_root(input: &Value) -> Result<Value, String> {
    let mut h = History::new();
    for id in digests(input, "ids")? {
        h.push(&id);
    }
    Ok(json!({
        "root_hex": hex::encode(h.root()),
        "peaks": h.peaks().iter().map(hex::encode).collect::<Vec<_>>(),
    }))
}

fn history_verify(input: &Value) -> Result<Value, String> {
    let valid = agreement::history_verify(
        &digest(input, "value_hex")?,
        uint(input, "index")?,
        uint(input, "count")?,
        &digests(input, "proof")?,
        &digest(input, "root_hex")?,
    );
    Ok(json!({ "valid": valid }))
}

fn round_proposer(input: &Value) -> Result<Value, String> {
    let set = AnchorSet::new(&anchors(input)?);
    agreement::proposer(
        &set,
        &digest(input, "net_hex")?,
        uint(input, "epoch")?,
        uint(input, "round")?,
    )
    .map(|p| json!({ "proposer_hex": hex::encode(p) }))
    .ok_or_else(|| "empty-set".to_owned())
}

fn agreement_code(e: AgreementError) -> String {
    e.code().to_owned()
}

fn epoch_set(input: &Value) -> Result<Value, String> {
    let set =
        agreement::anchor_set(&anchors(input)?, uint(input, "policy")?).map_err(agreement_code)?;
    Ok(json!({
        "nodes": set.nodes().map(hex::encode).collect::<Vec<_>>(),
        "quorum": set.quorum(),
    }))
}

fn epoch_certificate(input: &Value) -> Result<Value, String> {
    let set = AnchorSet::new(&anchors(input)?);
    let records = list(input, "records")?
        .iter()
        .map(bytes)
        .collect::<Result<Vec<_>, _>>()?;
    let cert = agreement::certify(
        &set,
        uint(input, "policy")?,
        &digest(input, "net_hex")?,
        &epoch_header(input, "header_hex")?,
        &records,
    )
    .map_or(Value::Null, |c| {
        json!({
            "round": c.round,
            "signers": c.signers.iter().map(hex::encode).collect::<Vec<_>>(),
        })
    });
    Ok(json!({ "certificate": cert }))
}

fn end(input: &Value) -> Result<End, String> {
    Ok(match input.get("end").ok_or_else(invalid)? {
        Value::Null => End::Empty,
        e => End::Leaf {
            key: digest(e, "key_hex")?,
            value: digest(e, "value_hex")?,
        },
    })
}

fn prove_check(input: &Value) -> Result<Value, String> {
    let answer = ProveAnswer {
        value: epoch_header(input, "value_hex")?,
        latest: epoch_header(input, "latest_hex")?,
        history: digests(input, "history")?,
        proof: Proof {
            siblings: digests(input, "siblings")?,
            end: end(input)?,
        },
    };
    let out = agreement::check_prove(
        uint(input, "first")?,
        uint(input, "epoch")?,
        &digest(input, "key_hex")?,
        &epoch_header(input, "certified_hex")?,
        &answer,
    )
    .map_err(agreement_code)?;
    Ok(out.map_or_else(
        || json!({ "member": false }),
        |v| json!({ "member": true, "value_hex": hex::encode(v) }),
    ))
}

fn proposal_check(input: &Value) -> Result<Value, String> {
    let set = AnchorSet::new(&anchors(input)?);
    let p = agreement::check_proposal(
        &set,
        &digest(input, "net_hex")?,
        &hex_field(input, "record_hex")?,
    )
    .map_err(agreement_code)?;
    Ok(json!({
        "epoch": p.epoch,
        "round": p.round,
        "valid_round": p.valid_round,
        "value_hex": hex::encode(agreement::value_id(&p.value)),
        "anchor_hex": hex::encode(p.anchor),
    }))
}

/// The set holding `key_hex` alone.
fn own_set(input: &Value) -> Result<AnchorSet, String> {
    let key = CompositeKey::decode(&hex_field(input, "key_hex")?).map_err(|_| invalid())?;
    Ok(AnchorSet::new(&[key]))
}

fn records(input: &Value, name: &str) -> Result<Vec<Vec<u8>>, String> {
    list(input, name)?.iter().map(bytes).collect()
}

fn restart_check(input: &Value) -> Result<Value, String> {
    let shown = records(input, "shown")?;
    let check = agreement::peer_check(
        &own_set(input)?,
        &digest(input, "net_hex")?,
        &records(input, "held")?,
        &shown,
    );
    let at = |found: &[Vec<u8>]| -> Vec<usize> {
        (0..shown.len())
            .filter(|&i| found.contains(&shown[i]))
            .collect()
    };
    Ok(json!({
        "passed": check.failing.is_empty(),
        "failing": at(&check.failing),
        "store": at(&check.unheld),
    }))
}

fn position_json(p: Position) -> Value {
    json!({ "epoch": p.epoch, "round": p.round, "step": p.step.name() })
}

fn position(v: &Value) -> Result<Position, String> {
    let step = [Step::Proposal, Step::Prevote, Step::Precommit]
        .into_iter()
        .find(|s| v.get("step").and_then(Value::as_str) == Some(s.name()))
        .ok_or_else(invalid)?;
    Ok(Position {
        epoch: uint(v, "epoch")?,
        round: uint(v, "round")?,
        step,
    })
}

fn restart_override(input: &Value) -> Result<Value, String> {
    let named = position(input.get("named").ok_or_else(invalid)?)?;
    let r = agreement::resume(
        &own_set(input)?,
        &digest(input, "net_hex")?,
        &records(input, "signed")?,
        &records(input, "not_own")?,
        &digest(input, "node_hex")?,
        named,
    )
    .map_err(agreement_code)?;
    let lock = r.lock.map_or(Value::Null, |(epoch, round, value)| {
        json!({ "epoch": epoch, "round": round, "value_hex": hex::encode(value) })
    });
    Ok(json!({ "after": position_json(r.after), "lock": lock }))
}

fn inclusion_check(input: &Value) -> Result<Value, String> {
    let leaf = match input.get("leaf").ok_or_else(invalid)? {
        Value::Null => None,
        v => Some(hex32(v)?),
    };
    let i = agreement::inclusion(
        &digest(input, "c_hex")?,
        &digests(input, "earlier")?,
        leaf.as_ref(),
    );
    Ok(json!({ "inclusion": i.name() }))
}
