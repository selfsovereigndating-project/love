//! Seeds for the `mailbox` fuzz target of `core/love-proto/fuzz`: a store,
//! a fetch and an ack for the network and anchor the target uses, and a
//! response of each kind. Written when `LOVE_WRITE_CORPUS` is set
//! (signatures are randomized, so the fetch and ack change); otherwise each
//! seed is checked to decode as what it is.

use std::path::PathBuf;

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_mailbox::wire::{InboxKey, Op, Request, Response, Signer, id};
use love_proto::{records::MailboxEnvelope, schema::Bytes};

const NOW: u64 = 1_800_000_000;
const ANCHOR: [u8; 32] = [0xa1; 32];

#[cfg(test)]
fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../love-proto/fuzz/corpus/mailbox")
}

#[cfg(test)]
fn inbox_key() -> InboxKey<SoftwareEcdsa> {
    let alg = CompositeAlg::MlDsa65P384;
    let mut scalar = vec![7; 48];
    scalar[0] = 1;
    let signing = CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[7; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
    )
    .unwrap();
    InboxKey::new([0x4c; 32], signing).unwrap()
}

#[test]
fn fuzz_corpus_holds_every_seed() {
    let key = inbox_key();
    let envelope = MailboxEnvelope {
        to: key.address(),
        exp: NOW + 3600,
        body: Bytes(vec![0x5a; 2048]),
    };
    let requests = [
        ("store", Request::Store(envelope.clone())),
        ("fetch", Request::Fetch(key.auth(&ANCHOR, NOW).unwrap())),
        (
            "ack",
            Request::Ack(key.auth(&ANCHOR, NOW).unwrap(), vec![id(&envelope)]),
        ),
    ];
    let responses = [
        ("stored", Op::Store, Response::Stored(id(&envelope))),
        (
            "envelopes",
            Op::Fetch,
            Response::Envelopes(vec![envelope.clone()], true),
        ),
        ("deleted", Op::Ack, Response::Deleted(1)),
        ("full", Op::Store, Response::Full),
    ];
    let write = std::env::var_os("LOVE_WRITE_CORPUS").is_some();
    if write {
        std::fs::create_dir_all(dir()).unwrap();
        for (name, request) in &requests {
            std::fs::write(dir().join(format!("{name}.cbor")), request.encode()).unwrap();
        }
        for (name, _, response) in &responses {
            std::fs::write(dir().join(format!("{name}.cbor")), response.encode()).unwrap();
        }
    }
    for (name, request) in requests {
        let seed = std::fs::read(dir().join(format!("{name}.cbor"))).unwrap();
        assert_eq!(Request::decode(&seed).unwrap().op(), request.op(), "{name}");
    }
    for (name, op, response) in responses {
        let seed = std::fs::read(dir().join(format!("{name}.cbor"))).unwrap();
        assert_eq!(Response::decode(op, &seed), Ok(response), "{name}");
    }
}
