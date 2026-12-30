//! Seeds for the `registry` fuzz target of `core/love-proto/fuzz`: a
//! request of each operation for the anchor the target uses, and a sum and
//! a fetch response. Written when `LOVE_WRITE_CORPUS` is set; otherwise
//! each seed is checked to decode as what it is.

use std::path::PathBuf;

use love_proto::{
    Record,
    records::{Header, Proof, Registration, RegistryRequest, RegistryResponse},
    schema::Bytes,
};
use love_zk::carriage::{op, status, valid_request};

#[cfg(test)]
fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../love-proto/fuzz/corpus/registry")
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

/// A request of each operation, `reg` the submit's registration.
#[cfg(test)]
fn requests(reg: &Registration) -> [(&'static str, RegistryRequest); 6] {
    let range = |op| RegistryRequest {
        epoch: Some(1001),
        prefix: Some([0; 32]),
        bits: Some(0),
        ..request(op)
    };
    [
        (
            "submit",
            RegistryRequest {
                reg: Some(reg.clone()),
                ..request(op::SUBMIT)
            },
        ),
        ("sum", range(op::SUM)),
        (
            "fetch",
            RegistryRequest {
                after: Some([7; 32]),
                as_of: None,
                ..range(op::FETCH)
            },
        ),
        (
            "roots",
            RegistryRequest {
                epoch: Some(1000),
                ..request(op::ROOTS)
            },
        ),
        (
            "vote",
            RegistryRequest {
                vote: Some(Bytes(vec![0; 88])),
                ..request(op::VOTE)
            },
        ),
        (
            "prove",
            RegistryRequest {
                epoch: Some(1000),
                key: Some([1; 32]),
                ..request(op::PROVE)
            },
        ),
    ]
}

#[test]
fn fuzz_corpus_holds_every_seed() {
    let reg = Registration {
        hdr: Header {
            v: 1,
            net: [0x4c; 32],
            seq: 0,
            exp: None,
        },
        epoch: 1001,
        n_doc: [1; 32],
        c: [2; 32],
        issuer: None,
        reg: Proof {
            sys: 0,
            pi: Bytes(vec![0; 64]),
        },
    };
    let requests = requests(&reg);
    let ok = RegistryResponse {
        status: status::OK,
        count: None,
        sum: None,
        regs: None,
        more: None,
        votes: None,
        siblings: None,
        leaf_key: None,
        leaf_value: None,
    };
    let responses = [
        (
            "summed",
            RegistryResponse {
                count: Some(1),
                sum: Some([3; 32]),
                ..ok.clone()
            },
        ),
        (
            "page",
            RegistryResponse {
                regs: Some(vec![reg]),
                more: Some(false),
                ..ok
            },
        ),
    ];
    if std::env::var_os("LOVE_WRITE_CORPUS").is_some() {
        std::fs::create_dir_all(dir()).unwrap();
        for (name, r) in &requests {
            std::fs::write(dir().join(format!("{name}.cbor")), r.encode()).unwrap();
        }
        for (name, r) in &responses {
            std::fs::write(dir().join(format!("{name}.cbor")), r.encode()).unwrap();
        }
    }
    for (name, r) in requests {
        assert!(valid_request(&r), "{name}");
        let seed = std::fs::read(dir().join(format!("{name}.cbor"))).unwrap();
        assert_eq!(RegistryRequest::decode(&seed), Ok(r), "{name}");
    }
    for (name, r) in responses {
        let seed = std::fs::read(dir().join(format!("{name}.cbor"))).unwrap();
        assert_eq!(RegistryResponse::decode(&seed), Ok(r), "{name}");
    }
}
