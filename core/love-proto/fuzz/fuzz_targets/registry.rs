//! Any input as a registry request to an anchor and as a registry response
//! (LP-31-R31 to R38): nothing panics; a request or response that decodes
//! encodes back to itself; an anchor answers exactly the valid requests,
//! with a response that is valid for their operation.
#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use love_proto::{
    Record,
    records::{Registration, RegistryRequest, RegistryResponse},
};
use love_zk::{
    carriage::{Anchor, MAX_REQUEST, valid_request, valid_response},
    epoch::{AnchorSet, Finality},
    registry::{Entry, NEVER, Registry},
};

/// The seeds' epoch length and network.
const E: u64 = 15;
const NET: [u8; 32] = [0x4c; 32];

fuzz_target!(|data: &[u8]| {
    // Times around the seeds' epoch 1000, picked by the input's length.
    let now = 1000 * E + (data.len() as u64 % 4) * E;
    let mut anchor = Anchor::new(
        [0xa1; 32],
        vec![[0xa2; 32], [0xa3; 32]],
        Registry::new(E).unwrap(),
        Finality::new(AnchorSet::new(&[]), NET),
        BTreeMap::new(),
        1000,
        (
            Box::new(|r: &Registration, _| {
                (r.reg.sys == 0).then_some(Entry {
                    n_doc: r.n_doc,
                    c: r.c,
                    epoch: r.epoch,
                    exp: NEVER,
                    issuer: None,
                })
            }),
            Box::new(|_, _| None),
            Box::new(|_| 3),
        ),
    );
    if let Ok(request) = RegistryRequest::decode(data) {
        assert_eq!(RegistryRequest::decode(&request.encode()).as_ref(), Ok(&request));
        let valid = valid_request(&request) && data.len() <= MAX_REQUEST;
        let (answer, _) = anchor.handle(&request, now);
        assert_eq!(answer.is_some(), valid);
        if let Some(answer) = answer {
            assert!(valid_response(request.op, &answer));
        }
        // A second time: a held submit takes its own path.
        assert_eq!(anchor.handle(&request, now).0.is_some(), valid);
    }
    if let Ok(response) = RegistryResponse::decode(data) {
        assert_eq!(RegistryResponse::decode(&response.encode()), Ok(response));
    }
});

