//! Any input as a mailbox request to an anchor and as a response to each
//! operation (LP-51 §3, §4): nothing panics; a request that decodes
//! encodes back to itself (LP-51-R9) and gets an answer that decodes as a
//! response to its operation (LP-51-R11); a response that decodes encodes
//! back to itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use love_mailbox::{
    store::{Limits, Mailboxes, Open},
    wire::{Op, Request, Response},
};

fuzz_target!(|data: &[u8]| {
    // Times near the seeds' envelopes, picked by the input's length.
    let now = 1_800_000_000 + (data.len() as u64 % 4) * 1000;
    let mut anchor = Mailboxes::new([0x4c; 32], [0xa1; 32], Limits::default());
    if let Ok(request) = Request::decode(data) {
        assert_eq!(Request::decode(&request.encode()).as_ref(), Ok(&request));
        let answer = anchor.handle(data, None, &Open, now);
        let answer = answer.expect("a valid request gets an answer");
        assert!(Response::decode(request.op(), &answer).is_ok());
        // A second time: duplicates and acked IDs take their own paths.
        assert!(anchor.handle(data, None, &Open, now).is_some());
    } else {
        assert_eq!(anchor.handle(data, None, &Open, now), None);
    }
    for op in [Op::Store, Op::Fetch, Op::Ack] {
        if let Ok(response) = Response::decode(op, data) {
            assert_eq!(Response::decode(op, &response.encode()), Ok(response));
        }
    }
});
