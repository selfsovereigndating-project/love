//! Any input as a DHT request, and as the answer to each operation: the
//! decoders never panic, and whatever they accept encodes back to exactly
//! the input (LP-21-R9 to R11), so a message has one byte form.
#![no_main]

use libfuzzer_sys::fuzz_target;
use love_proto::dht::{Op, Request, Response};

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = Request::decode(data) {
        assert_eq!(r.encode(), data);
    }
    for op in [Op::Ping, Op::FindNode, Op::Get, Op::Put] {
        if let Ok(r) = Response::decode(op, data) {
            assert_eq!(r.encode(), data, "{op:?}");
        }
    }
});
