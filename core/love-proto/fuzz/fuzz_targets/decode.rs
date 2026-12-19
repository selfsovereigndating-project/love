//! Any input: the decoder never panics, an accepted item has exactly the
//! input as its encoding (LP-10-R1 to R8), and so does every accepted record
//! (LP-10-R9).
#![no_main]

use libfuzzer_sys::fuzz_target;
use love_proto::records::{RECORD_NAMES, decode_named};

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = love_proto::decode(data) {
        assert_eq!(love_proto::encode(&v), data);
    }
    for name in RECORD_NAMES {
        if let Some(Ok(out)) = decode_named(name, data) {
            assert_eq!(out, data, "{name}");
        }
    }
});
