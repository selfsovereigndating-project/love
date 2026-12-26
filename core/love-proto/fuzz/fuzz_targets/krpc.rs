//! Any datagram as a KRPC message from a Mainline node (LP-21 §5.4): the
//! bencode decoder never panics, whatever it accepts encodes back to exactly
//! the input (it reads canonical bencode only), and reading a response out
//! of it never panics either.
#![no_main]

use libfuzzer_sys::fuzz_target;
use love_proto::endpoint::mainline::krpc;

fuzz_target!(|data: &[u8]| {
    if let Some(message) = krpc::decode(data) {
        assert_eq!(krpc::encode(&message), data);
        // The message's own transaction ID, so a response gets read.
        let tid = message.fixed(b"t").unwrap_or(*b"aa");
        if let Some(reply) = krpc::reply(&message, tid) {
            assert!(reply.nodes.len() * krpc::NODE_LEN <= data.len());
        }
    }
});
