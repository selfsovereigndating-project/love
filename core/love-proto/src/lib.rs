//! Love wire records (P1.DATA.1, LP-10).
//!
//! - [`value`] holds the CBOR data model Love uses: unsigned and negative
//!   integers, byte and text strings, arrays, maps, booleans and null. No
//!   floats, tags or indefinite lengths.
//! - [`codec`] holds the deterministic encoder and the decoder that rejects
//!   every non-canonical input (LP-10 §1), so one record has one byte form.
//! - [`cose`] holds the `COSE_Sign1` and `COSE_Encrypt0` envelopes that sign
//!   and seal records, with the record type bound in (LP-10 §2, §3).
//! - [`anchor`] measures and decides the anchor role (LP-21 §7).
//! - [`bootstrap`] checks bootstrap entries and invites and keeps the
//!   address book (LP-21 §6).
//! - [`dht`] holds the LP-21 DHT wire rules: node IDs, keys, distance,
//!   address groups and the request and response messages.
//! - [`endpoint`] checks and signs endpoint records (LP-21 §5).
//! - [`webtransport`] derives the outer WebTransport certificate of an
//!   anchor (LP-20 browser carriers).
//! - [`lifetime`] decides expiry, replacement and tombstones (LP-10 §5).
//! - [`schema`] holds the traits and readers the generated types use.
//! - [`records`] holds the Rust types generated from the CDDL in the LPs by
//!   `tools/cddl_gen.py`; do not edit it by hand.

pub mod anchor;
pub mod bootstrap;
pub mod codec;
pub mod cose;
pub mod dht;
pub mod endpoint;
pub mod lifetime;
pub mod records;
pub mod schema;
pub mod value;

pub use codec::{DecodeError, decode, encode};
pub use schema::{Record, SchemaError};
pub use value::Value;
pub mod transport;
pub mod webtransport;
