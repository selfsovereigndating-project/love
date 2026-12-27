//! Love discovery (LP-40).
//!
//! - [`cell`] turns locations into coarse H3 cells, checks the cells in card
//!   stubs, maps cells to shards and distances to buckets (LP-40 §2).
//! - [`provider`] signs, checks, stores, publishes and finds shard provider
//!   records: which anchors serve a shard (LP-40 §3).

pub mod cell;
pub mod provider;
