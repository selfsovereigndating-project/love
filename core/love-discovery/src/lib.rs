//! Love discovery (LP-40).
//!
//! - [`cell`] turns locations into coarse H3 cells, checks the cells in card
//!   stubs, maps cells to shards and distances to buckets (LP-40 §2).

pub mod cell;
