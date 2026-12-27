//! LP-51-R2: which of a shard's providers hold an inbox. Rendezvous
//! (highest random weight) hashing: every provider gets a score from the
//! inbox address and its node ID, and the ranking lists them by score. A
//! provider that joins or leaves moves only the inboxes where it ranks
//! near the top.

use love_crypto::hash::blake3_derive_key;
use love_proto::records::{NetworkId, NodeId};

use crate::{FETCH, REPLICAS, wire::Address};

const PLACEMENT: &str = "love 2026 mailbox placement";

/// The score of the provider `node` for the inbox `inbox` (LP-51-R2).
#[must_use]
pub fn score(net: &NetworkId, inbox: &Address, node: &NodeId) -> [u8; 32] {
    blake3_derive_key(PLACEMENT, &[&net[..], inbox, node].concat())
}

/// The ranking of `providers` for the inbox `inbox`: each provider once,
/// in descending order of score (LP-51-R2).
#[must_use]
pub fn rank(net: &NetworkId, inbox: &Address, providers: &[NodeId]) -> Vec<NodeId> {
    let mut scored: Vec<([u8; 32], NodeId)> = providers
        .iter()
        .map(|node| (score(net, inbox, node), *node))
        .collect();
    scored.sort_unstable_by(|a, b| b.cmp(a));
    scored.dedup();
    scored.into_iter().map(|(_, node)| node).collect()
}

/// The anchors a sender stores on when all of them accept: the first
/// [`REPLICAS`] of the ranking (LP-51-R3).
#[must_use]
pub fn replicas(ranking: &[NodeId]) -> &[NodeId] {
    &ranking[..ranking.len().min(REPLICAS)]
}

/// The anchors the owner fetches from: the first [`FETCH`] of the ranking
/// (LP-51-R4).
#[must_use]
pub fn fetch_set(ranking: &[NodeId]) -> &[NodeId] {
    &ranking[..ranking.len().min(FETCH)]
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: NetworkId = [7; 32];

    fn nodes(n: u8) -> Vec<NodeId> {
        (0..n).map(|i| [i; 32]).collect()
    }

    #[test]
    fn ranking_is_by_descending_score_and_deduplicated() {
        // spec: LP-51-R2
        let inbox = [9; 32];
        let mut providers = nodes(12);
        providers.push([3; 32]);
        let ranking = rank(&NET, &inbox, &providers);
        assert_eq!(ranking.len(), 12);
        let scores: Vec<_> = ranking.iter().map(|n| score(&NET, &inbox, n)).collect();
        assert!(scores.windows(2).all(|w| w[0] > w[1]));
        // The order of the input does not matter.
        let mut reversed = providers.clone();
        reversed.reverse();
        assert_eq!(rank(&NET, &inbox, &reversed), ranking);
        // Another inbox or network ranks differently.
        assert_ne!(rank(&NET, &[8; 32], &providers), ranking);
        assert_ne!(rank(&[6; 32], &inbox, &providers), ranking);
    }

    #[test]
    fn score_is_the_derivation_of_net_inbox_and_node() {
        // spec: LP-51-R2
        let mut material = vec![1; 32];
        material.extend([2; 32]);
        material.extend([3; 32]);
        assert_eq!(
            score(&[1; 32], &[2; 32], &[3; 32]),
            blake3_derive_key("love 2026 mailbox placement", &material)
        );
    }

    #[test]
    fn a_new_provider_moves_only_where_it_ranks() {
        // spec: LP-51-R2, LP-51-R4
        let providers = nodes(20);
        let newcomer = [200; 32];
        let mut grown = providers.clone();
        grown.push(newcomer);
        for i in 0..50_u8 {
            let inbox = [i; 32];
            let before = rank(&NET, &inbox, &providers);
            let mut after = rank(&NET, &inbox, &grown);
            after.retain(|n| *n != newcomer);
            assert_eq!(before, after);
        }
    }

    #[test]
    fn replica_and_fetch_sets() {
        // spec: LP-51-R3, LP-51-R4
        let ranking = nodes(8);
        assert_eq!(replicas(&ranking), &ranking[..3]);
        assert_eq!(fetch_set(&ranking), &ranking[..5]);
        let few = nodes(2);
        assert_eq!(replicas(&few), &few[..]);
        assert_eq!(fetch_set(&few), &few[..]);
        assert!(replicas(&[]).is_empty());
    }
}
