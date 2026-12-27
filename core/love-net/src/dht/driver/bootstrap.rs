//! Bootstrap (LP-21 §6): join the DHT from the genesis list, the address
//! book, an invite, the DNS seeds and the rendezvous list, in that order,
//! and keep the servers that answered.

use love_proto::{
    bootstrap::{AddressBook, Entry, MIN_ANSWERED, best_list, seed_entries, seeds, target},
    records::NodeId,
};

use super::{Driver, Wire};
use crate::bootstrap::{Fallback, Joined, NoDns, NoMainline, Rendezvous, Txt};

impl<W: Wire> Driver<W> {
    /// Join the DHT from the `genesis` list, the address book and the
    /// `invite` (LP-21-R49), as [`Self::join_with`] with no DNS seeds and
    /// no rendezvous list. Returns how many entries answered.
    pub async fn join(&self, book: &mut AddressBook, invite: &[Entry], genesis: &[Entry]) -> usize {
        let fallback = Fallback {
            seeds: &[],
            dns: &NoDns,
            rendezvous: None,
            mainline: &mut NoMainline,
        };
        self.join_with(book, invite, genesis, fallback)
            .await
            .answered
    }

    /// Join the DHT (LP-21-R49): ping the entries of the `genesis` list, then
    /// those of the address book, the latest first; then, each only while
    /// fewer than [`MIN_ANSWERED`] entries have answered, those of the
    /// `invite`, those of each DNS seed of `fallback` in turn (LP-21-R53)
    /// and those of the valid rendezvous list with the highest `seq`
    /// (LP-21-R55). After each source it looks up this node's own ID
    /// through those that answered. The genesis list goes first so that its
    /// servers enter the routing table before any other source can fill
    /// it. No entry is pinged twice, nor one of this node. Afterwards the
    /// servers that answered go into `book` ([`Self::learn`]).
    pub async fn join_with<T: Txt, R: Rendezvous>(
        &self,
        book: &mut AddressBook,
        invite: &[Entry],
        genesis: &[Entry],
        fallback: Fallback<'_, T, R>,
    ) -> Joined {
        let stored: Vec<Entry> = book.entries().iter().map(|(e, _)| e.clone()).collect();
        let mut pinged: Vec<NodeId> = vec![self.dht().table().own()];
        let mut answered = self.ping_new(genesis, &mut pinged).await;
        answered += self.ping_new(&stored, &mut pinged).await;
        if answered < MIN_ANSWERED {
            answered += self.ping_new(invite, &mut pinged).await;
        }
        // Only the names LP-21-R53 allows are looked up, whatever was passed.
        for name in &seeds(fallback.seeds) {
            if answered >= MIN_ANSWERED {
                break;
            }
            let found = seed_entries(&fallback.dns.txt(name).await, book.devnet());
            answered += self.ping_new(&found, &mut pinged).await;
        }
        let mut list = None;
        if let Some((net, key)) = fallback.rendezvous.filter(|_| answered < MIN_ANSWERED) {
            let items = fallback.mainline.items(&target(&key, &net)).await;
            if let Some((found, item)) = best_list(&items, &key, &net, book.devnet(), self.now()) {
                answered += self.ping_new(&found.anchors, &mut pinged).await;
                list = Some(item);
            }
        }
        self.learn(book);
        Joined { answered, list }
    }

    /// Ping the entries of `source` whose node is not in `pinged`, adding
    /// them to it, then look up this node's own ID through those that
    /// answered. Returns how many answered.
    async fn ping_new(&self, source: &[Entry], pinged: &mut Vec<NodeId>) -> usize {
        let seeds: Vec<_> = source
            .iter()
            .filter_map(Entry::contact)
            .filter(|seed| {
                let new = !pinged.contains(&seed.node);
                pinged.push(seed.node);
                new
            })
            .collect();
        if seeds.is_empty() {
            0
        } else {
            self.bootstrap(&seeds).await
        }
    }

    /// Put every server that answered this node at a direct address into
    /// `book`, at that address and with the time it last answered, whether
    /// or not the routing table holds it (LP-21-R51); the book's limits
    /// decide which stay. Returns how many it added. The driver does not
    /// hold the book: [`Self::join`] calls this, and whoever holds the book
    /// MUST also call it after every other lookup (LP-21-R51).
    pub fn learn(&self, book: &mut AddressBook) -> usize {
        let mut answered: Vec<(Entry, u64)> = super::lock(&self.answered_at)
            .values()
            .filter_map(|(c, seen)| Some((Entry::from_contact(c, book.devnet())?, *seen)))
            .collect();
        // Oldest first, so that each later answer may replace it.
        answered.sort_by_key(|(_, seen)| *seen);
        let asn = |ip| self.asn.asn(ip);
        answered
            .into_iter()
            .filter(|(entry, seen)| book.learn(entry.clone(), *seen, &asn))
            .count()
    }
}
