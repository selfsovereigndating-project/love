//! Bootstrap (LP-21 §6): join the DHT from the address book, an invite and
//! the genesis list, in that order, and keep the servers that answered.

use love_proto::{
    bootstrap::{AddressBook, Entry, MIN_ANSWERED},
    records::NodeId,
};

use super::{Driver, Wire};

impl<W: Wire> Driver<W> {
    /// Join the DHT (LP-21-R49): ping the entries of the `genesis` list, then
    /// those of the address book, the latest first, then those of the
    /// `invite` while fewer than [`MIN_ANSWERED`] entries have answered;
    /// after each source, look up this node's own ID through those that
    /// answered. The genesis list goes first so that its servers enter the
    /// routing table before any other source can fill it. No
    /// entry is pinged twice, nor one of this node. Afterwards the servers
    /// that answered go into `book` ([`Self::learn`]). Returns how many
    /// entries answered: the bootstrap succeeded if any did.
    pub async fn join(&self, book: &mut AddressBook, invite: &[Entry], genesis: &[Entry]) -> usize {
        let stored: Vec<Entry> = book.entries().iter().map(|(e, _)| e.clone()).collect();
        let mut pinged: Vec<NodeId> = vec![self.dht().table().own()];
        let mut answered = 0;
        for (source, always) in [(genesis, true), (stored.as_slice(), true), (invite, false)] {
            if !always && answered >= MIN_ANSWERED {
                continue;
            }
            let seeds: Vec<_> = source
                .iter()
                .filter_map(Entry::contact)
                .filter(|seed| {
                    let new = !pinged.contains(&seed.node);
                    pinged.push(seed.node);
                    new
                })
                .collect();
            if !seeds.is_empty() {
                answered += self.bootstrap(&seeds).await;
            }
        }
        self.learn(book);
        answered
    }

    /// Put every server in the routing table, each of which answered this
    /// node at a direct address, into `book`, each with the time it last
    /// answered (LP-21-R51). Returns how many it added. The driver does not
    /// hold the book: [`Self::join`] calls this, and whoever holds the book
    /// MUST also call it after every other lookup (LP-21-R51).
    pub fn learn(&self, book: &mut AddressBook) -> usize {
        let contacts = {
            let dht = self.dht();
            dht.table().closest(&dht.table().own(), usize::MAX)
        };
        let answered: Vec<(Entry, u64)> = {
            let mut at = super::lock(&self.answered_at);
            at.retain(|node, _| contacts.iter().any(|c| c.node == *node));
            contacts
                .iter()
                .filter_map(|c| Entry::from_contact(c, book.devnet()).zip(at.get(&c.node).copied()))
                .collect()
        };
        let asn = |ip| self.asn.asn(ip);
        answered
            .into_iter()
            .filter(|(entry, seen)| book.learn(entry.clone(), *seen, &asn))
            .count()
    }
}
