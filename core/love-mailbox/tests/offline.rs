//! P1.MSG.1 acceptance, simulated with accelerated time: delivery survives
//! the target being offline for 7 days while the shard's providers change.
//!
//! Twelve anchors provide the owner's shard. A sender delivers on day 0,
//! when the owner is offline. On day 1 two of the three anchors holding
//! the envelopes leave the shard, taking their copies, and a sender that
//! has not noticed finds them unreachable; on day 2 three new
//! anchors join; on day 3 more envelopes arrive, placed by the new
//! ranking. On day 7 the owner comes back, ranks the providers it finds
//! then, and fetches everything: from the one surviving old replica and
//! from the new anchors. An envelope nobody fetches is gone after 30 days.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
};

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_mailbox::{
    client::{Courier, Owner, deliver},
    place::{rank, replicas},
    store::{Limits, Mailboxes, Open},
    wire::{InboxKey, Signer},
};
use love_proto::{
    records::{MailboxEnvelope, NetworkId, NodeId, Timestamp},
    schema::Bytes,
};

const NET: NetworkId = [0x4c; 32];
const DAY: u64 = 24 * 3600;
const START: Timestamp = 1_800_000_000;

/// Anchors in one process, on a clock the test moves forward.
struct Shard {
    now: Cell<Timestamp>,
    anchors: RefCell<HashMap<NodeId, Mailboxes>>,
}

impl Shard {
    fn join(&self, node: NodeId) {
        self.anchors
            .borrow_mut()
            .insert(node, Mailboxes::new(NET, node, Limits::default()));
    }

    /// The anchor stops providing the shard and drops what it holds.
    fn leave(&self, node: &NodeId) {
        self.anchors.borrow_mut().remove(node);
    }

    fn providers(&self) -> Vec<NodeId> {
        self.anchors.borrow().keys().copied().collect()
    }

    /// Every anchor drops what expired, as it would on its next request.
    fn tick(&self, days: u64) {
        self.now.set(self.now.get() + days * DAY);
        for m in self.anchors.borrow_mut().values_mut() {
            m.expire(self.now.get());
        }
    }

    fn held(&self) -> usize {
        self.anchors.borrow().values().map(Mailboxes::len).sum()
    }
}

impl Courier for Shard {
    async fn send(&self, to: &NodeId, request: &[u8]) -> Option<Vec<u8>> {
        let now = self.now.get();
        self.anchors
            .borrow_mut()
            .get_mut(to)?
            .handle(request, None, &Open, now)
    }
}

#[cfg(test)]
fn inbox_key() -> InboxKey<SoftwareEcdsa> {
    let alg = CompositeAlg::MlDsa65P384;
    let mut scalar = vec![5; 48];
    scalar[0] = 1;
    let signing = CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[5; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
    )
    .unwrap();
    InboxKey::new(NET, signing).unwrap()
}

fn envelope(key: &dyn Signer, exp: Timestamp, fill: u8) -> MailboxEnvelope {
    MailboxEnvelope {
        to: key.address(),
        exp,
        body: Bytes(vec![fill; 8192]),
    }
}

#[tokio::test]
async fn delivery_survives_the_target_offline_for_7_days() {
    // spec: LP-51-R2, LP-51-R3, LP-51-R4, LP-51-R12, LP-51-R13, LP-51-R14, LP-51-R15, LP-51-R17
    let key = inbox_key();
    let shard = Shard {
        now: Cell::new(START),
        anchors: RefCell::new(HashMap::new()),
    };
    for i in 1..=12 {
        shard.join([i; 32]);
    }

    // Day 0: the owner is offline; a sender delivers three envelopes.
    let ranking = rank(&NET, &key.address(), &shard.providers());
    let early: Vec<_> = (1..=3)
        .map(|i| envelope(&key, START + 30 * DAY, i))
        .collect();
    for e in &early {
        assert_eq!(deliver(&shard, &ranking, e).await, replicas(&ranking));
    }

    // Day 1: two of the three anchors holding them leave.
    shard.tick(1);
    shard.leave(&ranking[0]);
    shard.leave(&ranking[1]);
    // A sender with yesterday's view finds those two gone and stores on
    // the next two.
    let stale = envelope(&key, shard.now.get() + 30 * DAY, 6);
    assert_eq!(
        deliver(&shard, &ranking[..4], &stale).await,
        ranking[2..4].to_vec()
    );

    // Day 2: three anchors join, wherever they rank.
    shard.tick(1);
    for i in 101..=103 {
        shard.join([i; 32]);
    }

    // Day 3: more envelopes, placed by the ranking of the day.
    shard.tick(1);
    let ranking = rank(&NET, &key.address(), &shard.providers());
    let late: Vec<_> = (4..=5)
        .map(|i| envelope(&key, shard.now.get() + 30 * DAY, i))
        .collect();
    for e in &late {
        assert_eq!(deliver(&shard, &ranking, e).await.len(), 3);
    }

    // Day 7: the owner comes back and finds everything.
    shard.tick(4);
    let ranking = rank(&NET, &key.address(), &shard.providers());
    let mut owner = Owner::new();
    let batch = owner.fetch(&shard, &key, &ranking, shard.now.get()).await;
    let mut got = batch.envelopes.clone();
    got.sort_by_key(|e| e.body.0[0]);
    let mut sent = early.clone();
    sent.extend(late);
    sent.push(stale);
    assert_eq!(got, sent);
    assert!(!batch.more);
    // Acks empty every anchor of the inbox.
    owner.ack(&shard, &key, &batch, shard.now.get()).await;
    assert_eq!(shard.held(), 0);
    let again = owner.fetch(&shard, &key, &ranking, shard.now.get()).await;
    assert!(again.envelopes.is_empty());

    // An envelope never fetched stays 30 days, then is gone everywhere.
    let unread = envelope(&key, shard.now.get() + 30 * DAY, 9);
    assert_eq!(deliver(&shard, &ranking, &unread).await.len(), 3);
    shard.tick(29);
    assert_eq!(shard.held(), 3);
    shard.tick(1);
    assert_eq!(shard.held(), 0);
}
