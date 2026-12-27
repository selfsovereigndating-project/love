//! Helpers shared by the unit tests.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
};

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_proto::{
    cose,
    records::{CompositeKey, MailboxEnvelope, NetworkId, NodeId, Timestamp},
    schema::Bytes,
};

use crate::{
    client::Courier,
    store::{Limits, Mailboxes, Open},
    wire::{Address, InboxKey},
};

pub const NET: NetworkId = [0x4c; 32];
pub const NOW: Timestamp = 1_800_000_000;

pub type Key = CompositeSigningKey<SoftwareEcdsa>;

pub fn signing(alg: CompositeAlg, seed: u8) -> Key {
    let mut scalar = vec![seed; (alg.curve().point_len() - 1) / 2];
    scalar[0] = 1;
    CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[seed; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
    )
    .unwrap()
}

pub fn record_key(key: &Key) -> CompositeKey {
    let pk = key.public_key();
    CompositeKey {
        alg: cose::sig_alg_id(pk.alg()),
        pk: Bytes(pk.as_bytes().to_vec()),
    }
}

pub fn inbox(seed: u8) -> InboxKey<SoftwareEcdsa> {
    InboxKey::new(NET, signing(CompositeAlg::MlDsa65P384, seed)).unwrap()
}

pub fn envelope(to: Address, exp: Timestamp, len: usize, fill: u8) -> MailboxEnvelope {
    MailboxEnvelope {
        to,
        exp,
        body: Bytes(vec![fill; len]),
    }
}

/// How an anchor of a [`Net`] behaves.
#[derive(Clone, Debug)]
pub enum Behaviour {
    /// Answers as [`Mailboxes`] does.
    Honest,
    /// Cannot be reached.
    Offline,
    /// Answers with these bytes, whatever the request.
    Answers(Vec<u8>),
}

/// Anchors in one process, with a clock.
pub struct Net {
    pub now: Cell<Timestamp>,
    pub anchors: RefCell<HashMap<NodeId, Mailboxes>>,
    pub behaviour: RefCell<HashMap<NodeId, Behaviour>>,
    pub sent: RefCell<Vec<(NodeId, Vec<u8>)>>,
}

impl Net {
    pub fn new(nodes: &[NodeId]) -> Self {
        Self {
            now: Cell::new(NOW),
            anchors: RefCell::new(
                nodes
                    .iter()
                    .map(|n| (*n, Mailboxes::new(NET, *n, Limits::default())))
                    .collect(),
            ),
            behaviour: RefCell::new(HashMap::new()),
            sent: RefCell::new(Vec::new()),
        }
    }

    pub fn set(&self, node: NodeId, behaviour: Behaviour) {
        self.behaviour.borrow_mut().insert(node, behaviour);
    }

    pub fn held(&self, node: &NodeId) -> usize {
        self.anchors.borrow()[node].len()
    }
}

impl Courier for Net {
    async fn send(&self, to: &NodeId, request: &[u8]) -> Option<Vec<u8>> {
        self.sent.borrow_mut().push((*to, request.to_vec()));
        let behaviour = self.behaviour.borrow().get(to).cloned();
        match behaviour.unwrap_or(Behaviour::Honest) {
            Behaviour::Honest => {
                self.anchors
                    .borrow_mut()
                    .get_mut(to)?
                    .handle(request, None, &Open, self.now.get())
            }
            Behaviour::Offline => None,
            Behaviour::Answers(bytes) => Some(bytes),
        }
    }
}
