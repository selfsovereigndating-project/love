use love_proto::records::MailboxEnvelope;

use super::*;
use crate::{
    place::rank,
    testing::{Behaviour, NET, NOW, Net, envelope, inbox},
    wire::{Address, Signer},
};

fn nodes(n: u8) -> Vec<NodeId> {
    (1..=n).map(|i| [i; 32]).collect()
}

/// A signer that cannot sign.
struct Broken(Address);

impl Signer for Broken {
    fn address(&self) -> Address {
        self.0
    }

    fn auth(&self, _: &NodeId, _: Timestamp) -> Option<Vec<u8>> {
        None
    }
}

fn ops(net: &Net) -> Vec<(NodeId, Op)> {
    net.sent
        .borrow()
        .iter()
        .map(|(n, r)| (*n, Request::decode(r).unwrap().op()))
        .collect()
}

#[tokio::test]
async fn a_sender_stores_on_the_first_three_that_accept() {
    // spec: LP-51-R3
    let key = inbox(1);
    let ranking = rank(&NET, &key.address(), &nodes(6));
    let net = Net::new(&ranking);
    let e = envelope(key.address(), NOW + 100, 2048, 1);
    assert_eq!(deliver(&net, &ranking, &e).await, ranking[..3].to_vec());
    for node in &ranking[3..] {
        assert_eq!(net.held(node), 0);
    }
    // No more requests than needed.
    assert_eq!(net.sent.borrow().len(), 3);
}

#[tokio::test]
async fn a_sender_walks_down_the_ranking() {
    // spec: LP-51-R3, LP-51-R11
    let key = inbox(1);
    let ranking = rank(&NET, &key.address(), &nodes(6));
    let net = Net::new(&ranking);
    let e = envelope(key.address(), NOW + 100, 2048, 1);
    net.set(ranking[0], Behaviour::Offline);
    // A receipt for another envelope does not count.
    net.set(
        ranking[1],
        Behaviour::Answers(Response::Stored([0; 32]).encode()),
    );
    net.set(ranking[2], Behaviour::Answers(b"junk".to_vec()));
    net.set(ranking[3], Behaviour::Answers(Response::Full.encode()));
    assert_eq!(deliver(&net, &ranking, &e).await, ranking[4..].to_vec());
    // A ranking that names an anchor twice still gets three anchors.
    let net = Net::new(&ranking);
    let twice = [ranking[0], ranking[0], ranking[1], ranking[2]];
    assert_eq!(deliver(&net, &twice, &e).await, ranking[..3].to_vec());
    // A receipt longer than a response may be is ignored.
    let mut long = Response::Stored(id(&e)).encode();
    long.resize(crate::MAX_RESPONSE as usize + 1, 0);
    net.set(ranking[3], Behaviour::Answers(long));
    assert!(deliver(&net, &ranking[3..4], &e).await.is_empty());
    // No anchor at all.
    assert!(deliver(&net, &[], &e).await.is_empty());
    // An anchor the courier does not know.
    assert!(deliver(&net, &[[0xee; 32]], &e).await.is_empty());
}

#[tokio::test]
async fn the_owner_fetches_from_five_and_acks_everywhere() {
    // spec: LP-51-R4, LP-51-R17
    let key = inbox(1);
    let ranking = rank(&NET, &key.address(), &nodes(8));
    let net = Net::new(&ranking);
    let a = envelope(key.address(), NOW + 100, 2048, 1);
    let b = envelope(key.address(), NOW + 100, 2048, 2);
    deliver(&net, &ranking, &a).await;
    deliver(&net, &ranking[2..], &b).await;
    net.sent.borrow_mut().clear();
    let mut owner = Owner::new();
    let batch = owner.fetch(&net, &key, &ranking, NOW).await;
    assert_eq!(batch.envelopes, vec![a, b]);
    assert!(!batch.more);
    let asked: Vec<NodeId> = ops(&net).iter().map(|(n, _)| *n).collect();
    assert_eq!(asked, ranking[..5].to_vec());
    // a is on 0, 1, 2 and b on 2, 3, 4: six copies.
    assert_eq!(owner.ack(&net, &key, &batch, NOW).await, 6);
    assert_eq!(owner.processed(), 2);
    for node in &ranking {
        assert_eq!(net.held(node), 0);
    }
    let again = owner.fetch(&net, &key, &ranking, NOW).await;
    assert!(again.envelopes.is_empty());
}

#[tokio::test]
async fn processed_envelopes_come_once_and_are_acked_again() {
    // spec: LP-51-R17
    let key = inbox(1);
    let ranking = rank(&NET, &key.address(), &nodes(5));
    let net = Net::new(&ranking);
    let a = envelope(key.address(), NOW + 100, 2048, 1);
    deliver(&net, &ranking[..1], &a).await;
    let mut owner = Owner::new();
    let batch = owner.fetch(&net, &key, &ranking, NOW).await;
    assert_eq!(owner.ack(&net, &key, &batch, NOW).await, 1);
    // Someone stores it again on an anchor that never held it.
    deliver(&net, &ranking[4..], &a).await;
    let batch = owner.fetch(&net, &key, &ranking, NOW + 1).await;
    assert!(batch.envelopes.is_empty());
    assert_eq!(owner.ack(&net, &key, &batch, NOW + 1).await, 1);
    // Processed IDs are kept until the envelope's exp.
    owner.fetch(&net, &key, &ranking, NOW + 99).await;
    assert_eq!(owner.processed(), 1);
    owner.fetch(&net, &key, &ranking, NOW + 100).await;
    assert_eq!(owner.processed(), 0);
}

#[tokio::test]
async fn bad_fetch_answers_are_skipped() {
    // spec: LP-51-R11, LP-51-R17
    let key = inbox(1);
    let ranking = rank(&NET, &key.address(), &nodes(5));
    let net = Net::new(&ranking);
    let good = envelope(key.address(), NOW + 100, 2048, 1);
    let foreign = envelope(inbox(2).address(), NOW + 100, 2048, 2);
    let expired = envelope(key.address(), NOW, 2048, 3);
    let odd = envelope(key.address(), NOW + 100, 100, 4);
    let forged = Response::Envelopes(
        vec![good.clone(), foreign, expired, odd, good.clone()],
        true,
    );
    net.set(ranking[0], Behaviour::Answers(forged.encode()));
    net.set(ranking[1], Behaviour::Offline);
    net.set(ranking[2], Behaviour::Answers(b"junk".to_vec()));
    net.set(
        ranking[3],
        Behaviour::Answers(Response::Unauthorized.encode()),
    );
    let mut owner = Owner::new();
    let batch = owner.fetch(&net, &key, &ranking, NOW).await;
    assert_eq!(batch.envelopes, vec![good.clone()]);
    assert!(batch.more);
    // The forging anchor gets one ack, with the valid ID once.
    net.sent.borrow_mut().clear();
    net.set(
        ranking[0],
        Behaviour::Answers(Response::Deleted(u64::MAX).encode()),
    );
    assert_eq!(owner.ack(&net, &key, &batch, NOW).await, u64::MAX);
    let sent = net.sent.borrow();
    let acks: Vec<_> = sent
        .iter()
        .filter_map(|(n, r)| match Request::decode(r).unwrap() {
            Request::Ack(_, ids) => Some((*n, ids)),
            _ => None,
        })
        .collect();
    // The honest anchors held nothing, so get no ack.
    assert_eq!(acks, vec![(ranking[0], vec![id(&good)])]);
}

#[tokio::test]
async fn acks_go_in_chunks_of_256() {
    // spec: LP-51-R9, LP-51-R17
    let key = inbox(1);
    let ranking = nodes(1);
    let net = Net::new(&ranking);
    let all: Vec<MailboxEnvelope> = (0..300_u16)
        .map(|i| envelope(key.address(), NOW + 100 + u64::from(i), 2048, 0))
        .collect();
    net.set(
        ranking[0],
        Behaviour::Answers(Response::Envelopes(all, false).encode()),
    );
    let mut owner = Owner::new();
    let batch = owner.fetch(&net, &key, &ranking, NOW).await;
    assert_eq!(batch.envelopes.len(), 300);
    net.sent.borrow_mut().clear();
    net.set(
        ranking[0],
        Behaviour::Answers(Response::Deleted(7).encode()),
    );
    assert_eq!(owner.ack(&net, &key, &batch, NOW).await, 14);
    let sizes: Vec<usize> = net
        .sent
        .borrow()
        .iter()
        .map(|(_, r)| match Request::decode(r).unwrap() {
            Request::Ack(_, ids) => ids.len(),
            _ => 0,
        })
        .collect();
    assert_eq!(sizes, vec![256, 44]);
    // A refused ack deletes nothing.
    net.set(
        ranking[0],
        Behaviour::Answers(Response::Unauthorized.encode()),
    );
    assert_eq!(owner.ack(&net, &key, &batch, NOW).await, 0);
}

#[tokio::test]
async fn an_owner_that_cannot_sign_sends_nothing() {
    // spec: LP-51-R10
    let key = inbox(1);
    let ranking = rank(&NET, &key.address(), &nodes(5));
    let net = Net::new(&ranking);
    let a = envelope(key.address(), NOW + 100, 2048, 1);
    deliver(&net, &ranking, &a).await;
    let mut owner = Owner::new();
    let batch = owner.fetch(&net, &key, &ranking, NOW).await;
    net.sent.borrow_mut().clear();
    let broken = Broken(key.address());
    assert_eq!(owner.ack(&net, &broken, &batch, NOW).await, 0);
    let empty = owner.fetch(&net, &broken, &ranking, NOW).await;
    assert_eq!(empty, Batch::default());
    assert!(net.sent.borrow().is_empty());
}

#[tokio::test]
async fn a_response_of_exactly_the_limit_is_read() {
    // spec: LP-51-R8
    // Near 2^32 an `exp` takes 5 or 9 bytes: 44 + 181 envelopes of 2048
    // bytes and 22 of 8192 make a response of exactly 655360 bytes.
    let key = inbox(1);
    let now = (1 << 32) - 1000;
    let mut all = Vec::new();
    for (count, len, exp) in [
        (44, 2048, now + 500),
        (181, 2048, now + 1500),
        (22, 8192, now + 500),
    ] {
        for i in 0..count {
            all.push(envelope(key.address(), exp + i, len, 0));
        }
    }
    let exact = Response::Envelopes(all, false).encode();
    assert_eq!(exact.len(), crate::MAX_RESPONSE as usize);
    let ranking = nodes(1);
    let net = Net::new(&ranking);
    net.set(ranking[0], Behaviour::Answers(exact));
    let batch = Owner::new().fetch(&net, &key, &ranking, now).await;
    assert_eq!(batch.envelopes.len(), 247);
}
