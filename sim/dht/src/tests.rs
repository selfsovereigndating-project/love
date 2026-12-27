use super::*;

const SMALL: Scenario = Scenario {
    honest: 10,
    sybil_hosts: 2,
    per_host: 2,
    bits: 4,
    anchors: 3,
    sybil_anchors: 1,
};

#[test]
fn addresses_put_honest_nodes_apart_and_sybils_together() {
    assert_eq!(honest_addr(0).to_string(), "61.0.1.1:7000");
    assert_eq!(honest_addr(201).to_string(), "62.1.1.1:7000");
    assert_eq!(client_addr(3).to_string(), "70.3.1.1:7000");
    assert_eq!(home_addr(4).to_string(), "80.4.1.1:7000");
    assert_eq!(sybil_addr(2, 3).to_string(), "45.0.2.1:7003");
    assert!(is_sybil(&sybil_addr(7, 0)));
    assert!(!is_sybil(&honest_addr(45)));
}

#[test]
fn keys_are_fixed_and_distinct() -> Res<()> {
    assert_eq!(honest_contact(1)?, honest_contact(1)?);
    assert_ne!(honest_contact(1)?.node, honest_contact(2)?.node);
    assert_ne!(client_node(1)?.id(), honest_node(1)?.id());
    assert_ne!(home_node(1)?.id(), honest_node(1)?.id());
    Ok(())
}

#[test]
fn sybils_are_ground_next_to_the_target_with_real_keys() -> Res<()> {
    let target = honest_contact(0)?;
    let sybils = SMALL.sybils(&target.node)?;
    assert_eq!(sybils.len(), 4);
    for s in &sybils {
        assert!(bucket(&target.node, &s.contact.node).is_none_or(|b| b >= SMALL.bits));
        // The ground ID is the ID of the key the identity proves.
        let node = s.node()?;
        assert_eq!(node.id(), s.contact.node);
        assert_eq!(node.peer().endpoint.as_bytes(), &s.contact.ep);
        assert_eq!(s.contact.addrs, vec![sybil_addr(s.host, s.index)]);
    }
    let anchors = SMALL.anchors(&sybils)?;
    assert_eq!(anchors.len(), 4);
    assert_eq!(anchors[0], honest_contact(1)?);
    assert_eq!(anchors[3], sybils[0].contact);
    Ok(())
}

#[test]
fn sybils_answer_with_sybils_and_false_claims() -> Res<()> {
    let target = honest_contact(0)?;
    let sybils: Vec<Contact> = SMALL
        .sybils(&target.node)?
        .into_iter()
        .map(|s| s.contact)
        .collect();
    let me = &sybils[0];
    let mut cursor = 0;
    let ask = |request: Request, cursor: &mut usize| {
        sybil_answer(&request.encode(), me, &sybils, &target, cursor)
            .and_then(|bytes| Response::decode(request.op(), &bytes).ok())
    };
    assert_eq!(ask(Request::Ping, &mut cursor), Some(Response::Pong));
    assert_eq!(
        ask(Request::Put(target.node, vec![1]), &mut cursor),
        Some(Response::Stored(true))
    );
    let Some(Response::Nodes(nodes)) = ask(Request::FindNode(target.node), &mut cursor) else {
        return Err("no nodes".into());
    };
    // The three other Sybils, then the two claims.
    assert_eq!(nodes.len(), 5);
    assert!(
        nodes[..3]
            .iter()
            .all(|c| c.node != me.node && is_sybil(&c.addrs[0]))
    );
    assert_eq!((nodes[3].node, &nodes[3].addrs), (target.node, &me.addrs));
    assert_ne!(nodes[4].node, target.node);
    assert_eq!(nodes[4].addrs, target.addrs);
    assert_eq!(cursor, 3);
    let Some(Response::Values(nodes, values)) = ask(Request::Get(target.node), &mut cursor) else {
        return Err("no values".into());
    };
    assert_eq!((nodes.len(), values.len()), (5, 0));
    assert_eq!(
        sybil_answer(&[0xff], me, &sybils, &target, &mut cursor),
        None
    );
    Ok(())
}

#[test]
fn tables_count_their_sybils_per_bucket() -> Res<()> {
    let own = [0u8; 32];
    let mut far = honest_contact(1)?;
    far.node = [0x80; 32];
    let mut sybil = far.clone();
    sybil.addrs = vec![sybil_addr(0, 0)];
    let mut other = sybil.clone();
    other.node[0] = 0x40;
    let mut again = sybil.clone();
    again.node[1] = 0;
    assert_eq!(sybil_counts(&own, &[far, sybil, other, again]), (3, 2));
    assert_eq!(sybil_counts(&own, &[]), (0, 0));
    Ok(())
}
