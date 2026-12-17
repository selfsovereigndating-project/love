#!/usr/bin/env python3
"""NAT behaviour probe for the NAT lab (P0.QA.2), after RFC 4787 and RFC 5780.

Server, on the lab's public side, bound to two addresses with two ports each:

    natprobe.py server A1 A2 [--ports 3478,3479]

It answers each datagram with the source address and port it saw. A request
can ask for the answer to come from another of its sockets, named by index
(address 0 or 1, port 0 or 1) because a translating NAT may show the client
other addresses than the server's own; this tests the NAT's filtering.

Client, behind the NAT under test:

    natprobe.py client A1 A2 [--ports 3478,3479] [--expect EIM/APDF]

It classifies mapping (EIM endpoint-independent, ADM address-dependent,
APDM address-and-port-dependent), filtering (EIF, ADF, APDF), port
assignment (preserved, parity, random: RFC 4787 REQ-3 and REQ-4) and
hairpinning (yes, no: REQ-9). It prints them as
`EIM/APDF port=preserved hairpin=yes` and exits 1 if `--expect` differs.
"""
import argparse
import ipaddress
import json
import select
import socket
import sys

TIMEOUT = 1.0
TRIES = 3
# Sockets used to judge port assignment. A random allocator keeps parity on
# all of them by chance with probability 2**-16.
PORT_SAMPLES = 16


def family(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


# ---- classification (pure, unit-tested) ----

def classify_mapping(m_a1p1, m_a1p2, m_a2p1):
    """Mapping behaviour from the external endpoints seen by three servers."""
    if m_a1p1 == m_a1p2 == m_a2p1:
        return "EIM"
    if m_a1p1 == m_a1p2:
        return "ADM"
    return "APDM"


def classify_filtering(other_addr_reached, other_port_reached):
    """Filtering behaviour from which unsolicited replies got through."""
    if other_addr_reached:
        return "EIF"
    if other_port_reached:
        return "ADF"
    return "APDF"


def classify_ports(pairs):
    """Port assignment from (local port, external port) pairs."""
    if all(local == ext for local, ext in pairs):
        return "preserved"
    if all(local % 2 == ext % 2 for local, ext in pairs):
        return "parity"
    return "random"


def reachable(endpoint, server_addr):
    """How a client names an external endpoint the server reported.

    Behind NAT64 the server sees IPv4 while the client speaks IPv6: the IPv4
    address is embedded in the /96 prefix of the server address (RFC 6052)."""
    host, port = endpoint
    if family(server_addr) == socket.AF_INET6 and family(host) == socket.AF_INET:
        prefix = int(ipaddress.IPv6Address(server_addr)) & ~0xFFFFFFFF
        host = str(ipaddress.IPv6Address(prefix | int(ipaddress.IPv4Address(host))))
    return host, port


# ---- server ----

def serve(addrs, ports):
    bound = {}
    socks = {}
    for i, a in enumerate(addrs):
        for j, p in enumerate(ports):
            if (a, p) not in bound:
                s = socket.socket(family(a), socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind((a, p))
                bound[(a, p)] = s
            socks[(i, j)] = bound[(a, p)]
    print(f"natprobe server on {sorted(bound)}", flush=True)
    while True:
        ready, _, _ = select.select(list(bound.values()), [], [])
        for s in ready:
            data, peer = s.recvfrom(2048)
            try:
                req = json.loads(data)
            except ValueError:
                continue
            out = socks.get(tuple(req.get("from") or ()), s)
            msg = {"id": req.get("id"), "seen": [peer[0], peer[1]]}
            try:
                out.sendto(json.dumps(msg).encode(), peer[:2])
            except OSError as e:  # e.g. no route back: the client times out
                print(f"cannot answer {peer[0]}:{peer[1]}: {e}", file=sys.stderr, flush=True)


# ---- client ----

def ask(sock, server, req_id, reply_from=None):
    """Send a request; return the endpoint the server saw, or None.

    `reply_from` is (address index, port index) of the server socket that
    should answer."""
    req = {"id": req_id, "from": list(reply_from) if reply_from else None}
    for _ in range(TRIES):
        sock.sendto(json.dumps(req).encode(), server)
        ready, _, _ = select.select([sock], [], [], TIMEOUT)
        while ready:
            data, _ = sock.recvfrom(2048)
            msg = json.loads(data)
            if msg.get("id") == req_id:
                return tuple(msg["seen"])
            ready, _, _ = select.select([sock], [], [], 0)
    return None


def fresh(addr):
    s = socket.socket(family(addr), socket.SOCK_DGRAM)
    s.bind(("::" if family(addr) == socket.AF_INET6 else "0.0.0.0", 0))
    return s


def wait_for(sock, token, timeout):
    """Whether a datagram carrying `token` arrives within `timeout` seconds."""
    ready, _, _ = select.select([sock], [], [], timeout)
    while ready:
        data, _ = sock.recvfrom(2048)
        if data == token:
            return True
        ready, _, _ = select.select([sock], [], [], timeout)
    return False


def port_assignment(a1, p1):
    pairs = []
    for n in range(PORT_SAMPLES):
        with fresh(a1) as s:
            seen = ask(s, (a1, p1), f"p{n}")
            if seen is None:
                raise SystemExit(f"no answer from {a1}:{p1} during the port test")
            pairs.append((s.getsockname()[1], seen[1]))
    return classify_ports(pairs)


def hairpin(a1, p1):
    """Two sockets behind the same NAT punch to each other's external endpoint;
    hairpinning works if a datagram then gets through."""
    with fresh(a1) as a, fresh(a1) as b:
        ma, mb = ask(a, (a1, p1), "ha"), ask(b, (a1, p1), "hb")
        if ma is None or mb is None:
            return False
        ta, tb = reachable(ma, a1), reachable(mb, a1)
        for _ in range(TRIES):
            a.sendto(b"punch", tb)
            b.sendto(b"punch", ta)
            a.sendto(b"hairpin", tb)
            if wait_for(b, b"hairpin", TIMEOUT):
                return True
    return False


def probe(a1, a2, p1, p2):
    with fresh(a1) as s:
        m1 = ask(s, (a1, p1), "m1")
        if m1 is None:
            raise SystemExit(f"no answer from {a1}:{p1}: is the server reachable?")
        mapping = classify_mapping(m1, ask(s, (a1, p2), "m2"), ask(s, (a2, p1), "m3"))
    # Each filtering test uses a fresh socket, so no earlier traffic opens it.
    with fresh(a1) as s:
        other_addr = ask(s, (a1, p1), "f1", reply_from=(1, 1)) is not None
    with fresh(a1) as s:
        other_port = ask(s, (a1, p1), "f2", reply_from=(0, 1)) is not None
    return {
        "mapping": mapping,
        "filtering": classify_filtering(other_addr, other_port),
        "port": port_assignment(a1, p1),
        "hairpin": "yes" if hairpin(a1, p1) else "no",
        "external": m1,
    }


def describe(r):
    return f"{r['mapping']}/{r['filtering']} port={r['port']} hairpin={r['hairpin']}"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("mode", choices=["server", "client"])
    ap.add_argument("a1")
    ap.add_argument("a2")
    ap.add_argument("--ports", default="3478,3479")
    ap.add_argument("--expect", help='e.g. "EIM/APDF port=preserved hairpin=yes"')
    args = ap.parse_args(argv)
    p1, p2 = (int(p) for p in args.ports.split(","))
    if args.mode == "server":
        serve([args.a1, args.a2], [p1, p2])
        return 0
    r = probe(args.a1, args.a2, p1, p2)
    result = describe(r)
    print(f"{result} (external endpoint {r['external'][0]}:{r['external'][1]})")
    if args.expect and args.expect != result:
        print(f"expected {args.expect}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
