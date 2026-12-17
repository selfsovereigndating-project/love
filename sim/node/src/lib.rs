//! UDP ping-pong node for bootstrapping the Shadow simulation (P0.QA.4).
//!
//! Each node pings its peer until it has received `count` pongs, answers
//! every ping it receives, and keeps answering for `linger` afterwards so a
//! slower peer can finish too. Under Shadow, time is simulated, so the
//! round-trip times it prints are exactly those of the network graph.

use std::io::{self, Write};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

/// Pause between reads when no datagram is waiting.
const POLL: Duration = Duration::from_millis(1);

/// A datagram between two nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message {
    /// Request with a sequence number.
    Ping(u64),
    /// Answer to the ping with the same sequence number.
    Pong(u64),
}

impl Message {
    /// Wire form: `PING <seq>` or `PONG <seq>`.
    #[must_use]
    pub fn encode(self) -> String {
        match self {
            Self::Ping(n) => format!("PING {n}"),
            Self::Pong(n) => format!("PONG {n}"),
        }
    }

    /// Parses the wire form; anything else is `None`.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?;
        let (kind, seq) = text.split_once(' ')?;
        let seq = seq.parse().ok()?;
        match kind {
            "PING" => Some(Self::Ping(seq)),
            "PONG" => Some(Self::Pong(seq)),
            _ => None,
        }
    }
}

/// What a node does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Local address to bind.
    pub bind: String,
    /// Peer as `host:port`; resolved again before each ping, so a peer that
    /// is not up yet does not stop the node.
    pub peer: String,
    /// Pongs to collect before finishing.
    pub count: u64,
    /// Time between pings.
    pub interval: Duration,
    /// Time to keep answering after the last pong.
    pub linger: Duration,
    /// Give up, unsuccessfully, after this long.
    pub deadline: Duration,
}

impl Config {
    /// Parses `--bind A --peer H:P [--count N] [--interval-ms M]
    /// [--linger-ms L] [--deadline-ms D]`.
    ///
    /// # Errors
    /// Returns a message for an unknown flag, a missing value or a bad number.
    pub fn from_args(args: &[String]) -> Result<Self, String> {
        let mut c = Self {
            bind: String::new(),
            peer: String::new(),
            count: 10,
            interval: Duration::from_secs(1),
            linger: Duration::from_secs(5),
            deadline: Duration::from_mins(1),
        };
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
            let num = || {
                value
                    .parse::<u64>()
                    .map_err(|_| format!("{flag}: not a number: {value}"))
            };
            match flag.as_str() {
                "--bind" => c.bind.clone_from(value),
                "--peer" => c.peer.clone_from(value),
                "--count" => c.count = num()?,
                "--interval-ms" => c.interval = Duration::from_millis(num()?),
                "--linger-ms" => c.linger = Duration::from_millis(num()?),
                "--deadline-ms" => c.deadline = Duration::from_millis(num()?),
                _ => return Err(format!("unknown flag {flag}")),
            }
        }
        if c.bind.is_empty() || c.peer.is_empty() {
            return Err("--bind and --peer are required".into());
        }
        Ok(c)
    }
}

/// Round-trip times of the pongs received, in arrival order.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    /// One entry per pong.
    pub rtts: Vec<Duration>,
}

impl Report {
    /// Smallest and largest round-trip time, if any pong arrived.
    #[must_use]
    pub fn range(&self) -> Option<(Duration, Duration)> {
        Some((*self.rtts.iter().min()?, *self.rtts.iter().max()?))
    }
}

/// Runs a node until it has `count` pongs and has lingered, writing one line
/// per pong and a final `done` line to `out`.
///
/// # Errors
/// Fails on socket errors, or with `TimedOut` if the deadline passes first.
pub fn run(config: &Config, out: &mut impl Write) -> io::Result<Report> {
    let socket = UdpSocket::bind(&config.bind)?;
    // Non-blocking with a short sleep, not a read timeout: Shadow does not
    // support SO_RCVTIMEO, and under Shadow the sleep is simulated time.
    socket.set_nonblocking(true)?;
    let start = Instant::now();
    let mut sent: Vec<Instant> = Vec::new();
    let mut next_ping = start;
    let mut report = Report::default();
    let mut finished: Option<Instant> = None;
    let mut buf = [0u8; 64];

    loop {
        let now = Instant::now();
        if now.duration_since(start) > config.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "deadline passed before enough pongs",
            ));
        }
        if finished.is_some_and(|t| now.duration_since(t) >= config.linger) {
            break;
        }
        if finished.is_none() && now >= next_ping {
            if let Some(peer) = resolve(&config.peer) {
                socket.send_to(Message::Ping(sent.len() as u64).encode().as_bytes(), peer)?;
                sent.push(now);
            }
            next_ping = now + config.interval;
        }
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(got) => got,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(POLL);
                continue;
            }
            Err(e) => return Err(e),
        };
        match Message::decode(&buf[..n]) {
            Some(Message::Ping(seq)) => {
                socket.send_to(Message::Pong(seq).encode().as_bytes(), from)?;
            }
            Some(Message::Pong(seq)) if finished.is_none() => {
                let Some(at) = usize::try_from(seq).ok().and_then(|i| sent.get(i)) else {
                    continue;
                };
                let rtt = at.elapsed();
                report.rtts.push(rtt);
                writeln!(
                    out,
                    "pong seq={seq} rtt_ms={:.3}",
                    rtt.as_secs_f64() * 1000.0
                )?;
                if report.rtts.len() as u64 >= config.count {
                    finished = Some(Instant::now());
                }
            }
            _ => {}
        }
    }
    let (lo, hi) = report.range().unwrap_or_default();
    writeln!(
        out,
        "done pongs={} rtt_min_ms={:.3} rtt_max_ms={:.3}",
        report.rtts.len(),
        lo.as_secs_f64() * 1000.0,
        hi.as_secs_f64() * 1000.0
    )?;
    Ok(report)
}

fn resolve(peer: &str) -> Option<SocketAddr> {
    peer.to_socket_addrs().ok()?.next()
}

#[cfg(test)]
mod tests {
    use super::{Config, Message, Report, run};
    use std::time::Duration;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn messages_round_trip() {
        for m in [Message::Ping(0), Message::Pong(42)] {
            assert_eq!(Message::decode(m.encode().as_bytes()), Some(m));
        }
        for bad in [&b"PING"[..], b"PING x", b"PANG 1", b"\xff\xfe"] {
            assert_eq!(Message::decode(bad), None);
        }
    }

    #[test]
    fn config_parses_flags_and_defaults() {
        let c = Config::from_args(&args("--bind 0.0.0.0:7000 --peer node2:7000 --count 3 --interval-ms 10 --linger-ms 20 --deadline-ms 30")).unwrap();
        assert_eq!(
            (c.count, c.interval, c.linger, c.deadline),
            (
                3,
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_millis(30)
            )
        );
        let d = Config::from_args(&args("--bind a:1 --peer b:2")).unwrap();
        assert_eq!((d.count, d.interval), (10, Duration::from_secs(1)));
    }

    #[test]
    fn config_rejects_bad_input() {
        for bad in [
            "",
            "--bind a:1",
            "--bind",
            "--count x --bind a:1 --peer b:2",
            "--nope 1",
        ] {
            assert!(Config::from_args(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn report_range() {
        assert_eq!(Report::default().range(), None);
        let r = Report {
            rtts: vec![Duration::from_millis(3), Duration::from_millis(1)],
        };
        assert_eq!(
            r.range(),
            Some((Duration::from_millis(1), Duration::from_millis(3)))
        );
    }

    #[test]
    fn two_nodes_exchange_pongs() {
        let a = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let b = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let cfg = |me: std::net::SocketAddr, peer: std::net::SocketAddr| {
            Config::from_args(&args(&format!("--bind {me} --peer {peer} --count 3 --interval-ms 20 --linger-ms 300 --deadline-ms 5000"))).unwrap()
        };
        let (ca, cb) = (cfg(a, b), cfg(b, a));
        let other = std::thread::spawn(move || run(&cb, &mut Vec::new()).unwrap());
        let mut out = Vec::new();
        let report = run(&ca, &mut out).unwrap();
        assert_eq!(report.rtts.len(), 3);
        assert_eq!(other.join().unwrap().rtts.len(), 3);
        let text = String::from_utf8(out).unwrap();
        // A ping sent before the peer has bound is lost, so pongs may start
        // after seq 0; three must arrive all the same.
        assert_eq!(
            text.lines().filter(|l| l.starts_with("pong seq=")).count(),
            3,
            "{text}"
        );
        assert!(
            text.lines().last().unwrap().starts_with("done pongs=3 "),
            "{text}"
        );
    }

    #[test]
    fn lone_node_times_out() {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let c = Config::from_args(&args(&format!(
            "--bind 127.0.0.1:0 --peer {} --count 1 --interval-ms 10 --deadline-ms 100",
            peer.local_addr().unwrap()
        )))
        .unwrap();
        let err = run(&c, &mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }
}
