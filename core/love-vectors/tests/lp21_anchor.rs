//! LP-21 §7 anchor-role vectors. `LOVE_WRITE_VECTORS=1` regenerates
//! `spec/vectors/LP-21/anchor.json`; nothing in it is random, so the file
//! comes out the same each time.

use std::path::{Path, PathBuf};

use love_vectors::{Registry, Verdict, load_dir, lp21, run_vector};
use serde_json::{Value, json};

#[cfg(test)]
const NOW: u64 = 1_800_000_000;
#[cfg(test)]
const W: u64 = 604_800;

#[cfg(test)]
fn file() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-21/anchor.json")
}

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp21::register(&mut r);
    r
}

#[cfg(test)]
fn vector(id: &str, spec: &[&str], operation: &str, input: &Value) -> Value {
    let expected = match registry().get(operation).unwrap()(input) {
        Ok(out) => json!({"outcome": "accept", "output": out}),
        Err(err) => json!({"outcome": "reject", "error": err}),
    };
    json!({"id": format!("LP-21/anchor-{id}"), "spec": spec, "operation": operation,
           "input": input, "expected": expected})
}

/// Observations every `step` seconds from `from` to `to`, all `up`.
#[cfg(test)]
fn every(from: u64, to: u64, step: u64, up: bool) -> Vec<Value> {
    (from..=to)
        .step_by(usize::try_from(step).unwrap())
        .map(|t| json!([t, up]))
        .collect()
}

#[cfg(test)]
fn uptime(id: &str, window: u64, now: u64, observations: Vec<Value>) -> Value {
    let input = json!({"window": window, "now": now, "observations": Value::Array(observations)});
    vector(id, &["LP-21-R63"], "anchor.uptime", &input)
}

#[cfg(test)]
fn uptime_cases() -> Vec<Value> {
    let mut gap = every(NOW, NOW + 300, 60, true);
    gap.extend(every(NOW + 601, NOW + 900, 60, true));
    let mut down = every(NOW, NOW + 300, 60, true);
    down.push(json!([NOW + 360, false]));
    down.extend(every(NOW + 420, NOW + 600, 60, true));
    let mut back = every(NOW, NOW + 300, 60, true);
    back.push(json!([NOW + 100, true]));
    back.push(json!([NOW + 160, true]));
    vec![
        uptime(
            "uptime-full",
            600,
            NOW + 600,
            every(NOW, NOW + 600, 60, true),
        ),
        uptime(
            "uptime-before-first",
            600,
            NOW + 600,
            every(NOW + 300, NOW + 600, 60, true),
        ),
        uptime("uptime-gap", 1200, NOW + 900, gap),
        uptime("uptime-down", 1200, NOW + 600, down),
        uptime("uptime-clock-back", 1200, NOW + 300, back),
        uptime(
            "uptime-week",
            W,
            NOW + W,
            every(NOW + W - 86_400, NOW + W, 300, true),
        ),
        uptime(
            "uptime-window-slides",
            600,
            NOW + 900,
            every(NOW, NOW + 600, 60, true),
        ),
        uptime("uptime-none", W, NOW, vec![]),
    ]
}

#[cfg(test)]
fn accepted(t: u64, ip: &str, direct: bool) -> Value {
    json!({"t": t, "kind": "accepted", "ip": ip, "direct": direct})
}

#[cfg(test)]
fn sent(t: u64, ip: &str) -> Value {
    json!({"t": t, "kind": "sent", "ip": ip})
}

#[cfg(test)]
fn reach(id: &str, devnet: bool, now: u64, events: Vec<Value>) -> Value {
    let input = json!({"devnet": devnet, "now": now, "events": Value::Array(events)});
    vector(id, &["LP-21-R64"], "anchor.reach", &input)
}

#[cfg(test)]
fn three() -> Vec<Value> {
    vec![
        accepted(NOW, "198.51.100.1", true),
        accepted(NOW + 10, "203.0.113.1", true),
        accepted(NOW + 20, "192.0.2.1", true),
    ]
}

#[cfg(test)]
fn reach_cases() -> Vec<Value> {
    let mut asn = three();
    for e in &mut asn {
        e["asn"] = json!(64_500);
    }
    let mut solicited = vec![sent(NOW, "203.0.113.1")];
    solicited.extend(three());
    let mut later = vec![sent(NOW - 601, "203.0.113.1")];
    later.extend(three());
    vec![
        reach("reach-three-groups", false, NOW + 20, three()),
        reach(
            "reach-one-asn-group",
            false,
            NOW + 20,
            vec![
                accepted(NOW, "203.0.113.1", true),
                accepted(NOW, "203.0.114.1", true),
                accepted(NOW, "198.51.100.1", true),
            ],
        ),
        reach("reach-asn-table", false, NOW + 20, asn),
        reach(
            "reach-relayed",
            false,
            NOW + 20,
            vec![
                accepted(NOW, "198.51.100.1", true),
                accepted(NOW, "203.0.113.1", true),
                accepted(NOW, "192.0.2.1", false),
            ],
        ),
        reach("reach-solicited", false, NOW + 20, solicited),
        reach("reach-solicited-long-ago", false, NOW + 20, later),
        reach("reach-expired", false, NOW + 3600, three()),
        reach(
            "reach-mapped",
            false,
            NOW,
            vec![
                sent(NOW - 10, "192.0.2.1"),
                accepted(NOW, "::ffff:192.0.2.1", true),
                accepted(NOW, "2001:db8::1", true),
            ],
        ),
        reach(
            "reach-exempt",
            false,
            NOW,
            vec![
                accepted(NOW, "192.168.1.2", true),
                accepted(NOW, "192.168.1.3", true),
                accepted(NOW, "10.0.0.1", true),
            ],
        ),
        reach(
            "reach-exempt-devnet",
            true,
            NOW,
            vec![
                accepted(NOW, "192.168.1.2", true),
                accepted(NOW, "192.168.1.3", true),
                accepted(NOW, "10.0.0.1", true),
            ],
        ),
    ]
}

#[cfg(test)]
fn month_cases() -> Vec<Value> {
    let case =
        |id: &str, now: u64| vector(id, &["LP-21-R68"], "anchor.month", &json!({"now": now}));
    let fits = |id: &str, held: u64, more: u64| {
        let input = json!({"storage": 1000, "held": held, "more": more});
        vector(id, &["LP-21-R68"], "anchor.fits", &input)
    };
    vec![
        case("month-mid", NOW),
        case("month-december", 1_797_000_000),
        case("month-leap-february", 1_833_000_000),
        case("month-first-second", 1_798_761_600),
        case("month-last-second", 1_798_761_599),
        fits("fits-within", 400, 600),
        fits("fits-over", 400, 601),
        fits("fits-overflow", u64::MAX, 1),
    ]
}

#[cfg(test)]
fn charge(t: u64, service: &str, bytes: u64) -> Value {
    json!({"t": t, "service": service, "bytes": bytes})
}

#[cfg(test)]
fn usage_cases() -> Vec<Value> {
    let case = |id: &str, charges: Vec<Value>| {
        let input =
            json!({"rate": 100, "monthly": 3000, "start": NOW, "charges": Value::Array(charges)});
        vector(id, &["LP-21-R68"], "anchor.usage", &input)
    };
    let next = 1_801_440_000;
    vec![
        case(
            "usage-rate",
            vec![
                charge(NOW, "other", 1000),
                charge(NOW, "other", 1),
                charge(NOW + 1, "other", 100),
                charge(NOW + 1, "other", 1),
                charge(NOW + 100, "other", 1001),
            ],
        ),
        case(
            "usage-relay-budget",
            vec![
                charge(NOW, "relay", 1000),
                charge(NOW + 10, "relay", 500),
                charge(NOW + 20, "relay", 1),
                charge(NOW + 20, "other", 1),
            ],
        ),
        case(
            "usage-month-full",
            vec![
                charge(NOW, "other", 1000),
                charge(NOW + 10, "other", 1000),
                charge(NOW + 20, "other", 1001),
                charge(NOW + 30, "other", 1),
            ],
        ),
        case(
            "usage-new-month",
            vec![
                charge(NOW, "other", 1000),
                charge(NOW + 10, "other", 1000),
                charge(NOW + 20, "other", 1001),
                charge(next, "other", 1000),
            ],
        ),
    ]
}

#[cfg(test)]
fn step(t: u64, uptime: u64, reachable: bool) -> Value {
    json!({"t": t, "consent": true, "mains": true, "uptime": uptime,
           "reachable": reachable, "full": false})
}

#[cfg(test)]
fn with(mut s: Value, key: &str, value: bool) -> Value {
    s[key] = json!(value);
    s
}

#[cfg(test)]
fn role(id: &str, spec: &[&str], extra: &Value, steps: Vec<Value>) -> Value {
    let mut input =
        json!({"any": false, "min_uptime": 900, "listed": false, "steps": Value::Array(steps)});
    for (k, v) in extra.as_object().unwrap() {
        input[k] = v.clone();
    }
    vector(id, spec, "anchor.role", &input)
}

#[cfg(test)]
fn role_cases() -> Vec<Value> {
    let none = json!({});
    vec![
        role(
            "role-promote",
            &["LP-21-R60", "LP-21-R65", "LP-21-R66"],
            &none,
            vec![
                step(NOW, 0, false),
                step(NOW + 60, 0, true),
                step(NOW + 120, 899, true),
                step(NOW + 180, 900, false),
                step(NOW + 240, 900, true),
            ],
        ),
        role(
            "role-probation",
            &["LP-21-R66", "LP-21-R70"],
            &none,
            vec![
                step(NOW, 1000, false),
                step(NOW + 7199, 1000, false),
                step(NOW + 7200, 1000, false),
                step(NOW + 10_799, 1000, true),
                step(NOW + 10_800, 1000, true),
                step(NOW + 10_860, 1000, true),
            ],
        ),
        role(
            "role-hold-doubles",
            &["LP-21-R70"],
            &none,
            vec![
                step(NOW, 1000, false),
                step(NOW + 7200, 1000, false),
                step(NOW + 10_800, 1000, false),
                step(NOW + 18_000, 1000, false),
            ],
        ),
        role(
            "role-uptime-margin",
            &["LP-21-R69", "LP-21-R70"],
            &none,
            vec![
                step(NOW, 1000, true),
                step(NOW + 60, 1000, true),
                step(NOW + 120, 850, true),
                step(NOW + 180, 849, true),
            ],
        ),
        role(
            "role-grace",
            &["LP-21-R69"],
            &none,
            vec![
                step(NOW, 1000, true),
                step(NOW + 60, 1000, true),
                step(NOW + 1859, 1000, false),
                step(NOW + 1860, 1000, false),
            ],
        ),
    ]
}

#[cfg(test)]
fn role_cases_2() -> Vec<Value> {
    let none = json!({});
    vec![
        role(
            "role-consent",
            &["LP-21-R61"],
            &none,
            vec![
                with(step(NOW, 1000, true), "consent", false),
                step(NOW + 60, 1000, true),
                step(NOW + 120, 1000, true),
                with(step(NOW + 180, 1000, true), "consent", false),
                step(NOW + 240, 1000, true),
            ],
        ),
        role(
            "role-power",
            &["LP-21-R62"],
            &none,
            vec![
                step(NOW, 1000, true),
                step(NOW + 60, 1000, true),
                with(step(NOW + 120, 1000, true), "mains", false),
            ],
        ),
        role(
            "role-cap",
            &["LP-21-R68"],
            &none,
            vec![
                step(NOW, 1000, true),
                step(NOW + 60, 1000, true),
                with(step(NOW + 120, 1000, true), "full", true),
                with(step(NOW + 180, 1000, true), "full", true),
            ],
        ),
        role(
            "role-listed",
            &["LP-21-R65"],
            &json!({"listed": true}),
            vec![step(NOW, 0, true), step(NOW + 60, 0, true)],
        ),
        role(
            "role-any-devnet",
            &["LP-21-R72"],
            &json!({"any": true}),
            vec![
                with(step(NOW, 0, false), "mains", false),
                with(step(NOW + 9000, 0, false), "mains", false),
                with(
                    with(step(NOW + 9060, 0, false), "mains", false),
                    "consent",
                    false,
                ),
            ],
        ),
        role(
            "role-devnet-timing",
            &["LP-21-R71"],
            &json!({"timing": {"window": 600, "probation": 120, "grace": 60, "hold": 60}}),
            vec![
                step(NOW, 1000, false),
                step(NOW + 120, 1000, false),
                step(NOW + 180, 1000, true),
                step(NOW + 240, 1000, true),
            ],
        ),
        role(
            "role-devnet-timing-too-short",
            &["LP-21-R71"],
            &json!({"timing": {"window": 599, "probation": 120, "grace": 60, "hold": 60}}),
            vec![],
        ),
    ]
}

#[cfg(test)]
fn cases() -> Vec<Value> {
    let mut cases = uptime_cases();
    cases.extend(reach_cases());
    cases.extend(month_cases());
    cases.extend(usage_cases());
    cases.extend(role_cases());
    cases.extend(role_cases_2());
    cases
}

#[cfg(test)]
fn write() {
    let doc = json!({"format": "love-vector/1", "lp": 21, "vectors": cases()});
    let mut text = serde_json::to_string_pretty(&doc).unwrap();
    text.push('\n');
    std::fs::write(file(), text).unwrap();
}

#[test]
fn every_anchor_vector_passes() {
    // spec: LP-21-R60, LP-21-R61, LP-21-R62, LP-21-R63, LP-21-R64, LP-21-R65
    // spec: LP-21-R66, LP-21-R68, LP-21-R69, LP-21-R70, LP-21-R71, LP-21-R72
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write();
    }
    let (vectors, problems) = load_dir(file().parent().unwrap());
    assert!(problems.is_empty(), "{problems:?}");
    let ours: Vec<_> = vectors
        .iter()
        .filter(|v| v.operation.starts_with("anchor."))
        .collect();
    assert_eq!(ours.len(), 42);
    let r = registry();
    for v in ours {
        assert_eq!(run_vector(&r, v), Verdict::Passed, "{}", v.id);
    }
    // The file is what the generator makes today.
    let text = std::fs::read_to_string(file()).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["vectors"], Value::Array(cases()));
}

#[test]
fn anchor_outputs_are_as_specified() {
    // spec: LP-21-R63, LP-21-R64, LP-21-R68, LP-21-R70
    let r = registry();
    let run = |c: &Value| r.get(c["operation"].as_str().unwrap()).unwrap()(&c["input"]);
    let by_id = |id: &str| {
        cases()
            .into_iter()
            .find(|c| c["id"] == format!("LP-21/anchor-{id}"))
            .unwrap()
    };
    assert_eq!(run(&by_id("uptime-full")).unwrap()["permille"], 1000);
    assert_eq!(run(&by_id("uptime-before-first")).unwrap()["permille"], 500);
    assert_eq!(run(&by_id("uptime-gap")).unwrap()["up"], 300 + 240);
    assert_eq!(run(&by_id("uptime-week")).unwrap()["permille"], 142);
    assert_eq!(
        run(&by_id("reach-three-groups")).unwrap()["reachable"],
        true
    );
    assert_eq!(
        run(&by_id("reach-solicited")).unwrap()["counted"],
        json!([true, false, true])
    );
    assert_eq!(run(&by_id("reach-exempt")).unwrap()["sources"], 0);
    assert_eq!(run(&by_id("reach-exempt-devnet")).unwrap()["sources"], 3);
    assert_eq!(
        run(&by_id("usage-new-month")).unwrap()["results"],
        json!(["ok", "ok", "monthly", "ok"])
    );
    assert_eq!(
        run(&by_id("role-hold-doubles")).unwrap()["hold_until"],
        NOW + 18_000 + 7200
    );
    assert_eq!(
        run(&by_id("role-devnet-timing-too-short")),
        Err("invalid-timing".to_owned())
    );
}

#[test]
fn malformed_anchor_inputs_are_invalid() {
    let r = registry();
    let cases = vec![
        ("anchor.uptime", json!({"window": 600, "observations": []})),
        ("anchor.uptime", json!({"now": 1, "observations": []})),
        ("anchor.uptime", json!({"now": 1, "window": 600})),
        (
            "anchor.uptime",
            json!({"now": 1, "window": 600, "observations": [[1]]}),
        ),
        (
            "anchor.uptime",
            json!({"now": 1, "window": 600, "observations": [["x", true]]}),
        ),
        ("anchor.reach", json!({"devnet": false, "events": []})),
        ("anchor.reach", json!({"now": 1, "events": []})),
        ("anchor.reach", json!({"now": 1, "devnet": false})),
        (
            "anchor.reach",
            json!({"now": 1, "devnet": false, "events": [{"kind": "sent", "ip": "192.0.2.1"}]}),
        ),
        (
            "anchor.reach",
            json!({"now": 1, "devnet": false, "events": [{"t": 1, "kind": "sent", "ip": "x"}]}),
        ),
        (
            "anchor.reach",
            json!({"now": 1, "devnet": false, "events": [{"t": 1, "ip": "192.0.2.1"}]}),
        ),
        (
            "anchor.reach",
            json!({"now": 1, "devnet": false, "events": [{"t": 1, "kind": "sent"}]}),
        ),
        (
            "anchor.reach",
            json!({"now": 1, "devnet": false, "events": [{"t": 1, "kind": "x", "ip": "192.0.2.1"}]}),
        ),
        (
            "anchor.reach",
            json!({"now": 1, "devnet": false, "events": [{"t": 1, "kind": "accepted", "ip": "192.0.2.1"}]}),
        ),
        (
            "anchor.reach",
            json!({"now": 1, "devnet": false, "events": [{"t": 1, "kind": "accepted", "ip": "192.0.2.1", "direct": true, "asn": 4_294_967_296_u64}]}),
        ),
        ("anchor.month", json!({})),
        ("anchor.fits", json!({"held": 1, "more": 1})),
        ("anchor.fits", json!({"storage": 1, "more": 1})),
        ("anchor.fits", json!({"storage": 1, "held": 1})),
        (
            "anchor.usage",
            json!({"monthly": 1, "start": NOW, "charges": []}),
        ),
        (
            "anchor.usage",
            json!({"rate": 1, "start": NOW, "charges": []}),
        ),
        (
            "anchor.usage",
            json!({"rate": 1, "monthly": 1, "charges": []}),
        ),
        (
            "anchor.usage",
            json!({"rate": 1, "monthly": 1, "start": NOW}),
        ),
        (
            "anchor.usage",
            json!({"rate": 1, "monthly": 1, "start": NOW, "charges": [{"t": NOW, "bytes": 1}]}),
        ),
        (
            "anchor.usage",
            json!({"rate": 1, "monthly": 1, "start": NOW, "charges": [{"t": NOW, "service": "x", "bytes": 1}]}),
        ),
        (
            "anchor.usage",
            json!({"rate": 1, "monthly": 1, "start": NOW, "charges": [{"t": NOW, "service": "relay"}]}),
        ),
        (
            "anchor.usage",
            json!({"rate": 1, "monthly": 1, "start": NOW, "charges": [{"service": "relay", "bytes": 1}]}),
        ),
    ];
    for (op, input) in cases {
        assert_eq!(
            r.get(op).unwrap()(&input),
            Err("invalid-input".to_owned()),
            "{op} {input}"
        );
    }
}

#[test]
fn malformed_role_inputs_are_invalid() {
    let r = registry();
    let ok_step = step(NOW, 1000, true);
    let role_base = json!({"any": false, "min_uptime": 900, "listed": false, "steps": []});
    let mut cases = Vec::new();
    for key in ["any", "min_uptime", "listed", "steps"] {
        let mut input = role_base.clone();
        input.as_object_mut().unwrap().remove(key);
        cases.push(input);
    }
    let mut big = role_base.clone();
    big["min_uptime"] = json!(70_000);
    cases.push(big);
    for key in ["window", "probation", "grace", "hold"] {
        let mut timing = json!({"window": 600, "probation": 60, "grace": 60, "hold": 60});
        timing.as_object_mut().unwrap().remove(key);
        let mut input = role_base.clone();
        input["timing"] = timing;
        cases.push(input);
    }
    for key in ["t", "consent", "mains", "uptime", "reachable", "full"] {
        let mut s = ok_step.clone();
        s.as_object_mut().unwrap().remove(key);
        let mut input = role_base.clone();
        input["steps"] = json!([s]);
        cases.push(input);
    }
    let mut s = ok_step;
    s["uptime"] = json!(70_000);
    let mut input = role_base;
    input["steps"] = json!([s]);
    cases.push(input);
    for input in cases {
        assert_eq!(
            r.get("anchor.role").unwrap()(&input),
            Err("invalid-input".to_owned()),
            "{input}"
        );
    }
}
