#!/usr/bin/env python3
"""Generate the Rust record types of love-proto from the CDDL in the LPs.

Reads every ```cddl block in spec/LP-*.md, accepts only the subset defined in
LP-10 §1, and writes core/love-proto/src/records.rs. With --check it exits 1
if that file is out of date instead of writing it (run by `just check`).
"""

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "core" / "love-proto" / "src" / "records.rs"
RUST_KEYWORDS = {"type", "match", "ref", "in", "fn", "mod", "use", "impl", "self", "loop", "move"}


class CddlError(Exception):
    """The CDDL is outside the supported subset."""


# ------------------------------------------------------------------ model

@dataclass
class Prim:
    name: str  # uint, int, bool, tstr, bstr


@dataclass
class Fixed:
    size: int  # bstr .size N


@dataclass
class Ref:
    name: str


@dataclass
class Many:
    item: object
    non_empty: bool


@dataclass
class Pair:
    a: object
    b: object


@dataclass
class Enum:
    values: list


@dataclass
class Entry:
    key: str
    ty: object
    optional: bool
    doc: str


@dataclass
class Rule:
    name: str
    lp: str
    doc: str
    body: object = None            # a type, for aliases
    entries: list = field(default_factory=list)  # for maps
    is_map: bool = False


# ------------------------------------------------------------------ parsing

def blocks(spec_dir):
    """Yields (lp, text) for every cddl block, in file order."""
    numbered = [p for p in spec_dir.glob("LP-*.md") if re.fullmatch(r"LP-\d+\.md", p.name)]
    for path in sorted(numbered, key=lambda p: int(p.stem[3:])):
        lp = path.stem
        for m in re.finditer(r"```cddl\n(.*?)```", path.read_text(encoding="utf-8"), re.S):
            yield lp, m.group(1)


def split_rules(text):
    """Splits a block into (name, rhs_lines, doc) by rules starting at column 0."""
    rules, current = [], None
    for raw in text.splitlines():
        m = re.match(r"^([a-z][a-z0-9-]*)\s*=\s*(.*)$", raw)
        if m:
            code, doc = split_comment(m.group(2))
            current = [m.group(1), [code], doc]
            rules.append(current)
        elif raw.strip().startswith(";") or not raw.strip():
            continue
        elif current is None:
            raise CddlError(f"text outside a rule: {raw!r}")
        else:
            current[1].append(raw)
    return rules


def split_comment(line):
    code, _, comment = line.partition(";")
    return code.strip(), comment.strip()


def split_top(s, sep):
    """Splits on sep outside brackets."""
    parts, depth, cur = [], 0, ""
    for ch in s:
        if ch in "[{(":
            depth += 1
        elif ch in "]})":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def parse_type(s):
    s = s.strip()
    alts = split_top(s, "/")
    if len(alts) > 1:
        if all(re.fullmatch(r"\d+", a) for a in alts):
            return Enum([int(a) for a in alts])
        raise CddlError(f"only choices of unsigned integers are supported: {s!r}")
    if s in ("uint", "int", "bool", "tstr", "bstr"):
        return Prim(s)
    m = re.fullmatch(r"bstr\s+\.size\s+(\d+)", s)
    if m:
        return Fixed(int(m.group(1)))
    m = re.fullmatch(r"\[\s*([*+])\s*(.+)\]", s)
    if m:
        return Many(parse_type(m.group(2)), m.group(1) == "+")
    m = re.fullmatch(r"\[(.*)\]", s)
    if m:
        items = split_top(m.group(1), ",")
        if len(items) != 2:
            raise CddlError(f"only pairs [A, B] are supported: {s!r}")
        return Pair(parse_type(items[0]), parse_type(items[1]))
    if re.fullmatch(r"[a-z][a-z0-9-]*", s):
        return Ref(s)
    raise CddlError(f"unsupported type: {s!r}")


def has_enum(ty):
    return isinstance(ty, Enum) or any(has_enum(c) for c in children(ty))


def parse_entry(code, doc):
    m = re.fullmatch(r"(\?\s*)?([a-z][a-z0-9-]*)\s*:\s*(.+)", code)
    if not m:
        raise CddlError(f"unsupported map entry: {code!r}")
    ty = parse_type(m.group(3))
    if (m.group(1) or not isinstance(ty, Enum)) and has_enum(ty):
        raise CddlError(f"enumerations are only supported as required fields: {code!r}")
    if m.group(1) and isinstance(ty, Many) and ty.non_empty:
        raise CddlError(f"optional [+ T] is not supported: {code!r}")
    return Entry(m.group(2), ty, bool(m.group(1)), doc)


def parse_rule(lp, name, lines, doc):
    first = lines[0]
    if not first.startswith("{"):
        if len(lines) > 1:
            raise CddlError(f"{name}: multi-line types are only supported for maps")
        body = parse_type(first)
        if has_enum(body):
            raise CddlError(f"{name}: enumerations are only supported as required fields")
        return Rule(name, lp, doc, body=body)
    rule = Rule(name, lp, doc, is_map=True)
    rest = first[1:].strip()
    body_lines = ([rest] if rest else []) + lines[1:]
    closed = False
    for raw in body_lines:
        code, edoc = split_comment(raw)
        if closed:
            raise CddlError(f"{name}: text after the closing brace")
        if code == "}":
            closed = True
            continue
        code = code.rstrip(",").strip()
        if code:
            rule.entries.append(parse_entry(code, edoc))
    if not closed:
        raise CddlError(f"{name}: the closing brace must be on its own line")
    keys = [e.key for e in rule.entries]
    if len(set(keys)) != len(keys):
        raise CddlError(f"{name}: duplicate key")
    return rule


def parse(spec_dir):
    rules = {}
    for lp, text in blocks(spec_dir):
        for name, lines, doc in split_rules(text):
            if name in rules:
                raise CddlError(f"rule {name} defined twice ({rules[name].lp}, {lp})")
            rules[name] = parse_rule(lp, name, lines, doc)
    for rule in rules.values():
        for ty in types_in(rule):
            check_refs(ty, rules)
    return rules


def types_in(rule):
    return [rule.body] if not rule.is_map else [e.ty for e in rule.entries]


def check_refs(ty, rules):
    if isinstance(ty, Ref) and ty.name not in rules:
        raise CddlError(f"undefined rule: {ty.name}")
    for sub in children(ty):
        check_refs(sub, rules)


def children(ty):
    if isinstance(ty, Many):
        return [ty.item]
    if isinstance(ty, Pair):
        return [ty.a, ty.b]
    return []


# ------------------------------------------------------------------ Rust

def camel(name):
    return "".join(p.capitalize() for p in name.split("-"))


def snake(name):
    s = name.replace("-", "_")
    return f"r#{s}" if s in RUST_KEYWORDS else s


SECRET_TYPES = {"secret-key": "SecretKey", "secret": "Secret"}


def rust_type(ty):
    if isinstance(ty, Prim):
        return {"uint": "u64", "int": "i64", "bool": "bool", "tstr": "String", "bstr": "Bytes"}[ty.name]
    if isinstance(ty, Fixed):
        return f"[u8; {ty.size}]"
    if isinstance(ty, Enum):
        return "u64"
    if isinstance(ty, Many):
        return f"Vec<{rust_type(ty.item)}>"
    if isinstance(ty, Pair):
        return f"({rust_type(ty.a)}, {rust_type(ty.b)})"
    return SECRET_TYPES.get(ty.name, camel(ty.name))


def sample(ty, rules):
    if isinstance(ty, Prim):
        return {"uint": "1", "int": "-2", "bool": "true", "tstr": '"sample".to_owned()',
                "bstr": "Bytes(vec![1, 2, 3])"}[ty.name]
    if isinstance(ty, Fixed):
        return f"[7; {ty.size}]"
    if isinstance(ty, Enum):
        return str(ty.values[-1])
    if isinstance(ty, Many):
        return f"vec![{sample(ty.item, rules)}]"
    if isinstance(ty, Pair):
        return f"({sample(ty.a, rules)}, {sample(ty.b, rules)})"
    if ty.name in SECRET_TYPES:
        return f"{SECRET_TYPES[ty.name]}::sample()"
    target = rules[ty.name]
    return f"{camel(ty.name)}::sample()" if target.is_map else sample(target.body, rules)


def read_expr(e):
    key = e.key
    if e.optional:
        return f'r.opt("{key}")'
    if isinstance(e.ty, Enum):
        return f'r.one_of("{key}", &[{", ".join(map(str, e.ty.values))}])'
    if isinstance(e.ty, Many) and e.ty.non_empty:
        return f'r.non_empty("{key}")'
    return f'r.req("{key}")'


def write_expr(e):
    f = snake(e.key)
    if e.optional:
        return f'.opt("{e.key}", self.{f}.as_ref())'
    return f'.field("{e.key}", &self.{f})'


def doc_line(text):
    """A doc sentence; identifiers rustdoc lint would flag go in backticks."""
    text = re.sub(r"(?<![`\w])([A-Za-z0-9]*(?:_[A-Za-z0-9]+)+|[A-Z][a-z0-9]+[A-Z]\w*)(?![`\w])", r"`\1`", text)
    return text[:1].upper() + text[1:] + ("" if text.endswith(".") else ".")


def emit(rules):
    out = [
        "// @generated by tools/cddl_gen.py from the CDDL in spec/LP-*.md. Do not edit.",
        "//! Record types generated from the CDDL in the LPs (LP-10 §1).",
        "",
        "use crate::schema::{Bytes, FromValue, MapReader, MapWriter, Record, SchemaError, Secret, SecretKey, ToValue};",
        "use crate::value::Value;",
        "",
    ]
    maps = [r for r in rules.values() if r.is_map]
    for rule in rules.values():
        doc = doc_line(rule.doc) if rule.doc else f"The `{rule.name}` rule."
        out.append(f"/// {doc} `{rule.name}` ({rule.lp}).")
        if rule.name in SECRET_TYPES:
            out.pop()
            continue
        if not rule.is_map:
            out.append(f"pub type {camel(rule.name)} = {rust_type(rule.body)};")
            out.append("")
            continue
        name = camel(rule.name)
        out.append("#[derive(Debug, Clone, Default, PartialEq, Eq)]")
        out.append(f"pub struct {name} {{")
        for e in rule.entries:
            ty = rust_type(e.ty)
            if e.optional:
                ty = f"Option<{ty}>"
            out.append(f"    /// {doc_line(e.doc) if e.doc else f'The `{e.key}` field.'}")
            out.append(f"    pub {snake(e.key)}: {ty},")
        out.append("}")
        out.append("")
        out.append(f"impl FromValue for {name} {{")
        out.append("    fn from_value(v: &Value) -> Result<Self, SchemaError> {")
        out.append("        let mut r = MapReader::new(v);")
        out.append("        let s = Self {")
        for e in rule.entries:
            out.append(f"            {snake(e.key)}: {read_expr(e)},")
        out.append("        };")
        out.append("        r.finish(s)")
        out.append("    }")
        out.append("}")
        out.append("")
        out.append(f"impl ToValue for {name} {{")
        out.append("    fn to_value(&self) -> Value {")
        out.append("        MapWriter::new()")
        for e in rule.entries:
            out.append(f"            {write_expr(e)}")
        out.append("            .finish()")
        out.append("    }")
        out.append("}")
        out.append("")
        out.append(f"impl Record for {name} {{")
        out.append(f'    const NAME: &\'static str = "{rule.name}";')
        out.append("")
        out.append("    fn sample() -> Self {")
        out.append("        Self {")
        for e in rule.entries:
            val = sample(e.ty, rules)
            out.append(f"            {snake(e.key)}: {'Some(' + val + ')' if e.optional else val},")
        out.append("        }")
        out.append("    }")
        out.append("}")
        out.append("")
    out.append("fn round_trip<T: Record + PartialEq>() -> (&'static str, bool) {")
    out.append("    (T::NAME, T::decode(&T::sample().encode()) == Ok(T::sample()))")
    out.append("}")
    out.append("")
    out.append("fn re_encode<T: Record>(bytes: &[u8]) -> Result<Vec<u8>, SchemaError> {")
    out.append("    T::decode(bytes).as_ref().map(T::encode).map_err(SchemaError::clone)")
    out.append("}")
    out.append("")
    out.append("/// Every record type's name, with whether its sample survives encode and")
    out.append("/// decode unchanged.")
    out.append("#[must_use]")
    out.append("pub fn round_trip_samples() -> Vec<(&'static str, bool)> {")
    out.append("    vec![")
    for rule in maps:
        out.append(f"        round_trip::<{camel(rule.name)}>(),")
    out.append("    ]")
    out.append("}")
    out.append("")
    out.append("/// Every record type's name with the encoding of its sample (fuzz seeds,")
    out.append("/// vectors).")
    out.append("#[must_use]")
    out.append("pub fn sample_encodings() -> Vec<(&'static str, Vec<u8>)> {")
    out.append("    vec![")
    for rule in maps:
        n = camel(rule.name)
        out.append(f"        ({n}::NAME, {n}::sample().encode()),")
    out.append("    ]")
    out.append("}")
    out.append("")
    out.append("/// Decodes `bytes` as the record type named `name` (a CDDL rule name) and")
    out.append("/// re-encodes it; `None` for an unknown name. For fuzzing and vectors.")
    out.append("#[must_use]")
    out.append("pub fn decode_named(name: &str, bytes: &[u8]) -> Option<Result<Vec<u8>, SchemaError>> {")
    out.append("    match name {")
    for rule in maps:
        n = camel(rule.name)
        out.append(f"        {n}::NAME => Some(re_encode::<{n}>(bytes)),")
    out.append("        _ => None,")
    out.append("    }")
    out.append("}")
    out.append("")
    out.append("/// The CDDL rule names of every record type.")
    out.append("pub const RECORD_NAMES: &[&str] = &[")
    for rule in maps:
        out.append(f"    {camel(rule.name)}::NAME,")
    out.append("];")
    return "\n".join(out) + "\n"


def rustfmt(code):
    """Formats with the repository's rustfmt settings, so the check is stable."""
    return subprocess.run(
        ["rustfmt", "--edition", "2024", "--config-path", str(ROOT / "rustfmt.toml"), "--emit", "stdout"],
        input=code, capture_output=True, text=True, check=True, cwd=ROOT,
    ).stdout


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="fail if the generated file is stale")
    ap.add_argument("--spec", type=Path, default=ROOT / "spec")
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    try:
        code = rustfmt(emit(parse(args.spec)))
    except CddlError as e:
        print(f"cddl_gen: {e}", file=sys.stderr)
        return 2
    if args.check:
        if not args.out.exists() or args.out.read_text(encoding="utf-8") != code:
            print(f"cddl_gen: {args.out} is out of date; run `just proto`", file=sys.stderr)
            return 1
        print("cddl_gen: generated records are up to date")
        return 0
    args.out.write_text(code, encoding="utf-8")
    print(f"cddl_gen: wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
