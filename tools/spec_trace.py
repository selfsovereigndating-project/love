#!/usr/bin/env python3
"""Spec traceability (docs/quality.md §2.4, spec/README.md).

Collects requirement IDs ([LP-30-R12]) from spec/LP-*.md, finds the tests and
vectors that name them ("spec: LP-30-R12" in code, a "spec" array in vector
JSON), writes a Markdown report and fails when:
  - a MUST or MUST NOT has no test, in an LP whose status is past draft;
  - a normative keyword appears in a statement without an ID;
  - an ID is defined twice, or a test names an ID that doesn't exist.
Run: python3 tools/spec_trace.py [--report target/traceability.md] [--root .]
"""
import json
import re
import sys
from pathlib import Path

ID = r"LP-\d+-R\d+"
DEF = re.compile(r"^\s*(?:[-*+]\s+|\d+\.\s+)?\[(" + ID + r")\]\s*(.*)$")
KEYWORD = re.compile(r"\b(MUST NOT|MUST|SHALL NOT|SHALL|SHOULD NOT|SHOULD|REQUIRED|RECOMMENDED|MAY|OPTIONAL)\b")
STATUS = re.compile(r"^\|\s*Status\s*\|\s*([\w-]+)\s*\|", re.I)
REF = re.compile(r"\bspec:\s*((?:" + ID + r")(?:\s*,\s*" + ID + r")*)")
CODE_DIRS = ("core", "daemon", "gateway", "bindings", "app", "sim", "tools")
CODE_EXT = {".rs", ".dart", ".kt", ".swift", ".ts", ".js", ".py", ".go", ".c", ".cc", ".cpp"}
SKIP_PARTS = {"target", "node_modules", ".dart_tool", "build"}
BLOCKING = {"MUST", "MUST NOT", "SHALL", "SHALL NOT", "REQUIRED"}


def level(text):
    m = KEYWORD.search(text)
    return m.group(1) if m else None


def paragraphs(lines):
    """Yield (line number, text) per paragraph or list item, outside code and quotes."""
    fenced, start, buf = False, 0, []
    def flush():
        if buf:
            yield start, " ".join(buf)
    for n, line in enumerate(lines, 1):
        if re.match(r"^\s*(```|~~~)", line):
            fenced = not fenced
            yield from flush(); buf = []
            continue
        if fenced or line.lstrip().startswith((">", "|")) or line.lstrip().startswith("#"):
            yield from flush(); buf = []
            continue
        if not line.strip() or re.match(r"^\s*([-*+]|\d+\.)\s+", line):
            yield from flush(); buf = []
            if not line.strip():
                continue
        if not buf:
            start = n
        buf.append(re.sub(r"`[^`]*`", "", line.strip()))
    yield from flush()


def read_spec(root):
    reqs, problems = {}, []
    for path in sorted((root / "spec").glob("LP-*.md")):
        if path.name == "LP-TEMPLATE.md":
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        status = next((m.group(1).lower() for l in lines if (m := STATUS.match(l))), "draft")
        rel = path.relative_to(root)
        for n, text in paragraphs(lines):
            m = DEF.match(text)
            if m:
                rid, body = m.group(1), m.group(2)
                if rid in reqs:
                    problems.append(f"{rel}:{n}: {rid} defined twice (first at {reqs[rid]['where']})")
                    continue
                withdrawn = "(withdrawn)" in body
                reqs[rid] = {"where": f"{rel}:{n}", "level": level(body), "status": status,
                             "text": body, "withdrawn": withdrawn, "tests": []}
            elif level(text) and "BCP 14" not in text:
                problems.append(f"{rel}:{n}: normative keyword {level(text)} without a requirement ID")
    return reqs, problems


def find_refs(root):
    refs = []
    for d in CODE_DIRS:
        for path in sorted((root / d).rglob("*")) if (root / d).is_dir() else []:
            if path.suffix not in CODE_EXT or SKIP_PARTS & set(path.parts) or not path.is_file():
                continue
            if path.name == "spec_trace.py" or "tools/tests" in path.as_posix():
                continue
            for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                for m in REF.finditer(line):
                    for rid in re.findall(ID, m.group(1)):
                        refs.append((rid, f"{path.relative_to(root)}:{n}"))
    vectors = root / "spec" / "vectors"
    for path in sorted(vectors.rglob("*.json")) if vectors.is_dir() else []:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except ValueError as e:
            refs.append(("?", f"{path.relative_to(root)}: invalid JSON ({e})"))
            continue
        for rid in data.get("spec", []) if isinstance(data, dict) else []:
            refs.append((rid, str(path.relative_to(root))))
    return refs


def evaluate(root):
    reqs, problems = read_spec(root)
    warnings = []
    for rid, where in find_refs(root):
        if rid == "?":
            problems.append(where)
        elif rid not in reqs:
            problems.append(f"{where}: names {rid}, which no LP defines")
        else:
            reqs[rid]["tests"].append(where)
    for rid, r in reqs.items():
        if r["withdrawn"] or r["tests"] or r["level"] not in BLOCKING:
            continue
        msg = f"{r['where']}: {rid} ({r['level']}) has no test"
        (warnings if r["status"] == "draft" else problems).append(msg)
    return reqs, problems, warnings


def report(reqs, problems, warnings):
    out = ["# Spec traceability report", ""]
    tested = sum(1 for r in reqs.values() if r["tests"])
    out.append(f"{len(reqs)} requirements, {tested} with tests, {len(problems)} failures, {len(warnings)} warnings.")
    out += ["", "| ID | Level | LP status | Tests |", "|---|---|---|---|"]
    for rid in sorted(reqs, key=lambda i: [int(x) for x in re.findall(r"\d+", i)]):
        r = reqs[rid]
        tests = "withdrawn" if r["withdrawn"] else (", ".join(f"`{t}`" for t in r["tests"]) or "**none**")
        out.append(f"| {rid} | {r['level'] or 'informative'} | {r['status']} | {tests} |")
    for title, items in (("Failures", problems), ("Warnings (draft LPs)", warnings)):
        if items:
            out += ["", f"## {title}", ""] + [f"- {i}" for i in items]
    return "\n".join(out) + "\n"


def main(argv):
    root = Path(argv[argv.index("--root") + 1]) if "--root" in argv else Path(".")
    dest = Path(argv[argv.index("--report") + 1]) if "--report" in argv else root / "target" / "traceability.md"
    reqs, problems, warnings = evaluate(root)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(report(reqs, problems, warnings), encoding="utf-8")
    for w in warnings:
        print(f"warning: {w}")
    for p in problems:
        print(f"error: {p}")
    print(f"trace: {len(reqs)} requirements, {len(problems)} failures, {len(warnings)} warnings; report in {dest}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
