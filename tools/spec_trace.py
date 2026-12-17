#!/usr/bin/env python3
"""Spec traceability (docs/quality.md §2.4, spec/README.md).

Collects requirement IDs ([LP-30-R12]) from spec/LP-*.md, finds the tests and
vectors that name them ("spec: LP-30-R12" in code, a "spec" array in vector
JSON), writes a Markdown report and fails when:
  - a MUST or MUST NOT has no test, in an LP whose status is past draft;
  - a normative keyword appears in a statement without an ID;
  - an ID is defined twice, or a test names an ID that doesn't exist;
  - an LP breaks the document rules of LP-1 (file name and title, header
    fields, status and type values, required sections, ID prefixes, index);
  - with --base REV, an LP's status changed along a path LP-1-R12 forbids,
    or a final standards LP changed its requirements (LP-1-R15).
Untested MUSTs in a process LP are warnings: people follow those, not code.
Run: python3 tools/spec_trace.py [--report target/traceability.md] [--root .] [--base REV]
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ID = r"LP-\d+-R\d+"
DEF = re.compile(r"^\s*(?:[-*+]\s+|\d+\.\s+)?\[(" + ID + r")\]\s*(.*)$")
KEYWORD = re.compile(r"\b(MUST NOT|MUST|SHALL NOT|SHALL|SHOULD NOT|SHOULD|REQUIRED|RECOMMENDED|MAY|OPTIONAL)\b")
FIELD = re.compile(r"^\|\s*([\w-]+)\s*\|\s*(.*?)\s*\|\s*$")
STATUSES = {"draft", "last-call", "final", "withdrawn", "superseded"}
TYPES = {"standards", "process", "informational"}
HEADER_FIELDS = ("Status", "Type", "Editors", "Created")
STANDARDS_SECTIONS = ("Abstract", "Specification", "Security and privacy considerations", "Test vectors")
INDEX_ROW = re.compile(r"^\|\s*\[LP-(\d+)\]\(LP-(\d+)\.md\)\s*\|[^|]*\|\s*([\w-]+)\s*\|\s*([\w-]+)\s*\|")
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


def header(lines):
    """Fields of the header table: the first table in the file."""
    fields, seen_table = {}, False
    for line in lines:
        m = FIELD.match(line)
        if m:
            seen_table = True
            if m.group(1) not in ("Field",) and not set(m.group(1)) <= {"-"}:
                fields[m.group(1)] = m.group(2)
        elif seen_table:
            break
    return fields


def lint_lp(path, rel, lines, fields):
    """Document rules of LP-1 (R1-R3, R7-R8, R11). Returns problems."""
    problems = []
    m = re.fullmatch(r"LP-(\d+)\.md", path.name)
    num = m.group(1) if m else None
    if not num:
        return [f"{rel}: file name must be LP-<number>.md (LP-1-R3)"]
    title = next((l for l in lines if l.strip()), "")
    if not re.match(rf"^# LP-{num}: \S", title):
        problems.append(f"{rel}:1: title must be '# LP-{num}: <title>' (LP-1-R3)")
    for f in HEADER_FIELDS:
        if not fields.get(f):
            rule = "LP-1-R7, LP-1-R16" if f == "Editors" else "LP-1-R7"
            problems.append(f"{rel}: header table lacks {f} ({rule})")
    if fields.get("Created") and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", fields["Created"]):
        problems.append(f"{rel}: Created must be YYYY-MM-DD (LP-1-R7)")
    status, kind = fields.get("Status", "").lower(), fields.get("Type", "").lower()
    if status and status not in STATUSES:
        problems.append(f"{rel}: Status '{status}' is not one of {', '.join(sorted(STATUSES))} (LP-1-R11)")
    if status == "superseded" and not fields.get("Superseded-by"):
        problems.append(f"{rel}: a superseded LP must name its replacement in Superseded-by (LP-1-R11)")
    if kind and kind not in TYPES:
        problems.append(f"{rel}: Type '{kind}' is not one of {', '.join(sorted(TYPES))} (LP-1-R1)")
    if kind == "standards":
        headings = {re.sub(r"^#+\s*", "", l).strip() for l in lines if l.startswith("## ")}
        for sec in STANDARDS_SECTIONS:
            if sec not in headings:
                problems.append(f"{rel}: standards LP lacks section '{sec}' (LP-1-R8)")
        if not any("BCP 14" in l for l in lines):
            problems.append(f"{rel}: standards LP lacks the BCP 14 conventions paragraph (LP-1-R8)")
    return problems


def read_index(root):
    """LP rows of the index table in spec/README.md: number -> (type, status, line)."""
    readme = root / "spec" / "README.md"
    rows, problems = {}, []
    if not readme.is_file():
        return rows, problems
    for n, line in enumerate(readme.read_text(encoding="utf-8").splitlines(), 1):
        m = INDEX_ROW.match(line)
        if m:
            if m.group(1) != m.group(2):
                problems.append(f"spec/README.md:{n}: LP-{m.group(1)} links to LP-{m.group(2)}.md (LP-1-R4)")
            rows[m.group(1)] = (m.group(3).lower(), m.group(4).lower(), n)
    return rows, problems


def read_spec(root):
    reqs, problems = {}, []
    index, index_problems = read_index(root)
    problems += index_problems
    files = set()
    for path in sorted((root / "spec").glob("LP-*.md")):
        if path.name == "LP-TEMPLATE.md":
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        rel = path.relative_to(root)
        fields = header(lines)
        status = fields.get("Status", "draft").lower()
        kind = fields.get("Type", "").lower()
        problems += lint_lp(path, rel, lines, fields)
        num = m.group(1) if (m := re.fullmatch(r"LP-(\d+)\.md", path.name)) else None
        if num:
            files.add(num)
            row = index.get(num)
            if not row:
                problems.append(f"{rel}: not listed in the index in spec/README.md (LP-1-R4)")
            elif row[:2] != (kind, status):
                problems.append(f"spec/README.md:{row[2]}: index says LP-{num} is {row[0]}, {row[1]}; "
                                f"the file says {kind}, {status} (LP-1-R4)")
        for n, text in paragraphs(lines):
            m = DEF.match(text)
            if m:
                rid, body = m.group(1), m.group(2)
                if num and not rid.startswith(f"LP-{num}-R"):
                    problems.append(f"{rel}:{n}: {rid} does not use this LP's number (LP-1-R9)")
                if kind == "informational":
                    problems.append(f"{rel}:{n}: an informational LP must not define requirements (LP-1-R2)")
                if rid in reqs:
                    problems.append(f"{rel}:{n}: {rid} defined twice (first at {reqs[rid]['where']})")
                    continue
                withdrawn = body.lstrip().startswith("(withdrawn)")
                reqs[rid] = {"where": f"{rel}:{n}", "level": level(body), "status": status, "type": kind,
                             "text": body, "withdrawn": withdrawn, "tests": []}
            elif level(text) and "BCP 14" not in text:
                problems.append(f"{rel}:{n}: normative keyword {level(text)} without a requirement ID")
    for num, (_, _, n) in sorted(index.items()):
        if num not in files:
            problems.append(f"spec/README.md:{n}: LP-{num} is listed but spec/LP-{num}.md is missing (LP-1-R4, R5)")
    return reqs, problems


def find_refs(root):
    refs = []
    for d in CODE_DIRS:
        for path in sorted((root / d).rglob("*")) if (root / d).is_dir() else []:
            if path.suffix not in CODE_EXT or SKIP_PARTS & set(path.parts) or not path.is_file():
                continue
            if path.name in ("spec_trace.py", "test_spec_trace.py"):
                continue  # the tool and its fixtures name made-up IDs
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
        if not isinstance(data, dict):
            continue
        rel = str(path.relative_to(root))
        for rid in data.get("spec", []):
            refs.append((rid, rel))
        for v in data.get("vectors", []) if isinstance(data.get("vectors"), list) else []:
            for rid in v.get("spec", []) if isinstance(v, dict) else []:
                refs.append((rid, f"{rel} ({v.get('id', '?')})"))
    return refs


# LP-1-R12: the only status changes allowed (withdrawn is reachable from any).
TRANSITIONS = {("draft", "last-call"), ("last-call", "draft"), ("last-call", "final"), ("final", "superseded")}


def transition_allowed(old, new):
    return old == new or new == "withdrawn" or (old, new) in TRANSITIONS


def status_at(text):
    m = re.search(r"^\|\s*Status\s*\|\s*([\w-]+)\s*\|", text, re.M)
    return m.group(1).lower() if m else None


def normative(text):
    """{requirement ID: its normative keywords, in order}: what LP-1-R15
    freezes in a final standards LP. Read per paragraph, as requirements
    are, so a requirement wrapped over several lines counts whole."""
    out = {}
    for _, para in paragraphs(text.splitlines()):
        m = DEF.match(para)
        if m:
            out[m.group(1)] = tuple(KEYWORD.findall(m.group(2)))
    return out


def lp_type(text):
    m = re.search(r"^\|\s*Type\s*\|\s*([\w-]+)\s*\|", text, re.M)
    return m.group(1).lower() if m else None


def check_transitions(root, base):
    """Changes since BASE that LP-1 forbids: a status move off the allowed
    paths (R12), a new LP not starting as draft, a deleted LP (withdraw it
    instead), and a normative change to a final standards LP (R15), even
    when its status changes in the same change. An unknown BASE fails."""
    def git(*args):
        return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)
    if git("rev-parse", "--verify", "--quiet", f"{base}^{{commit}}").returncode != 0:
        return [f"cannot compare LP statuses: {base} is not a commit here (fetch it, or pass --base)"]
    listed = git("ls-tree", "--name-only", base, "spec/").stdout.split()
    names = {Path(p).name for p in listed} | {p.name for p in (Path(root) / "spec").glob("LP-*.md")}
    problems = []
    for name in sorted(n for n in names if re.fullmatch(r"LP-\d+\.md", n)):
        rel = f"spec/{name}"
        path = Path(root) / rel
        old_text = git("show", f"{base}:{rel}")
        before = old_text.stdout if old_text.returncode == 0 else None
        if not path.exists():
            problems.append(f"{rel}: an LP is never deleted; set its status to withdrawn (LP-1-R12)")
            continue
        text = path.read_text(encoding="utf-8")
        new, old = status_at(text), status_at(before) if before else None
        if new is None:
            continue
        if old is None and new != "draft":
            problems.append(f"{rel}: a new LP starts as draft, not {new} (LP-1-R12)")
        elif old is not None and not transition_allowed(old, new):
            problems.append(f"{rel}: status may not move from {old} to {new} (LP-1-R12)")
        if old == "final" and lp_type(before) == "standards":
            was, now = normative(before), normative(text)
            for rid in sorted(set(was) | set(now)):
                if was.get(rid) != now.get(rid):
                    problems.append(f"{rel}: {rid} changed normatively in a final LP; supersede or extend it with a new LP (LP-1-R15)")
    return problems


def evaluate(root, base=None):
    reqs, problems = read_spec(root)
    if base:
        problems += check_transitions(root, base)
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
        soft = r["status"] == "draft" or r["type"] == "process"
        (warnings if soft else problems).append(msg)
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
    base = argv[argv.index("--base") + 1] if "--base" in argv else None
    reqs, problems, warnings = evaluate(root, base)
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
