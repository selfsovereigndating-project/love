#!/usr/bin/env python3
"""Dart coverage gate (docs/quality.md §2.1, P0.QA.7).

Reads app/coverage/lcov.info (from `flutter test --coverage`) and fails unless
every line of the app's own Dart code is covered. Generated files (the
flutter_rust_bridge glue) are skipped; anything else that cannot be covered by
unit tests needs an entry in coverage-exclusions.toml whose path starts with
app/, with a reason and what covers it instead. Only files under lib/src/rust/
can count as generated, and every skip is printed. A file under lib/ that no
test loads never reaches lcov; it counts as wholly uncovered. Dart's lcov has line coverage
only, so branches are held to account by the line gate and by review.
Run: python3 tools/dart_coverage_gate.py [app/coverage/lcov.info]
"""
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app"
GENERATED_MARKERS = ("@generated", "automatically generated")
GENERATED_DIR = "lib/src/rust/"
HEADER_LINES = 5


def is_generated(path: Path) -> bool:
    """Generated bridge glue: under lib/src/rust/ and marked so in its header."""
    if not path.relative_to(APP).as_posix().startswith(GENERATED_DIR):
        return False
    try:
        head = path.read_text(errors="replace").splitlines()[:HEADER_LINES]
    except OSError:
        return False
    return any(m in line for line in head for m in GENERATED_MARKERS)


def parse_lcov(text: str) -> dict[str, dict[int, int]]:
    """File -> {line: hits}."""
    files: dict[str, dict[int, int]] = {}
    current = None
    for line in text.splitlines():
        if line.startswith("SF:"):
            current = files.setdefault(line[3:], {})
        elif line.startswith("DA:") and current is not None:
            num, hits = line[3:].split(",")[:2]
            current[int(num)] = current.get(int(num), 0) + int(hits)
        elif line == "end_of_record":
            current = None
    return files


def exclusions(toml_text: str) -> dict[str, dict]:
    """coverage-exclusions.toml entries for the app, keyed by path within app/."""
    items = tomllib.loads(toml_text).get("exclude", [])
    out = {}
    for i, item in enumerate(items):
        path = str(item.get("path", ""))
        if not path.startswith("app/"):
            continue
        missing = [k for k in ("path", "reason", "covered_by") if not str(item.get(k, "")).strip()]
        if missing:
            raise ValueError(f"coverage-exclusions.toml entry {i + 1}: missing {', '.join(missing)}")
        out[path.removeprefix("app/")] = item
    return out


def gate(files: dict[str, dict[int, int]], excluded: dict[str, dict], generated, sources=()) -> list[str]:
    """Problems found; empty when the gate passes. `sources` lists every Dart
    file of the app's own code; one missing from lcov was never loaded."""
    problems = []
    for name in sorted(set(sources) - set(files)):
        if name not in excluded and not generated(name):
            problems.append(f"{name}: no test loads it, so none of it is covered")
    for name, lines in sorted(files.items()):
        if name in excluded or generated(name):
            continue
        missed = sorted(n for n, hits in lines.items() if hits == 0)
        if missed:
            problems.append(f"{name}: {len(missed)} of {len(lines)} lines uncovered (lines {', '.join(map(str, missed))})")
    return problems


def main(argv: list[str]) -> int:
    lcov = Path(argv[0]) if argv else APP / "coverage" / "lcov.info"
    if not lcov.exists():
        print(f"{lcov} not found: run `flutter test --coverage` in app/ first", file=sys.stderr)
        return 2
    excluded = exclusions((ROOT / "coverage-exclusions.toml").read_text())
    for name, item in excluded.items():
        print(f"excluded: app/{name}: {item['reason']} (covered by {item['covered_by']})")
    sources = [p.relative_to(APP).as_posix() for p in (APP / "lib").rglob("*.dart")]
    for name in sorted(sources):
        if is_generated(APP / name):
            print(f"skipped as generated: app/{name}")
    problems = gate(parse_lcov(lcov.read_text()), excluded, lambda name: is_generated(APP / name), sources)
    for p in problems:
        print(f"error: app/{p}", file=sys.stderr)
    if problems:
        return 1
    print("Dart coverage: 100 % of lines in the app's own code")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
