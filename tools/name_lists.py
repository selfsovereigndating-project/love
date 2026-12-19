#!/usr/bin/env python3
"""Build the test-network name lists of love-identity from Wikidata (CC0).

Names on test networks are derived from the AID (LP-33 §4). This script
fetches given names and family names from the Wikidata query service,
keeps Latin-script names, splits given names by style (feminine,
masculine, neutral), and builds a block-list of full names of well-known
people so that no generated name is a public figure's. It writes sorted,
NFC-normalised lists to core/love-identity/names/.

The lists are pinned by hash in the code, so rebuilding them is a
versioned change: Wikidata changes over time.

    python3 tools/name_lists.py fetch DIR   # download raw CSVs into DIR
    python3 tools/name_lists.py build DIR   # write the lists from DIR
"""

import argparse
import csv
import re
import sys
import unicodedata
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "core" / "love-identity" / "names"
ENDPOINT = "https://query.wikidata.org/sparql"
AGENT = "love-names-build/1 (open-source protocol test data)"

# Wikidata classes: female, male, unisex and plain given names; family names.
NAME_CLASSES = {
    "female": ("Q11879590", 2),
    "male": ("Q12308941", 2),
    "unisex": ("Q3409032", 1),
    "given": ("Q202444", 2),
    "family": ("Q101352", 2),
}
FAMOUS_BANDS = [(120, 100000), (80, 120), (60, 80), (45, 60)]
SIZES = {"feminine": 4000, "masculine": 4000, "surnames": 10000}
MIN_SIZES = {"feminine": 2000, "masculine": 2000, "neutral": 2000, "surnames": 5000}

# Real names that would read as slurs, insults or atrocities in a generated
# name; dropped from every list.
EXCLUDED = {
    "Adolf", "Hitler", "Nazi", "Stalin", "Mussolini", "Himmler", "Goebbels",
    "Satan", "Lucifer", "Bastard", "Slut", "Whore", "Nigger", "Kike",
}

NAME = re.compile(r"^[A-Za-zÀ-ÖØ-öø-ɏ][A-Za-zÀ-ÖØ-öø-ɏ'\- ]{1,15}$")


def names_query(cls, min_links):
    return (
        "SELECT ?label ?links WHERE {\n"
        f"  ?name wdt:P31 wd:{cls} ; wikibase:sitelinks ?links ; wdt:P1705 ?native .\n"
        f"  FILTER(?links >= {min_links})\n"
        "  BIND(STR(?native) AS ?label)\n}"
    )


def famous_query(lo, hi):
    return (
        "SELECT ?g ?f WHERE {\n"
        "  ?p wikibase:sitelinks ?links . hint:Prior hint:rangeSafe true .\n"
        f"  FILTER(?links >= {lo} && ?links < {hi})\n"
        "  ?p wdt:P31 wd:Q5 ; wdt:P735 ?gn ; wdt:P734 ?fn .\n"
        "  ?gn wdt:P1705 ?gl . ?fn wdt:P1705 ?fl .\n"
        "  BIND(STR(?gl) AS ?g) BIND(STR(?fl) AS ?f)\n}"
    )


def fetch(query, path):  # pragma: no cover - network
    url = ENDPOINT + "?" + urllib.parse.urlencode({"query": query})
    req = urllib.request.Request(url, headers={"Accept": "text/csv", "User-Agent": AGENT})
    with urllib.request.urlopen(req, timeout=90) as resp:
        path.write_bytes(resp.read())


def clean(label):
    """The NFC form of a usable name, or None."""
    name = unicodedata.normalize("NFC", label.strip())
    if not NAME.match(name) or "  " in name or name.isupper() or not name[0].isupper():
        return None
    if name in EXCLUDED:
        return None
    return name


def load(path):
    """Usable names in a CSV of label,links, with their highest link count."""
    names = {}
    with open(path, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            name = clean(row.get("label", ""))
            if name and row.get("links", "").isdigit():
                names[name] = max(names.get(name, 0), int(row["links"]))
    return names


def top(names, n):
    """The n most-linked names, ties broken by name."""
    ranked = sorted(names.items(), key=lambda kv: (-kv[1], kv[0]))
    return {k for k, _ in ranked[:n]}


def split(female, male, unisex, given):
    """Feminine, masculine and neutral lists: a name typed both female and
    male, unisex, or without gender is neutral."""
    neutral = set(unisex) | set(given) | (set(female) & set(male))
    feminine = {k: v for k, v in female.items() if k not in neutral}
    masculine = {k: v for k, v in male.items() if k not in neutral}
    return feminine, masculine, neutral


def blocked(pairs, firsts, lasts):
    """Full names of well-known people that the lists could produce."""
    out = set()
    for g, f in pairs:
        g, f = clean(g), clean(f)
        if g and f and g in firsts and f in lasts:
            out.add(f"{g} {f}")
    return out


def write(name, items):
    lines = sorted(items)
    (OUT / f"{name}.txt").write_text("".join(x + "\n" for x in lines), encoding="utf-8")
    return len(lines)


def build(raw):
    female, male = load(raw / "female.csv"), load(raw / "male.csv")
    feminine, masculine, neutral = split(female, male, load(raw / "unisex.csv"), load(raw / "given.csv"))
    lists = {
        "feminine": top(feminine, SIZES["feminine"]),
        "masculine": top(masculine, SIZES["masculine"]),
        "neutral": neutral,
        "surnames": top(load(raw / "family.csv"), SIZES["surnames"]),
    }
    short = [k for k, n in MIN_SIZES.items() if len(lists[k]) < n]
    if short:
        raise SystemExit(f"lists too short: {short}")
    pairs = []
    for lo, _ in FAMOUS_BANDS:
        with open(raw / f"famous_{lo}.csv", encoding="utf-8", newline="") as f:
            pairs += [(r.get("g", ""), r.get("f", "")) for r in csv.DictReader(f)]
    firsts = lists["feminine"] | lists["masculine"] | lists["neutral"]
    OUT.mkdir(parents=True, exist_ok=True)
    for k, v in lists.items():
        print(k, write(k, v))
    print("blocked", write("blocked", blocked(pairs, firsts, lists["surnames"])))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("action", choices=["fetch", "build"])
    ap.add_argument("dir", type=Path)
    args = ap.parse_args(argv)
    if args.action == "fetch":  # pragma: no cover - network
        args.dir.mkdir(parents=True, exist_ok=True)
        for name, (cls, links) in NAME_CLASSES.items():
            fetch(names_query(cls, links), args.dir / f"{name}.csv")
        for lo, hi in FAMOUS_BANDS:
            fetch(famous_query(lo, hi), args.dir / f"famous_{lo}.csv")
    else:
        build(args.dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
