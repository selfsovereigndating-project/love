"""Tests for tools/cddl_gen.py: the CDDL subset of LP-10 §1."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cddl_gen


def spec(*blocks):
    d = Path(tempfile.mkdtemp())
    for i, b in enumerate(blocks):
        (d / f"LP-{10 + i}.md").write_text(f"# LP\n\n```cddl\n{b}\n```\n", encoding="utf-8")
    (d / "LP-TEMPLATE.md").write_text("```cddl\nignored = uint\n```\n", encoding="utf-8")
    return d


class Parse(unittest.TestCase):
    def test_map_alias_and_types(self):
        rules = cddl_gen.parse(spec(
            "id = bstr .size 32  ; an id\n"
            "rec = {            ; a record\n"
            "  a: uint,\n"
            "  ? b: id,         ; optional\n"
            "  c: [+ tstr],\n"
            "  d: [* bool],\n"
            "  e: [uint, int],\n"
            "  type: 0 / 1,\n"
            "}"))
        rec = rules["rec"]
        self.assertTrue(rec.is_map)
        self.assertEqual([e.key for e in rec.entries], ["a", "b", "c", "d", "e", "type"])
        self.assertTrue(rec.entries[1].optional)
        self.assertEqual(rules["id"].body, cddl_gen.Fixed(32))
        code = cddl_gen.emit(rules)
        self.assertIn("pub type Id = [u8; 32];", code)
        self.assertIn("pub r#type: u64,", code)
        self.assertIn('r.one_of("type", &[0, 1])', code)
        self.assertIn('r.non_empty("c")', code)
        self.assertIn('.opt("b", self.b.as_ref())', code)
        self.assertIn("/// A record. `rec` (LP-10).", code)
        self.assertNotIn("ignored", code)

    def test_secret_types_map_to_runtime_types(self):
        rules = cddl_gen.parse(spec("secret-key = bstr .size 32\nsecret = bstr\na = { k: secret-key,\n  s: secret,\n}"))
        code = cddl_gen.emit(rules)
        self.assertIn("pub k: SecretKey,", code)
        self.assertIn("pub s: Secret,", code)
        self.assertNotIn("pub type SecretKey", code)
        self.assertIn("SecretKey::sample()", code)

    def test_rules_span_lps(self):
        rules = cddl_gen.parse(spec("a = { x: b,\n}", "b = uint"))
        self.assertEqual(rules["a"].lp, "LP-10")
        self.assertEqual(rules["b"].lp, "LP-11")

    def test_doc_backticks_identifiers(self):
        self.assertEqual(cddl_gen.doc_line("pi_reg and KeyPackage, not BLAKE3"),
                         "`pi_reg` and `KeyPackage`, not BLAKE3.")

    def test_rejections(self):
        bad = [
            "a = uint / tstr",
            "a = { x: uint / tstr,\n}",
            "a = { ? x: [+ uint],\n}",
            "a = { x: undefined-rule,\n}",
            "a = [uint, uint, uint]",
            "a = { x: uint }",
            "a = { x: uint,\n}\n  extra",
            "a = { x: uint,\n  x: uint,\n}",
            "a = { 1: uint,\n}",
            "a = float",
            "a = uint\nb = { x: a,\n}\na = uint",
            "  stray",
            "a = uint\n  continued",
            "a = {\n  x: uint,\n}\n}",
            "a = { ? x: 0 / 1,\n}",
            "a = { x: [* 0 / 1],\n}",
            "a = 0 / 1",
        ]
        for text in bad:
            with self.subTest(text=text), self.assertRaises(cddl_gen.CddlError):
                cddl_gen.parse(spec(text))


class Main(unittest.TestCase):
    def test_write_then_check(self):
        d = spec("a = { x: uint,\n}")
        out = d / "records.rs"
        self.assertEqual(cddl_gen.main(["--spec", str(d), "--out", str(out), "--check"]), 1)
        self.assertEqual(cddl_gen.main(["--spec", str(d), "--out", str(out)]), 0)
        self.assertEqual(cddl_gen.main(["--spec", str(d), "--out", str(out), "--check"]), 0)
        out.write_text("stale", encoding="utf-8")
        self.assertEqual(cddl_gen.main(["--spec", str(d), "--out", str(out), "--check"]), 1)

    def test_bad_cddl_exits_two(self):
        d = spec("a = float")
        self.assertEqual(cddl_gen.main(["--spec", str(d), "--out", str(d / "r.rs")]), 2)

    def test_repository_is_current(self):
        self.assertEqual(cddl_gen.main(["--check"]), 0)


if __name__ == "__main__":
    unittest.main()
