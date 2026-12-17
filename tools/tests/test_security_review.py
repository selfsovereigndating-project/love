"""Tests for tools/security_review.py. Run: python3 -m unittest discover -s tools/tests"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import security_review as sr

CODEOWNERS = """# comment
* @owner
/core/love-crypto/   @owner
/mutants.toml        @owner  # trailing comment
"""


class Scope(unittest.TestCase):
    def test_catch_all_is_not_protected(self):
        self.assertEqual(sr.protected_patterns(CODEOWNERS), ["/core/love-crypto/", "/mutants.toml"])

    def test_directories_and_files_match(self):
        files = ["core/love-crypto/src/lib.rs", "mutants.toml", "core/love-ffi/src/lib.rs", "docs/mutants.toml"]
        self.assertEqual(sr.scope(files, CODEOWNERS), ["core/love-crypto/src/lib.rs", "mutants.toml"])

    def test_real_codeowners_protects_supply_chain(self):
        text = (sr.ROOT / ".github" / "CODEOWNERS").read_text()
        self.assertEqual(sr.scope(["supply-chain/config.toml", "README.md"], text), ["supply-chain/config.toml"])


class Report(unittest.TestCase):
    def test_empty_result_passes(self):
        text, blocking = sr.render({"summary": "Fine.", "findings": []})
        self.assertFalse(blocking)
        self.assertIn("No blocking findings.", text)

    def test_blocking_fails_and_sorts_first(self):
        text, blocking = sr.render({"summary": "s", "findings": [
            {"severity": "minor", "file": "a.rs", "line": 1, "title": "m", "detail": "d"},
            {"severity": "blocking", "file": "b.rs", "line": 2, "title": "x|y", "detail": "d"},
        ]})
        self.assertTrue(blocking)
        self.assertLess(text.index("| blocking |"), text.index("| minor |"))
        self.assertIn("x\\|y", text)

    def test_missing_result_fails_closed(self):
        import contextlib, io, tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write("")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(sr.main(["report", f.name]), 1)
            self.assertEqual(sr.main(["report", "/nonexistent.json"]), 1)

    def test_main_usage(self):
        self.assertEqual(sr.main([]), 2)


if __name__ == "__main__":
    unittest.main()
