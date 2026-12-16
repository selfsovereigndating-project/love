"""Tests for tools/debt_lint.py. Run: python3 -m unittest discover -s tools/tests"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import debt_lint as dl

M = "TO" + "DO"  # split so the lint doesn't flag this file


class DebtLintTest(unittest.TestCase):
    def test_markers_allows_and_skips_need_an_issue(self):
        self.assertEqual(dl.check_line(f"// {M} tidy"), ["debt marker"])
        self.assertEqual(dl.check_line("#[" + "allow(dead_code)]"), ["lint allow"])
        self.assertEqual(dl.check_line("#[" + "ignore]"), ["skipped test"])
        self.assertEqual(dl.check_line("it" + ".skip('x')"), ["skipped test"])
        self.assertEqual(dl.check_line("test(skip" + ": true)"), ["skipped test"])

    def test_issue_link_clears_the_line(self):
        self.assertEqual(dl.check_line(f"// {M}(#12) tidy"), [])

    def test_iterator_skip_is_not_a_skipped_test(self):
        self.assertEqual(dl.check_line("std::env::args().skip(1).collect()"), [])
        self.assertEqual(dl.check_line("items.skip(2)"), [])


if __name__ == "__main__":
    unittest.main()
