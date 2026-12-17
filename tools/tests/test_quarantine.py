"""Tests for tools/quarantine.py. Run: python3 -m unittest discover -s tools/tests"""
import datetime as dt
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import quarantine as q

TODAY = dt.date(2026, 12, 17)
FILES = {
    "core/a.rs": '#[test]\n#[ignore = "flaky #12 since 2026-12-15"]\nfn t() {}\n#[ignore = "needs hardware #9"]\nfn u() {}\n',
    "app/test/b.dart": "test('x', () {}, skip: 'flaky #13 since 2026-12-01');\n",
    "tools/tests/c.py": '@unittest.skip("flaky, no issue")\n',
}


class Quarantine(unittest.TestCase):
    def test_only_flaky_skips_are_listed(self):
        entries = q.scan(FILES)
        self.assertEqual([e["where"] for e in entries], ["app/test/b.dart:1", "core/a.rs:2", "tools/tests/c.py:1"])

    def test_old_or_unnamed_quarantine_fails(self):
        errs = q.problems(q.scan(FILES), TODAY)
        self.assertEqual(len(errs), 2)
        self.assertIn("quarantined 16 days (issue #13)", errs[0])
        self.assertIn("names its issue and date", errs[1])

    def test_fresh_quarantine_passes_and_shows(self):
        entries = q.scan({"core/a.rs": FILES["core/a.rs"]})
        self.assertEqual(q.problems(entries, TODAY), [])
        self.assertIn("| `core/a.rs:2` | #12 | 2026-12-15 | 2 |", q.summary(entries, TODAY))

    def test_future_and_impossible_dates_fail(self):
        entries = q.scan({"a.rs": '#[ignore = "flaky #1 since 2027-01-01"]\n#[ignore = "flaky #2 since 2026-02-30"]\n'})
        errs = q.problems(entries, TODAY)
        self.assertIn("in the future", errs[0])
        self.assertIn("not a real date", errs[1])
        self.assertIn("| ? |", q.summary(entries, TODAY))

    def test_empty_summary(self):
        self.assertIn("None.", q.summary([], TODAY))


if __name__ == "__main__":
    unittest.main()
