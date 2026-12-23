import io
import unittest
from contextlib import redirect_stdout

from analyze import FIELD_STACKS, field_report, pct


class FieldReportTest(unittest.TestCase):
    def setUp(self):
        self.runs = [
            dict(stack=stack, pair=f"a{i}>b{i}", connected=True, direct=j < 7,
                 ttfb_ms=1999 if stack == "iroh" else 2000, setup="ok")
            for i in range(10) for stack in FIELD_STACKS for j in range(10)
        ]
        self.output = io.StringIO()
        capture = redirect_stdout(self.output)
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)

    def test_nearest_rank(self):
        self.assertEqual(pct(range(1, 21), 95), 19)
        self.assertIsNone(pct([], 95))

    def test_boundaries(self):
        self.assertTrue(field_report(self.runs))
        self.assertIn("70/100 (pass), TTFB p95 1999 ms (pass)", self.output.getvalue())
        self.assertIn("2000 ms (fail)", self.output.getvalue())

    def test_missing_echo_and_failed_dial(self):
        for run in self.runs[:7]:
            run["ttfb_ms"] = None
        self.runs[0].update(connected=False, direct=False)
        self.assertTrue(field_report(self.runs))
        self.assertIn("69/100 (fail), TTFB p95 timeout (fail)", self.output.getvalue())

    def test_invalid_setups_do_not_count(self):
        # A run from before the setup check, one with the relay on a peer's
        # network and one with a LAN path each leave a pair one attempt short.
        for change in ({"setup": None}, {"setup": "same-network"}, {"path": "private"}, {"path": "own-ip"}):
            runs = [dict(r) for r in self.runs]
            runs[0].update(change)
            if change.get("setup", "") is None:
                del runs[0]["setup"]
            self.assertFalse(field_report(runs), change)

    def test_noportmap_is_optional(self):
        runs = [r for r in self.runs if r["stack"] != "iroh-noportmap"]
        self.assertTrue(field_report(runs))

    def test_unbalanced_or_insufficient(self):
        self.assertFalse(field_report(self.runs[:-1]))
        self.assertFalse(field_report(self.runs + self.runs[:1]))
        self.assertFalse(field_report(self.runs[:-20]))
        self.assertNotIn("Field thresholds", self.output.getvalue())

    def test_bad_rows(self):
        for change in (dict(pair="a>a"), dict(stack="other"), dict(connected=False),
                       dict(ttfb_ms=float("nan")), dict(direct="false")):
            with self.assertRaises(ValueError):
                field_report([dict(self.runs[0], **change)])
