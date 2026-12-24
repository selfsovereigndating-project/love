"""Tests for sim/natlab/ladder_summary.py. Run: python3 -m unittest discover -s sim/natlab/tests"""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ladder_summary as ls


def line(pair, connected=True, direct=False, path="relay", error=None):
    return json.dumps({"pair": pair, "portmap": True, "connected": connected, "ttfb_ms": 12,
                       "first": "relay", "path": path, "direct": direct,
                       "direct_after_ms": 40 if direct else None, "error": error})


class ParseTest(unittest.TestCase):
    def test_all_connected_passes(self):
        runs, problems = ls.parse([line("public>symmetric", direct=True, path="ipv4"),
                                   line("symmetric>symmetric"), ""])
        self.assertEqual(problems, [])
        self.assertEqual(len(runs), 2)

    # spec: LP-20-R8
    def test_a_run_that_did_not_connect_fails(self):
        _, problems = ls.parse([line("symmetric>symmetric", connected=False, path=None, error="timeout")])
        self.assertEqual(problems, ["line 1: symmetric>symmetric did not connect: timeout"])

    # spec: LP-20-R9
    def test_addresses_are_refused(self):
        for address in ("198.51.100.1", "2001:db8::1", "::ffff:10.0.0.1", "::1", "fe80::",
                        "[::1]:443", "198.51.100.1:443", "fe80::1%eth0", "[2001:db8::7]",
                        "198.51.100.1.", "2001:db8::1.", "1.2.3.4a", "10.0.0.1:443.", "fe80::."):
            _, problems = ls.parse([line("public>public", error=f"refused by {address}")])
            self.assertEqual(problems, ["line 1: public>public carries an address"], address)
        self.assertFalse(ls.looks_like_address("12:30:45 and 999.1.1.1 and 1.2.3 and 1.2.3.4.5"))
        self.assertFalse(ls.looks_like_address("std::io::Error from iroh::endpoint::connect"))
        self.assertFalse(ls.looks_like_address(line("full-cone>symmetric", direct=True, path="ipv6")))

    def test_a_partial_matrix_fails(self):
        lines = [line("public>public"), line("public>full-cone")]
        self.assertEqual(ls.parse(lines, expect=2)[1], [])
        self.assertEqual(ls.parse(lines, expect=50)[1], ["expected 50 runs, got 2"])

    def test_malformed_lines_and_empty_input(self):
        _, problems = ls.parse(["not json", "[1]", json.dumps({"pair": "nopair"})])
        self.assertEqual(problems, ["line 1: not JSON", "line 2: no pair", "line 3: no pair", "no runs"])


class SummaryTest(unittest.TestCase):
    def test_rates_by_pair_and_by_type(self):
        runs, problems = ls.parse([line("public>symmetric", direct=True, path="ipv4"),
                                   line("public>symmetric"),
                                   line("symmetric>symmetric")])
        text = ls.summary(runs, problems)
        self.assertIn("3 runs: 3 connected (100 %), 1 direct (33 %).", text)
        self.assertIn("| public>symmetric | 2 | 2 | 1 | 50 % | ipv4 1, relay 1 |", text)
        self.assertIn("| public | 2 | 2 | 1 | 50 % | ipv4 1, relay 1 |", text)
        self.assertIn("| symmetric | 3 | 3 | 1 | 33 % | ipv4 1, relay 2 |", text)
        self.assertNotIn("Problems", text)

    def test_main_fails_on_problems_and_writes_the_step_summary(self):
        with tempfile.TemporaryDirectory() as d:
            results = Path(d, "r.jsonl")
            results.write_text(line("full-cone>public") + "\n" + line("full-cone>full-cone", connected=False) + "\n")
            step = Path(d, "summary.md")
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(step)}), redirect_stdout(io.StringIO()) as out:
                self.assertEqual(ls.main(["x", str(results)]), 1)
            self.assertIn("did not connect", step.read_text())
            self.assertIn("### Problems", out.getvalue())
            results.write_text(line("full-cone>public") + "\n")
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}), redirect_stdout(io.StringIO()):
                self.assertEqual(ls.main(["x", str(results)]), 0)
                self.assertEqual(ls.main(["x", str(results), "1"]), 0)
                self.assertEqual(ls.main(["x", str(results), "2"]), 1)


if __name__ == "__main__":
    unittest.main()
