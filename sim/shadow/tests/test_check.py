"""Tests for sim/shadow/check.py. Run: python3 -m unittest discover -s sim/shadow/tests"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check

GOOD = "pong seq=0 rtt_ms=50.002\npong seq=1 rtt_ms=50.001\ndone pongs=2 rtt_min_ms=50.001 rtt_max_ms=50.002\n"


class CheckTest(unittest.TestCase):
    def test_good_host(self):
        self.assertEqual(check.check_host(GOOD, 2, 50), [])

    def test_problems(self):
        self.assertEqual(check.check_host("", 2, 50), ["no done line"])
        self.assertEqual(check.check_host(GOOD, 3, 50), ["2 pongs, expected 3"])
        slow = GOOD.replace("rtt_ms=50.001", "rtt_ms=75.000")
        self.assertEqual(check.check_host(slow, 2, 50.0), ["round trips off 50.0 ms: [75.0]"])

    def test_main_reads_shadow_layout(self):
        with tempfile.TemporaryDirectory() as d:
            for host, text in (("node1", GOOD), ("node2", "")):
                h = Path(d) / "hosts" / host
                h.mkdir(parents=True)
                (h / "love-simnode.1000.stdout").write_text(text)
            self.assertEqual(check.main(["check.py", d, "2", "50"]), 1)
            (Path(d) / "hosts" / "node2" / "love-simnode.1000.stdout").write_text(GOOD)
            self.assertEqual(check.main(["check.py", d, "2", "50"]), 0)
            self.assertEqual(check.main(["check.py", str(Path(d) / "hosts" / "node1"), "2", "50"]), 1)


if __name__ == "__main__":
    unittest.main()
