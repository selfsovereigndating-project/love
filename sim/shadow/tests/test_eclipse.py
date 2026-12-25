"""Tests for sim/shadow/eclipse.py. Run: python3 -m unittest discover -s sim/shadow/tests"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import eclipse

TABLE = "table contacts=40 sybils=3 max_bucket_sybils=2\n"
GOOD = "lookup found=1 result=20 sybils=4\n" * 3 + TABLE


class EclipseTest(unittest.TestCase):
    def test_addresses(self):
        self.assertEqual(eclipse.honest_ip(0), "61.0.1.1")
        self.assertEqual(eclipse.honest_ip(201), "62.1.1.1")
        self.assertEqual(eclipse.client_ip(4), "70.4.1.1")
        self.assertEqual(eclipse.sybil_ip(7), "45.0.7.1")

    def test_anchors_start_first(self):
        starts = [eclipse.start_ms(i) for i in range(6)]
        self.assertEqual(starts, [1500, 1000, 1000, 1000, 2400, 2500])

    def test_config_lists_every_host(self):
        text = eclipse.config()
        s = eclipse.SCENARIO
        self.assertEqual(text.count("path: love-dhtnode"), s["honest"] + s["sybil-hosts"] + eclipse.CLIENTS)
        self.assertIn("  server0:\n    network_node_id: 0\n    ip_addr: 61.0.1.1\n", text)
        self.assertIn("args: client 4 --honest 50 ", text)
        self.assertIn("expected_final_state: {exited: 0}", text)
        self.assertIn(f"stop_time: {eclipse.STOP_S}s", text)

    def test_check_host(self):
        self.assertEqual(eclipse.check_host("server3", GOOD), ([], 3))
        self.assertEqual(eclipse.check_host("server0", TABLE), ([], 3))
        self.assertEqual(eclipse.check_host("client1", ""), (["0 lookups, expected 3", "no table line"], 0))
        missed = GOOD.replace("found=1", "found=0", 1)
        self.assertEqual(eclipse.check_host("server3", missed), (["1 lookups missed the target"], 3))
        crowded = GOOD.replace("contacts=40 sybils=3 max_bucket_sybils=2", "contacts=0 sybils=9 max_bucket_sybils=6")
        self.assertEqual(eclipse.check_host("server3", crowded), (["empty table", "6 Sybils in one bucket"], 9))

    def test_main(self):
        self.assertEqual(eclipse.main(["eclipse.py"]), 2)
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "eclipse.yaml"
            self.assertEqual(eclipse.main(["eclipse.py", "yaml", str(out)]), 0)
            self.assertEqual(out.read_text(), eclipse.config())
            self.assertEqual(eclipse.main(["eclipse.py", "check", d]), 1)
            for name, text in (("server0", TABLE), ("server1", GOOD), ("sybil0", "")):
                h = Path(d) / "hosts" / name
                h.mkdir(parents=True)
                (h / "love-dhtnode.1000.stdout").write_text(text)
            self.assertEqual(eclipse.main(["eclipse.py", "check", d]), 0)
            clean = GOOD.replace("sybils=3", "sybils=0")
            for name in ("server0", "server1"):
                (Path(d) / "hosts" / name / "love-dhtnode.1000.stdout").write_text(clean)
            self.assertEqual(eclipse.main(["eclipse.py", "check", d]), 1)


if __name__ == "__main__":
    unittest.main()
