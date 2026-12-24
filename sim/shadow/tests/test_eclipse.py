"""Tests for sim/shadow/eclipse.py and check_eclipse.py.
Run: python3 -m unittest discover -s sim/shadow/tests"""
import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_eclipse
import eclipse

SERVER = "node 1a2b3c4d seed=2\nbootstrap table=1\nlookup found=true closest=0\nlookup found={}\ntable 99999999 12345678\ndone\n"


class ScenarioTest(unittest.TestCase):
    def test_hosts_addresses_and_peers(self):
        yaml = eclipse.scenario(3, "/shim.so", [1055, 1092])
        for name in ["target:", "server1:", "server3:", "sybil0:", "sybil1:"]:
            self.assertIn(f"  {name}\n", yaml)
        self.assertNotIn("server4:", yaml)
        # Honest servers each in a /16 of their own, Sybils in one /16.
        self.assertIn("ip_addr: 20.3.0.1", yaml)
        self.assertIn("ip_addr: 99.99.1.1", yaml)
        # Server 1 bootstraps from the target, server 3 from servers 1 and 2.
        self.assertIn("--seed 2 --listen 20.1.0.1:7000 --target 1 --lookups-at 140 --lookups 5 "
                      "--peer 30.0.0.1:7000:1\n", yaml)
        self.assertIn("--peer 20.1.0.1:7000:2 --peer 20.2.0.1:7000:3\n", yaml)
        # Every Sybil knows every honest server and every Sybil.
        self.assertEqual(yaml.count("--sybil 99.99.1.1:7000:1092"), 2)
        self.assertEqual(yaml.count("--peer 20.3.0.1:7000:4"), 2)
        self.assertEqual(yaml.count("environment: { LD_PRELOAD: /shim.so }"), 6)

    def test_usage(self):
        self.assertEqual(eclipse.main(["eclipse.py", "3"]), 2)


class CheckTest(unittest.TestCase):
    def hosts(self, found="true", sybil="sybil 99999999 seed=1000\n", done=True):
        server = SERVER.format(found) if done else SERVER.format(found).replace("done\n", "")
        return {"server1": server, "target": "table 1a2b3c4d\ndone\n", "sybil0": sybil}

    def test_summary(self):
        s = check_eclipse.summary(self.hosts())
        self.assertEqual(s, {"lookups": 2, "found": 2, "sybils": 1, "sybils_in_tables": 1,
                             "unfinished": []})
        self.assertEqual(check_eclipse.problems(s, 0.95), [])

    def test_problems(self):
        s = check_eclipse.summary(self.hosts(found="false"))
        self.assertEqual(check_eclipse.problems(s, 0.95),
                         ["target found in 1 of 2 lookups, below 95%"])
        self.assertEqual(check_eclipse.problems(s, 0.5), [])
        s = check_eclipse.summary(self.hosts(sybil="", done=False))
        self.assertEqual(check_eclipse.problems(s, 0.95), [
            "servers without a done line: server1",
            "no Sybil entered a routing table: the attack never started"])
        s = check_eclipse.summary({"target": "done\n"})
        self.assertIn("no lookups", check_eclipse.problems(s, 0.95))

    def test_reads_a_data_directory(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(check_eclipse.main(["check", d]), 1)
            for name, text in self.hosts().items():
                host = Path(d, "hosts", name)
                host.mkdir(parents=True)
                (host / "love-dhtnode.1000.stdout").write_text(text)
            self.assertEqual(check_eclipse.main(["check", d]), 0)
            self.assertEqual(check_eclipse.main(["check", d, "1.01"]), 1)


if __name__ == "__main__":
    unittest.main()
