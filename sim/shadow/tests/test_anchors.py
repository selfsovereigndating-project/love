"""Tests for sim/shadow/anchors.py. Run: python3 -m unittest discover -s sim/shadow/tests"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import anchors


def run(*changes, final="anchor", homes=0):
    lines = [f"role t={t} from={a} to={b} reason={why}\n" for t, a, b, why in changes]
    return "bootstrap seeds=7 contacts=7\n" + "".join(lines) + f"final role={final} contacts=9 homes={homes} used=0\n"


PROMOTED = run((0, "leaf", "candidate", "probe"), (600, "candidate", "anchor", "promote"))


class AnchorsTest(unittest.TestCase):
    def test_addresses(self):
        self.assertEqual(anchors.ip("seed", 0), "61.0.1.1")
        self.assertEqual(anchors.ip("home", 201), "81.1.1.1")
        self.assertEqual(anchors.ip("phone", 4), "70.4.1.1")

    def test_config_lists_every_host(self):
        text = anchors.config()
        self.assertEqual(text.count("path: love-dhtnode"), anchors.SEEDS + anchors.HOMES + anchors.PHONES)
        self.assertIn("  home4:\n    network_node_id: 0\n    ip_addr: 80.4.1.1\n", text)
        self.assertIn("args: home 4 --seeds 8 --stop-ms 1500000 --monthly 2000000 --load 20000\n", text)
        self.assertIn("args: home 5 --seeds 8 --stop-ms 1500000 --consent-ms 900000\n", text)
        self.assertIn("args: home 0 --seeds 8 --stop-ms 1500000\n", text)
        self.assertIn("args: phone 1 --seeds 8 --stop-ms 1500000 --lookup-ms 20000\n", text)
        self.assertIn("args: seed 2 --seeds 8 --stop-ms 1500000 --lookup-ms 60000\n", text)
        self.assertIn(f"stop_time: {anchors.STOP_S}s", text)

    def test_promoted_nodes(self):
        self.assertEqual(anchors.check_host("home0", PROMOTED), ([], 0))
        self.assertEqual(anchors.check_host("seed3", run((0, "leaf", "candidate", "probe"), (30, "candidate", "anchor", "promote"))), ([], 0))
        early = PROMOTED.replace("t=600", "t=100")
        self.assertEqual(anchors.check_host("home1", early), (["promoted at 100 s, before 540 s of uptime"], 0))
        self.assertEqual(anchors.check_host("home1", run(final="leaf")), (["0 promotions, expected 1", "ended as leaf"], 0))
        left = run((600, "candidate", "anchor", "promote"), (700, "anchor", "leaf", "unreachable"), final="leaf")
        self.assertEqual(
            anchors.check_host("seed0", left),
            (["left the role: [(700, 'unreachable')]", "ended as leaf"], 0),
        )
        self.assertEqual(anchors.check_host("home2", "nothing"), (["no final line"], 0))

    def test_demoted_homes(self):
        capped = run((600, "candidate", "anchor", "promote"), (700, "anchor", "leaf", "cap"), final="leaf")
        self.assertEqual(anchors.check_host("home4", capped), ([], 0))
        self.assertEqual(anchors.check_host("home5", capped), (["left the role [(700, 'cap')], expected once for consent", ], 0))
        withdrawn = run((600, "candidate", "anchor", "promote"), (905, "anchor", "leaf", "consent"), final="leaf")
        self.assertEqual(anchors.check_host("home5", withdrawn), ([], 0))
        late = withdrawn.replace("t=905", "t=930")
        self.assertEqual(anchors.check_host("home5", late), (["left at 930 s, not within a step of the consent's end"], 0))
        before = run((600, "candidate", "anchor", "promote"), (500, "anchor", "leaf", "cap"), final="leaf")
        self.assertEqual(anchors.check_host("home4", before), (["left the role before its promotion"], 0))
        self.assertEqual(anchors.check_host("home4", PROMOTED), (["left the role [], expected once for cap", "ended as anchor"], 0))

    def test_phones(self):
        self.assertEqual(anchors.check_host("phone0", run(final="leaf", homes=3)), ([], 3))
        bad = run((0, "leaf", "candidate", "probe"), final="candidate")
        self.assertEqual(anchors.check_host("phone1", bad), (["1 role changes on battery", "ended as candidate"], 0))

    def test_main(self):
        self.assertEqual(anchors.main(["anchors.py"]), 2)
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "anchors.yaml"
            self.assertEqual(anchors.main(["anchors.py", "yaml", str(out)]), 0)
            self.assertEqual(out.read_text(), anchors.config())
            self.assertEqual(anchors.main(["anchors.py", "check", d]), 1)
            for name, text in (("home0", PROMOTED), ("phone0", run(final="leaf", homes=0))):
                h = Path(d) / "hosts" / name
                h.mkdir(parents=True)
                (h / "love-dhtnode.1000.stdout").write_text(text)
            # No phone holds a home.
            self.assertEqual(anchors.main(["anchors.py", "check", d]), 1)
            (Path(d) / "hosts" / "phone0" / "love-dhtnode.1000.stdout").write_text(run(final="leaf", homes=2))
            self.assertEqual(anchors.main(["anchors.py", "check", d]), 0)
            (Path(d) / "hosts" / "home0" / "love-dhtnode.1000.stdout").write_text("")
            self.assertEqual(anchors.main(["anchors.py", "check", d]), 1)


if __name__ == "__main__":
    unittest.main()
