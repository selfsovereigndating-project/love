"""Tests for sim/shadow/offline.py. Run: python3 -m unittest discover -s sim/shadow/tests"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import offline as mailbox

SENDER = "".join(f"stored milliday={d} resolved=10 replicas=3\n" for d in (50, 50, 50, 3000, 3000))
OWNER = "batch envelopes=5 deleted=15\nfetched envelopes=5 left=0\n"
ANCHORS = ["published bootstrap=2 stored=3\nleaving held=3\n"] * 2 + ["published bootstrap=2 stored=3\n"] * 11


class MailboxTest(unittest.TestCase):
    def test_addresses(self):
        self.assertEqual(mailbox.anchor_ip(12), "80.12.1.1")
        self.assertEqual(mailbox.client_ip(1), "70.1.1.1")

    def test_config(self):
        text = mailbox.config()
        self.assertEqual(text.count("path: love-dhtnode"), mailbox.ANCHORS + mailbox.JOINERS + 2)
        self.assertIn("args: anchor 12\n        start_time: 2880s\n", text)
        self.assertIn("args: owner 0\n        start_time: 10110s\n", text)
        self.assertIn(f"stop_time: {mailbox.STOP_S}s", text)

    def test_check(self):
        self.assertEqual(mailbox.check(SENDER, OWNER, ANCHORS), [])
        self.assertEqual(
            mailbox.check(SENDER.replace("replicas=3", "replicas=2", 1), OWNER, ANCHORS),
            ["1 envelopes on fewer than 3 anchors"],
        )
        self.assertEqual(
            mailbox.check("", "", ANCHORS[2:]),
            ["sender stored 0 envelopes, expected 5", "0 anchors left, expected 2", "the owner did not finish"],
        )
        self.assertEqual(
            mailbox.check(SENDER, OWNER.replace("envelopes=5 left=0", "envelopes=4 left=1"), ANCHORS),
            ["the owner fetched 4 and left 1"],
        )

    def test_main(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.assertEqual(mailbox.main(["offline.py"]), 2)
            self.assertEqual(mailbox.main(["offline.py", "check", str(root)]), 1)
            self.assertEqual(mailbox.main(["offline.py", "yaml", str(root / "m.yaml")]), 0)
            self.assertIn("hosts:", (root / "m.yaml").read_text())
            for name, text in [("sender", SENDER), ("owner", OWNER)] + [(f"anchor{i}", a) for i, a in enumerate(ANCHORS)]:
                (root / "hosts" / name).mkdir(parents=True)
                (root / "hosts" / name / "love-dhtnode.1000.stdout").write_text(text)
            self.assertEqual(mailbox.main(["offline.py", "check", str(root)]), 0)
            (root / "hosts" / "owner" / "love-dhtnode.1000.stdout").write_text("")
            self.assertEqual(mailbox.main(["offline.py", "check", str(root)]), 1)


if __name__ == "__main__":
    unittest.main()
