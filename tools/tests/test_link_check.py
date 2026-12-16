"""Tests for tools/link_check.py. Run: python3 -m unittest discover -s tools/tests"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import link_check as lc


class LinkCheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = os.getcwd()
        os.chdir(self.tmp.name)

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def write(self, name, text):
        Path(name).parent.mkdir(parents=True, exist_ok=True)
        Path(name).write_text(text, encoding="utf-8")

    def test_good_links_pass(self):
        self.write("b.md", "# Title\n## 2.4 Spec `traceability`\n## Title\n")
        self.write("img.png", "")
        self.write("a.md", "[x](b.md) [y](b.md#24-spec-traceability) [z](b.md#title-1) "
                           "![i](img.png) [w](https://example.org/nope) [s](#here)\n# Here\n")
        self.assertEqual(lc.check(["a.md"]), [])

    def test_missing_file_and_anchor_fail(self):
        self.write("b.md", "# Title\n")
        self.write("a.md", "[x](c.md)\n[y](b.md#nope)\n")
        problems = lc.check(["a.md"])
        self.assertEqual(len(problems), 2)
        self.assertIn("a.md:1: missing target c.md", problems[0])
        self.assertIn("a.md:2: no heading for #nope", problems[1])

    def test_links_in_code_are_ignored(self):
        self.write("a.md", "```\n[x](gone.md)\n```\n`[y](gone.md)`\n")
        self.assertEqual(lc.check(["a.md"]), [])

    def test_folder_link_passes(self):
        self.write("adr/README.md", "# ADR\n")
        self.write("a.md", "[d](adr/)\n")
        self.assertEqual(lc.check(["a.md"]), [])

    def test_main_reports_exit_code(self):
        self.write("a.md", "[x](gone.md)\n")
        self.assertEqual(lc.main(["link_check.py", "a.md"]), 1)
        self.write("a.md", "fine\n")
        self.assertEqual(lc.main(["link_check.py", "a.md"]), 0)


if __name__ == "__main__":
    unittest.main()
