"""Tests for tools/dart_coverage_gate.py. Run: python3 -m unittest discover -s tools/tests"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dart_coverage_gate as g

LCOV = """SF:lib/a.dart
DA:1,1
DA:2,0
end_of_record
SF:lib/b.dart
DA:1,3
end_of_record
SF:lib/gen.dart
DA:1,0
end_of_record
"""


class Gate(unittest.TestCase):
    def test_uncovered_line_fails(self):
        problems = g.gate(g.parse_lcov(LCOV), {}, lambda n: n == "lib/gen.dart")
        self.assertEqual(problems, ["lib/a.dart: 1 of 2 lines uncovered (lines 2)"])

    def test_exclusion_and_generated_pass(self):
        self.assertEqual(g.gate(g.parse_lcov(LCOV), {"lib/a.dart": {}}, lambda n: n == "lib/gen.dart"), [])

    def test_file_no_test_loads_fails(self):
        problems = g.gate(g.parse_lcov(LCOV), {"lib/a.dart": {}}, lambda n: n == "lib/gen.dart",
                          ["lib/a.dart", "lib/b.dart", "lib/lonely.dart"])
        self.assertEqual(problems, ["lib/lonely.dart: no test loads it, so none of it is covered"])

    def test_marker_outside_the_bridge_folder_is_not_generated(self):
        import tempfile
        with tempfile.TemporaryDirectory(dir=g.APP / "lib") as d:
            f = Path(d) / "x.dart"
            f.write_text("// @generated\n")
            self.assertFalse(g.is_generated(f))

    def test_exclusions_need_reason_and_cover(self):
        with self.assertRaises(ValueError):
            g.exclusions('[[exclude]]\npath = "app/lib/x.dart"\nreason = "r"\n')
        self.assertEqual(g.exclusions('[[exclude]]\npath = "core/x.rs"\n'), {})

    def test_real_generated_glue_is_recognised(self):
        self.assertTrue(g.is_generated(g.APP / "lib/src/rust/frb_generated.dart"))
        self.assertFalse(g.is_generated(g.APP / "lib/src/core_status.dart"))

    def test_missing_lcov(self):
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(g.main(["/nonexistent/lcov.info"]), 2)


if __name__ == "__main__":
    unittest.main()
