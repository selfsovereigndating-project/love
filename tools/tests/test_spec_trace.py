"""Tests for tools/spec_trace.py. Run: python3 -m unittest discover -s tools/tests"""
import re
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import spec_trace as tr


def lp(status, body, kind="standards", num=30):
    """A valid LP of the given status and type, with `body` as its Specification."""
    return textwrap.dedent(f"""\
        # LP-{num}: Test

        | Field | Value |
        |---|---|
        | Status | {status} |
        | Type | {kind} |
        | Editors | Someone |
        | Created | 2026-12-16 |

        ## Abstract

        Test.

        ## Conventions

        The key words MUST and SHOULD are to be interpreted as described in BCP 14.

        ## Specification

        """) + textwrap.dedent(body) + "\n## Security and privacy considerations\n\n## Test vectors\n"


class Fixture:
    """A temporary repository with a spec/ folder; LPs written here are added to the index."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "spec").mkdir()
        self.index = {}

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        m = re.fullmatch(r"spec/LP-(\d+)\.md", rel)
        if m:
            fields = dict(re.findall(r"^\| (Status|Type) \| ([\w-]+) \|$", text, re.M))
            self.index[m.group(1)] = (fields.get("Type", "?"), fields.get("Status", "?"))
            rows = "".join(f"| [LP-{n}](LP-{n}.md) | Test | {k} | {st} |\n" for n, (k, st) in sorted(self.index.items()))
            readme = self.root / "spec" / "README.md"
            readme.write_text("| LP | Title | Type | Status |\n|---|---|---|---|\n" + rows, encoding="utf-8")
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def run_trace(self):
        return tr.evaluate(self.root)


class TraceTest(Fixture, unittest.TestCase):

    def test_untested_must_fails_past_draft(self):
        self.write("spec/LP-30.md", lp("final", "[LP-30-R1] A peer MUST do x.\n"))
        _, problems, warnings = self.run_trace()
        self.assertEqual(len(problems), 1)
        self.assertIn("LP-30-R1 (MUST) has no test", problems[0])
        self.assertEqual(warnings, [])

    def test_untested_must_only_warns_in_draft(self):
        self.write("spec/LP-30.md", lp("draft", "[LP-30-R1] A peer MUST do x.\n"))
        _, problems, warnings = self.run_trace()
        self.assertEqual(problems, [])
        self.assertEqual(len(warnings), 1)

    def test_must_not_is_blocking_and_should_is_not(self):
        self.write("spec/LP-30.md", lp("final", "[LP-30-R1] A peer MUST NOT do x.\n\n[LP-30-R2] A peer SHOULD do y.\n"))
        reqs, problems, _ = self.run_trace()
        self.assertEqual(reqs["LP-30-R1"]["level"], "MUST NOT")
        self.assertEqual(reqs["LP-30-R2"]["level"], "SHOULD")
        self.assertEqual(len(problems), 1)
        self.assertIn("LP-30-R1", problems[0])

    def test_code_comment_and_vector_count_as_tests(self):
        self.write("spec/LP-30.md", lp("final", "- [LP-30-R1] A peer MUST do x.\n- [LP-30-R2] A peer MUST do y.\n"))
        self.write("core/x/tests/a.rs", "// spec: LP-30-R1\n#[test]\nfn a() {}\n")
        self.write("spec/vectors/LP-30/v1.json", '{"spec": ["LP-30-R2"]}')
        reqs, problems, _ = self.run_trace()
        self.assertEqual(problems, [])
        self.assertEqual(reqs["LP-30-R1"]["tests"], ["core/x/tests/a.rs:1"])
        self.assertEqual(reqs["LP-30-R2"]["tests"], ["spec/vectors/LP-30/v1.json"])

    def test_lp2_vector_files_count_each_vectors_spec(self):
        self.write("spec/LP-30.md", lp("final", "[LP-30-R1] MUST a.\n\n[LP-30-R2] MUST b.\n"))
        self.write("spec/vectors/LP-30/v.json",
                   '{"vectors": [{"id": "LP-30/x", "spec": ["LP-30-R1"]}, {"spec": ["LP-30-R2"]}, 7]}')
        reqs, problems, _ = self.run_trace()
        self.assertEqual(problems, [])
        self.assertEqual(reqs["LP-30-R1"]["tests"], ["spec/vectors/LP-30/v.json (LP-30/x)"])
        self.assertEqual(reqs["LP-30-R2"]["tests"], ["spec/vectors/LP-30/v.json (?)"])

    def test_vector_file_that_is_not_an_object_is_ignored(self):
        self.write("spec/vectors/LP-30/v.json", "[1, 2]")
        _, problems, _ = self.run_trace()
        self.assertEqual(problems, [])

    def test_one_comment_can_name_several_ids(self):
        self.write("spec/LP-30.md", lp("final", "[LP-30-R1] MUST a.\n\n[LP-30-R2] MUST b.\n"))
        self.write("core/x/src/lib.rs", "// spec: LP-30-R1, LP-30-R2\n")
        _, problems, _ = self.run_trace()
        self.assertEqual(problems, [])

    def test_keyword_without_id_fails(self):
        self.write("spec/LP-30.md", lp("draft", "A peer MUST do x.\n"))
        _, problems, _ = self.run_trace()
        self.assertEqual(len(problems), 1)
        self.assertIn("without a requirement ID", problems[0])

    def test_keywords_in_code_quotes_tables_and_lowercase_are_ignored(self):
        body = "Peers must relax.\n\n> Note: a peer MUST be nice.\n\n```\nMUST\n```\n\nUse `MUST` here.\n\n| a | MUST |\n"
        self.write("spec/LP-30.md", lp("final", body))
        _, problems, _ = self.run_trace()
        self.assertEqual(problems, [])

    def test_multiline_statement_takes_level_from_whole_paragraph(self):
        self.write("spec/LP-30.md", lp("final", "[LP-30-R1] When a peer goes offline it\nMUST resend.\n"))
        reqs, _, _ = self.run_trace()
        self.assertEqual(reqs["LP-30-R1"]["level"], "MUST")

    def test_duplicate_id_and_unknown_reference_fail(self):
        self.write("spec/LP-30.md", lp("draft", "[LP-30-R1] MAY a.\n\n[LP-30-R1] MAY b.\n"))
        self.write("sim/t.py", "# spec: LP-30-R9\n")
        _, problems, _ = self.run_trace()
        self.assertEqual(len(problems), 2)
        self.assertTrue(any("defined twice" in p for p in problems))
        self.assertTrue(any("LP-30-R9, which no LP defines" in p for p in problems))

    def test_withdrawn_requirement_needs_no_test(self):
        self.write("spec/LP-30.md", lp("final", "[LP-30-R1] (withdrawn) A peer MUST do x.\n"))
        _, problems, _ = self.run_trace()
        self.assertEqual(problems, [])

    def test_quoting_withdrawn_mid_sentence_is_not_withdrawal(self):
        self.write("spec/LP-30.md", lp("final", '[LP-30-R1] Removed text MUST become "(withdrawn)".\n'))
        reqs, problems, _ = self.run_trace()
        self.assertFalse(reqs["LP-30-R1"]["withdrawn"])
        self.assertEqual(len(problems), 1)

    def test_template_and_build_output_are_skipped(self):
        self.write("spec/LP-TEMPLATE.md", "A peer MUST do x.\n")
        self.write("core/x/target/gen.rs", "// spec: LP-99-R1\n")
        _, problems, _ = self.run_trace()
        self.assertEqual(problems, [])

    def test_invalid_vector_json_fails(self):
        self.write("spec/vectors/LP-30/bad.json", "{")
        _, problems, _ = self.run_trace()
        self.assertEqual(len(problems), 1)
        self.assertIn("invalid JSON", problems[0])

    def test_report_lists_requirements_and_exit_code(self):
        self.write("spec/LP-30.md", lp("final", "[LP-30-R2] MUST b.\n\n[LP-30-R10] SHOULD c.\n"))
        out = self.root / "r.md"
        code = tr.main(["spec_trace.py", "--root", str(self.root), "--report", str(out)])
        text = out.read_text()
        self.assertEqual(code, 1)
        self.assertLess(text.index("LP-30-R2 "), text.index("LP-30-R10 "))
        self.assertIn("| LP-30-R2 | MUST | final | **none** |", text)
        self.assertIn("## Failures", text)


if __name__ == "__main__":
    unittest.main()
