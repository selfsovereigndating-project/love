"""Tests for the checked requirements of LP-1 (spec/LP-1.md).

Each test names the requirement it covers in a `spec:` comment, so the
traceability report links LP-1 to these tests.
Run: python3 -m unittest discover -s tools/tests
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import spec_trace as tr
import gitenv
gitenv.scrub()
from test_spec_trace import Fixture, lp

REPO = Path(__file__).resolve().parents[2]
# Built in two parts so the traceability scan doesn't read fixtures as references.
REF = "spe" + "c: "


class LP1Test(Fixture, unittest.TestCase):
    def problems(self):
        return self.run_trace()[1]

    def assertOneProblem(self, needle):
        problems = self.problems()
        self.assertEqual(len(problems), 1, problems)
        self.assertIn(needle, problems[0])

    # spec: LP-1-R1
    def test_r1_type_must_be_declared_and_known(self):
        self.write("spec/LP-30.md", lp("draft", "Text.\n", kind="normative"))
        self.assertTrue(any("Type 'normative'" in p for p in self.problems()))
        self.write("spec/LP-30.md", lp("draft", "Text.\n").replace("| Type | standards |\n", ""))
        self.assertTrue(any("lacks Type" in p for p in self.problems()))

    # spec: LP-1-R2
    def test_r2_informational_lp_has_no_requirements(self):
        self.write("spec/LP-30.md", lp("draft", "[LP-30-R1] Peers MAY wave.\n", kind="informational"))
        self.assertOneProblem("informational LP must not define requirements")

    # spec: LP-1-R3
    def test_r3_file_name_and_title_match(self):
        self.write("spec/LP-30.md", lp("draft", "Text.\n").replace("# LP-30: Test", "# LP-31: Test"))
        self.assertOneProblem("title must be '# LP-30: <title>'")
        self.write("spec/LP-30.md", lp("draft", "Text.\n"))
        (self.root / "spec" / "LP-30.md").rename(self.root / "spec" / "LP-thirty.md")
        self.assertTrue(any("file name must be LP-<number>.md" in p for p in self.problems()))

    # spec: LP-1-R4
    def test_r4_index_lists_every_lp_with_matching_status(self):
        self.write("spec/LP-30.md", lp("draft", "Text.\n"))
        self.assertEqual(self.problems(), [])
        (self.root / "spec" / "README.md").write_text("no index\n")
        self.assertOneProblem("not listed in the index")
        self.write("spec/LP-30.md", lp("draft", "Text.\n"))
        readme = self.root / "spec" / "README.md"
        readme.write_text(readme.read_text().replace("| draft |", "| final |"))
        self.assertOneProblem("index says LP-30 is standards, final")

    # spec: LP-1-R5
    def test_r5_deleting_a_listed_lp_fails(self):
        self.write("spec/LP-30.md", lp("withdrawn", "Text.\n"))
        (self.root / "spec" / "LP-30.md").unlink()
        self.assertOneProblem("LP-30 is listed but spec/LP-30.md is missing")

    # spec: LP-1-R7
    def test_r7_header_fields_and_date(self):
        self.write("spec/LP-30.md", lp("draft", "Text.\n").replace("| Editors | Someone |\n", ""))
        self.assertOneProblem("lacks Editors")
        self.write("spec/LP-30.md", lp("draft", "Text.\n").replace("2026-12-16", "16 Dec 2026"))
        self.assertOneProblem("Created must be YYYY-MM-DD")

    # spec: LP-1-R8
    def test_r8_standards_lp_sections_and_conventions(self):
        self.write("spec/LP-30.md", lp("draft", "Text.\n").replace("## Test vectors\n", ""))
        self.assertOneProblem("lacks section 'Test vectors'")
        text = lp("draft", "Text.\n").replace(
            "The key words MUST and SHOULD are to be interpreted as described in BCP 14.\n", "")
        self.write("spec/LP-30.md", text)
        self.assertOneProblem("lacks the BCP 14 conventions paragraph")
        self.write("spec/LP-30.md", lp("draft", "Text.\n", kind="process").replace("## Test vectors\n", ""))
        self.assertEqual(self.problems(), [])

    # spec: LP-1-R9
    def test_r9_ids_use_own_number_and_keywords_need_ids(self):
        self.write("spec/LP-30.md", lp("draft", "[LP-31-R1] Peers MAY wave.\n"))
        self.assertOneProblem("LP-31-R1 does not use this LP's number")
        self.write("spec/LP-30.md", lp("draft", "Peers MUST wave.\n"))
        self.assertOneProblem("normative keyword MUST without a requirement ID")

    # spec: LP-1-R10
    def test_r10_ids_are_not_reused(self):
        self.write("spec/LP-30.md", lp("draft", "[LP-30-R1] MAY a.\n\n[LP-30-R1] MAY b.\n"))
        self.assertOneProblem("LP-30-R1 defined twice")

    # spec: LP-1-R11
    def test_r11_status_values_and_superseded_by(self):
        self.write("spec/LP-30.md", lp("accepted", "Text.\n"))
        self.assertOneProblem("Status 'accepted'")
        self.write("spec/LP-30.md", lp("superseded", "Text.\n"))
        self.assertOneProblem("must name its replacement in Superseded-by")
        text = lp("superseded", "Text.\n").replace("| Editors |", "| Superseded-by | LP-31 |\n| Editors |")
        self.write("spec/LP-30.md", text)
        self.assertEqual(self.problems(), [])

    # spec: LP-1-R12
    def test_r12_status_moves_only_along_allowed_paths(self):
        import subprocess
        git = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a],
                                        cwd=self.root, check=True, capture_output=True)
        git("init", "-q")
        self.write("spec/LP-30.md", lp("final", "Text.\n"))
        git("add", "-A")
        git("commit", "-q", "-m", "base")
        for new, ok in (("superseded", True), ("withdrawn", True), ("draft", False), ("last-call", False)):
            with self.subTest(new=new):
                self.write("spec/LP-30.md", lp(new, "Text.\n").replace(
                    "| Status | superseded |", "| Status | superseded |\n| Superseded-by | LP-31 |"))
                problems = tr.check_transitions(self.root, "HEAD")
                self.assertEqual(problems == [], ok, problems)
        self.write("spec/LP-31.md", lp("final", "Text.\n"))
        self.assertIn("a new LP starts as draft", " ".join(tr.check_transitions(self.root, "HEAD")))
        self.assertIn("is not a commit", tr.check_transitions(self.root, "no-such-rev")[0])
        (self.root / "spec" / "LP-31.md").unlink()
        (self.root / "spec" / "LP-30.md").unlink()
        self.assertIn("never deleted", " ".join(tr.check_transitions(self.root, "HEAD")))

    def test_transition_table(self):
        allowed = [("draft", "last-call"), ("last-call", "draft"), ("last-call", "final"),
                   ("final", "superseded"), ("draft", "withdrawn"), ("final", "final")]
        refused = [("draft", "final"), ("final", "draft"), ("superseded", "final"), ("withdrawn", "draft")]
        for old, new in allowed:
            self.assertTrue(tr.transition_allowed(old, new), (old, new))
        for old, new in refused:
            self.assertFalse(tr.transition_allowed(old, new), (old, new))

    # spec: LP-1-R15
    def test_r15_final_standards_lp_keeps_its_requirements(self):
        import subprocess
        git = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a],
                                        cwd=self.root, check=True, capture_output=True)
        git("init", "-q")
        self.write("spec/LP-30.md", lp("final", "[LP-30-R1] A sender SHOULD retry.\n"))
        git("add", "-A")
        git("commit", "-q", "-m", "base")
        self.write("spec/LP-30.md", lp("final", "[LP-30-R1] A sender SHOULD retry soon.\n"))
        self.assertEqual(tr.check_transitions(self.root, "HEAD"), [])
        self.write("spec/LP-30.md", lp("final", "[LP-30-R1] A sender SHOULD\nretry, and MUST log.\n"))
        self.assertIn("changed normatively", " ".join(tr.check_transitions(self.root, "HEAD")))
        self.write("spec/LP-30.md", lp("withdrawn", "[LP-30-R1] A sender MUST retry.\n"))
        self.assertIn("changed normatively", " ".join(tr.check_transitions(self.root, "HEAD")))
        for body in ("[LP-30-R1] A sender MUST retry.\n",
                     "[LP-30-R1] A sender SHOULD retry.\n\n[LP-30-R2] A sender MUST log.\n",
                     "Nothing normative left.\n"):
            with self.subTest(body=body):
                self.write("spec/LP-30.md", lp("final", body))
                self.assertIn("changed normatively", " ".join(tr.check_transitions(self.root, "HEAD")))

    # spec: LP-1-R16
    def test_r16_every_lp_names_an_editor(self):
        self.write("spec/LP-30.md", lp("draft", "Text.\n").replace("| Editors | Someone |", "| Editors |  |"))
        self.assertOneProblem("lacks Editors (LP-1-R7, LP-1-R16)")

    # spec: LP-1-R13
    def test_r13_last_call_needs_tests_for_every_must(self):
        self.write("spec/LP-30.md", lp("draft", "[LP-30-R1] Peers MUST wave.\n"))
        self.assertEqual(self.problems(), [])
        self.write("spec/LP-30.md", lp("last-call", "[LP-30-R1] Peers MUST wave.\n"))
        self.assertOneProblem("LP-30-R1 (MUST) has no test")
        self.write("core/x/tests/wave.rs", "// " + REF + "LP-30-R1\n")
        self.assertEqual(self.problems(), [])

    def test_process_lp_musts_only_warn(self):
        self.write("spec/LP-30.md", lp("final", "[LP-30-R1] Editors MUST be kind.\n", kind="process"))
        _, problems, warnings = self.run_trace()
        self.assertEqual(problems, [])
        self.assertEqual(len(warnings), 1)


class RepositoryTest(unittest.TestCase):
    def test_the_real_spec_passes(self):
        _, problems, _ = tr.evaluate(REPO)
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
