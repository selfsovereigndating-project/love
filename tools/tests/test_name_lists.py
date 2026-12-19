"""Tests for tools/name_lists.py: filtering, style split and block-list."""

import csv
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import name_lists


def write_csv(path, header, rows):
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


class Clean(unittest.TestCase):
    def test_keeps_latin_names_in_nfc(self):
        self.assertEqual(name_lists.clean(" Zoe\u0308 "), "Zoë")
        self.assertEqual(name_lists.clean("Jean-Luc"), "Jean-Luc")
        self.assertEqual(name_lists.clean("O'Neil"), "O'Neil")

    def test_drops_other_scripts_shapes_and_excluded(self):
        for bad in ["安", "Самара", "x", "lowercase", "ALLCAPS", "Two  Spaces", "A" * 17, "Hitler", "", "9Lives"]:
            self.assertIsNone(name_lists.clean(bad), bad)


class Lists(unittest.TestCase):
    def test_load_keeps_highest_links(self):
        d = Path(tempfile.mkdtemp())
        write_csv(d / "x.csv", ["label", "links"], [["Ana", "3"], ["Ana", "9"], ["安", "50"], ["Bo", "x"]])
        self.assertEqual(name_lists.load(d / "x.csv"), {"Ana": 9})

    def test_top_ranks_by_links_then_name(self):
        self.assertEqual(name_lists.top({"B": 5, "A": 5, "C": 9, "D": 1}, 3), {"A", "B", "C"})

    def test_split_moves_shared_and_unisex_to_neutral(self):
        fem, mas, neu = name_lists.split({"Ana": 1, "Kim": 2}, {"Bo": 1, "Kim": 3}, {"Alex": 1}, {"Sun": 1})
        self.assertEqual((set(fem), set(mas), neu), ({"Ana"}, {"Bo"}, {"Alex", "Kim", "Sun"}))

    def test_blocked_only_pairs_the_lists_produce(self):
        out = name_lists.blocked([("Ana", "Lund"), ("Ana", "Zed"), ("安", "Lund")], {"Ana"}, {"Lund"})
        self.assertEqual(out, {"Ana Lund"})

    def test_queries_name_the_classes(self):
        self.assertIn("wd:Q101352", name_lists.names_query("Q101352", 2))
        self.assertIn("?links >= 45 && ?links < 60", name_lists.famous_query(45, 60))


class Build(unittest.TestCase):
    def setUp(self):
        self.raw = Path(tempfile.mkdtemp())
        self.out = Path(tempfile.mkdtemp())
        self.saved = (name_lists.OUT, name_lists.SIZES, name_lists.MIN_SIZES)
        name_lists.OUT = self.out
        name_lists.SIZES = {"feminine": 2, "masculine": 2, "surnames": 2}
        name_lists.MIN_SIZES = {"feminine": 1, "masculine": 1, "neutral": 1, "surnames": 2}
        hdr = ["label", "links"]
        write_csv(self.raw / "female.csv", hdr, [["Ana", "5"], ["Eva", "4"], ["Kim", "1"]])
        write_csv(self.raw / "male.csv", hdr, [["Bo", "5"], ["Kim", "2"]])
        write_csv(self.raw / "unisex.csv", hdr, [["Alex", "1"]])
        write_csv(self.raw / "given.csv", hdr, [])
        write_csv(self.raw / "family.csv", hdr, [["Lund", "3"], ["Berg", "2"], ["Rare", "1"]])
        for lo, _ in name_lists.FAMOUS_BANDS:
            write_csv(self.raw / f"famous_{lo}.csv", ["g", "f"], [["Ana", "Lund"]])

    def tearDown(self):
        name_lists.OUT, name_lists.SIZES, name_lists.MIN_SIZES = self.saved

    def test_build_writes_sorted_lists(self):
        name_lists.main(["build", str(self.raw)])
        read = lambda n: (self.out / f"{n}.txt").read_text(encoding="utf-8")
        self.assertEqual(read("feminine"), "Ana\nEva\n")
        self.assertEqual(read("masculine"), "Bo\n")
        self.assertEqual(read("neutral"), "Alex\nKim\n")
        self.assertEqual(read("surnames"), "Berg\nLund\n")
        self.assertEqual(read("blocked"), "Ana Lund\n")

    def test_build_refuses_short_lists(self):
        name_lists.MIN_SIZES["surnames"] = 5
        with self.assertRaises(SystemExit):
            name_lists.build(self.raw)


if __name__ == "__main__":
    unittest.main()
