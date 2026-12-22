"""Vendored crates are the published ones plus their recorded patch.

Undoes third_party/<crate>.patch on a copy of third_party/<crate>/ and compares
every file with the SHA-256 list of the release (third_party/README.md).
Run: python3 -m unittest discover -s tools/tests
"""
import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "third_party"
# Licence files taken from the upstream repository: the published crates lack them.
ADDED = {"openmls_traits": {"LICENSE"}, "netwatch-0.20.3": {"LICENSE-APACHE"}}


class VendoredTest(unittest.TestCase):
    def test_each_copy_is_the_release_plus_its_patch(self):
        crates = [p for p in ROOT.iterdir() if p.is_dir()]
        self.assertTrue(crates)
        for crate in crates:
            with self.subTest(crate.name), tempfile.TemporaryDirectory() as tmp:
                copy = Path(tmp) / crate.name
                shutil.copytree(crate, copy)
                patch = (ROOT / f"{crate.name}.patch").read_bytes()
                subprocess.run(["patch", "-R", "-s", "-p1", "-d", copy], input=patch, check=True)
                lines = (ROOT / f"{crate.name}.sha256").read_text().splitlines()
                expected = dict(reversed(x.split()) for x in lines if not x.startswith("#"))
                actual = {
                    p.relative_to(copy).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in copy.rglob("*")
                    if p.is_file()
                }
                for name in ADDED.get(crate.name, ()):
                    self.assertIsNotNone(actual.pop(name, None))
                self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
