"""Rank locked cargo-vet failures for manual review. Requires Python 3.11+.

From the workspace root, pipe cargo vet --locked --frozen --output-format json
into this script. Cargo vet exits nonzero while failures remain. Output is CSV.
"""

import csv
import hashlib
import json
import os
from pathlib import Path
import sys
import tarfile
import tomllib


def inspect_archive(path, checksum):
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != checksum:
            raise ValueError(f"Checksum mismatch for {path.name}")
        stream.seek(0)
        lines = 0
        flags = set()
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:
            for member in archive:
                if not member.isfile():
                    continue
                name = member.name.split("/", 1)[-1]
                if name == "Cargo.toml":
                    manifest = tomllib.load(archive.extractfile(member))
                    library = manifest.get("lib", {})
                    if library.get("proc-macro") or library.get("proc_macro"):
                        flags.add("proc-macro")
                    if manifest["package"].get("build"):
                        flags.add("build")
                if name == "build.rs":
                    flags.add("build")
                if name.endswith(".rs"):
                    lines += sum(1 for _ in archive.extractfile(member))
                elif name.endswith((".a", ".lib", ".dll", ".so", ".o", ".wasm", ".jar", ".aar")):
                    flags.add("binary")
                elif name.endswith((".c", ".cpp", ".s", ".S", ".rs.data", ".js")):
                    flags.add("other-source")
    return lines, " ".join(sorted(flags))


def main():
    report = json.load(sys.stdin)
    if report.get("conclusion") != "fail (vetting)":
        raise SystemExit("Expected a cargo-vet failure report")
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    packages = tomllib.loads(Path("Cargo.lock").read_text())["package"]
    locked = {(p["name"], p["version"]): p for p in packages}
    rows = []
    for failure in report["failures"]:
        name, version = failure["name"], failure["version"]
        package = locked[name, version]
        lines, flags = None, "local"
        if "source" in package:
            filename = f"{name}-{version}.crate"
            path = next(cache.glob(f"index.crates.io-*/{filename}"), None)
            if path is None:
                flags = "missing"
            else:
                lines, flags = inspect_archive(path, package["checksum"])
        rows.append((lines, name, version, flags, " ".join(failure["missing_criteria"])))
    writer = csv.writer(sys.stdout)
    writer.writerow(("rust_lines", "crate", "version", "flags", "criteria"))
    writer.writerows(sorted(rows, key=lambda r: (r[0] is None, *r[:3])))


if __name__ == "__main__":
    main()
