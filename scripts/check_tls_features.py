#!/usr/bin/env python3
"""Reject straumr-tls prose and cfgs that name a Cargo feature the crate does
not declare.

The crate was cut from a larger one, and its docs kept describing features
(and the build modes behind them) that no longer exist. This reads the
`[features]` table and every `.rs` and `.md` file of the crate, and fails on
`feature = "name"`, `` `name` feature ``, ``feature `name` `` or
`--features a,b` naming anything else. Target features are not Cargo
features and are skipped.
"""

from pathlib import Path
import re
import sys

# Brokkr runs Python isolated. Import only from this script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from workspace import ROOT, read, report

TLS = ROOT / "crates/straumr-tls"

CFG = re.compile(r'(?<![\w_])feature\s*=\s*"([^"]+)"')
BEFORE = re.compile(r"`([A-Za-z0-9_-]+)`\s+feature\b")
AFTER = re.compile(r"\bfeature\s+`([A-Za-z0-9_-]+)`")
FLAG = re.compile(r"--features[ =]([A-Za-z0-9_,-]+)")


def main():
    manifest = read(TLS / "Cargo.toml")
    declared = set(manifest.get("features", {}))
    declared.update(
        name for name, spec in manifest.get("dependencies", {}).items()
        if isinstance(spec, dict) and spec.get("optional")
    )
    errors = []
    files = sorted(TLS.rglob("*.rs")) + sorted(TLS.rglob("*.md"))
    for path in files:
        text = path.read_text(encoding="utf-8")
        for number, line in enumerate(text.splitlines(), 1):
            names = []
            for match in CFG.finditer(line):
                if line[: match.start()].endswith("target_"):
                    continue
                names.append(match.group(1))
            for pattern in (BEFORE, AFTER):
                for match in pattern.finditer(line):
                    if re.search(r"\btarget\s*$", line[: match.start()]):
                        continue
                    names.append(match.group(1))
            for match in FLAG.finditer(line):
                names.extend(match.group(1).split(","))
            for name in names:
                if name and name not in declared:
                    errors.append(f"{path.relative_to(ROOT)}:{number}: undeclared feature `{name}`")
    return report(errors, "tls features ok")


if __name__ == "__main__":
    sys.exit(main())
