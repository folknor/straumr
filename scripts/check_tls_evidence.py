#!/usr/bin/env python3
"""Check that the conformance table of straumr-tls's HANDSHAKE.md names files and
tests that exist. This checks references, not what the tests prove.
"""

from pathlib import Path
import re
import sys

# Brokkr runs Python isolated. Import only from this script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from rust_tests import TEST
from workspace import ROOT, report

TLS = ROOT / "crates/straumr-tls"
PKI = ROOT / "crates/straumr-pki"
TABLE = TLS / "HANDSHAKE.md"
HEADING = "## Conformance evidence"
# The section says that its paths are relative to this.
SOURCES = TLS / "src/tls"

CODE = re.compile(r"`([^`]+)`")


def evidence_errors(table, tests):
    errors = []
    header = False
    rows = 0
    inside = False
    for number, line in enumerate(table.splitlines(), 1):
        if line.startswith("## "):
            inside = line == HEADING
        if not inside or not line.startswith("|"):
            continue
        cells = line.strip("|").split("|")
        place = f"{TABLE.relative_to(ROOT)}:{number}"
        if len(cells) != 3:
            errors.append(f"{place}: expected three cells")
            continue
        paths, names = CODE.findall(cells[1]), CODE.findall(cells[2])
        if not rows and not header and not paths and not names:
            header = True
            continue
        if header and not rows and all(re.fullmatch(r"\s*:?-+:?\s*", cell) for cell in cells):
            continue
        if not paths:
            errors.append(f"{place}: names no implementation")
        if not names:
            errors.append(f"{place}: names no test")
        rows += 1
        for path in paths:
            if not ((PKI / "src" if path.startswith(("pki/", "system/")) else SOURCES) / path).exists():
                errors.append(f"{place}: no file {path}")
        for name in names:
            if name not in tests:
                errors.append(f"{place}: no test {name}")
    if not rows:
        errors.append(f"{TABLE.relative_to(ROOT)}: no table under {HEADING!r}")
    return errors


def main():
    tests = set()
    for folder in (TLS / "src", TLS / "tests", PKI / "src", PKI / "tests"):
        for path in folder.rglob("*.rs"):
            tests.update(match["name"] for match in TEST.finditer(path.read_text(encoding="utf-8")))
    errors = evidence_errors(TABLE.read_text(encoding="utf-8"), tests)
    return report(errors, "tls evidence ok")


if __name__ == "__main__":
    sys.exit(main())
