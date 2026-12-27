#!/usr/bin/env python3
"""Check that the conformance table of straumr-tls's HANDSHAKE.md names files and
tests that exist, and that docs/tls-trust.md has the limits of the code.

The table is the crate's list of evidence for the rules of the RFCs. A test that is
renamed or removed would otherwise leave a claim behind that nothing backs. This does
not judge whether a test proves what its row says.

A test of the crate holds the pages that ship with it to the limits. The guide in docs/
does not ship, so it is held to them here.
"""

from pathlib import Path
import re
import sys

# Brokkr runs Python isolated. Import only from this script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from workspace import ROOT, report

TLS = ROOT / "crates/straumr-tls"
TABLE = TLS / "HANDSHAKE.md"
HEADING = "## Conformance evidence"
# The section says that its paths are relative to this.
SOURCES = TLS / "src/tls"

TEST = re.compile(r"""^[ ]*\#\[(?:\w+::)?test(?:\([^\]]*\))?\]\s*
                      (?:\#\[[^\]]*\]\s*|//[^\n]*\s*)*
                      (?:async\s+)?fn\s+(\w+)""", re.M | re.X)
CODE = re.compile(r"`([^`]+)`")

GUIDE = ROOT / "docs/tls-trust.md"
LIMIT = re.compile(r"^ *(?:pub\(crate\) const )?(\w+): (?:Bound<\w+> =\s+Bound::new\()?([\d_]+)( \* 1024)?[,;]", re.M)
# How the guide words each limit, by its name in the code.
WORDING = {
    "certificates": "At most **{} certificates** in the chain",
    "certificate_bytes": "At most **{} KiB** per certificate",
    "chain_bytes": "**{} KiB** total across the pool",
    "MAX_HANDSHAKE_REASSEMBLY": "within the **{} KiB** handshake reassembly limit",
    "depth": "At most **{} certificates** below the trust anchor",
    "signatures": "**{}** signature verifications",
    "expansions": "**{}** candidate expansions",
    "closures": "**{}** complete path closures",
    "comparisons": "**{}** name-constraint comparisons",
}


def guide_errors():
    limits = {name: int(number) for path in ("src/x509/limits.rs", "src/tls/limits.rs")
              for name, number, _ in LIMIT.findall((TLS / path).read_text(encoding="utf-8"))}
    guide = " ".join(GUIDE.read_text(encoding="utf-8").split())
    for name, wording in WORDING.items():
        if name not in limits:
            yield f"no limit {name} in the sources of straumr-tls"
        elif wording.format(f"{limits[name]:,}") not in guide:
            yield f"{GUIDE.relative_to(ROOT)}: expected {wording.format(f'{limits[name]:,}')!r}"


def main():
    tests = set()
    for folder in ("src", "tests"):
        for path in (TLS / folder).rglob("*.rs"):
            tests.update(TEST.findall(path.read_text(encoding="utf-8")))
    errors = list(guide_errors())
    rows = 0
    inside = False
    for number, line in enumerate(TABLE.read_text(encoding="utf-8").splitlines(), 1):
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
        if not names:
            # The head of the table and the line below it.
            if rows:
                errors.append(f"{place}: names no test")
            continue
        rows += 1
        for path in paths:
            if not (SOURCES / path).exists():
                errors.append(f"{place}: no file {path}")
        for name in names:
            if name not in tests:
                errors.append(f"{place}: no test {name}")
    if not rows:
        errors.append(f"{TABLE.relative_to(ROOT)}: no table under {HEADING!r}")
    return report(errors, "tls evidence ok")


if __name__ == "__main__":
    sys.exit(main())
