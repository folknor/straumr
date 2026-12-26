#!/usr/bin/env python3
"""Lists the tests of straumr-tls (and of straumr-crypto, once it exists) that one full
`brokkr check --timings` ran, by lane, binary and name, and counts them by module.

    python3 notes/crypto-split-tests.py LOG OUT

LOG is that run's file in .brokkr/check-logs (or its output). It names every test, but not
its binary, which comes from .brokkr/parallel-timings.toml, so run this right after the check.
"""

import re
import sys
import tomllib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ("straumr-tls", "straumr-crypto")
LINE = re.compile(r"^\[run\]\s+[0-9.]+s \[([^\]]+)\] (.+)$")
DOCTEST = re.compile(r"^crates/([^/]+)/src/(\S+) - (.*?)(?: \(line \d+\))?$")


def main() -> None:
    log, out = Path(sys.argv[1]), Path(sys.argv[2])
    ran = [m.groups() for m in map(LINE.match, log.read_text().splitlines()) if m]
    timings = tomllib.loads((ROOT / ".brokkr/parallel-timings.toml").read_text())["all"]
    newest = max(t["seen"] for tests in timings.values() for t in tests.values())

    rows = []
    everywhere = Counter(name for lane, name in ran if lane == "all")
    seen = Counter()
    for binary, tests in timings.items():
        package = re.search(r"/crates/([^#]+)#", binary)
        target = binary.rsplit(" ", 1)[1]
        for name, record in tests.items():
            if record["seen"] != newest:
                continue
            seen[name] += 1
            if package and package[1] in PACKAGES:
                rows.append(("all", package[1], target, name))
    # Names and their number are all there is to compare. A test that changed its binary
    # and kept its name is not noticed, so run this right after the check.
    if seen != everywhere:
        print("in the log alone:", sorted((everywhere - seen).elements())[:20])
        print("in the timings alone:", sorted((seen - everywhere).elements())[:20])
        sys.exit("the log and the last timings have different tests")

    for lane, name in ran:
        if lane == "doctests":
            m = DOCTEST.match(name)
            if m and m[1] in PACKAGES:
                rows.append((lane, m[1], "doc:" + m[2], m[3]))
        elif lane.startswith("tls-probe"):
            rows.append((lane, "straumr-tls", "test:probe", name))
        elif lane.startswith(("tls-", "crypto-")):
            rows.append((lane, "straumr-tls", "lib:straumr_tls", name))

    rows.sort()
    out.write_text("".join("\t".join(row) + "\n" for row in rows))
    counts = Counter()
    for lane, package, target, name in rows:
        if target.startswith("lib:"):
            parts = name.split("::")
            module = "::".join(parts[:2]) if parts[0] in ("tls", "x509") else parts[0]
            counts[lane, package, module] += 1
        elif target.startswith("doc:"):
            counts[lane, package, "doctests"] += 1
        else:
            counts[lane, package, target] += 1
    for key, count in sorted(counts.items()):
        print(*key, count, sep="\t")
    for lane, count in sorted(Counter(row[0] for row in rows).items()):
        print("total", lane, count, sep="\t")


main()
