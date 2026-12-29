#!/usr/bin/env python3
"""Remove whole entries from a findings document.

An entry runs from its "## ID - title" heading to the next "## " heading.
Nothing is written unless every ID given is found exactly once.

Usage: drain_findings.py FILE ID [ID ...]
"""

import re
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    path = Path(sys.argv[1])
    wanted = set(sys.argv[2:])
    parts = re.split(r"(?m)^(?=## )", path.read_text(encoding="utf-8"))
    kept = []
    found = []
    for part in parts:
        heading = re.match(r"## ([A-Z]+-\d+) ", part)
        if heading and heading.group(1) in wanted:
            found.append(heading.group(1))
        else:
            kept.append(part)
    if sorted(found) != sorted(wanted):
        missing = sorted(wanted - set(found))
        print(f"nothing written; missing or repeated: {missing or found}", file=sys.stderr)
        return 1
    path.write_text("".join(kept).rstrip("\n") + "\n", encoding="utf-8")
    left = sum(1 for part in kept if re.match(r"## [A-Z]+-\d+ ", part))
    print(f"removed {len(found)}, {left} left")
    return 0


if __name__ == "__main__":
    sys.exit(main())
