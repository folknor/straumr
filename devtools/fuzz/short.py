#!/usr/bin/env python3
"""Tries one target of this package in debug mode: short.py TARGET [SECONDS] [SEED], or short.py replay TARGET FILE

This is for whoever writes a target. It is no pass: reference/fuzzes.md hears nothing of it, and
it goes on for 20 seconds at most. The runs that count are those of run_all.py.
"""

from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "fuzz-runner"))
from fuzz_runner import MAX_SECONDS, number

MOST = 20


def main(args):
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if len(args) > 3 or (args[0] == "replay" and len(args) != 3) or args[0] in ("minimise", "--list"):
        raise SystemExit(__doc__)
    if args[0] == "replay":
        rest = [args[0], args[1], str(Path(args[2]).resolve())]
    else:
        if len(args) == 3:
            number(args[2], 0, 2**64 - 1)
        rest = [args[0], str(min(number(args[1], 1, MAX_SECONDS) if len(args) > 1 else MOST, MOST)), *args[2:3]]
    # From here, for the coverage that .cargo/config.toml turns on.
    return subprocess.run(["brokkr", "run", "--debug", "straumr-fuzz", "--", *rest], cwd=HERE).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
