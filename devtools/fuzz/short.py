#!/usr/bin/env python3
"""Tries one target of this package in debug mode: short.py TARGET [SECONDS] [SEED], or short.py replay TARGET FILE

This is for whoever writes a target. It is no pass: reference/fuzzes.md hears nothing of it, and
it goes on for 20 seconds at most. The runs that count are those of run_all.py.
"""

from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
MOST = 20


def main(args):
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if args[0] == "replay":
        rest = [args[0], args[1], str(Path(args[2]).resolve())]
    else:
        rest = [args[0], str(min(int(args[1]) if len(args) > 1 else MOST, MOST)), *args[2:3]]
    # From here, for the coverage that .cargo/config.toml turns on.
    return subprocess.run(["brokkr", "run", "--debug", "straumr-fuzz", "--", *rest], cwd=HERE).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
