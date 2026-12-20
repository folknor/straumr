"""Runs the fuzz targets, one process at a time: run_all.py [SECONDS] [SEED] [TARGET...]

SECONDS is for each target: 10 by default, 120 at most. Every target is a
`brokkr run` of its own, so it waits for the brokkr lock, holds it while it
fuzzes, and lets others in before the next.

Fuzzing takes a whole core. Do not run it beside other work on the machine, and
do not start the binary itself to get around the lock. Corpora are kept in
corpus/, so short runs add up.

Exit status 1 if a target failed; its input is then in artifacts/TARGET.
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MOST = 120
TARGETS = [
    "frame_header", "connection_server", "connection_client", "connection_api",
    "server_head", "client_head", "origin_policy", "handshake_key", "url",
    "differential", "blocking_driver", "async_driver",
]


def main(argv):
    if "-h" in argv or "--help" in argv:
        print(__doc__)
        return 0
    seconds = int(argv[1]) if len(argv) > 1 else 10
    seed = argv[2] if len(argv) > 2 else "1"
    if not 0 < seconds <= MOST:
        raise SystemExit(f"SECONDS is 1 to {MOST}: run it again for more")
    failed = []
    for name in argv[3:] or TARGETS:
        run = subprocess.run(
            ["brokkr", "run", "straumr-ws-fuzz", "--", name, str(seconds), seed], cwd=HERE
        )
        if run.returncode:
            failed.append(name)
    if failed:
        print("FAILED:", *failed)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
