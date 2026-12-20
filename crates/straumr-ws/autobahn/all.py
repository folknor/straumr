"""Runs run.py against examples/autobahn in both roles with both drivers.

    python3.12 all.py CASES BINARY

CASES is as for run.py, BINARY the built example. Exit status 1 unless every
run passes.
"""

import pathlib
import subprocess
import sys
import time

RUN = pathlib.Path(__file__).resolve().parent / "run.py"


def main(argv):
    if len(argv) != 3:
        raise SystemExit(__doc__)
    cases, binary = argv[1:]
    failed = 0
    port = 19021
    for driver in ("blocking", "tokio"):
        for role in ("server", "client"):
            port += 1
            run = [sys.executable, RUN, cases, role]
            run += ["127.0.0.1", str(port)] if role == "server" else [str(port)]
            peer = [binary, role, driver, str(port)]
            if role == "server":
                under_test = subprocess.Popen(peer)
                time.sleep(1)
                suite = subprocess.Popen(run, stdout=subprocess.PIPE, text=True)
            else:
                suite = subprocess.Popen(run, stdout=subprocess.PIPE, text=True)
                suite.stdout.readline()  # listening
                under_test = subprocess.Popen(peer)
            out, _ = suite.communicate()
            under_test.kill()
            failed |= suite.returncode
            lines = [line for line in out.splitlines() if "cases run" in line or "NOT OK" in line]
            print(f"{role} {driver}: exit {suite.returncode}", *lines, sep="\n  ", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
