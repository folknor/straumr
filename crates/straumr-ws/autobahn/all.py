"""Runs run.py against examples/autobahn in both roles with both drivers.

    python3 all.py CASES BINARY

CASES is as for run.py, BINARY the built example. Exit status 1 unless every
run passes.
"""

import pathlib
import subprocess
import sys
import selectors
from contextlib import ExitStack

RUN = pathlib.Path(__file__).resolve().parent / "run.py"
SUITE_REVISION = "9afe7cf359e27cc6bdadc2a3d6926439b215abc9"


def stop(process):
    if process.poll() is None:
        process.kill()
    process.wait()
    if process.stdout is not None:
        process.stdout.close()


def start(stack, command, capture=True):
    process = subprocess.Popen(command, stdout=subprocess.PIPE if capture else None, text=True)
    stack.callback(stop, process)
    return process


def ready_port(process):
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        if not selector.select(timeout=15):
            raise RuntimeError("listener did not report readiness")
    line = process.stdout.readline().strip()
    marker, _, port = line.partition(" ")
    if marker != "listening" or not port.isdecimal() or not 0 < int(port) <= 65535:
        raise RuntimeError(f"invalid listener readiness message {line!r}")
    return port


def main(argv):
    if len(argv) != 3:
        raise SystemExit(__doc__)
    cases, binary = argv[1:]
    revision = subprocess.check_output(
        ["git", "-C", cases, "rev-parse", "HEAD"], text=True
    ).strip()
    if revision != SUITE_REVISION:
        raise SystemExit(f"expected Autobahn Testsuite {SUITE_REVISION}, found {revision}")
    failed = 0
    for driver in ("blocking", "tokio"):
        for role in ("server", "client"):
            run = [sys.executable, RUN, cases, role]
            peer = [binary, role, driver]
            with ExitStack() as processes:
                if role == "server":
                    server = start(processes, [*peer, "0"])
                    port = ready_port(server)
                    suite = start(processes, [*run, "127.0.0.1", port])
                else:
                    suite = start(processes, [*run, "0"])
                    port = ready_port(suite)
                    start(processes, [*peer, port], capture=False)
                out, _ = suite.communicate(timeout=120)
            failed |= suite.returncode
            lines = [line for line in out.splitlines() if "cases run" in line or "NOT OK" in line]
            print(f"{role} {driver}: exit {suite.returncode}", *lines, sep="\n  ", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
