"""Runs run.py against tools/autobahn in both roles with both drivers.

    python3 all.py CASES BINARY

CASES is as for run.py, BINARY the built example. Exit status 1 unless every
run passes.
"""

import pathlib
import selectors
import subprocess
import sys
import time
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


def collect(suite, peer, role):
    deadline = time.monotonic() + 120
    while True:
        remaining = deadline - time.monotonic()
        status = peer.poll()
        if remaining <= 0 or status is not None:
            reason = "timeout" if remaining <= 0 else "peer failed"
            if remaining > 0 and role == "client" and status == 0:
                # The peer can finish /done just before the suite prints its summary.
                try:
                    return suite.communicate(timeout=min(remaining, 2))[0], None
                except subprocess.TimeoutExpired:
                    reason = "peer exited before suite completion"
            if suite.poll() is None:
                suite.kill()
            return suite.communicate()[0], reason
        try:
            out, _ = suite.communicate(timeout=min(remaining, 0.25))
            return out, None
        except subprocess.TimeoutExpired:
            continue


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
            run = [sys.executable, "-u", RUN, cases, role]
            peer = [binary, role, driver]
            with ExitStack() as processes:
                remote = suite = None
                out = ""
                try:
                    if role == "server":
                        remote = start(processes, [*peer, "0"], capture=True)
                        suite = start(processes, [*run, "127.0.0.1", ready_port(remote)])
                    else:
                        suite = start(processes, [*run, "0"])
                        remote = start(processes, [*peer, ready_port(suite)], capture=False)
                    out, reason = collect(suite, remote, role)
                    if role == "client" and reason is None and suite.returncode == 0:
                        remote.wait(timeout=15)
                except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
                    reason = str(error)
                    if suite is not None and suite.stdout and not suite.stdout.closed:
                        suite.kill()
                        out = suite.communicate()[0]
                status = remote.poll() if remote else None
                code = suite.poll() if suite else None
                bad = bool(reason or code or status)
                failed |= bad
                state = "running" if remote else "not started"
                if status is not None:
                    state = str(status)
                print(f"{role} {driver}: suite {code}, peer {state}", reason or "", flush=True)
                print(out, end="" if out.endswith("\n") else "\n", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
