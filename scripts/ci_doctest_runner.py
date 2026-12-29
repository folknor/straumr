#!/usr/bin/env python3
"""Run one doctest executable for rustdoc, and kill it if it hangs.

nextest runs no doctests, and `cargo test --doc` waits for ever on one that
hangs. The workflows make this cargo's target runner for that step alone:
nextest would use it too. DOCTEST_TIMEOUTS names a file, by absolute path, that
gets a line for each executable killed. The step has to fail if that file
exists, since rustdoc takes any failure of a `should_panic` doctest for a pass.
"""

from pathlib import Path
import os
import signal
import subprocess
import sys
import uuid

# rustdoc puts most of a crate's doctests into one executable. All of them
# together take seconds.
LIMIT = 120
CLEANUP = 30


def kill_tree(child):
    if os.name == "nt":
        # While the child lives, so that its descendants can be found by it.
        subprocess.run(["taskkill", "/PID", str(child.pid), "/T", "/F"],
                       timeout=CLEANUP, check=True)
    else:
        os.killpg(child.pid, signal.SIGKILL)


def main():
    timeouts = Path(os.environ["DOCTEST_TIMEOUTS"])
    if not timeouts.is_absolute():
        raise ValueError("DOCTEST_TIMEOUTS must be absolute")
    runs = timeouts.with_suffix(".runs")
    if sys.argv[1:] == ["--prepare"]:
        runs.mkdir()
        with timeouts.open("x", encoding="utf-8") as sink:
            sink.write("preflight")
        timeouts.unlink()
        return 0
    if sys.argv[1:] == ["--verify"]:
        if timeouts.exists():
            print(timeouts.read_text(encoding="utf-8")[:4096], file=sys.stderr)
            return 1
        if not any(runs.glob("*.done")) or any(runs.glob("*.pending")):
            print("missing or unfinished doctest runner invocation", file=sys.stderr)
            return 1
        return 0
    executable = sys.argv[1]
    pending = runs / f"{uuid.uuid4().hex}.pending"
    pending.touch(exist_ok=False)
    # rustdoc sets this only when no runner is configured. Without it the
    # doctests of a merged executable share one process.
    env = dict(os.environ, RUSTDOC_DOCTEST_BIN_PATH=executable)
    child = subprocess.Popen(sys.argv[1:], env=env, start_new_session=os.name != "nt")
    try:
        status = child.wait(timeout=LIMIT)
        pending.rename(pending.with_suffix(".done"))
        return status
    except subprocess.TimeoutExpired:
        pass
    package = os.environ.get("CARGO_PKG_NAME", "unknown package")
    notice = f"TIMEOUT: doctests of {package} killed after {LIMIT} s"
    try:
        with open(timeouts, "a", encoding="utf-8") as record:
            record.write(notice + "\n")
        # The name of the test that hangs is on a line not ended yet.
        print(f"\n{notice}", flush=True)
    finally:
        try:
            kill_tree(child)
        finally:
            child.kill()
            child.wait(timeout=CLEANUP)
    return 1


if __name__ == "__main__":
    sys.exit(main())
