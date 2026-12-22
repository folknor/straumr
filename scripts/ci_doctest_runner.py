#!/usr/bin/env python3
"""Run one doctest executable for rustdoc, and kill it if it hangs.

nextest runs no doctests, and `cargo test --doc` waits for ever on one that
hangs. The workflows make this cargo's target runner for that step alone:
nextest would use it too. DOCTEST_TIMEOUTS names a file, by absolute path, that
gets a line for each executable killed. The step has to fail if that file
exists, since rustdoc takes any failure of a `should_panic` doctest for a pass.
"""

import os
import signal
import subprocess
import sys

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
    executable = sys.argv[1]
    timeouts = os.environ["DOCTEST_TIMEOUTS"]
    # rustdoc sets this only when no runner is configured. Without it the
    # doctests of a merged executable share one process.
    env = dict(os.environ, RUSTDOC_DOCTEST_BIN_PATH=executable)
    child = subprocess.Popen(sys.argv[1:], env=env, start_new_session=os.name != "nt")
    try:
        return child.wait(timeout=LIMIT)
    except subprocess.TimeoutExpired:
        pass
    package = os.environ.get("CARGO_PKG_NAME", "unknown package")
    notice = f"TIMEOUT: doctests of {package} killed after {LIMIT} s: {executable}"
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
