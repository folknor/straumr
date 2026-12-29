"""Called by the engine's runner_protocol test with its own libtest binary."""

import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fuzz_runner


def check(binary):
    command = [binary, "--exact", "cli::tests::runner_protocol", "--nocapture"]
    os.environ["STRAUMR_REPORT_CASE"] = "inventory"
    output = subprocess.check_output(command, text=True)
    name, = fuzz_runner.inventory("fixture", output)
    assert name == "example_1"
    for case, result, detail in [
        ("passed", "passed", "passed example_1: passed"),
        ("failed", "failed", "failed example_1: FAILED"),
        ("expired", "no result", "expired example_1: time expired"),
        ("seeds", "no result", "seeds a b c"),
        ("error", "no result", "error a b c"),
        ("duplicate", "no result", "invalid or repeated record"),
        ("truncated", "no result", "invalid or repeated record"),
        ("disagree", "no result", "inconsistent passed record"),
    ]:
        os.environ["STRAUMR_REPORT_CASE"] = case
        actual, notes = fuzz_runner.fuzz(command, name, Path.cwd())
        assert actual == result and detail in notes, (case, actual, notes)
        if case in ("passed", "failed", "expired", "seeds", "error"):
            assert notes.startswith(f"seed={2**64 - 1} "), notes


if __name__ == "__main__":
    check(sys.argv[1])
