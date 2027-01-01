"""Called by the engine's runner_protocol test with its own libtest binary."""

from contextlib import redirect_stdout
from io import StringIO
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
    (name,), limit = fuzz_runner.inventory("fixture", output)
    assert limit > 0 and name == "example_1"
    for case, action, expected in [
        ("replay", "replay", "passed"),
        ("minimise", "minimise", "passed"),
        ("replay-failed", "replay", "failed"),
        ("minimise-error", "minimise", "no result"),
        ("replay-first", "replay", "no result"),
        ("minimise", "replay", "no result"),
        ("passed", "replay", "no result"),
        ("duplicate", "replay", "no result"),
    ]:
        os.environ["STRAUMR_REPORT_CASE"] = case
        with redirect_stdout(StringIO()):
            result, notes = fuzz_runner.fuzz(command, name, Path.cwd(), action)
        assert result == expected, (case, action, result, notes)
    for case, result, detail in [
        ("passed", "passed", "passed example_1: passed"),
        ("both-parts", "passed", "passed example_1: passed"),
        ("first-part", "no result", "missing record"),
        ("failed", "failed", "failed example_1: FAILED"),
        ("expired", "no result", "expired example_1: time expired"),
        ("seeds", "no result", "seeds a b c"),
        ("error", "no result", "error a b c"),
        ("dead-input", "failed", "failed example_1: worker stopped"),
        ("dead-seed", "no result", "seeds example_1: worker stopped"),
        ("idle", "no result", "missing record"),
        ("reported", "no result", "error checkpoint"),
        ("duplicate", "no result", "invalid or repeated record"),
        ("truncated", "no result", "invalid or repeated record"),
        ("disagree", "no result", "inconsistent passed record"),
    ]:
        os.environ["STRAUMR_REPORT_CASE"] = case
        with redirect_stdout(StringIO()) as diagnostics:
            actual, notes = fuzz_runner.fuzz(command, name, Path.cwd())
        if case in ("dead-input", "dead-seed", "idle", "reported"):
            # A libtest assertion failure also exits nonzero.
            assert "verified worker artifacts" in diagnostics.getvalue(), diagnostics.getvalue()
        assert actual == result and detail in notes, (case, actual, notes)
        if case not in ("idle", "first-part", "duplicate", "truncated", "disagree"):
            assert notes.startswith(f"seed={2**64 - 1} "), notes


if __name__ == "__main__":
    check(sys.argv[1])
