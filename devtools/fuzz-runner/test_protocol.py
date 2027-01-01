"""Read the stdout and exit codes verified by the engine runner_protocol test."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import fuzz_runner


def check():
    path = Path(__file__).resolve().parents[1] / "fuzz-engine/tests/protocol.txt"
    cases = {}
    for row in path.read_text(encoding="utf-8").splitlines():
        case, status, *data = row.split(" ", 2)
        assert case not in cases
        cases[case] = int(status), "".join(data).replace("\\t", "\t").replace("\\n", "\n")
    used = {"inventory"}
    status, output = cases["inventory"]
    assert status == 0
    (name,), limit = fuzz_runner.inventory("fixture", output)
    assert limit > 0 and name == "example_1"

    def run(case, action="run"):
        used.add(case)
        code, text = cases[case]
        with patch.object(fuzz_runner.subprocess, "Popen") as start, redirect_stdout(StringIO()):
            start.return_value.stdout = StringIO(text)
            start.return_value.wait.return_value = code
            return fuzz_runner.fuzz(["fixture"], name, Path.cwd(), action)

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
        result, notes = run(case, action)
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
        actual, notes = run(case)
        assert actual == result and detail in notes, (case, actual, notes)
        if case not in ("idle", "first-part", "duplicate", "truncated", "disagree"):
            assert notes.startswith(f"seed={2**64 - 1} "), notes
    assert used == cases.keys()
