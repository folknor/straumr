"""Runs the targets of this package: run_all.py --help."""

from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "fuzz-runner"))
import fuzz_runner

if __name__ == "__main__":
    sys.exit(fuzz_runner.main(sys.argv, "straumr-ws-fuzz", HERE))
