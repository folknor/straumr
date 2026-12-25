"""Runs the targets of this package with the runner of devtools/fuzz, which has the usage."""

from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from fuzz import run_all

if __name__ == "__main__":
    sys.exit(run_all.main(sys.argv, "straumr-ws-fuzz", HERE))
