"""Runs the targets of this package: run_all.py --help."""

from pathlib import Path
import sys
import tomllib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "fuzz-runner"))
import fuzz_runner

if __name__ == "__main__":
    with (HERE / "Cargo.toml").open("rb") as manifest:
        package = tomllib.load(manifest)["package"]["name"]
    sys.exit(fuzz_runner.main(sys.argv, package, HERE))
