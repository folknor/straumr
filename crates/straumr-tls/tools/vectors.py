"""Shared checkout and output rules for the TLS vector converters."""

import argparse
from pathlib import Path
import subprocess
import sys

TLS = Path(__file__).resolve().parents[1]
DATA = TLS / "testdata"
PIN = "3fa63dd0344abb611f1fb1d77e119938603ea230"
ACVP = "975de31eb83d87039ec88934fdc47d8c312b892d"


def arguments(*names):
    parser = argparse.ArgumentParser()
    for name in names:
        parser.add_argument(name, type=Path)
    parser.add_argument("--check", action="store_true", help="compare without writing")
    return parser.parse_args()


def checkout(root, project):
    pin = {"wycheproof": PIN, "ACVP-Server": ACVP}[project]

    def git(*args):
        result = subprocess.run(["git", "-C", root, *args], capture_output=True)
        if result.returncode:
            sys.exit(f"{root}: {result.stderr.decode(errors='replace').strip()}")
        return result.stdout

    if git("rev-parse", "HEAD").decode().strip() != pin:
        sys.exit(f"{root}: expected {project} at {pin}")
    if git("status", "--porcelain", "--untracked-files=all"):
        sys.exit(f"{root}: dirty {project} checkout")
    # Read the pinned objects even if checkout filters or local Git flags hide changes.
    return lambda path: git("cat-file", "blob", f"{pin}:{path}")


def finish(directory, files, check):
    # Only the converter's own output extension is managed here.
    suffix = ".txt" if directory.name == "wycheproof" else ".bin"
    stale = {p.name for p in directory.glob("*" + suffix)} - files.keys()
    if check:
        errors = [f"obsolete {directory / name}" for name in sorted(stale)]
        for name, data in files.items():
            path = directory / name
            if not path.is_file() or path.read_bytes() != data:
                errors.append(f"missing or different {path}")
        if errors:
            sys.exit("\n".join(errors))
        return
    directory.mkdir(exist_ok=True)
    for name, data in files.items():
        (directory / name).write_bytes(data)
    for name in stale:
        (directory / name).unlink()
