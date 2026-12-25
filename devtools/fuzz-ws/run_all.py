"""Runs the fuzz targets, one process at a time: run_all.py [SECONDS] [SEED] [TARGET...]

SECONDS is for each target: 10 by default, 120 at most. The fixed executable is
`straumr-ws-fuzz`, which lists its registered targets with `--list`. Each run
uses `brokkr run`, so it waits for the brokkr lock, holds it while it
fuzzes, and lets others in before the next.

Without SEED, or with "-" for it, each target draws a fresh one and prints it as
`NAME: seed=N`. Give that number, with the same corpus, to repeat a run.

Fuzzing takes a whole core. Do not run it beside other work on the machine, and
do not start the binary itself to get around the lock. Corpora are kept in
corpus/ under this workspace, so short runs add up. Corpus and artifacts are
local generated data. Save them separately before cleaning untracked files.

Exit status 1 if a target failed; its input is then in artifacts/TARGET.
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
COMMAND = ["brokkr", "run", "straumr-ws-fuzz", "--"]


def targets():
    run = subprocess.run(
        [*COMMAND, "--list"], cwd=HERE, stdout=subprocess.PIPE, text=True, check=True
    )
    names = [
        line.removeprefix("target:")
        for line in run.stdout.splitlines()
        if line.startswith("target:")
    ]
    if not names:
        raise SystemExit("straumr-ws-fuzz --list returned no targets")
    return names


def main(argv):
    if "-h" in argv or "--help" in argv:
        print(__doc__)
        return 0
    seconds = int(argv[1]) if len(argv) > 1 else 10
    seed = [argv[2]] if len(argv) > 2 and argv[2] != "-" else []
    failed = []
    for name in argv[3:] or targets():
        run = subprocess.run([*COMMAND, name, str(seconds), *seed], cwd=HERE)
        if run.returncode:
            failed.append(name)
    if failed:
        print("FAILED:", *failed)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
