"""Runs the fuzz targets of the package that it is started from, one process at a time: run_all.py [--again] [SECONDS] [SEED] [TARGET...]

SECONDS is for each target: 10 by default. Every target is a
`brokkr run` of its own, so it waits for the brokkr lock, holds it while it
fuzzes, and lets others in before the next.

Without SEED, or with "-" for it, each target draws a fresh one and prints it as
`NAME: seed=N`. Give that number, with the same corpus, to repeat a run.

Every run gets a line in reference/fuzzes.md, which says when to fuzz at all. A
target is skipped if it has passed there for at least SECONDS and nothing it is
built from has changed since. That goes by the whole package, the workspace
crates it depends on and Cargo.lock, by the rules of this script, and only by runs of
committed code. --again runs it all the same, to repeat a run or with another compiler.

Fuzzing takes a whole core. Do not run it beside other work on the machine, and
do not start the binary itself to get around the lock. Corpora are kept in
corpus/ under the package, so short runs add up. Corpus and artifacts are
local generated data. Save them separately before cleaning untracked files.

Exit status 1 if a target failed; its input is then in artifacts/TARGET.
"""

from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]
LOG = "reference/fuzzes.md"
# What a "passed" in the log means goes by this script too: by how it starts the engine, how it
# reads what that says, and what it holds to be the sources of a target. Whoever changes that so
# that a pass from before is none any more takes the next number, here and in the file. No
# number is ever used twice. The file is among the sources of every target, so all runs
# before are then of other sources. Any other change of this script leaves them as good as they were.
RULES = 1
RULES_FILE = "devtools/fuzz-runner/rules"
# Of every target, beside the packages.
SHARED = (RULES_FILE, "Cargo.toml", "Cargo.lock", ".cargo", "rust-toolchain", "rust-toolchain.toml")
COLUMNS = ("ended", "package", "target", "seconds", "commit", "uncommitted", "result", "notes")


def git(*args, ok=(0,), stderr=None):
    run = subprocess.run(["git", *args], cwd=ROOT, stdout=subprocess.PIPE, stderr=stderr, text=True)
    if run.returncode not in ok:
        raise SystemExit(f"git {' '.join(args)} exited with {run.returncode}")
    return run


def manifest(directory):
    with (ROOT / directory / "Cargo.toml").open("rb") as file:
        return tomllib.load(file)


def sources(directory):
    """What the package in `directory` is built from, as paths in the repository."""
    shared = manifest(".")["workspace"]["dependencies"]
    paths = {name: spec["path"] for name, spec in shared.items() if "path" in spec}
    found, todo = set(), [Path(directory).resolve().relative_to(ROOT).as_posix()]
    while todo:
        path = todo.pop()
        if path in found:
            continue
        found.add(path)
        config = manifest(path)
        # Tests of a dependency are no part of a run, and neither is what only they need.
        for table in (config, *config.get("target", {}).values()):
            for kind in ("dependencies", "build-dependencies"):
                for name, spec in table.get(kind, {}).items():
                    if name in paths:
                        todo.append(paths[name])
                    elif isinstance(spec, dict) and "path" in spec:
                        raise SystemExit(f"{path}: take {name} from the workspace's dependencies")
    return [*sorted(found), *SHARED]


def state(paths):
    """The commit, and whether `paths` have anything that is not in it."""
    commit = git("rev-parse", "--short=12", "HEAD").stdout.strip()
    return commit, bool(git("status", "--porcelain", "--untracked-files=all", "--", *paths).stdout)


def look(directory):
    """The sources of the package now, and their state: what a target is skipped or run by."""
    while True:
        head = git("rev-parse", "--short=12", "HEAD").stdout.strip()
        paths = sources(directory)
        now = state(paths)
        # A commit in between can have brought a dependency that `paths` does not have.
        if now[0] == head:
            break
    # After the state: if the file changes later, so does the state, and `logged` sees that.
    if (ROOT / RULES_FILE).read_text(encoding="utf-8").strip() != str(RULES):
        raise SystemExit("the rules of the runner have changed while it ran: start it again")
    return paths, now


def same(old, new, paths):
    # 128: this clone does not have the commit.
    diff = git("diff", "--quiet", old, new, "--", *paths, ok=(0, 1, 128), stderr=subprocess.DEVNULL)
    return diff.returncode == 0


def entries():
    """The runs in the log, the last one first."""
    for line in reversed((ROOT / LOG).read_text(encoding="utf-8").splitlines()):
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if line.startswith("|") and len(cells) == len(COLUMNS) and cells[3].isdecimal():
            yield dict(zip(COLUMNS, cells))


def record(*cells):
    cells = [" ".join(str(cell).replace("|", "/").split()) for cell in cells]
    with (ROOT / LOG).open("a", encoding="utf-8", newline="\n") as file:
        file.write(f"| {' | '.join(cells)} |\n")


def passed_before(package, name, seconds, paths, now):
    """The last run that makes another one of `seconds` needless, with the sources as they are `now`."""
    commit, dirty = now
    if dirty:
        return None
    for entry in entries():
        if (entry["package"], entry["target"]) == (package, name) \
                and (entry["uncommitted"], entry["result"]) == ("no", "passed") \
                and int(entry["seconds"]) >= seconds and same(entry["commit"], commit, paths):
            return entry
    return None


def fuzz(command, name, directory):
    """The result of a run and what the log says of it. Everything it prints is passed on."""
    child = subprocess.Popen(command, cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, encoding="utf-8", errors="replace")
    verdict = ""
    for line in child.stdout:
        print(line, end="", flush=True)
        if line.startswith((f"{name}: passed, ", f"{name}: FAILED ")):
            verdict = line.removeprefix(f"{name}: ").replace(f"{ROOT}{os.sep}", "")
    status = child.wait()
    if status == 0 and verdict.startswith("passed, "):
        return "passed", verdict.removeprefix("passed, ")
    if status and verdict.startswith("FAILED "):
        return "failed", verdict.removeprefix("FAILED ")
    # It was not built, or it was killed, or it died of what the engine cannot catch.
    return "no result", f"exit status {status}"


def logged(command, package, name, seconds, directory, paths, before):
    result = "no result", "stopped"
    try:
        result = fuzz(command, name, directory)
    finally:
        # The build comes after the wait for the lock, so the tree may be another one by then.
        after = state(paths)
        if before[1] and after[1]:
            uncommitted = "yes"
        elif before[1] or after[1] or not same(before[0], after[0], paths):
            uncommitted = "unknown"
        else:
            uncommitted = "no"
        ended = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        record(ended, package, name, seconds, before[0], uncommitted, *result)
    return result[0]


def targets(package, directory):
    run = subprocess.run(
        ["brokkr", "run", package, "--", "--list"],
        cwd=directory, stdout=subprocess.PIPE, text=True, check=True,
    )
    names = [
        line.removeprefix("target:")
        for line in run.stdout.splitlines()
        if line.startswith("target:")
    ]
    if not names:
        raise SystemExit(f"{package} --list returned no targets")
    return names


def main(argv, package, directory):
    """Run from `directory`, whose .cargo/config.toml turns the coverage on."""
    if "-h" in argv or "--help" in argv:
        print(__doc__)
        return 0
    again = "--again" in argv
    args = [arg for arg in argv[1:] if arg != "--again"]
    seconds = int(args[0]) if args else 10
    seed = [args[1]] if len(args) > 1 and args[1] != "-" else []
    failed = []
    for name in args[2:] or targets(package, directory):
        # For each anew: with the lock given back in between, all of them can take hours.
        paths, now = look(directory)
        before = None if again else passed_before(package, name, seconds, paths, now)
        if before:
            print(f"{name}: skipped. It passed {before['seconds']} s at {before['commit']}, ended "
                  f"{before['ended']} UTC, and nothing it is built from has changed since. "
                  "--again runs it all the same.", flush=True)
            continue
        command = ["brokkr", "run", package, "--", name, str(seconds), *seed]
        if logged(command, package, name, seconds, directory, paths, now) != "passed":
            failed.append(name)
    if failed:
        print("FAILED:", *failed)
    return 1 if failed else 0
