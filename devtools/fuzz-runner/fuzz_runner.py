"""Runs the fuzz targets of the package that it is started from, one process at a time: run_all.py [--again] [SECONDS] [SEED] [TARGET...]

SECONDS is 1 through 120 per target, 10 by default. Every target is a
`brokkr run` of its own, so it waits for the brokkr lock, holds it while it
fuzzes, and lets others in before the next.

Without SEED, or with "-" for it, each target draws a fresh one and prints it as
`NAME: seed=N`. Use --again and that number with the same corpus to repeat a run.

A later failure or indeterminate result blocks reuse of earlier passes.
Every run gets a line in reference/fuzzes.md, which says when to fuzz at all. A
target is skipped if it has passed there for at least SECONDS and nothing it is
built from has changed since. That goes by the whole package, the workspace
crates it depends on and Cargo.lock, by the rules of this script, and only by runs of
committed code. --again runs it all the same, to repeat a run or with another compiler.

Fuzzing takes a whole core. Do not run it beside other work on the machine, and
do not start the binary itself to get around the lock. Corpora are kept in
corpus/ under the package, so short runs add up. Corpus and artifacts are
local generated data. Save them separately before cleaning untracked files.

Exit status 1 for a failed or incomplete run. Saved failures are in artifacts/TARGET.
"""

from datetime import datetime, timezone
import os
import re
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
RULES = 2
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
    """Conservative source inventory. Include even inactive workspace dependencies.
    Cargo resolves inherited dependencies by workspace key, including renamed packages.
    """
    shared = manifest(".")["workspace"]["dependencies"]
    paths = {name: spec["path"] for name, spec in shared.items() if isinstance(spec, dict) and "path" in spec}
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
                    if isinstance(spec, dict) and spec.get("workspace") and name in paths:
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
    table = (ROOT / LOG).read_text(encoding="utf-8")
    header = "| " + " | ".join(name.title() for name in COLUMNS) + " |"
    rows = table.partition(header + "\n")[2]
    if not rows.startswith("|" + "---|" * len(COLUMNS) + "\n") or not rows.endswith("\n"):
        raise SystemExit(f"{LOG}: missing or incomplete table")
    for line in reversed(rows.splitlines()[1:]):
        cells = [cell.strip() for cell in line[1:-1].split("|")]
        if not (line.startswith("|") and line.endswith("|") and len(cells) == len(COLUMNS)
                and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}", cells[0])
                and cells[1] and cells[2] and re.fullmatch("[0-9]{1,3}", cells[3])
                and 1 <= int(cells[3]) <= MAX_SECONDS and re.fullmatch("[0-9a-f]{12,40}", cells[4])
                and cells[5] in ("yes", "no", "unknown") and cells[6] in ("passed", "failed", "no result")):
            raise SystemExit(f"{LOG}: malformed row {line!r}")
        yield dict(zip(COLUMNS, cells))


def record(*cells):
    cells = [" ".join(str(cell).replace("|", "/").split()) for cell in cells]
    with (ROOT / LOG).open("a", encoding="utf-8", newline="\n") as file:
        file.write(f"| {' | '.join(cells)} |\n")


def passed_before(package, name, seconds, paths, now, history):
    """The last run that makes another one of `seconds` needless, with the sources as they are `now`."""
    commit, dirty = now
    if dirty:
        return None
    for entry in history:
        if (entry["package"], entry["target"]) != (package, name):
            continue
        # Uncertain provenance cannot rule out a failure on these sources.
        if entry["uncommitted"] != "no":
            if entry["result"] != "passed":
                return None
            continue
        if same(entry["commit"], commit, paths):
            if entry["result"] != "passed":
                return None
            if int(entry["seconds"]) >= seconds:
                return entry
    return None


def fuzz(command, name, directory):
    """Accept exactly one terminal record consistent with the process status."""
    child = subprocess.Popen(command, cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, encoding="utf-8", errors="replace")
    terminal = None
    for line in child.stdout:
        if line.startswith("@fuzz-v1"):
            terminal = line.rstrip("\n") if terminal is None and len(line) <= 8192 and line.endswith("\n") else ""
        else:
            print(line, end="", flush=True)
    status = child.wait()
    reason = "missing record" if terminal is None else "invalid or repeated record"
    match (terminal or "").split("\t"):
        case ["@fuzz-v1", target, seed, tag, detail] if (target == name and detail
                and re.fullmatch("[0-9]{1,20}", seed) and int(seed) < 2**64
                and tag in ("passed", "failed", "expired", "seeds", "error")):
            if (status == 0) == (tag == "passed"):
                result = tag if tag in ("passed", "failed") else "no result"
                detail = detail.replace(f"{ROOT}{os.sep}", "")
                return result, f"seed={seed} {tag} {detail}"
            reason = f"inconsistent {tag} record"
    return "no result", f"{reason}, exit status {status}"


def logged(command, package, name, seconds, directory, paths, before):
    result = "no result", "stopped"
    try:
        result = fuzz(command, name, directory)
    finally:
        # The build comes after the wait for the lock, so the tree may be another one by then.
        original = sys.exception()
        try:
            try:
                after = state(paths)
                if before[1] and after[1]:
                    uncommitted = "yes"
                elif before[1] or after[1] or not same(before[0], after[0], paths):
                    uncommitted = "unknown"
                else:
                    uncommitted = "no"
            except (OSError, SystemExit) as error:
                uncommitted = "unknown"
                result = "no result", f"{result[0]} {result[1]} (git failed: {error})"
            ended = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            record(ended, package, name, seconds, before[0], uncommitted, *result)
        except OSError as error:
            if original is None:
                raise
            original.add_note(f"could not log run: {error}")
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
    if run.stdout.splitlines().count(f"max-seconds:{MAX_SECONDS}") != 1:
        raise SystemExit("unexpected engine time limit")
    if not names or len(set(names)) != len(names) or any(
            not re.fullmatch("[A-Za-z0-9_]+", name) or name in ("minimise", "replay") for name in names):
        raise SystemExit(f"{package} --list returned an invalid inventory")
    return names


MAX_SECONDS = 120


def number(value, low, high):
    if not re.fullmatch(r"[+]?[0-9]+", value) or len(value.lstrip("+0")) > 20:
        raise SystemExit(f"expected an integer from {low} to {high}")
    n = int(value.lstrip("+0") or "0")
    if not low <= n <= high:
        raise SystemExit(f"expected an integer from {low} to {high}")
    return n


def main(argv, package, directory):
    """Run from `directory`, whose .cargo/config.toml turns the coverage on."""
    if argv[1:] in (["-h"], ["--help"]):
        print(__doc__)
        return 0
    if argv.count("--again") > 1:
        raise SystemExit("--again given twice")
    again = "--again" in argv
    args = [arg for arg in argv[1:] if arg != "--again"]
    seconds = number(args[0], 1, MAX_SECONDS) if args else 10
    seed = [str(number(args[1], 0, 2**64 - 1))] if len(args) > 1 and args[1] != "-" else []
    inventory = targets(package, directory)
    requested = args[2:] or inventory
    for name in requested:
        if name not in inventory:
            raise SystemExit(f"unknown target {name!r}")
    failed = []
    # Timed coverage runs require Linux. Serialize admission through append,
    # releasing between targets just like the build lock.
    import fcntl
    for name in requested:
        with (ROOT / LOG).open("r", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            history = list(entries())  # Validate even for forced runs.
            if not run_target(package, directory, name, seconds, seed, again, history):
                failed.append(name)
    if failed:
        print("FAILED:", *failed)
    return 1 if failed else 0


def run_target(package, directory, name, seconds, seed, again, history):
    # For each anew: with the lock given back in between, all of them can take hours.
    paths, now = look(directory)
    before = None if again else passed_before(package, name, seconds, paths, now, history)
    if before:
        print(f"{name}: skipped. It passed {before['seconds']} s at {before['commit']}, ended "
              f"{before['ended']} UTC, and nothing it is built from has changed since. "
              "--again runs it all the same.", flush=True)
        return True
    command = ["brokkr", "run", package, "--", name, str(seconds), *seed]
    return logged(command, package, name, seconds, directory, paths, now) == "passed"
