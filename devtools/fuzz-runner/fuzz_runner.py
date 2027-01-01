#!/usr/bin/env python3
"""Run one package from the repository root. See devtools/fuzz-runner/README.md."""

import argparse
from collections import Counter
from contextlib import contextmanager
from dataclasses import astuple, dataclass, fields
from enum import StrEnum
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
# that a pass from before is none any more takes the next number, in the file. No
# number is ever used twice. The file is among the sources of every target, so all runs
# before are then of other sources. Any other change of this script leaves them as good as they were.
RULES_FILE = "devtools/fuzz-runner/rules"
RULES = int((ROOT / RULES_FILE).read_text(encoding="utf-8"))
# Of every target, beside the packages.
SHARED = (RULES_FILE, "Cargo.toml", "Cargo.lock", ".cargo", "rust-toolchain", "rust-toolchain.toml")


class Result(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    NONE = "no result"


class Uncommitted(StrEnum):
    YES = "yes"
    NO = "no"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Row:
    ended: str
    package: str
    target: str
    seconds: int
    commit: str
    uncommitted: Uncommitted
    result: Result
    notes: str


COLUMNS = tuple(field.name for field in fields(Row))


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
    return None if diff.returncode == 128 else diff.returncode == 0


def entries():
    """The runs in the log, the last one first."""
    # One locked, append-only table lets readers and writers share a single history.
    table = (ROOT / LOG).read_text(encoding="utf-8")
    header = "| " + " | ".join(name.title() for name in COLUMNS) + " |"
    rows = table.partition(header + "\n")[2]
    if not rows.startswith("|" + "---|" * len(COLUMNS) + "\n") or not rows.endswith("\n"):
        raise SystemExit(f"{LOG}: missing or incomplete table")
    for line in reversed(rows.splitlines()[1:]):
        cells = [cell.strip() for cell in line[1:-1].split("|")]
        if not (line.startswith("|") and line.endswith("|") and len(cells) == len(COLUMNS)
                and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}", cells[0])
                and cells[1] and cells[2] and re.fullmatch("[1-9][0-9]{0,19}", cells[3])
                and int(cells[3]) < 2**64 and re.fullmatch("[0-9a-f]{12,40}", cells[4])):
            raise SystemExit(f"{LOG}: malformed row {line!r}")
        # The current inventory limits new requests only. History survives a change of limit.
        try:
            yield Row(*cells[:3], int(cells[3]), cells[4], Uncommitted(cells[5]), Result(cells[6]), cells[7])
        except ValueError as error:
            raise SystemExit(f"{LOG}: malformed row {line!r}") from error


def record(row):
    cells = astuple(row)
    cells = [" ".join(str(cell).replace("|", "/").split()) for cell in cells]
    with (ROOT / LOG).open("a", encoding="utf-8", newline="\n") as file:
        file.write(f"| {' | '.join(cells)} |\n")


def describe(row):
    return (f"{row.result} {row.seconds} s at {row.commit}, ended "
            f"{row.ended} UTC, uncommitted={row.uncommitted}")


def reuse(seconds, paths, now, history):
    """Newest first, already filtered by package and target."""
    commit, dirty = now
    if dirty:
        return False, "uncommitted sources"
    reason = None
    for row in history:
        equivalent = same(row.commit, commit, paths) if row.uncommitted == Uncommitted.NO else None
        if equivalent is False:
            reason = reason or "sources changed"
        elif row.result != Result.PASSED:
            which = "uncertain" if equivalent is None else "equivalent"
            return False, f"{which} sources, blocking result: {describe(row)}"
        elif equivalent is None:
            reason = reason or "pass with uncertain sources"
        elif row.seconds >= seconds:
            return True, f"equivalent sources, reusable pass: {describe(row)}"
        else:
            reason = f"pass too short for {seconds} s: {describe(row)}"
    return False, reason or "no previous run"


def fuzz(command, name, directory, action="run"):
    """Accept exactly one terminal record consistent with the process status."""
    child = subprocess.Popen(command, cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, encoding="utf-8", errors="replace")
    terminal = None
    for line in child.stdout:
        if line.startswith("@fuzz-"):
            terminal = line.rstrip("\n") if terminal is None and len(line) <= 8192 and line.endswith("\n") else ""
        else:
            print(line, end="", flush=True)
    child.stdout.close()
    status = child.wait()
    reason = "missing record" if terminal is None else "invalid or repeated record"
    match (terminal or "").split("\t"):
        case ["@fuzz-v2", verb, target, seed, tag, detail] if (verb == action and target == name and detail
                and (re.fullmatch("[0-9]{1,20}", seed) and int(seed) < 2**64 if action == "run" else seed == "-")
                and tag in (Result.PASSED, Result.FAILED, "expired", "seeds", "error")):
            if (status == 0) == (tag == Result.PASSED):
                result = Result(tag) if tag in (Result.PASSED, Result.FAILED) else Result.NONE
                detail = detail.replace(f"{ROOT}{os.sep}", "")
                prefix = f"seed={seed}" if action == "run" else action
                return result, f"{prefix} {tag} {detail}"
            reason = f"inconsistent {tag} record"
    return Result.NONE, f"{reason}, exit status {status}"


def logged(command, package, name, seconds, directory, paths, before):
    result = Result.NONE, "stopped"
    try:
        result = fuzz(command, name, directory)
    finally:
        # The build comes after the wait for the lock, so the tree may be another one by then.
        original = sys.exception()
        try:
            try:
                after = state(paths)
                if before[1] and after[1]:
                    uncommitted = Uncommitted.YES
                elif before[1] or after[1] or not same(before[0], after[0], paths):
                    uncommitted = Uncommitted.UNKNOWN
                else:
                    uncommitted = Uncommitted.NO
            except (OSError, SystemExit) as error:
                uncommitted = Uncommitted.UNKNOWN
                result = Result.NONE, f"{result[0]} {result[1]} (git failed: {error})"
            ended = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            record(Row(ended, package, name, seconds, before[0], uncommitted, *result))
        except OSError as error:
            if original is None:
                raise
            original.add_note(f"could not log run: {error}")
    return result


def targets(package, directory):
    run = subprocess.run(
        ["brokkr", "run", "--debug", package, "--", "--list"],
        cwd=directory, stdout=subprocess.PIPE, text=True, check=True,
    )
    return inventory(package, run.stdout)


def inventory(package, output):
    names = [line[7:] for line in output.splitlines() if line.startswith("target:")]
    limits = [line[12:] for line in output.splitlines() if line.startswith("max-seconds:")]
    # Validate framing before using the names as arguments or log cells.
    if (len(limits) != 1 or not names or len(set(names)) != len(names)
            or any(not re.fullmatch("[A-Za-z0-9_]+", name) for name in names)):
        raise SystemExit(f"{package} --list returned an invalid inventory")
    return names, number(limits[0], 1, 2**64 - 1)


def number(value, low, high):
    if not re.fullmatch(r"[+]?[0-9]+", value) or len(value.lstrip("+0")) > 20:
        raise SystemExit(f"expected an integer from {low} to {high}")
    n = int(value.lstrip("+0") or "0")
    if not low <= n <= high:
        raise SystemExit(f"expected an integer from {low} to {high}")
    return n


def packages(root):
    found = {}
    for path in sorted((root / "devtools").glob("*/milestones.txt")):
        if not path.is_file():
            continue
        name = path.parent.name
        selector = "general" if name == "fuzz" else name.removeprefix("fuzz-")
        if not re.fullmatch(r"fuzz(?:-[a-z0-9][a-z0-9-]*)?", name) or selector in found:
            raise ValueError(f"invalid or repeated fuzz selector {selector!r}")
        found[selector] = name
    if not found:
        raise ValueError("no fuzz packages")
    return found


def parse(args):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    directories = packages(ROOT)
    parser.add_argument("package", choices=directories)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("list", help="list targets")
    for action, help_text in [
        ("history", "show all logged runs, newest first"),
        ("replay", "check seeds and replay FILE"),
        ("minimise", "delete redundant local corpus files"),
        ("short", "one unlogged debug run, capped at 20 seconds"),
        ("status", "explain reuse without running targets"),
        ("run", "run and log TARGET ... or --all, skipping reusable passes"),
    ]:
        cmd = commands.add_parser(action, help=help_text, allow_abbrev=False)
        batch = action in ("run", "status")
        if batch:
            cmd.add_argument("--all", action="store_true", help="select the whole package")
        cmd.add_argument("names", metavar="TARGET", nargs="*" if batch else 1)
        if action == "replay":
            cmd.add_argument("file", metavar="FILE", type=Path)
        if batch or action == "short":
            cmd.add_argument("--seconds", default="10", help="per target, in seconds (default 10)")
        if action in ("short", "run"):
            cmd.add_argument("--seed", help="unsigned 64-bit integer (default random, ignored for reuse)")
        if action == "run":
            cmd.add_argument("--again", action="store_true", help="force even a reusable run")
    opts = parser.parse_args(args)
    opts.directory = ROOT / "devtools" / directories[opts.package]
    if hasattr(opts, "all") and bool(opts.names) == opts.all:
        parser.error("give targets or --all")
    if hasattr(opts, "seconds"):
        opts.seconds = number(opts.seconds, 1, 2**64 - 1)
    if hasattr(opts, "seed"):
        opts.seed = [] if opts.seed is None else [str(number(opts.seed, 0, 2**64 - 1))]
    return opts


@contextmanager
def locked_log(*, exclusive=False):
    """Hold admission through append for one run, or take a read-only snapshot."""
    import fcntl
    with (ROOT / LOG).open("r", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield list(entries())  # Validate the whole table even for forced runs.


def history(rows, package, name):
    return [row for row in rows if (row.package, row.target) == (package, name)]


def main(args):
    opts = parse(args)
    if opts.action in ("run", "minimise") and "STRAUMR_TEST_CPU" in os.environ:
        raise SystemExit(f"unset STRAUMR_TEST_CPU before {opts.action}")
    directory = opts.directory
    package = manifest(directory)["package"]["name"]
    if opts.action == "history":
        with locked_log() as table:
            rows = history(table, package, opts.names[0])
        for row in rows:
            print(describe(row), row.notes)
        if not rows:
            print("no previous run")
        return 0
    names, limit = targets(package, directory)
    if hasattr(opts, "seconds") and opts.seconds > limit:
        raise SystemExit(f"expected at most {limit} seconds")
    for name in getattr(opts, "names", ()):
        if name not in names:
            raise SystemExit(f"unknown target {name!r}")
    if opts.action in ("short", "replay", "minimise"):
        name, = opts.names
        command = ["brokkr", "run"]
        if opts.action != "minimise":
            command.append("--debug")
        command.extend([package, "--"])
        if opts.action == "short":
            command.extend(["run", name, str(min(20, opts.seconds)), *opts.seed])
        else:
            command.extend([opts.action, name])
            if opts.action == "replay":
                command.append(str(opts.file.resolve()))
        action = "run" if opts.action == "short" else opts.action
        result, detail = fuzz(command, name, directory, action)
        if result == Result.NONE:
            print(f"{name}: {result}, {detail}")
        return int(result != Result.PASSED)

    if opts.action == "list":
        print(*names, sep="\n")
        return 0
    requested = names if opts.all else opts.names
    if opts.action == "status":
        with locked_log() as table:
            paths, now = look(directory)
        for name in requested:
            rows = history(table, package, name)
            print(f"{name}: latest: {describe(rows[0]) if rows else 'none'}")
            decision(name, opts.seconds, paths, now, rows)
        return 0
    return batch(opts, package, directory, requested)


def decision(name, seconds, paths, now, rows, again=False):
    skip, reason = (False, "--again") if again else reuse(seconds, paths, now, rows)
    print(f"{name}: {'skip' if skip else 'run'} ({reason})", flush=True)
    return skip


def batch(opts, package, directory, names):
    counts = Counter()
    for name in names:
        # Another run or a change of sources may intervene between targets.
        with locked_log(exclusive=True) as table:
            rows = history(table, package, name)
            paths, now = look(directory)
            if decision(name, opts.seconds, paths, now, rows, opts.again):
                counts["skipped"] += 1
                continue
            command = ["brokkr", "run", package, "--", "run", name, str(opts.seconds), *opts.seed]
            result, detail = logged(command, package, name, opts.seconds, directory, paths, now)
            if result == Result.NONE:
                print(f"{name}: {result}, {detail}", flush=True)
            counts[result] += 1
    print(", ".join(f"{counts[key]} {key}" for key in (Result.PASSED, "skipped", Result.FAILED, Result.NONE)))
    return int(bool(counts[Result.FAILED] or counts[Result.NONE]))


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
