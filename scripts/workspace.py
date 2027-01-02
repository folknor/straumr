"""Shared Cargo workspace inventory and check diagnostics."""

import json
from pathlib import Path
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
LICENSES = ("LICENSE-APACHE", "LICENSE-MIT")
DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def read(path):
    with path.open("rb") as file:
        return tomllib.load(file)


def report(errors, ok):
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(ok)
    return 0


def run(*command, cwd=ROOT, env=None, warnings=None):
    # Stay in brokkr's process group and under its deadline. Only intercept
    # diagnostics when the release check wants to report warnings on success.
    result = subprocess.run(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE if warnings is not None else None)
    if result.returncode:
        if result.stderr:
            sys.stderr.buffer.write(result.stderr)
        sys.exit(f"{' '.join(command)} exited with {result.returncode}")
    if warnings is not None:
        warnings.update(line for line in result.stderr.decode(errors="replace").splitlines()
                        if line.startswith("warning:") and "ignoring test " not in line)
    return result.stdout


def cargo(*args, env=None, warnings=None):
    # Even package --list can resolve and update an existing workspace lock.
    return run("cargo", *args, "--frozen", "--color", "never", env=env, warnings=warnings)


def workspace(env=None):
    # Cargo expands workspace globs, exclusions, inherited fields and renamed
    # dependencies. With --no-deps it returns only workspace members.
    data = json.loads(cargo("metadata", "--format-version=1", "--no-deps", env=env))
    return {pkg["name"]: pkg for pkg in data["packages"]}


def published(packages):
    # publish = false and publish = [] both become [] in metadata.
    members = {name: pkg for name, pkg in packages.items() if pkg["publish"] != []}
    if not members:
        sys.exit("no publishable workspace members")
    return members


def release_members(members, without_sftp):
    if not without_sftp:
        return members
    omitted = "straumr-sftp"
    selected = members.copy()
    selected.pop(omitted)
    # Cargo keeps even target-specific, optional and versioned dev edges.
    for name, pkg in selected.items():
        if any(dep["name"] == omitted for dep in pkg["dependencies"]):
            sys.exit(f"cannot omit {omitted}: {name} depends on it")
    return selected
