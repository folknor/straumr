#!/usr/bin/env python3
"""Check Cargo's release file lists without building or publishing a crate."""

import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
LICENSES = ("LICENSE-APACHE", "LICENSE-MIT")
GENERATED = {"Cargo.toml", "Cargo.lock", ".cargo_vcs_info.json"}
# What belongs to the repository and not to a package.
REPOSITORY_ONLY = {"tests", "testdata", "tools", "autobahn", "proptest-regressions"}


def run(*command, cwd=ROOT, warnings=None):
    # Stay in brokkr's process group and under its deadline. Only intercept
    # diagnostics when the release check wants to report warnings on success.
    result = subprocess.run(command, cwd=cwd, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE if warnings is not None else None)
    if result.returncode:
        if result.stderr:
            sys.stderr.buffer.write(result.stderr)
        sys.exit(f"{' '.join(command)} exited with {result.returncode}")
    if warnings is not None:
        warnings.update(line for line in result.stderr.decode(errors="replace").splitlines()
                        if line.startswith("warning:") and "ignoring test " not in line)
    return result.stdout


def cargo(*args, warnings=None):
    # Even package --list can resolve and update an existing workspace lock.
    return run("cargo", *args, "--frozen", "--color", "never", warnings=warnings)


def workspace():
    # Cargo expands workspace globs, exclusions, inherited fields and renamed
    # dependencies. With --no-deps it returns only workspace members.
    data = json.loads(cargo("metadata", "--format-version=1", "--no-deps"))
    return {pkg["name"]: pkg for pkg in data["packages"]}


def published(packages):
    # publish = false and publish = [] both become [] in metadata.
    members = {name: pkg for name, pkg in packages.items() if pkg["publish"] != []}
    if not members:
        sys.exit("no publishable workspace members")
    return members


def sources(pkg):
    """Map archive names to their originals, including files for other targets."""
    root = Path(pkg["manifest_path"]).parent
    files = {"README.md", *LICENSES}
    files.update(file.name for file in root.glob("*.md") if file.is_file())
    if (root / "NOTICE").is_file():
        files.add("NOTICE")
    files.update(file.relative_to(root).as_posix() for file in
                 (root / "LICENSES").rglob("*") if file.is_file())
    listing = run("git", "ls-files", "-z", "-co", "--exclude-standard", "--",
                  "src", "examples", "build.rs", cwd=root)
    files.update(file for file in os.fsdecode(listing).split("\0") if (root / file).is_file())
    for target in pkg["targets"]:
        if target["kind"] not in (["test"], ["bench"]):
            files.add(Path(target["src_path"]).relative_to(root).as_posix())
    return {**{file: root / file for file in files}, "Cargo.toml.orig": root / "Cargo.toml"}


def check_files(pkg, files):
    """Check names for --list, and bytes as well for an actual archive."""
    name = pkg["name"]
    originals = sources(pkg)
    for file in sorted((originals.keys() | GENERATED) - files.keys()):
        yield f"{name}: package omits {file}"
    for file in sorted(files):
        if file.split("/", 1)[0] in REPOSITORY_ONLY:
            yield f"{name}: package includes {file}"
        elif file in originals and (files[file] is not None or file in LICENSES):
            original = originals[file].read_bytes()
            if files[file] is not None and files[file] != original:
                yield f"{name}: {file} is not the one in the tree"
            if file in LICENSES and original != (ROOT / file).read_bytes():
                yield f"{name}: {file} is not the workspace's"
        elif file not in originals and file not in GENERATED:
            yield f"{name}: unexpected package file {file}"


def main():
    errors = []
    for name, pkg in published(workspace()).items():
        listing = cargo("package", "--list", "--allow-dirty", "-p", name)
        files = dict.fromkeys(listing.decode().splitlines())
        errors.extend(check_files(pkg, files))
        print(f"{name}: {len(files)} package files")

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("package files ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
