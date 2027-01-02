#!/usr/bin/env python3
"""Check Cargo's release file lists without building or publishing a crate."""

import argparse
import os
from pathlib import Path
import sys


# Brokkr runs Python isolated. Import only from this script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from workspace import LICENSES, ROOT, cargo, published, release_members, report, run, workspace

GENERATED = {"Cargo.toml", "Cargo.lock", ".cargo_vcs_info.json"}
# What belongs to the repository and not to a package.
REPOSITORY_ONLY = {"tests", "testdata", "tools", "autobahn"}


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
        source = Path(target["src_path"]).relative_to(root)
        if target["kind"] not in (["test"], ["bench"]) and source.parts[0] not in REPOSITORY_ONLY:
            files.add(source.as_posix())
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--without-sftp", action="store_true")
    args = parser.parse_args()
    errors = []
    for name, pkg in release_members(published(workspace()), args.without_sftp).items():
        listing = cargo("package", "--list", "--allow-dirty", "-p", name)
        files = dict.fromkeys(listing.decode().splitlines())
        errors.extend(check_files(pkg, files))
        print(f"{name}: {len(files)} package files")

    return report(errors, "package files ok")


if __name__ == "__main__":
    sys.exit(main())
