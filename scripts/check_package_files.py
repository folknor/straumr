#!/usr/bin/env python3
"""Check Cargo's release file lists without building or publishing a crate."""

from pathlib import Path
import subprocess
import sys
import tomllib


LICENSES = ("LICENSE-APACHE", "LICENSE-MIT")
# What belongs to the repository and not to a package.
REPOSITORY_ONLY = {"tests", "testdata", "tools", "autobahn", "proptest-regressions"}


def main():
    errors = []
    for path in sorted(Path("crates").glob("*/Cargo.toml")):
        package = tomllib.loads(path.read_text(encoding="utf-8"))["package"]
        if package.get("publish") is False:
            continue
        name = package["name"]
        root = path.parent
        listing = subprocess.run(
            ["cargo", "package", "--list", "--allow-dirty", "--offline", "-p", name],
            capture_output=True, text=True, check=False,
        )
        if listing.returncode != 0:
            errors.append(f"{name}: {listing.stderr.strip()}")
            continue
        files = set(listing.stdout.splitlines())
        required = {"Cargo.toml", "README.md", *LICENSES}
        required.update(file.name for file in root.glob("*.md"))
        if (root / "NOTICE").is_file():
            required.add("NOTICE")
        required.update(file.relative_to(root).as_posix() for file in
                        (root / "LICENSES").glob("*") if file.is_file())
        for license_name in LICENSES:
            copy = root / license_name
            if copy.is_file() and copy.read_bytes() != Path(license_name).read_bytes():
                errors.append(f"{name}: {license_name} is not the workspace's")
        errors.extend(f"{name}: package omits {file}" for file in sorted(required - files))
        errors.extend(f"{name}: package includes {file}" for file in sorted(files)
                      if file.split("/", 1)[0] in REPOSITORY_ONLY)
        print(f"{name}: {len(files)} package files")

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("package files ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
