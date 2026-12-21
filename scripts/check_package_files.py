#!/usr/bin/env python3
"""Check Cargo's release file lists without building or publishing a crate."""

from pathlib import Path
import subprocess
import sys
import tomllib


REQUIRED = {
    "straumr-http-core": {
        "tests/prop_reference.proptest-regressions",
        "tests/prop_roundtrip.proptest-regressions",
    },
    "straumr-tls": {"tests/limbo-policy.txt", "src/tls/pki/public_suffix_list.py"},
    "straumr-ws": {"tests/prop.proptest-regressions"},
}
WS_EXCLUDED = {"fuzz", "autobahn", "proptest-regressions"}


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
        required = REQUIRED.get(name, set()) | {"Cargo.toml", "README.md"}
        if (root / "NOTICE").is_file():
            required.add("NOTICE")
        required.update(file.relative_to(root).as_posix() for file in
                        (root / "LICENSES").glob("*") if file.is_file())
        if name == "straumr-tls":
            required.update(file.relative_to(root).as_posix() for file in
                            (root / "testdata").rglob("*") if file.is_file())
            if not any(file.startswith("testdata/") for file in required):
                errors.append(f"{name}: missing testdata tree")
        errors.extend(f"{name}: package omits {file}" for file in sorted(required - files))
        if name == "straumr-ws":
            errors.extend(f"{name}: package includes {file}" for file in sorted(files)
                          if file.split("/", 1)[0] in WS_EXCLUDED)
        print(f"{name}: {len(files)} package files")

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("package files ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
