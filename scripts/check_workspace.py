#!/usr/bin/env python3
"""Check the package and feature inventory of the sweeps against Cargo manifests."""

from pathlib import Path
import re
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]
DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")
# The gate's sweep over everything, and its shape for the foreign targets.
FULL_SWEEPS = ("all", "doctests", "windows-all", "macos-all")
# Every published crate alone, with all its features. brokkr gives each crate those of
# the listed features that it has.
ALONE_SWEEP = "alone"


def read(path):
    return tomllib.loads(path.read_text(encoding="utf-8"))


def main():
    workspace = read(ROOT / "Cargo.toml")["workspace"]
    excluded = {path for pattern in workspace.get("exclude", [])
                for path in ROOT.glob(pattern)}
    paths = {path / "Cargo.toml" for pattern in workspace["members"]
             for path in ROOT.glob(pattern) if path not in excluded}
    config = read(ROOT / "brokkr.toml")
    packages = set()
    published = set()
    features = set()
    names = set()
    errors = []
    for filename in ("LICENSE-APACHE", "LICENSE-MIT"):
        if not (ROOT / filename).is_file():
            errors.append(f"missing {filename}")
    for path in sorted(paths):
        manifest = read(path)
        package = manifest["package"]
        name = package["name"]
        if package.get("publish") is not False and not (path.parent / "README.md").is_file():
            errors.append(f"{name}: missing README.md")
        notice = path.parent / "NOTICE"
        notice_text = notice.read_text(encoding="utf-8") if notice.is_file() else ""
        referenced = set(re.findall(r"LICENSES/([\w-]+(?:\.[\w-]+)*)", notice_text))
        license_files = {file.name: file for file in (path.parent / "LICENSES").glob("*")
                         if file.is_file()}
        stored = set(license_files)
        for filename in sorted(stored - referenced):
            errors.append(f"{name}: unreferenced licence {filename}")
        for filename in sorted(referenced - stored):
            errors.append(f"{name}: missing licence {filename}")
        for filename in sorted(referenced & stored):
            for line in license_files[filename].read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if re.match(r"Copyright (?:\([cC]\) )?\d", line) and line not in notice_text:
                    errors.append(f"{name}: NOTICE omits copyright from {filename}: {line}")
        packages.add(name)
        own = set(manifest.get("features", {})) - {"default"}
        features.update(f"{name}/{feature}" for feature in own)
        if package.get("publish") is not False:
            published.add(name)
            names.update(own)
        normal = set()
        development = set()
        for tables in (manifest, *manifest.get("target", {}).values()):
            for section in DEPENDENCY_TABLES:
                for dependency, spec in tables.get(section, {}).items():
                    if not isinstance(spec, dict) or spec.get("workspace") is not True:
                        errors.append(f"{name}: inherit {dependency} in {section}")
                    (development if section == "dev-dependencies" else normal).add(dependency)
        for feature, entries in manifest.get("features", {}).items():
            for entry in entries:
                dependency = entry.removeprefix("dep:").split("/")[0].removesuffix("?")
                if (entry.startswith("dep:") or "/" in entry) and dependency in development - normal:
                    errors.append(f"{name}/{feature}: uses dev-only dependency {dependency}")

    sweeps = [entry for entry in config["check"] + config["lint_sweep"]
              if entry["name"] in (*FULL_SWEEPS, ALONE_SWEEP)
              or set(entry.get("packages", [])) == packages]
    for name in sorted({*FULL_SWEEPS, ALONE_SWEEP} - {sweep["name"] for sweep in sweeps}):
        errors.append(f"{name} sweep: missing")
    for sweep in sweeps:
        name = sweep["name"]
        alone = name == ALONE_SWEEP
        inventory = (published, names) if alone else (packages, features)
        for field, expected in zip(("packages", "features"), inventory):
            entries = sweep.get(field, [])
            actual = set(entries)
            if len(entries) != len(actual):
                errors.append(f"{name} sweep: duplicate {field}")
            for label, difference in (("missing", expected - actual), ("stale", actual - expected)):
                if difference:
                    errors.append(f"{name} sweep: {label} {field}: {', '.join(sorted(difference))}")
        if sweep.get("no_default_features"):
            errors.append(f"{name} sweep: defaults must be enabled")
        if alone and sweep.get("feature_unification") != "package":
            errors.append(f"{name} sweep: features must be unified per package")
        if alone and (sweep not in config["lint_sweep"] or sweep.get("when", "always") != "always"):
            errors.append(f"{name} sweep: must be a lint sweep of every check")

    # Clippy reads the nearest clippy.toml alone.
    bans = read(ROOT / "clippy.toml")["disallowed-methods"]
    for path in sorted(paths):
        own = path.parent / "clippy.toml"
        if own.is_file():
            kept = read(own).get("disallowed-methods", [])
            for ban in bans:
                if ban not in kept:
                    errors.append(f"{own.relative_to(ROOT)}: missing {ban['path']} of the root's")

    members = config.get("member_check", {})
    if members.get("when") != "always":
        errors.append("member_check: must run in every check")
    if not {"lib", "bins"} <= set(members.get("targets", ("lib", "bins"))):
        errors.append("member_check: must build libraries and binaries")
    skipped = published & {entry["package"] for entry in members.get("skip", [])}
    if skipped:
        errors.append(f"member_check: skips {', '.join(sorted(skipped))}")

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("workspace ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
