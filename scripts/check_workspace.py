#!/usr/bin/env python3
"""Check the package and feature inventory of the sweeps against Cargo manifests."""

from pathlib import Path
import re
import sys

# Brokkr runs Python isolated. Import only from this script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from workspace import DEPENDENCY_TABLES, LICENSES, ROOT, published, read, report, workspace

# The gate's sweep over everything, and its shape for the foreign targets.
FULL_SWEEPS = ("all", "doctests", "windows-all", "macos-all")
# Every published crate alone, with all its features. brokkr gives each crate those of
# the listed features that it has.
ALONE_SWEEP = "alone"


def tokio_errors(pkg):
    # Metadata resolves workspace inheritance, target tables and dependency aliases.
    aliases = set()
    for dep in pkg["dependencies"]:
        if dep["name"] == "tokio" and dep["kind"] != "dev":
            alias = dep["rename"] or dep["name"]
            aliases.add(alias)
            if not dep["optional"]:
                yield f"{pkg['name']}: {alias} (tokio) must be optional"

    # Follow local feature edges, including implicit optional dependency features.
    # A weak alias?/feature only forwards when the dependency is already enabled.
    features = pkg["features"]
    pending = ["default"]
    seen = set()
    while pending:
        feature = pending.pop()
        if feature in seen:
            continue
        seen.add(feature)
        for entry in features.get(feature, []):
            if entry in features:
                pending.append(entry)
            elif entry.removeprefix("dep:").split("/")[0] in aliases:
                yield f"{pkg['name']}: {feature} enables tokio by default via {entry}"


def check_tokio_policy():
    dep = dict(name="tokio", rename="runtime", kind=None, optional=True)
    cases = [
        (dep, ["loop", "runtime?/time"], False),
        (dep, ["dep:runtime"], True),
        (dep, ["runtime/time"], True),
        (dict(dep, optional=False, kind="build"), [], True),
        (dict(dep, optional=False, kind="dev"), [], False),
    ]
    for dependency, entries, rejected in cases:
        features = {"default": ["loop"], "loop": entries}
        pkg = dict(name="example", dependencies=[dependency], features=features)
        if bool(list(tokio_errors(pkg))) != rejected:
            sys.exit(f"tokio policy self-test failed for {pkg}")


def main():
    check_tokio_policy()
    inventory = workspace()
    published_names = set(published(inventory))
    paths = {Path(pkg["manifest_path"]) for pkg in inventory.values()}
    config = read(ROOT / "brokkr.toml")
    packages = set()
    features = set()
    names = set()
    errors = []
    for filename in LICENSES:
        if not (ROOT / filename).is_file():
            errors.append(f"missing {filename}")
    for path in sorted(paths):
        manifest = read(path)
        package = manifest["package"]
        name = package["name"]
        if name in published_names and not (path.parent / "README.md").is_file():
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
        if name in published_names:
            errors.extend(tokio_errors(inventory[name]))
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
        expected_fields = (published_names, names) if alone else (packages, features)
        for field, expected in zip(("packages", "features"), expected_fields):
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
    skipped = published_names & {entry["package"] for entry in members.get("skip", [])}
    if skipped:
        errors.append(f"member_check: skips {', '.join(sorted(skipped))}")

    return report(errors, "workspace ok")


if __name__ == "__main__":
    sys.exit(main())
