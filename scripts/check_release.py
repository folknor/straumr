#!/usr/bin/env python3
"""Verify the packages for crates.io without publishing or fetching anything.

Cargo builds each archive on this host, alone with default features and again
with all features. Compare the contents with the tree (including sources for
other targets) and build the workspace documentation with warnings denied.

    python3 -IB scripts/check_release.py

See reference/releasing.md for the separate clean-tree and CI requirements.
"""

import argparse
from datetime import date, datetime, timezone
from graphlib import TopologicalSorter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib

# Python runs isolated (-I). Import only from this script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_library_features
from check_package_files import GENERATED, check_files
from workspace import DEPENDENCY_TABLES, ROOT, cargo, published, read, release_members, run, workspace

# Not under target/, which cargo clean empties: the archives and the report are the
# evidence of a release. Git ignores it.
OUTPUT = ROOT / "release"
MAX_UPLOAD = 10 * 1024 * 1024
# Release verification requires exactly one registry.
[registry] = read(ROOT / "deny.toml")["sources"]["allow-registry"]
CRATES_IO = "registry+" + registry


def resolution(lock):
    """Expand Cargo's abbreviated edges before comparing two different locks."""
    versions = {p["name"]: p["version"] for p in lock}
    graph = {}
    for p in lock:
        key = p["name"], p["version"]
        if key in graph:
            raise ValueError(f"multiple sources for {' '.join(key)} in Cargo.lock")
        edges = set()
        for edge in p.get("dependencies", []):
            parts = edge.split()
            edges.add((parts[0], parts[1] if len(parts) > 1 else versions[parts[0]]))
        graph[key] = edges
    return graph


def check_workspace(config, packages, members, graph):
    version = config["package"]["version"]
    # Include even unused and renamed sibling requirements.
    declared = set()
    for alias, spec in config["dependencies"].items():
        spec = {"version": spec} if isinstance(spec, str) else spec
        name = spec.get("package", alias)
        if name in members:
            declared.add(name)
            path = ROOT / spec.get("path", "") / "Cargo.toml"
            if (path.resolve() != Path(members[name]["manifest_path"])
                    or spec.get("version") != f"={version}"):
                yield f"workspace: {alias} must name the path and version ={version} of {name}"
    for name in sorted(members.keys() - declared):
        yield f"workspace: no requirement on {name}"

    for name, pkg in packages.items():
        if name in members and pkg["version"] != version:
            yield f"{name}: version {pkg['version']}, expected {version}"
        edges = graph[name, pkg["version"]]
        # Metadata has the effective requirements for each member, including
        # optional, target-specific, build and dev dependencies.
        for dep in pkg["dependencies"]:
            other, req = dep["name"], dep["req"]
            if other in members:
                # Exact, so that no crate of the family meets a sibling of another version.
                if not dep.get("path") or req != f"={version}":
                    yield f"{name}: expected a path and ={version} for {other}, got {req}"
            elif other in packages:
                if name in members and (dep["kind"] != "dev" or req != "*" or not dep.get("path")):
                    yield f"{name}: {other} must be a versionless path dev-dependency"
            elif dep["source"] != CRATES_IO or not req.startswith("^") or (other, req[1:]) not in edges:
                locked = ", ".join(sorted(v for n, v in edges if n == other))
                yield f"{name}: asks for {other} {req}, locked {locked or 'nothing'}"


def order(members):
    graph = TopologicalSorter()
    for name, pkg in sorted(members.items()):
        graph.add(name, *sorted({d["name"] for d in pkg["dependencies"]
                                 if d["name"] in members and d["name"] != name}))
    return list(graph.static_order())


def check_metadata(name, package):
    for field in ("description", "license", "repository", "rust-version"):
        if not package.get(field, "").strip():
            yield f"{name}: no {field}"
    if not package.get("readme") or Path(package["readme"]) != Path("README.md"):
        yield f"{name}: package readme is not README.md"
    for field in ("keywords", "categories"):
        if not package.get(field):
            yield f"{name}: no {field}"
        elif len(package[field]) > 5:
            yield f"{name}: more than five {field}"
    for keyword in package.get("keywords", []):
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_+-]{0,19}", keyword):
            yield f"{name}: invalid crates.io keyword {keyword!r}"
    if package.get("metadata", {}).get("docs", {}).get("rs", {}).get("all-features") is not True:
        yield f"{name}: docs.rs all-features is not true"


def check_lock(pkg, lock, graph, checksums):
    # Cargo uses the packaged lock as a starting point. In an ephemeral
    # workspace, it doesn't write a new one even if resolution changes.
    name = pkg["name"]
    root = name, pkg["version"]
    packaged = resolution(lock)
    direct = {key for key in graph[root] if key in checksums}
    if packaged.get(root) != direct:
        yield f"{name}: direct dependencies in packaged Cargo.lock differ from the workspace"
    for p in lock:
        key = p["name"], p["version"]
        for edge in packaged[key] - packaged.keys():
            yield f"{name}: missing {' '.join(edge)} in Cargo.lock"
        if key == root:
            if "source" in p or "checksum" in p:
                yield f"{name}: wrong source for the root of packaged Cargo.lock"
            continue
        if p.get("source") != CRATES_IO or key not in checksums or p.get("checksum") != checksums[key]:
            yield f"{name}: unexpected source, version or checksum for {' '.join(key)} in Cargo.lock"
        # A dependency can have fewer features here than in the whole workspace.
        elif not packaged[key] <= graph[key]:
            yield f"{name}: different dependencies of {' '.join(key)} in Cargo.lock"


def check_package(pkg, path, packages, graph, checksums, commit):
    name, version = pkg["name"], pkg["version"]
    if path.stat().st_size > MAX_UPLOAD:
        yield f"{name}: {path.stat().st_size} bytes exceeds {MAX_UPLOAD} compressed"
        return
    files = {}
    with tarfile.open(path, "r:gz") as archive:
        for entry in archive:
            root, _, file = entry.name.partition("/")
            if (root != path.stem or not entry.isfile() or file in files
                    or any(part in ("", ".", "..") for part in file.split("/"))):
                yield f"{name}: invalid or duplicate archive entry {entry.name!r}"
                return
            files[file] = archive.extractfile(entry).read()
    yield from check_files(pkg, files)
    if not GENERATED <= files.keys():
        return
    vcs = json.loads(files[".cargo_vcs_info.json"])
    directory = Path(pkg["manifest_path"]).parent.relative_to(ROOT).as_posix()
    if vcs["git"]["sha1"] != commit or vcs["path_in_vcs"] != directory:
        yield f"{name}: wrong commit or path in .cargo_vcs_info.json"
    manifest = tomllib.loads(files["Cargo.toml"].decode())
    package = manifest["package"]
    if (package["name"], package["version"]) != (name, version):
        yield f"{name}: wrong package name or version in Cargo.toml"
    yield from check_metadata(name, package)
    for tables in (manifest, *manifest.get("target", {}).values()):
        for section in DEPENDENCY_TABLES:
            for alias, spec in tables.get(section, {}).items():
                if isinstance(spec, str):
                    spec = {"version": spec}
                dependency = spec.get("package", alias)
                if dependency not in packages:
                    continue
                if packages[dependency]["publish"] == []:
                    yield f"{name}: {section} names unpublished {dependency}"
                elif spec.get("version") != f"={version}":
                    yield f"{name}: {section} wants {dependency} {spec.get('version')}, expected ={version}"
    yield from check_lock(pkg, tomllib.loads(files["Cargo.lock"].decode())["package"], graph, checksums)


def suffix_list_date():
    record = ROOT / "crates/straumr-pki/src/ident/public_suffix_list.json"
    return json.loads(record.read_bytes())["date"]


def package_all(target, env, selection, warnings, *features):
    # Cargo verifies each package in its own ephemeral workspace. Its local
    # registry is keyed by the build directory, which must be fresh for this run.
    cargo("package", "--registry", "crates-io", "--allow-dirty", *selection, *features,
          env=env, warnings=warnings)
    archives = {}
    for path in (target / "package").glob("*.crate"):
        with path.open("rb") as file:
            archives[path] = hashlib.file_digest(file, "sha256").hexdigest()
    return archives


def check(target, env, commit, without_sftp):
    dirty = bool(run("git", "--no-optional-locks", "status", "--porcelain"))
    config = read(ROOT / "Cargo.toml")["workspace"]
    lock = read(ROOT / "Cargo.lock")["package"]
    packages = workspace(env)
    members = published(packages)
    graph = resolution(lock)
    errors = list(check_workspace(config, packages, members, graph))
    if errors:
        sys.exit("\n".join(errors))
    members = release_members(members, without_sftp)
    report = [f"release: order: {', '.join(order(members))}"]
    [roots] = [p["version"] for p in lock if p["name"] == "webpki-root-certs"]
    report.append(f"release: compare with upstream, see reference/releasing.md: Public Suffix List "
                  f"of {suffix_list_date()}, webpki-root-certs {roots}")
    if datetime.now(timezone.utc).date() >= date(2027, 3, 15):
        report.append("release: owner review due for the P-256 issuer default (docs/tls-trust.md)")
    for line in report:
        print(line, flush=True)
    selection = [arg for name in members for arg in ("-p", name)]
    warnings = set()
    archives = package_all(target, env, selection, warnings)
    expected = {(p["name"], p["version"]): target / "package" / f"{p['name']}-{p['version']}.crate"
                for p in members.values()}
    if archives.keys() != set(expected.values()):
        sys.exit("cargo package did not produce exactly the selected archives")
    for path in archives:
        path.unlink()
    if package_all(target, env, selection, warnings, "--all-features") != archives:
        sys.exit("packages changed between default and all-feature builds")

    cargo("doc", "--quiet", "--no-deps", "--keep-going", "--all-features", *selection,
          env={**env, "CARGO_ENCODED_RUSTDOCFLAGS": "-D\x1fwarnings"})

    checksums = {(p["name"], p["version"]): p["checksum"] for p in lock
                 if p.get("source") == CRATES_IO and p["name"] not in packages}
    checksums.update({key: archives[path] for key, path in expected.items()})
    for (name, _), path in expected.items():
        errors.extend(check_package(members[name], path, packages, graph, checksums, commit))
    if run("git", "rev-parse", "HEAD").decode().strip() != commit:
        errors.append("HEAD changed during the release check")
    if config != read(ROOT / "Cargo.toml")["workspace"] or lock != read(ROOT / "Cargo.lock")["package"]:
        errors.append("workspace manifest or lockfile changed during the release check")
    if run("git", "--no-optional-locks", "status", "--porcelain") or dirty:
        dirty = True
        report.append("release: dirty tree, repeat on the clean release commit before publishing")
        print(report[-1])

    if errors:
        sys.exit("\n".join(errors))
    return archives, warnings, dirty, report


def main(without_sftp=False):
    # Clippy takes the lock itself. Only take the archive lock after all
    # library checks have passed, and bind both phases to the same commit.
    commit = run("git", "rev-parse", "HEAD").decode().strip()
    check_library_features.main()
    command = ["brokkr", "run", "release-archives", commit]
    if without_sftp:
        command.append("--without-sftp")
    result = subprocess.run(command, cwd=ROOT)
    if result.returncode:
        sys.exit(f"archive check exited with {result.returncode}")


def archives_for(commit, without_sftp=False):
    if run("git", "rev-parse", "HEAD").decode().strip() != commit:
        sys.exit("HEAD changed during the library feature check")
    OUTPUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUTPUT, prefix="") as scratch:
        target = Path(scratch)
        env = {**os.environ, "CARGO_TARGET_DIR": scratch, "CARGO_BUILD_BUILD_DIR": scratch,
               "CARGO_NET_OFFLINE": "true", "RUSTUP_AUTO_INSTALL": "0", "TMPDIR": scratch}
        archives, warnings, dirty, report = check(target, env, commit, without_sftp)
        # Retain only verified archives. Never clean or reuse a previous run.
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        state = "-dirty" if dirty else ""
        output = Path(tempfile.mkdtemp(dir=OUTPUT, prefix=f"package-{commit[:12]}-{stamp}{state}-"))
        sizes = {path: path.stat().st_size for path in archives}
        for path in sizes:
            path.rename(output / path.name)
        printed = len(report)
        if warnings:
            log = output / "warnings.txt"
            log.write_text("".join(f"{line}\n" for line in sorted(warnings)), encoding="utf-8")
            report.append(f"release: {len(warnings)} distinct warnings in {log.relative_to(ROOT)}")
        largest = max(sizes, key=sizes.get)
        report.append(f"release: {len(archives)} packages in {output.relative_to(ROOT)}, "
                      f"{sum(sizes.values())} bytes, largest {largest.stem} ({sizes[largest]} of {MAX_UPLOAD})")
        (output / "report.txt").write_text(
            "\n".join([commit, *report, "release ok", ""]), encoding="utf-8")
        for line in report[printed:]:
            print(line)
    print("release ok")


if __name__ == "__main__":
    try:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--without-sftp", action="store_true")
        parser.add_argument("--archives", metavar="COMMIT", help=argparse.SUPPRESS)
        args = parser.parse_args()
        if args.archives:
            archives_for(args.archives, args.without_sftp)
        else:
            main(args.without_sftp)
    except (OSError, ValueError, KeyError, tarfile.TarError) as error:
        sys.exit(f"release check failed: {error}")
