#!/usr/bin/env python3
"""Make every package that would be published, judge its contents, and build it from them.

Nothing is uploaded. Each package is built from its unpacked file, with its default
features and with all, against the unpacked files of the others. That is a build for this
machine: a source file that only another system or feature needs is found missing by
comparing the package with the tree. The documentation is built from the tree, with every
feature and with warnings refused. Brokkr runs this on demand:

    brokkr check --script release

reference/releasing.md says when.
"""

from graphlib import TopologicalSorter
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
# Of its own, and emptied first, so that no older package can be judged for this one.
TARGET = ROOT / "target" / "release-check"
PACKAGES = TARGET / "package"
FAMILY = TARGET / "family"
# What crates.io takes, compressed.
MAX_UPLOAD = 10 * 1024 * 1024
LICENSES = ("LICENSE-APACHE", "LICENSE-MIT")
# What belongs to the repository and not to a package.
REPOSITORY_ONLY = {"tests", "testdata", "tools", "autobahn", "proptest-regressions"}
DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def read(path):
    return tomllib.loads(path.read_text(encoding="utf-8"))


def cargo(*args, cwd=ROOT, **env):
    # Set for the encoded form, the plain one would count for nothing.
    env = {**os.environ, **env}
    env.pop("CARGO_ENCODED_RUSTDOCFLAGS", None)
    return subprocess.run(["cargo", *args, "--target-dir", str(TARGET)], cwd=cwd, env=env,
                          capture_output=True, text=True, check=False)


def dependencies(manifest):
    for tables in (manifest, *manifest.get("target", {}).values()):
        for section in DEPENDENCY_TABLES:
            for name, spec in tables.get(section, {}).items():
                yield section, name, spec


def sources(name):
    """The files of a crate that its package has to hold, as they are in the tree."""
    crate = ROOT / "crates" / name
    listing = subprocess.run(["git", "ls-files", "-z", "-co", "--exclude-standard", "src", "examples"],
                             cwd=crate, capture_output=True, text=True, check=True)
    # A deleted file is listed until its deletion is staged.
    files = {file for file in listing.stdout.split("\0") if (crate / file).is_file()}
    files |= {"README.md", *LICENSES, *(file.name for file in crate.glob("*.md"))}
    if (crate / "NOTICE").is_file():
        files.add("NOTICE")
    files |= {f"LICENSES/{file.name}" for file in (crate / "LICENSES").glob("*")}
    return crate, sorted(files)


def check_floors(workspace, lock):
    """Every requirement on the registry is the version that was locked and tested."""
    versions = {}
    by_package = {spec.get("package", name) if isinstance(spec, dict) else name: spec
                  for name, spec in workspace.items()}
    for package in lock:
        versions.setdefault(package["name"], []).append(package["version"])
    for package in lock:
        if "source" in package:
            continue
        for edge in package.get("dependencies", []):
            # The version is there only if the lock file has more than one.
            name, _, version = edge.partition(" ")
            spec = by_package.get(name)
            if spec is None or name.startswith("straumr-"):
                continue
            floor = spec if isinstance(spec, str) else spec["version"]
            locked = version or versions[name][0]
            if floor != locked:
                yield f"{package['name']}: tested with {name} {locked}, asks for {floor}"


def check_siblings(workspace, version, members):
    """All requirements on the family are on this version, used by a package or not."""
    for name in members:
        asked = workspace[name]["version"]
        if asked != version:
            yield f"workspace: asks for {name} {asked}, not {version}"


def check_metadata(name, package):
    for field in ("description", "license", "repository", "readme", "rust-version",
                  "keywords", "categories"):
        if not package.get(field):
            yield f"{name}: no {field}"
    # Whether crates.io knows a category only it can say.
    if len(package.get("keywords", [])) > 5 or len(package.get("categories", [])) > 5 \
            or any(len(keyword) > 20 for keyword in package.get("keywords", [])):
        yield f"{name}: more or longer keywords or categories than crates.io takes"
    if package.get("metadata", {}).get("docs", {}).get("rs", {}).get("all-features") is not True:
        yield f"{name}: docs.rs would document the default features only"


def check_package(name, version, members, unpublished):
    """Judge one package by the file that would be uploaded."""
    path = PACKAGES / f"{name}-{version}.crate"
    size = path.stat().st_size
    root = f"{name}-{version}"
    with tarfile.open(path) as archive:
        files = {entry.name.removeprefix(f"{root}/"): archive.extractfile(entry).read()
                 for entry in archive if entry.isfile()}
    manifest = tomllib.loads(files["Cargo.toml"].decode())
    vcs = json.loads(files.get(".cargo_vcs_info.json", b"{}")).get("git", {})
    state = vcs.get("sha1", "no commit")[:12] + (" with changes" if vcs.get("dirty") else "")
    crate, wanted = sources(name)
    for file in wanted:
        if file not in files:
            yield f"{name}: package omits {file}"
        elif files[file] != (crate / file).read_bytes():
            yield f"{name}: {file} is not the one in the tree"
    for license_name in LICENSES:
        if files.get(license_name) not in (None, (ROOT / license_name).read_bytes()):
            yield f"{name}: {license_name} is not the workspace's"
    for directory in sorted(REPOSITORY_ONLY & {file.split("/")[0] for file in files}):
        yield f"{name}: package includes {directory}/"
    print(f"{name} {version}: {len(files)} files, "
          f"{sum(map(len, files.values())) / 1e6:.2f} MB, {size / 1e6:.2f} MB compressed, {state}")
    if size > MAX_UPLOAD:
        yield f"{name}: {size} bytes is more than crates.io takes ({MAX_UPLOAD})"
    yield from check_metadata(name, manifest["package"])
    for section, dependency, spec in dependencies(manifest):
        if dependency in unpublished:
            yield f"{name}: {section} names {dependency}, which is not published"
        if dependency in members and spec.get("version") != version:
            yield f"{name}: {section} wants {dependency} {spec.get('version')}, not {version}"


def unpack(members, version):
    """A workspace of what the packages hold, in which they find each other.

    Cargo's own check would unpack the others into its home, once for each version, and not
    look again when they have changed since. A package would be judged against the family of
    an earlier run.
    """
    shutil.rmtree(FAMILY, ignore_errors=True)
    for name in members:
        with tarfile.open(PACKAGES / f"{name}-{version}.crate") as archive:
            for entry in archive:
                if entry.isfile():
                    # Written now and not with the date in the archive, by which cargo
                    # would take it for older than the last build. The directory has the
                    # version in its name, so no path from one crate to another works here
                    # that works in the repository.
                    path = FAMILY / entry.name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(archive.extractfile(entry).read())
    quoted = ", ".join(json.dumps(f"{name}-{version}") for name in members)
    patches = "".join(f'{name} = {{ path = "{name}-{version}" }}\n' for name in members)
    (FAMILY / "Cargo.toml").write_text(
        f'[workspace]\nresolver = "3"\nmembers = [{quoted}]\n\n[patch.crates-io]\n{patches}',
        encoding="utf-8")
    shutil.copyfile(ROOT / "Cargo.lock", FAMILY / "Cargo.lock")


def resolution(path):
    """What a lock file has chosen: each package with its checksum, source and dependencies."""
    lock = read(path)["package"]
    versions = {package["name"]: package["version"] for package in lock}
    chosen = {}
    for package in lock:
        edges = set()
        for edge in package.get("dependencies", []):
            # The version is there only if the lock file has more than one.
            name, version = (edge.split(" ") + [versions.get(edge)])[:2]
            edges.add((name, version))
        chosen[package["name"], package["version"]] = (
            package.get("checksum"), package.get("source"), edges)
    return chosen


def check_resolution(members, version):
    """The family was built from its packages, and with what their own lock files say."""
    built = resolution(FAMILY / "Cargo.lock")
    for name in members:
        if built.get((name, version), (None, "nothing"))[1] is not None:
            yield f"{name}: the others were not built with its package"
        for package, (checksum, _, edges) in resolution(FAMILY / f"{name}-{version}" / "Cargo.lock").items():
            other, _, others = built.get(package, (None, None, set()))
            if not edges <= others or (package[0] not in members and checksum != other):
                yield f"{name}: its Cargo.lock has another {' '.join(package)} than it was built with"


def order(manifests, members):
    """Every crate after those it depends on, tests and examples included."""
    graph = TopologicalSorter()
    for manifest in manifests:
        name = manifest["package"]["name"]
        if name in members:
            graph.add(name, *sorted({dependency for _, dependency, _ in dependencies(manifest)
                                     if dependency in members}))
    return list(graph.static_order())


def main():
    workspace = read(ROOT / "Cargo.toml")["workspace"]
    version = workspace["package"]["version"]
    manifests = [read(path) for path in sorted((ROOT / "crates").glob("*/Cargo.toml"))]
    unpublished = {manifest["package"]["name"] for manifest in manifests
                   if manifest["package"].get("publish") is False}
    members = [name for manifest in manifests
               if (name := manifest["package"]["name"]) not in unpublished]
    selection = [argument for name in members for argument in ("-p", name)]
    print(f"release: order: {', '.join(order(manifests, members))}")
    errors = list(check_floors(workspace["dependencies"], read(ROOT / "Cargo.lock")["package"]))
    errors.extend(check_siblings(workspace["dependencies"], version, members))

    shutil.rmtree(PACKAGES, ignore_errors=True)
    # A tree with changes in it can be judged as well. A release needs one without.
    packaged = cargo("package", "--allow-dirty", "--locked", "--offline", "--no-verify",
                     "--color", "never", *selection)
    if packaged.returncode != 0:
        print(packaged.stderr, file=sys.stderr)
        return 1
    for line in packaged.stderr.splitlines():
        # That the tests stay behind is how it should be.
        if line.startswith("warning:") and "ignoring test " not in line:
            print(f"release: {line}")
    sizes = {name: (PACKAGES / f"{name}-{version}.crate").stat().st_size
             for name in members}
    largest = max(sizes, key=sizes.get)
    print(f"release: {len(members)} packages in target/release-check/package, {sum(sizes.values()) / 1e6:.2f} MB, "
          f"the largest {largest} with {sizes[largest] / 1e6:.2f} MB of {MAX_UPLOAD / 1e6:.2f}")
    for name in members:
        errors.extend(check_package(name, version, set(members), unpublished))
    unpack(members, version)
    for name in members:
        for features in ((), ("--all-features",)):
            built = cargo("build", "--offline", "--color", "never", "-p", name, *features,
                          cwd=FAMILY)
            if built.returncode != 0:
                errors.append(f"{name}: its package does not build\n{built.stderr}")
    errors.extend(check_resolution(members, version))

    documented = cargo("doc", "--no-deps", "--keep-going", "--locked", "--offline", "--all-features",
                       "--color", "never", *selection, RUSTDOCFLAGS="-D warnings")
    if documented.returncode != 0:
        errors.append(documented.stderr)

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("release ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
