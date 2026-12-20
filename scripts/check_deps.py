#!/usr/bin/env python3
"""Hold Cargo.lock to deny.toml without cargo-deny or the network.

What it checks, for every package in the repository lockfiles:

- sources: a crates.io package or a path member, nothing else ([sources]);
- bans: no package deny.toml's [bans] deny names;
- no C: no `-sys` crate and no `links` key except the pure-Rust ones in
  PURE_RUST_SYS below, which are raw syscall or OS-API bindings with no C
  build;
- licences: each package's SPDX expression is satisfied by [licenses] allow,
  plus the per-crate [licenses] exceptions.

Licences and `links` are read from each package's manifest in the cargo
registry cache. brokkr runs this after clippy has fetched the build's
sources, so the only packages it cannot read are ones for other targets that
the current builds have not downloaded. The report lists them as unread. The name checks need no
manifest and cover every package.
"""

from collections import defaultdict
import glob
from pathlib import Path
import os
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# `-sys` crates and `links` keys that bind an OS interface directly, in Rust,
# with no C compiler and no C library: Linux syscalls, the Windows API
# import libraries.
PURE_RUST_SYS = {"linux-raw-sys", "windows-sys"}


def tokenize(expr):
    out = []
    for raw in expr.replace("(", " ( ").replace(")", " ) ").replace("/", " OR ").split():
        out.append(raw)
    return out


def satisfied(expr, allowed):
    """Evaluate an SPDX expression: True when some OR branch is all allowed."""
    toks = tokenize(expr)
    pos = 0

    def atom():
        nonlocal pos
        tok = toks[pos]
        pos += 1
        if tok in {"AND", "OR", "WITH", ")"}:
            raise ValueError(f"expected licence, got {tok!r}")
        if tok == "(":
            val = or_expr()
            if toks[pos] != ")":
                raise ValueError("expected closing parenthesis")
            pos += 1
            return val
        name = tok
        if pos < len(toks) and toks[pos] == "WITH":
            name = f"{name} WITH {toks[pos + 1]}"
            pos += 2
        return name.rstrip("+") in allowed or name in allowed

    def and_expr():
        nonlocal pos
        val = atom()
        while pos < len(toks) and toks[pos] == "AND":
            pos += 1
            val = atom() and val
        return val

    def or_expr():
        nonlocal pos
        val = and_expr()
        while pos < len(toks) and toks[pos] == "OR":
            pos += 1
            val = and_expr() or val
        return val

    result = or_expr()
    if pos != len(toks):
        raise ValueError(f"unparsed licence expression: {expr!r}")
    return result


def self_test():
    allow = {"MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception"}
    cases = [
        ("MIT", True),
        ("GPL-3.0", False),
        ("MIT OR GPL-3.0", True),
        ("MIT AND GPL-3.0", False),
        ("(MIT OR Apache-2.0) AND GPL-3.0", False),
        ("(MIT OR GPL-3.0) AND Apache-2.0", True),
        ("MIT/Apache-2.0", True),
        ("Apache-2.0 WITH LLVM-exception OR GPL-3.0", True),
        ("GPL-3.0 WITH LLVM-exception", False),
    ]
    for expr, want in cases:
        got = satisfied(expr, allow)
        if got != want:
            raise SystemExit(f"self-test: {expr!r} gave {got}, want {want}")


def manifest_of(name, version):
    home = os.environ.get("CARGO_HOME") or os.path.expanduser("~/.cargo")
    hits = glob.glob(os.path.join(home, "registry", "src", "*", f"{name}-{version}", "Cargo.toml"))
    if not hits:
        return None
    packages = [tomllib.loads(Path(hit).read_text(encoding="utf-8"))["package"]
                for hit in sorted(hits)]
    policy_fields = {(pkg.get("license"), pkg.get("links")) for pkg in packages}
    if len(policy_fields) != 1:
        raise ValueError(f"{name} {version}: registry caches disagree on license or links")
    return packages[0]


def project_files(filename):
    """Find workspace and standalone package files, excluding local material."""
    excluded = {"target", "reference", "research", "briefs", "notes"}
    for directory, subdirs, files in os.walk(ROOT):
        subdirs[:] = sorted(d for d in subdirs if not d.startswith(".") and d not in excluded)
        if filename in files:
            yield Path(directory) / filename


def wildcard_errors():
    for path in project_files("Cargo.toml"):
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        tables = (manifest, manifest.get("workspace", {}), *manifest.get("target", {}).values())
        for table in tables:
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                for name, spec in table.get(section, {}).items():
                    version = spec if isinstance(spec, str) else spec.get("version")
                    if version and version.strip() == "*":
                        yield f"{path.relative_to(ROOT)}: wildcard version for {name}"


def member_manifests():
    out = {}
    for path in project_files("Cargo.toml"):
        with open(path, "rb") as f:
            pkg = tomllib.load(f).get("package", {})
        if "name" in pkg:
            out[pkg["name"]] = pkg
    with open(os.path.join(ROOT, "Cargo.toml"), "rb") as f:
        ws = tomllib.load(f).get("workspace", {}).get("package", {})
    return out, ws


def main():
    self_test()
    with open(os.path.join(ROOT, "deny.toml"), "rb") as f:
        deny = tomllib.load(f)
    sources = {"registry+" + url for url in deny["sources"]["allow-registry"]}
    locks = {path: tomllib.loads(path.read_text(encoding="utf-8"))["package"]
             for path in project_files("Cargo.lock")}
    packages = {(pkg["name"], pkg["version"], pkg.get("source"))
                for lock in locks.values() for pkg in lock}

    allow = set(deny["licenses"]["allow"])
    exceptions = {e["crate"]: set(e["allow"]) for e in deny["licenses"].get("exceptions", [])}
    banned = {d["crate"]: d.get("reason", "") for d in deny["bans"].get("deny", [])}
    members, ws_pkg = member_manifests()

    errors = list(wildcard_errors()) if deny["bans"]["wildcards"] == "deny" else []
    duplicate_policy = deny["bans"]["multiple-versions"]
    for path, lock in locks.items():
        versions = defaultdict(set)
        for pkg in lock:
            versions[pkg["name"]].add(pkg["version"])
        for name, releases in sorted(versions.items()):
            if len(releases) > 1:
                message = f"{path.relative_to(ROOT)}: {name}: {', '.join(sorted(releases))}"
                if duplicate_policy == "deny":
                    errors.append(message)
                elif duplicate_policy == "warn":
                    print(f"warning: {message}")

    unread = []
    for name, version, source in sorted(packages, key=lambda entry: (entry[0], entry[1], entry[2] or "")):
        label = f"{name} {version}"
        if source is not None and source not in sources:
            errors.append(f"{label}: source {source} is outside allow-registry")
        if name in banned:
            errors.append(f"{label}: banned by deny.toml ({banned[name]})")
        if name.endswith("-sys") and name not in PURE_RUST_SYS:
            errors.append(f"{label}: a -sys crate; straumr links no C (scripts/check_deps.py PURE_RUST_SYS)")

        if source is None:
            manifest = members.get(name)
            if manifest is None:
                errors.append(f"{label}: path package with no repository manifest")
                continue
        else:
            manifest = manifest_of(name, version)
            if manifest is None:
                unread.append(label)
                continue

        links = manifest.get("links")
        if links is not None and name not in PURE_RUST_SYS:
            errors.append(f"{label}: links = {links!r}, a native library")

        licence = manifest.get("license")
        if isinstance(licence, dict) and licence.get("workspace"):
            licence = ws_pkg.get("license")
        if not isinstance(licence, str):
            errors.append(f"{label}: no SPDX licence expression")
            continue
        ok_set = allow | exceptions.get(name, set())
        try:
            ok = satisfied(licence, ok_set)
        except (ValueError, IndexError):
            errors.append(f"{label}: cannot parse licence {licence!r}")
            continue
        if not ok:
            errors.append(f"{label}: licence {licence!r} is not allowed by deny.toml")

    for name in exceptions:
        if not any(package[0] == name for package in packages):
            errors.append(f"deny.toml: licence exception for {name}, which is not in Cargo.lock")

    if unread:
        print(f"unread (not in the registry cache, other targets): {', '.join(sorted(unread))}")
    if errors:
        for e in errors:
            print(e)
        return 1
    print("deps ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
