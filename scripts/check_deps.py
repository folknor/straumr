#!/usr/bin/env python3
"""Hold Cargo.lock to deny.toml without cargo-deny or the network.

What it checks, for every package in the repository lockfiles:

- sources: a crates.io package or a path member, nothing else ([sources]);
- bans: no package deny.toml's [bans] deny names;
- no C: no `-sys` crate and no `links` key except the pure-Rust ones in
  [bans] pure-rust-sys, which are raw syscall or OS-API bindings with no C
  build;
- licences: each package's SPDX expression is satisfied by [licenses] allow,
  plus the per-crate [licenses] exceptions.

Licences and `links` are read from each package's manifest in the cargo
registry cache. Brokkr runs this after clippy has fetched the build's
sources. Every locked registry package, including other targets, must
have an unpacked manifest in the cache.
"""

from collections import defaultdict
import glob
from pathlib import Path
import os
import re
import sys
import tomllib

# Brokkr runs Python isolated. Import only from this script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from workspace import DEPENDENCY_TABLES, ROOT, report, workspace


def validate_policy(policy):
    def keys(table, expected, section):
        if set(table) != set(expected):
            sys.exit(f"deny.toml: {section} expected keys {expected}, got {sorted(table)}")

    keys(policy, ["licenses", "bans", "sources"], "root")
    keys(policy["sources"], ["allow-registry"], "sources")
    keys(policy["licenses"], ["allow", "exceptions"], "licenses")
    for entry in policy["licenses"]["exceptions"]:
        keys(entry, ["crate", "allow"], "licence exception")
    bans = policy["bans"]
    keys(bans, ["deny", "pure-rust-sys", "wildcards", "multiple-versions"], "bans")
    for entry in bans["deny"]:
        keys(entry, ["crate", "reason"], "ban")
    for key in ("wildcards", "multiple-versions"):
        choices = ("allow", "deny", "warn") if key == "multiple-versions" else ("allow", "deny")
        if bans[key] not in choices:
            sys.exit(f"deny.toml: invalid {key} policy")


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
    bans = {"Stream::set_old", "Stream::set_kept", "Other::set_old"}
    errors = list(setter_errors("Stream", {"set_new", "set_kept"}, bans, "fixture"))
    if errors != ["clippy.toml: unreviewed socket setter Stream::set_new",
                  "clippy.toml: setter missing from fixture: Stream::set_old"]:
        raise SystemExit(f"socket setter self-test failed: {errors}")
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
        ("MIT OR Unlicense", True),
        ("0BSD OR MIT", True),
        ("Unlicense", False),
        ("0BSD", False),
    ]
    for expr, want in cases:
        got = satisfied(expr, allow)
        if got != want:
            raise SystemExit(f"self-test: {expr!r} gave {got}, want {want}")


# Scan the implementation files across cfgs, including targets absent on this host.
SOCKET_SOURCES = {
    "socket2": ("socket2::Socket", ("socket.rs", "sys/unix.rs", "sys/windows.rs")),
    "rustix": ("rustix::net::sockopt", ("net/sockopt.rs",)),
    "tokio": ("tokio::net::TcpStream", ("net/tcp/stream.rs",)),
    "async-net": ("async_net::TcpStream", ("tcp.rs",)),
}


# Never of use on a connected stream, which is what the ban is about. A listener is right to
# set those that come before a bind, and the others are for datagram, raw, DCCP or XDP sockets.
NOT_CONNECTED = re.compile(
    r"set_(?:reuse_|only_v6|exclusive_address|freebind_|ip_transparent_|broadcast|multicast_"
    r"|header_included_|dccp_|socket_reuse|ipv6_v6only|ip(?:v6)?_freebind|socket_broadcast"
    r"|ip(?:v6)?_multicast_|ip(?:v6)?_(?:add|drop)_(?:source_)?membership|txtime|xdp_)")


def socket_errors(name, src, bans):
    owner, files = SOCKET_SOURCES[name]
    methods = set()
    for file in files:
        source = (src / file).read_text(encoding="utf-8")
        if name == "async-net":
            # tcp.rs also implements TcpListener.
            source = source.partition("impl TcpStream {")[2].partition("\n}")[0]
        methods.update(re.findall(r"^\s*pub (?:const |unsafe |async )*fn (set_\w+)", source, re.M))
    if name == "socket2":
        # Descriptor flags use fcntl, ioctl or handle APIs, outside setsockopt.
        methods -= {"set_nonblocking", "set_cloexec", "set_no_inherit"}
    methods = {method for method in methods if not NOT_CONNECTED.match(method)}
    yield from setter_errors(owner, methods, bans, src)


def setter_errors(owner, methods, bans, src):
    paths = {owner + "::" + method for method in methods}
    listed = {path for path in bans if path.startswith(owner + "::")}
    for path in sorted(paths - listed):
        yield f"clippy.toml: unreviewed socket setter {path}"
    for path in sorted(listed - paths):
        yield f"clippy.toml: setter missing from {src}: {path}"


def manifest_of(name, version, errors, bans):
    home = os.environ.get("CARGO_HOME") or os.path.expanduser("~/.cargo")
    hits = glob.glob(os.path.join(home, "registry", "src", "*", f"{name}-{version}", "Cargo.toml"))
    if not hits:
        return None
    if name in SOCKET_SOURCES:
        for hit in sorted(hits):
            errors.extend(socket_errors(name, Path(hit).parent / "src", bans))
    packages = [tomllib.loads(Path(hit).read_text(encoding="utf-8"))["package"]
                for hit in sorted(hits)]
    policy_fields = {(pkg.get("license"), pkg.get("links")) for pkg in packages}
    if len(policy_fields) != 1:
        raise ValueError(f"{name} {version}: registry caches disagree on license or links")
    return packages[0]


def project_files(filename):
    """Find workspace and standalone package files, excluding local material."""
    excluded = {"target", "release", "reference", "research", "briefs", "notes"}
    for directory, subdirs, files in os.walk(ROOT):
        if Path(directory) == ROOT:
            subdirs[:] = [d for d in subdirs if d not in excluded]
        subdirs[:] = sorted(d for d in subdirs if not d.startswith("."))
        if filename in files:
            yield Path(directory) / filename


def wildcard_errors():
    for path in project_files("Cargo.toml"):
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        tables = (manifest, manifest.get("workspace", {}), *manifest.get("target", {}).values())
        for table in tables:
            for section in DEPENDENCY_TABLES:
                for name, spec in table.get(section, {}).items():
                    version = spec if isinstance(spec, str) else spec.get("version")
                    if version and version.strip() == "*":
                        yield f"{path.relative_to(ROOT)}: wildcard version for {name}"


def main():
    bans = {entry["path"] for entry in tomllib.loads(
        (ROOT / "clippy.toml").read_text(encoding="utf-8"))["disallowed-methods"]}
    self_test()
    with open(os.path.join(ROOT, "deny.toml"), "rb") as f:
        deny = tomllib.load(f)
    validate_policy(deny)
    pure_sys = set(deny["bans"]["pure-rust-sys"])
    sources = {"registry+" + url for url in deny["sources"]["allow-registry"]}
    locks = {path: tomllib.loads(path.read_text(encoding="utf-8"))["package"]
             for path in project_files("Cargo.lock")}
    # Keep a manifest to fetch from for each package, including standalone locks.
    packages = {(pkg["name"], pkg["version"], pkg.get("source")): path.with_name("Cargo.toml")
                for path, lock in locks.items() for pkg in lock}

    allow = set(deny["licenses"]["allow"])
    exceptions = {e["crate"]: set(e["allow"]) for e in deny["licenses"].get("exceptions", [])}
    banned = {d["crate"]: d.get("reason", "") for d in deny["bans"].get("deny", [])}
    members = workspace()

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
                    print(f"warning: {message}", file=sys.stderr)

    redundant = allow.copy()
    for name, version, source in sorted(packages, key=lambda entry: (entry[0], entry[1], entry[2] or "")):
        label = f"{name} {version}"
        if source is not None and source not in sources:
            errors.append(f"{label}: source {source} is outside allow-registry")
        if name in banned:
            errors.append(f"{label}: banned by deny.toml ({banned[name]})")
        if name.endswith("-sys") and name not in pure_sys:
            errors.append(f"{label}: a -sys crate; straumr links no C (deny.toml bans.pure-rust-sys)")

        if source is None:
            manifest = members.get(name)
            if manifest is None:
                errors.append(f"{label}: path package with no repository manifest")
                continue
        else:
            manifest = manifest_of(name, version, errors, bans)
            if manifest is None:
                path = packages[name, version, source].relative_to(ROOT)
                errors.append(f"{label}: manifest missing from the Cargo registry source cache. "
                              "Ask the maintainer to populate the cache for all targets with "
                              f"cargo fetch --locked --manifest-path {path}.")
                continue

        links = manifest.get("links")
        if links is not None and name not in pure_sys:
            errors.append(f"{label}: links = {links!r}, a native library")

        licence = manifest.get("license")
        if not isinstance(licence, str):
            errors.append(f"{label}: no SPDX licence expression")
            continue
        ok_set = allow | exceptions.get(name, set())
        try:
            ok = satisfied(licence, ok_set)
            if ok:
                for item in redundant.copy():
                    if not satisfied(licence, (allow - {item}) | exceptions.get(name, set())):
                        redundant.remove(item)
        except (ValueError, IndexError):
            errors.append(f"{label}: cannot parse licence {licence!r}")
            continue
        if not ok:
            errors.append(f"{label}: licence {licence!r} is not allowed by deny.toml")

    locked = {package[0] for package in packages}
    for name in sorted(pure_sys - locked):
        errors.append(f"deny.toml: pure-rust-sys entry {name} is absent from all lockfiles")
    if not errors:
        for item in sorted(redundant):
            errors.append(f"deny.toml: removing {item} from licenses.allow changes no verdict")
    for name in exceptions:
        if name not in locked:
            errors.append(f"deny.toml: licence exception for {name}, which is not in Cargo.lock")

    return report(errors, "deps ok")


if __name__ == "__main__":
    sys.exit(main())
