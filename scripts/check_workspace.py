#!/usr/bin/env python3
"""Check the package and feature inventory of the sweeps against Cargo manifests."""

import json
import os
import tomllib
from pathlib import Path
import re
import sys

# Brokkr runs Python isolated. Import only from this script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(1, str(Path(__file__).resolve().parents[1] / "devtools/fuzz-runner"))
import fuzz_runner
import check_library_features as libraries
import check_release as release
from bench_inventory import errors as registry_errors
from test_inputs import INPUTS, owner_errors
from workspace import DEPENDENCY_TABLES, LICENSES, ROOT, published, read, report, workspace

# The gate's sweep over everything, and its shape for the foreign targets.
FULL_SWEEPS = ("all", "doctests", "windows-all", "macos-all")
# Every published crate alone, with all its features. brokkr gives each crate those of
# the listed features that it has.
ALONE_SWEEP = "alone"
# The variables of tests that are unset or 1, and nothing else.
SWITCHES = ("STRAUMR_NATIVE_BUILD",)


def tokio_errors(pkg, inventory):
    # Metadata resolves workspace inheritance, target tables and dependency aliases.
    for dep in pkg["dependencies"]:
        if dep["name"] == "tokio" and dep["kind"] != "dev":
            alias = dep["rename"] or dep["name"]
            if not dep["optional"]:
                yield f"{pkg['name']}: {alias} (tokio) must be optional"

    yield from feature_errors(pkg, inventory, ["default"], "tokio")


def http1_errors(pkg, inventory):
    # Cargo features are additive. Activate every other knob at once, including
    # optional drivers that can make a weak forward take effect.
    features = set(pkg["features"]) - {"h2"}
    if pkg["name"] == "straumr-http":
        features.discard("default")
    yield from feature_errors(pkg, inventory, features, "h2")


def dial_errors(pkg, inventory):
    # Even a combination of optional drivers and trust features must stay
    # independent. PAC is the only consumer that fetches a document.
    if pkg["name"] in {"straumr-dial", "straumr-ws", "straumr-proxy"}:
        features = set(pkg["features"])
        if pkg["name"] == "straumr-proxy":
            features.discard("pac")
        yield from feature_errors(pkg, inventory, features, "straumr-http")


def fixture_errors(pkg, inventory):
    # Among the fixtures is a platform verifier that accepts whatever it is shown. Cargo unites the
    # features of a build, so no published crate may bring them into that of an application.
    # Only tests ask for them, as a feature of a dev-dependency.
    features = set(pkg["features"]) - {"test-support"}
    yield from feature_errors(pkg, inventory, features, "test-support")


def feature_errors(pkg, inventory, features, forbidden):
    # Resolve each consumer separately. Weak forwards can precede the edge
    # enabling their dependency, so retain them until that edge is visited.
    # The feature None stands for the package itself, whose mandatory dependencies
    # hold also where its default features are off.
    pending = [(pkg["name"], f) for f in [None, *features]]
    enabled = set()
    waiting = {}
    seen = set()
    while pending:
        name, feature = pending.pop()
        if (name, feature) in seen:
            continue
        seen.add((name, feature))
        if forbidden == "straumr-http" and name == forbidden and feature is None:
            yield f"{pkg['name']}: depends on straumr-http outside PAC"
        if forbidden not in ("tokio", "straumr-http") and feature == forbidden:
            yield f"{pkg['name']}: enables {name}/{feature} without being asked for it"
        current = inventory[name]
        entries = list(current["features"].get(feature, []))
        for dep in current["dependencies"]:
            if dep["kind"] == "dev":
                continue
            alias = dep["rename"] or dep["name"]
            if feature is None and not dep["optional"]:
                entries.append(f"dep:{alias}")
            key = (name, alias)
            for entry in entries:
                target, _, forwarded = entry.removeprefix("dep:").partition("/")
                if target.removesuffix("?") != alias or entry in current["features"]:
                    continue
                child = dep["name"]
                if target.endswith("?") and key not in enabled:
                    waiting.setdefault(key, []).append((child, forwarded))
                    continue
                if forbidden == "tokio" and child == "tokio":
                    if dep["optional"]:
                        yield f"{pkg['name']}: {name}/{feature} enables tokio via {entry}"
                    continue
                if child in inventory:
                    enabled.add(key)
                    pending.append((child, None))
                    pending.extend(waiting.pop(key, []))
                    pending.extend((child, item) for item in dep["features"])
                    if dep["uses_default_features"]:
                        pending.append((child, "default"))
                    if forwarded:
                        pending.append((child, forwarded))
        pending.extend((name, entry) for entry in entries if entry in current["features"])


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
        if bool(list(tokio_errors(pkg, {"example": pkg}))) != rejected:
            sys.exit(f"tokio policy self-test failed for {pkg}")

    sibling = dict(name="peer", dependencies=[dep], features={"async": ["dep:runtime"]})
    edge = dict(name="peer", rename="other", kind=None, optional=True,
                uses_default_features=False, features=[])
    for entries, rejected in [(["other/async"], True), (["other?/async"], False),
                              (["other?/async", "dep:other"], True), (["dep:other"], False)]:
        root = dict(name="root", dependencies=[edge], features={"default": entries})
        if bool(list(tokio_errors(root, {"root": root, "peer": sibling}))) != rejected:
            sys.exit(f"sibling feature self-test failed for {entries}")

    # A mandatory dependency of a sibling counts although the sibling's defaults are off.
    middle = dict(name="middle", features={},
                  dependencies=[dict(edge, optional=False, features=["async"])])
    root = dict(name="root", features={}, dependencies=[
        dict(edge, name="middle", rename=None, optional=False)])
    if not list(tokio_errors(root, {"root": root, "middle": middle, "peer": sibling})):
        sys.exit("indirect sibling self-test failed")


def entropy_errors(pkg):
    # The random bytes of the system come from one place, so what holds of them holds in
    # every crate, and a source of the application's own takes the place of all.
    if pkg["name"] == "straumr-base":
        return
    for dep in pkg["dependencies"]:
        if dep["name"] == "getrandom":
            yield f"{pkg['name']}: draw from straumr_base::entropy::OsRng, not from getrandom"


def sftp_crypto_errors(inventory):
    """Follow every workspace route except through the SSH implementation."""
    root = "straumr-sftp"
    pending = [root]
    seen = set()
    while pending:
        name = pending.pop()
        if name in seen or name == "straumr-ssh":
            continue
        seen.add(name)
        for dep in inventory[name]["dependencies"]:
            if dep["kind"] == "dev" and name != root:
                continue
            child = dep["name"]
            if child == "straumr-crypto":
                yield f"{root}: crypto dependency through {name} outside straumr-ssh"
            elif child in inventory:
                pending.append(child)


def engine_errors(inventory):
    # Check even optional, renamed and target-specific edges before feature selection.
    for name, allowed in (("straumr-http-core", {"straumr-base"}), ("straumr-base", set()),
                          ("straumr-pki", {"straumr-base", "straumr-crypto", "straumr-diagnostics"})):
        for dep in inventory[name]["dependencies"]:
            child = dep["name"]
            if dep["kind"] != "dev" and child.startswith("straumr-") and child not in allowed:
                yield f"{name}: engines, path validation and their shared types cannot depend on {child}"


def leaf_errors(inventory):
    # What this crate depended on would be built twice for the unit tests of that crate, with types
    # and statics of its own each time. Metadata lists dependencies of every kind and target.
    for kit, allowed in {
        "wait": set(), "compiler": set(), "wire": set(),
        "base": {"straumr-test-wait"},
        "support": {"straumr-test-base", "straumr-test-wait", "straumr-base"},
    }.items():
        name = f"straumr-test-{kit}"
        for dep in inventory[name]["dependencies"]:
            if dep["name"] in inventory and dep["name"] not in allowed:
                yield f"{name}: must not depend on {dep['name']}, whose tests can use it"


def patience_errors(value):
    # As straumr-test-wait reads it, but before any test runs: most need no patience and would pass.
    if value is None:
        return
    digits = re.fullmatch(r"\+?0*([1-9][0-9]{0,9})", value)
    if not digits or int(digits[1]) >= 1 << 32:
        yield f"STRAUMR_TEST_PATIENCE: expected a positive whole number of seconds, got {value!r}"


def version_errors(package):
    version = package["version"]
    dependency = re.compile(r"""\bstraumr-[\w-]+\s*=\s*(?:\{\s*version\s*=\s*)?["']([^"']+)["']""")
    for path, text in markdown_pages().items():
        for number, line in enumerate(text.splitlines(), 1):
            for actual in dependency.findall(line):
                if actual != version:
                    yield f"{path}:{number}: expected {version}, got {actual}"
    rust = package["rust-version"]
    promises = re.findall(r"Rust ([\d.]*\d)", (ROOT / "README.md").read_text(encoding="utf-8"))
    if not promises or set(promises) != {rust}:
        yield f"README.md: expected Rust {rust}, found {promises}"
    workflow = f"rust-{rust}.yml"
    release = (ROOT / "reference/releasing.md").read_text(encoding="utf-8")
    if not (ROOT / ".github/workflows" / workflow).is_file() or f"gh workflow run {workflow} " not in release:
        yield f"expected {workflow} in workflows and release instructions"


def example_errors(pages, sources):
    # An example goes stale without a word unless a doctest compiles it, so a page that has one
    # is the documentation of some item.
    compiled = {os.path.normpath(path.parent / name) for path, source in sources.items()
                for name in re.findall(r'\bdoc\s*=\s*include_str!\("([^"]+)"\)', source)}
    for path, text in pages.items():
        if re.search(r"^ *(?:```|~~~)rust\b", text, re.M) and os.path.normpath(path) not in compiled:
            yield f"{path}: no doctest compiles its examples, see crates/straumr-family-tests/src/lib.rs"


def markdown_pages():
    pages = [ROOT / "README.md"]
    for folder in ("docs", "reference", "crates"):
        pages.extend((ROOT / folder).rglob("*.md"))
    return {page.relative_to(ROOT): page.read_text(encoding="utf-8") for page in sorted(pages)}


def crate_roots(paths):
    roots = (path.parent / "src/lib.rs" for path in sorted(paths))
    return {root.relative_to(ROOT): root.read_text(encoding="utf-8") for root in roots if root.is_file()}


def core_foundation_errors(crates):
    # Separate extern blocks can redeclare the same C symbol without any
    # compiler diagnostic. Compare their intersection with base dynamically.
    # PKI and proxy also have private bindings. Only the declarations in
    # straumr-base are shared, and each new one must have a single owner.
    owner = crates / "straumr-base/src/cf.rs"
    declaration = re.compile(r"\bfn\s+(CF\w+)\s*\(")
    shared = set(declaration.findall(owner.read_text(encoding="utf-8")))
    if not shared:
        yield f"{owner}: no Core Foundation declarations found"
    for path in sorted(crates.glob("*/src/**/*.rs")):
        if path == owner:
            continue
        source = path.read_text(encoding="utf-8")
        if "CF" in source:
            for name in sorted(shared.intersection(declaration.findall(source))):
                yield f"{path}: use straumr_base::cf for {name}"


def stage_errors(label, source):
    wrapper = r"^ +python3? -IB scripts/test_scratch\.py --ci "
    tests = re.findall(r"^ +.*(?:scripts/ci_required_tests\.py --run|cargo (?:test --doc|nextest run)).*$", source, re.M)
    if any(not re.match(wrapper, line) for line in tests):
        yield f"{label}: test invocation without private scratch"
    source = re.sub(wrapper, " ", source, flags=re.M)
    stages = re.findall(r"^ +python3? scripts/ci_required_tests.py --run (\w+) (\S+)$", source, re.M)
    platform = "linux" if label.startswith("rust-") else label.removesuffix(".yml")
    if stages != [(kind, f"{platform}-logs") for kind in ("workspace", "probe")]:
        yield f"{label}: missing or misordered nextest stages"
    if not re.search(r"^ +cargo test --doc --locked --workspace --all-features ", source, re.M):
        yield f"{label}: missing workspace doctests"
    evidence = re.findall(r"^ +python3? scripts/ci_doctest_runner.py --(prepare|verify)$|^ +cargo test (--doc) ", source, re.M)
    if (evidence != [("prepare", ""), ("", "--doc"), ("verify", "")]
            or not re.search(r"^ +CARGO_TARGET_\w+_RUNNER: .*ci_doctest_runner.py$", source, re.M)
            or not re.search(r"^ +DOCTEST_TIMEOUTS: .*doctest-timeouts.txt$", source, re.M)):
        yield f"{label}: missing doctest runner evidence"
    for action, pin in (("checkout", "3d3c42e5aac5ba805825da76410c181273ba90b1"),
                        ("upload-artifact", "cf430e030ddbb5b0abf93d22962f4752f3646cd9")):
        if set(re.findall(rf"^ +- uses: actions/{action}@(\S+)", source, re.M)) != {pin}:
            yield f"{label}: wrong {action} pin"
    pins = {
        "linux": ("x86_64-unknown-linux-gnu.tar.gz", "4168dffaa1d41dd9490c7027e4f59fe654d0a139cebcc96bf418d42c7c4b0e31"),
        "macos": ("universal-apple-darwin.tar.gz", "0418664e66de28e13d9e2cf8c3e0db947b2f59c6d5133c593538aef4e23f4ca8"),
        "windows": ("x86_64-pc-windows-msvc.zip", "5e12f72b603894c6e0a2b2b8c4421e1a3009633ff6ef49be8c85be61f43a9e83"),
    }
    archive, digest = pins[platform]
    if (re.findall(r"^ +VERSION: (\S+)", source, re.M) != ["0.9.154"]
            or re.findall(r"^ +SHA256: (\S+)", source, re.M) != [digest]
            or f"VERSION-{archive}" not in source):
        yield f"{label}: wrong nextest version, archive or checksum"


def ci_errors(rust):
    # The workflows use block jobs and steps at fixed indentation. Require
    # explicit integer budgets so an omitted limit cannot count as zero.
    profile = read(ROOT / ".config/nextest.toml")["profile"]["ci"]
    if profile.get("junit") != {"path": "junit.xml", "store-success-output": True}:
        yield "nextest must retain successful output in junit.xml"
    limit = profile["global-timeout"]
    if not re.fullmatch(r"\d+m", limit):
        yield "expected nextest global-timeout in minutes"
        return
    versions = set()
    for path in sorted((ROOT / ".github/workflows").glob("*.yml")):
        source = path.read_text(encoding="utf-8")
        yield from stage_errors(path.name, source)
        if path.stem.startswith("rust-") and source.splitlines()[0] != f"name: Rust {rust}":
            yield f"{path.name}: expected Rust {rust} workflow title"
        pins = re.findall(r"^ +VERSION: (\S+)", source, re.M)
        if len(pins) != 1:
            yield f"{path.name}: expected one nextest version"
        versions.update(pins)
        jobs = re.split(r"^  ([\w-]+): *$", source.partition("jobs:\n")[2], flags=re.M)
        if len(jobs) == 1:
            yield f"{path.name}: missing jobs"
        for name, body in zip(jobs[1::2], jobs[2::2]):
            label = f"{path.name}/{name}"
            header, *steps = re.split(r"^      - ", body, flags=re.M)
            tools = re.findall(r"^ +RUSTUP_TOOLCHAIN: (\S+)", body, re.M)
            if len(tools) != 1 or tools[0].partition("-")[0] != rust + ".0":
                yield f"{label}: expected one Rust {rust} toolchain"
            budget = re.findall(r"^    timeout-minutes: (\d+) *$", header, re.M)
            total = 0
            if not steps:
                yield f"{label}: missing steps"
            for step in steps:
                minutes = re.findall(r"^        timeout-minutes: (\d+) *$", step, re.M)
                title = step.splitlines()[0]
                if len(minutes) != 1:
                    yield f"{label}/{title}: expected one step timeout"
                    continue
                total += int(minutes[0])
                if ("cargo nextest run" in step or "ci_required_tests.py --run" in step) and int(minutes[0]) <= int(limit[:-1]):
                    yield f"{label}/{title}: step must exceed nextest {limit}"
            if len(budget) != 1 or int(budget[0]) <= total:
                yield f"{label}: job timeout must exceed {total} minutes"
    if len(versions) != 1:
        yield f"expected one shared nextest version, found {sorted(versions)}"


def fuzz_members(inventory):
    declared = {ROOT / "devtools" / directory for directory in fuzz_runner.packages(ROOT).values()}
    binaries = {Path(pkg["manifest_path"]).parent for pkg in inventory.values()
                if any("bin" in target["kind"] for target in pkg["targets"])
                and any(dep["kind"] is None and dep["name"] == "straumr-fuzz-engine"
                        for dep in pkg["dependencies"])}
    for path in sorted(binaries - declared):
        yield f"{path}: engine binary missing from devtools/*/milestones.txt"
    for path in sorted(declared - binaries):
        yield f"{path}: expected a workspace binary depending on straumr-fuzz-engine"


def fuzz_errors(load=read):
    target = "x86_64-unknown-linux-gnu"
    flags = ["-Cpasses=sancov-module", "-Cllvm-args=-sanitizer-coverage-level=3",
             "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters", "-Ccodegen-units=1",
             # Without this every part of a run has the kernels of the host.
             "--cfg=straumr_probe"]
    profile = load(ROOT / "Cargo.toml").get("profile", {}).get("fuzz", {})
    if profile != {"inherits": "release", "debug-assertions": True, "overflow-checks": True}:
        yield "Cargo.toml: expected fuzz profile with assertions and overflow checks"
    for directory in fuzz_runner.packages(ROOT).values():
        base = ROOT / "devtools" / directory
        manifest = load(base / "Cargo.toml")
        package = manifest["package"]["name"]
        if package == "straumr-fuzz":
            diagnostics = manifest["dependencies"].get("straumr-diagnostics", {})
            if diagnostics.get("optional") or "observer" not in diagnostics.get("features", []):
                yield f"{package}: standalone coverage requires straumr-diagnostics/observer"
        if load(base / "brokkr.toml") != {"project": package, "bin": {"profile": "fuzz"}}:
            yield f"{directory}: expected project {package} and fuzz profile"
        expected = {"build": {"target": target, "target-dir": f"../../target/{directory}"},
                    "target": {target: {"rustflags": flags}}}
        if load(base / ".cargo/config.toml") != expected:
            yield f"{directory}: wrong coverage target, directory or instrumentation"


def instrument_errors(path, source):
    # These ownership rules also cover strings, method chains and files
    # outside a given bench build. Cargo metadata exposes none of these.
    # Workload deadlines and simulated clocks have domain-specific names.
    # Process ownership belongs to the shared launcher. Commands returned
    # to the SFTP drivers and namespace execs don't spawn a child here.
    if re.search(r"\b(?:const|static|let)\s+(?:mut\s+)?PATIENCE\b", source):
        yield f"{path}: use shared patience for hang guards"
    if re.search(r'#!/bin/sh|/(?:usr/)?bin/sleep|\bip link set|\[\"sh\",\s*\"-c\"', source):
        yield f"{path}: resolve isolation helpers before building the command or script"
    if path.name != "process.rs" and re.search(r"\.spawn\(\s*\)", source):
        yield f"{path}: spawn instrument peers with SpawnPeer"
    if re.search(r"\b(?:temp_dir|set_current_dir)\s*\(", source) or (
            path.name != "fixtures.rs" and re.search(r"\bcreate_dir_all\s*\(", source)):
        yield f"{path}: create workload scratch with Iteration"
    if path.name != "process.rs":
        # A bounded network read is distinct from a child control pipe.
        unbounded = re.sub(r"\.take\([^()]+\)\s*\.read_line\(", "", source)
        if re.search(r"\.stdout\.take\(|\.read_line\(", unbounded):
            yield f"{path}: read child controls with bounded records"
    if re.search(r"\.lock\(\)(?:\.unwrap\(\))?\s*\.(?:call|invoke|notify|callback)\(", source):
        yield f"{path}: extract callbacks before invoking them"


CPU_PROFILES = "crates/straumr-crypto/src/cpu/levels/profiles.rs"


def cpu_profiles(source):
    """Read the data rows consumed by profiles!, independent of Rust layout."""
    word = r'"[a-z0-9.-]+"'
    row = re.compile(rf'\s*(shared|arm|x86|unmasked)\s+([A-Z0-9_]+)\s*({word})\s*'
                     rf'\[\s*(?:{word}(?:\s*,\s*{word})*\s*,?\s*)?\]\s*,')
    table = re.fullmatch(r'\s*profiles\s*!\s*\{(.*?)\s*\}\s*', source, re.S)
    if not table:
        raise ValueError("expected profiles! table")
    names = {}
    pos = 0
    while pos < len(table[1]):
        match = row.match(table[1], pos)
        if not match or match[3][1:-1] in names:
            raise ValueError(f"invalid or repeated CPU profile at offset {pos}")
        names[match[3][1:-1]] = match[1]
        pos = match.end()
    return names


def mask_errors(mask, levels):
    # The bench calls the unmasked case "none" and sets "host" to override inherited masks.
    choices = mask["choices"]
    shared = {name for name, kind in levels.items() if kind == "shared"}
    if (levels.get("host") != "unmasked" or mask.get("default") != "sandybridge" or "sandybridge" not in shared
            or set(choices) != shared | {"none"} or len(set(choices)) != len(choices)):
        yield "expected one bench mask per shared CPU level and none, default sandybridge"


def bench_errors(config):
    yield from registry_errors(config)
    for path in (ROOT / "devtools/bench/src").rglob("*.rs"):
        yield from instrument_errors(path, path.read_text(encoding="utf-8"))
    common = read(ROOT / "brokkr.d/benches.toml")
    crypto = read(ROOT / "brokkr.d/benches-crypto.toml")
    builds = common["data"]["build"]
    for params, default in ((common["bench_params"]["build"], "native"),
                            (crypto["bench_params"]["crypto_build"], "sandybridge")):
        if params["build"].get("from") != "data.build" or params["build"].get("default") != default:
            yield f"expected shared bench builds with default {default}"
    for cpu in ("native", "sandybridge", "x86-64", "allocations"):
        flags = ["--cfg", "straumr_bench"]
        if cpu == "allocations":
            flags.extend(["--cfg", "straumr_bench_allocations"])
        if cpu in ("native", "allocations"):
            name = "bench-timing" if cpu == "native" else "bench-allocations"
            expected = {"name": name, "resolve": "group",
                        "without": ["straumr-bench/pac", "straumr-bench/observer", "straumr-proxy/pac",
                                    "straumr-diagnostics/observer"],
                        "packages": ["straumr-bench"], "rustflags": flags}
            lanes = config["lint_sweep"]
            if cpu == "allocations":
                expected["only"] = ["installed_allocator_sees_a_known_block"]
                lanes = config["check"]
            if [lane for lane in lanes if lane["name"] == name] != [expected]:
                yield f"{name}: expected bench recipe cfgs"
        if builds.get(cpu) != flags + ["-Ctarget-cpu=" + ("native" if cpu == "allocations" else cpu)]:
            yield f"{cpu}: wrong bench recipe"
    mask = crypto["bench_params"]["crypto_mask"]["mask"]
    levels = cpu_profiles((ROOT / CPU_PROFILES).read_text(encoding="utf-8"))
    yield from mask_errors(mask, levels)


def project_lanes(source, packages, features):
    """Rewrite only the explicit arrays, retaining lane-specific policy."""
    config = tomllib.loads(source)
    for name in FULL_SWEEPS:
        (lane,) = (row for row in config["check"] + config["lint_sweep"] if row["name"] == name)
        for field, values in (("packages", packages), ("features", features)):
            entries = sorted(values)
            lane[field] = entries
            lines = []
            for value in entries:
                item = json.dumps(value) + ","
                if field == "features" and lines and len(lines[-1]) + len(item) < 96:
                    lines[-1] += " " + item
                else:
                    lines.append("    " + item)
            pattern = rf'(^name = "{re.escape(name)}"\n(?:(?!^\[).)*?^{field} = )\[.*?^\]'
            source, replaced = re.subn(pattern, lambda m: m[1] + "[\n" + "\n".join(lines) + "\n]",
                                       source, flags=re.M | re.S)
            if replaced != 1:
                raise ValueError(f"expected one {field} array for {name}")
    if tomllib.loads(source) != config:
        raise ValueError("lane generation changed unrelated settings")
    return source


def lane_errors(config):
    native = {"all", "doctests", "proxy-without-pac"}
    targets = {"windows-all": "x86_64-pc-windows-msvc", "macos-all": "aarch64-apple-darwin"}
    seen = set()
    for section in ("check", "lint_sweep"):
        for lane in config[section]:
            name = lane["name"]
            if name in seen and name in FULL_SWEEPS:
                yield f"{name}: duplicate sweep"
            seen.add(name)
            if name in FULL_SWEEPS and lane.get("resolve") != "workspace":
                yield f"{name}: must resolve the workspace"
            if name == ALONE_SWEEP and lane.get("resolve") != "alone":
                yield f"{name}: must resolve each library alone"
            env = lane.get("env", {})
            if name in native:
                if (section != "check" or "target" in lane or lane.get("rustflags") != ["-Ctarget-cpu=native"]
                        or env != {"STRAUMR_NATIVE_BUILD": "1"}):
                    yield f"{name}: expected a local native test recipe"
            elif "STRAUMR_NATIVE_BUILD" in env:
                yield f"{name}: unexpected native exemption"
            if name in targets:
                expected = {"CARGO_UNSTABLE_BUILD_STD": "std,panic_abort,test"} if name == "macos-all" else {}
                if (section != "lint_sweep" or lane.get("target") != targets[name] or lane.get("when") != "off"
                        or env != expected or lane.get("rustflags")):
                    yield f"{name}: wrong cross-target recipe"
            if name in FULL_SWEEPS:
                if lane.get("doc_only", False) != (name == "doctests") or any(
                        lane.get(key) for key in ("only", "lib_tests", "exclude", "skip")):
                    yield f"{name}: wrong test selection"
    for name in sorted(native - seen):
        yield f"{name}: missing native lane"


def environment_errors(config, read_text=lambda path: (ROOT / path).read_text(encoding="utf-8")):
    # Nobody but these files may name a variable in code: see the rule itself.
    rule = next(rule for rule in config["textlint"] if rule["name"] == "test-environment-owners")
    used = set()
    for path in rule["exclude"]:
        used.update(re.findall(r'"(STRAUMR_[A-Z0-9_]+)"', read_text(path)))
    page = "docs/test-environment.md"
    rows = re.findall(r"^\| `(STRAUMR_[A-Z0-9_]+)` \|", read_text(page), re.M)
    listed = set(rows)
    twice = {name for name in listed if rows.count(name) > 1}
    for label, names in (("missing", used - listed), ("stale", listed - used), ("repeated", twice)):
        if names:
            yield f"{page}: {label} variables: {', '.join(sorted(names))}"
    for name in sorted(used - INPUTS.keys()):
        yield f"{name}: no test input owner declared"

    # A test that a lane leaves out cannot find a wrong value there.
    levels = cpu_profiles(read_text(CPU_PROFILES))
    for lane in config["check"] + config["lint_sweep"]:
        for name, value in lane.get("env", {}).items():
            if name.startswith("STRAUMR_") and name not in INPUTS:
                yield f"{lane['name']} sweep: unknown variable {name}"
            elif name in SWITCHES and value != "1":
                yield f"{lane['name']} sweep: {name} is unset or 1, not {value!r}"
            elif name == "STRAUMR_TEST_CPU" and levels.get(value) not in ("shared", "unmasked"):
                yield f"{lane['name']} sweep: no cross-platform CPU level {value!r}"
            elif name == "STRAUMR_EXPECT_CPU":
                yield f"{lane['name']} sweep: {name} is for a run by hand on one machine"


def main():
    check_tokio_policy()
    inventory = workspace()
    published_names = set(published(inventory))
    paths = {Path(pkg["manifest_path"]) for pkg in inventory.values()}
    config = read(ROOT / "brokkr.toml")
    packages = set()
    features = set()
    names = set()
    manifest_workspace = read(ROOT / "Cargo.toml")["workspace"]
    package_info = manifest_workspace["package"]
    errors = list(version_errors(package_info))
    graph = release.resolution(read(ROOT / "Cargo.lock")["package"])
    errors.extend(release.check_workspace(manifest_workspace, inventory, published(inventory), graph))
    errors.extend(core_foundation_errors(ROOT / "crates"))
    errors.extend(ci_errors(package_info["rust-version"]))
    errors.extend(fuzz_members(inventory))
    errors.extend(fuzz_errors())
    errors.extend(bench_errors(config))
    errors.extend(environment_errors(config))
    errors.extend(owner_errors(config, lambda path: (ROOT / path).read_text(encoding="utf-8")))
    errors.extend(leaf_errors(inventory))
    errors.extend(engine_errors(inventory))
    errors.extend(sftp_crypto_errors(inventory))
    errors.extend(patience_errors(os.environ.get("STRAUMR_TEST_PATIENCE")))
    errors.extend(example_errors(markdown_pages(), crate_roots(paths)))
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
        errors.extend(entropy_errors(inventory[name]))
        own = set(manifest.get("features", {})) - {"default"}
        features.update(f"{name}/{feature}" for feature in own)
        if name in published_names:
            errors.extend(tokio_errors(inventory[name], inventory))
            errors.extend(http1_errors(inventory[name], inventory))
            errors.extend(dial_errors(inventory[name], inventory))
            errors.extend(fixture_errors(inventory[name], inventory))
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

    if sys.argv[1:] == ["--write-lanes"]:
        path = ROOT / "brokkr.toml"
        source = path.read_text(encoding="utf-8")
        if tomllib.loads(source) != config:
            raise ValueError("brokkr.toml changed during inventory discovery")
        projected = project_lanes(source, packages, features)
        if projected != source:
            path.write_text(projected, encoding="utf-8")
        config = tomllib.loads(projected)
        libraries.MATRIX.write_text(libraries.projection(published(inventory)), encoding="utf-8")
    libraries.verify(published(inventory))
    errors.extend(lane_errors(config))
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
