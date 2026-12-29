"""Cross-check the runner registry and every workload family's dispatch."""
from collections import Counter
import re
from workspace import ROOT, read
from ws_workload import projections

# These exceptions are semantic. A script directory need not match a module.
ALIASES = {"sftp-files": "sftp-transfer"}
FEATURES = {"proxy-pac": ["pac"], "proxy-http": ["pac"],
            "signature": ["observer"], "server-connect": ["observer"]}
PEERS = {
    "http": {"http-peer"}, "http_client": {"http-client-peer"},
    "proxy": {"proxy-peer"}, "server/idle": {"server-idle-peer"},
    "server/load": {"server-client"}, "sftp": {"stderr-holder"},
    "tls_stream": {"tls-idle-peer"},
    "ws": {"ws-blocking-peer", "ws-client", "ws-opening-peer", "ws-peer"},
}


def commands(source):
    body = re.search(r"^pub fn run\(\s*name: .*?^}", source, re.M | re.S)
    if not body:
        return []
    # A cfg-specific refusal and its implementation dispatch the same name.
    return re.findall(r'^        "([a-z0-9-]+)" =>', body[0], re.M)


def errors(config, load=read, text=lambda path: path.read_text(encoding="utf-8")):
    for path, projection in projections():
        if text(path) != projection:
            yield f"{path}: refresh with scripts/ws_workload.py"
    yield from sftp_errors(load(ROOT / "brokkr.d/benches-sftp.toml"), text)
    files = sorted((ROOT / "brokkr.d").glob("benches*.toml"))
    if sorted(config.get("include", [])) != sorted(str(path.relative_to(ROOT)) for path in files):
        yield "bench include list differs from family tables"
    scripts = set()
    workloads = set()
    for path in files:
        for name, entry in load(path).get("bench", {}).items():
            if name in workloads:
                yield f"{name}: duplicate bench"
            workloads.add(name)
            script = (path.parent / entry["script_file"]).resolve()
            if not script.is_file() or script.stem != name or script in scripts:
                yield f"{name}: missing, shared or misnamed script"
                continue
            scripts.add(script)
            command = ALIASES.get(name, name)
            if not re.search(rf'^[^\n-]*\bbinary_with\([\s\S]*?"{re.escape(command)}"', text(script), re.M):
                yield f"{name}: script does not invoke {command}"
            if (entry.get("target") != "straumr-bench" or entry.get("profile") != "release"
                    or entry.get("rustflags") != [{"from_param": "build"}]
                    or len(set(entry.get("uses", [])) & {"build", "crypto_build"}) != 1
                    or entry.get("features", []) != FEATURES.get(name, [])):
                yield f"{name}: wrong recipe or features"
    found = {p for p in (ROOT / "benches").glob("*/*.lua") if p.parent.name not in {"lib", "tests"}}
    for path in sorted(found ^ scripts):
        yield f"{path}: script does not correspond to exactly one bench"
    src = ROOT / "devtools/bench/src"
    families = re.findall(r"^    Family\((\w+)::run\),", text(src / "main.rs"), re.M)
    dispatch = Counter()
    for family in families:
        if family == "server":
            parts = re.findall(r"\b(\w+)::run\(name, args, report, markers\)", text(src / "server.rs"))
            modules = ["server/" + part for part in parts]
        else:
            modules = [family]
        for module in modules:
            cases = commands(text(src / (module + ".rs")))
            if not cases:
                yield f"{module}: no dispatch"
            for peer in PEERS.get(module, ()):
                if cases.count(peer) != 1:
                    yield f"{module}: expected one {peer}"
            for name, count in Counter(cases).items():
                if count != (2 if (module, name) == ("proxy", "proxy-pac") else 1):
                    yield f"{module}: unexpected dispatch count for {name}"
                dispatch[name] += 1
    expected = {ALIASES.get(name, name) for name in workloads} | set().union(*PEERS.values())
    for name in sorted(dispatch.keys() | expected):
        if name not in expected or dispatch[name] != 1:
            yield f"{name}: expected exactly one registered command, found {dispatch[name]}"


def sftp_errors(config, text):
    """Check the public unit conversions against the direct command domains."""
    directory = ROOT / "benches"
    module = text(directory / "lib/sftp.lua")
    src = ROOT / "devtools/bench/src/sftp"
    opener = text(src / "open.rs")
    for shift, unit in ((10, "kib"), (20, "mib"), (30, "gib_bytes")):
        if f"{unit} = {1 << shift}," not in module:
            yield f"SFTP conversion for {unit}"
    for name, work in (("ops", "count"), ("release", "batches"), ("list", "lists"),
                       ("files", "files"), ("transfer", "gib")):
        recipe = config["bench"]["sftp-" + name]
        lua = text(directory / f"sftp/sftp-{name}.lua")
        rtt = recipe["params"]["rtt"]
        if (f'plan.check_rtt(params, "{work}")' not in lua
                or f"params.{work} or plan.{work}" not in lua
                or f"needs --{work}" not in rtt["help"]
                or rtt["min"] != 1 or f'args.bounded("rtt-ms", 0, {rtt["max"]})' not in opener):
            yield f"sftp-{name}: RTT work or bounds"
        if name in ("files", "transfer"):
            if "chunk = tonumber(params.chunk) * plan.kib," not in lua:
                yield f"sftp-{name}: chunk units"
        elif f'positive(args, "{work}")' not in text(src / "ops.rs"):
            yield f"sftp-{name}: missing direct work reader"
    for key, scale in (("chunk", 1024), ("window", 1)):
        p = config["bench_params"]["sftp_transfer"][key]
        if f'args.bounded("{key}", {p["min"] * scale}, {p["max"] * scale})' not in opener:
            yield f"SFTP {key} bounds"
    for name, pattern in (("decode", "args.bytes = tonumber(gib) * plan.gib_bytes"),
                          ("transfer", "local size = tonumber(params.file_mib) * plan.mib")):
        if pattern not in text(directory / f"sftp/sftp-{name}.lua"):
            yield f"sftp-{name}: byte units"
