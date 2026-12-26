"""Check the offline TLS fixture inventory without fetching upstream data."""

import hashlib
from pathlib import Path
import sys

tls = Path(__file__).resolve().parents[1] / "crates/straumr-tls"
sys.path.insert(0, str(tls / "tools"))
from vectors import ACVP, DATA, PIN


def errors():
    notice = (tls / "NOTICE").read_text()
    if notice.count(PIN) < 2 or ACVP not in notice:
        yield "converter commits differ from NOTICE"
    source = "\n".join(p.read_text(encoding="utf-8") for directory in ("src", "tests")
                       for p in (tls / directory).rglob("*.rs"))
    converter = (tls / "tools/mldsa/convert.py").read_text()
    expected = {}
    for line in (DATA / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split()
        if name in expected:
            yield f"duplicate pin for {name}"
        expected[name] = digest
    for path in DATA.rglob("*"):
        if not path.is_file() or path == DATA / "SHA256SUMS":
            continue
        name = path.relative_to(DATA).as_posix()
        if expected.pop(name, None) != hashlib.sha256(path.read_bytes()).hexdigest():
            yield f"{name}: missing or wrong SHA-256"
        if name == "README.md":
            continue
        # Rust's vector_inventory also checks the macro-generated suite names.
        if name.startswith("wycheproof/"):
            with path.open(encoding="utf-8") as f:
                if not f.readline().startswith(f"# wycheproof {path.stem}_test.json commit={PIN} "):
                    yield f"{name}: unexpected upstream file or commit"
            token = path.stem
        elif name.startswith("ec-explicit/params-"):
            token = f'"{path.stem.removeprefix("params-")}"'
        elif name == "mldsa/sources.sha256":
            if path.name not in converter:
                yield f"{name}: unused by converter"
            continue
        else:
            token = path.name
        if token not in source:
            yield f"{name}: no Rust reference"
    for name in sorted(expected):
        yield f"{name}: missing fixture"


if __name__ == "__main__":
    problems = list(errors())
    if problems:
        sys.exit("\n".join(problems))
    print("tls fixtures ok")
