"""Check the offline fixture inventories without fetching upstream data."""

import hashlib
from pathlib import Path
import re
import sys

crates = Path(__file__).resolve().parents[1] / "crates"
crypto = crates / "straumr-crypto"
sys.path.insert(0, str(crypto / "tools"))
from vectors import ACVP, PIN


def notice_errors():
    notice = (crypto / "NOTICE").read_text()
    if notice.count(PIN) < 2 or ACVP not in notice:
        yield "converter commits differ from NOTICE"


def mldsa_pin_errors(source, expected):
    # The package excludes SHA256SUMS, so these two pins travel with the tests.
    pins = re.findall(
        r'^const \w+: Fixture = Fixture\s*\{\s*file:\s*"([^"]+)",'
        r'\s*digest:\s*"([0-9a-f]{64})",?\s*\};', source, re.MULTILINE)
    for file in ("sample.bin", "full.bin"):
        name = f"mldsa/{file}"
        if [digest for path, digest in pins if path == file] != [expected.get(name)]:
            yield f"straumr-crypto: {name}: expected one matching SHA-256 pin in vectors_tests.rs"


def shared_pem_errors(source, declarations, tls):
    """Every shared key still needs its crypto test, independent of file ownership."""
    keys = re.findall(
        r'pub const (\w+): &str =\s*include_str!\("\.\./testdata/([^"/]+\.pem)"\);',
        declarations)
    if len(keys) != declarations.count("include_str!"):
        yield "pem.rs: unrecognised shared key declaration"
    if ("ROOT_PEM", "ed25519_refusal_root.pem") not in keys:
        yield "pem.rs: missing shared refusal root"
    if not re.search(r"\bstraumr_test_base::pem::ROOT_PEM\b", tls):
        yield "TLS refusal test must read the shared root"
    seen = set()
    for name, file in keys:
        if file in seen:
            yield f"pem.rs: duplicate key {file}"
        seen.add(file)
        if name == "ROOT_PEM":
            continue
        path = f"straumr_test_base::pem::{name}"
        if not re.search(rf"\b{path}\b", source):
            yield f"straumr-crypto: {file}: reference it as {path}"


def inventory_errors(crate):
    # A fixture belongs to a crate whose own tests read it. Those of another crate may too.
    data = crate / "testdata"
    source = "\n".join(p.read_text(encoding="utf-8") for directory in ("src", "tests")
                       for p in (crate / directory).rglob("*.rs"))
    expected = {}
    for line in (data / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split()
        if name in expected:
            yield f"{crate.name}: duplicate pin for {name}"
        expected[name] = digest
    if crate == crypto:
        pem = (crates / "straumr-test-base/src/pem.rs").read_text(encoding="utf-8")
        tls = (crates / "straumr-tls/src/tls/connection/tests/authentication.rs").read_text(encoding="utf-8")
        yield from shared_pem_errors(source, pem, tls)
        yield from mldsa_pin_errors((crate / "src/mldsa/vectors_tests.rs").read_text(), expected)
    for path in data.rglob("*"):
        if not path.is_file() or path == data / "SHA256SUMS":
            continue
        name = path.relative_to(data).as_posix()
        if expected.pop(name, None) != hashlib.sha256(path.read_bytes()).hexdigest():
            yield f"{crate.name}: {name}: missing or wrong SHA-256"
        if name == "README.md":
            continue
        # Rust's vector_inventory also checks the macro-generated suite names.
        if name.startswith("wycheproof/"):
            with path.open(encoding="utf-8") as f:
                if not f.readline().startswith(f"# wycheproof {path.stem}_test.json commit={PIN} "):
                    yield f"{crate.name}: {name}: unexpected upstream file or commit"
            token = path.stem
        elif name.startswith("ec-explicit/params-"):
            token = f'"{path.stem.removeprefix("params-")}"'
        elif name == "mldsa/sources.sha256":
            if path.name not in (crate / "tools/mldsa/convert.py").read_text():
                yield f"{crate.name}: {name}: unused by converter"
            continue
        else:
            token = path.name
        if token not in source:
            yield f"{crate.name}: {name}: no Rust reference"
    for name in sorted(expected):
        yield f"{crate.name}: {name}: missing fixture"


if __name__ == "__main__":
    problems = [*notice_errors(), *inventory_errors(crypto), *inventory_errors(crates / "straumr-test-base"), *inventory_errors(crates / "straumr-pki"), *inventory_errors(crates / "straumr-tls")]
    if problems:
        sys.exit("\n".join(problems))
    print("fixtures ok")
