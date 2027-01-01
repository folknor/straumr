"""Check the offline fixture inventories without fetching upstream data."""

import datetime
import hashlib
import json
from pathlib import Path
import re
import sys

crates = Path(__file__).resolve().parents[1] / "crates"
crypto = crates / "straumr-crypto"
sys.path.insert(0, str(crypto / "tools"))
from vectors import PIN, REVISIONS
from wycheproof.convert import INCLUDE

pki = crates / "straumr-pki"
shared = crates / "straumr-test-base"
sys.path.insert(0, str(pki / "src/ident"))
import public_suffix_list as suffix


def origin_errors(record, table):
    revision, date, digest = record["revision"], record["date"], record["input_sha256"]
    if not re.fullmatch("[a-f0-9]{40}", revision) or not re.fullmatch("[a-f0-9]{64}", digest):
        yield "invalid suffix revision or input digest"
    if datetime.date.fromisoformat(date).isoformat() != date:
        yield "invalid suffix date"
    if suffix.origin(revision, date, digest, table) != record:
        yield "suffix rules or origin differ from the generator record"


def limbo_errors(pin):
    for key, length in (("revision", 40), ("sha256", 64), ("excepted", 64)):
        if not re.fullmatch(f"[a-f0-9]{{{length}}}", pin[key]):
            yield f"invalid Limbo {key}"
    if datetime.datetime.fromisoformat(pin["instant"]).utcoffset() != datetime.timedelta(0):
        yield "expected a UTC commit time for Limbo"


def converter_errors(included, expected):
    files = sorted(name for name in expected if name.startswith("wycheproof/"))
    outputs = sorted(f"wycheproof/{stem}.txt" for stem in included)
    if files != outputs:
        yield "Wycheproof converter inputs differ from pinned files"
    for project in ("ACVP-Server", "wycheproof"):
        if not re.fullmatch("[a-f0-9]{40}", REVISIONS[project]):
            yield f"invalid {project} revision"


def mldsa_pin_errors(source, expected):
    # The package excludes SHA256SUMS, so these two pins travel with the tests.
    pins = re.findall(
        r'^const \w+: Fixture = Fixture\s*\{\s*file:\s*"([^"]+)",'
        r'\s*digest:\s*"([0-9a-f]{64})",?\s*\};', source, re.MULTILINE)
    for file in ("sample.bin", "full.bin"):
        name = f"mldsa/{file}"
        if [digest for path, digest in pins if path == file] != [expected.get(name)]:
            yield f"straumr-crypto: {name}: expected one matching SHA-256 pin in vectors_tests.rs"


def inventory_errors(crate):
    data = crate / "testdata"
    source = "" if crate == shared else "\n".join(
        line for directory in ("src", "tests") for p in (crate / directory).rglob("*.rs")
        for line in p.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("//")
    )
    expected = {}
    for line in (data / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split()
        if name in expected:
            yield f"{crate.name}: duplicate pin for {name}"
        expected[name] = digest
    if crate == crypto:
        yield from converter_errors(INCLUDE, expected)
        yield from mldsa_pin_errors((crate / "src/mldsa/vectors_tests.rs").read_text(), expected)
    for path in data.rglob("*"):
        if not path.is_file() or path == data / "SHA256SUMS":
            continue
        name = path.relative_to(data).as_posix()
        if expected.pop(name, None) != hashlib.sha256(path.read_bytes()).hexdigest():
            yield f"{crate.name}: {name}: missing or wrong SHA-256"
        if name == "README.md" or crate == shared:
            continue
        # Rust compares the compiled registries with these directories.
        if name.startswith("wycheproof/"):
            with path.open(encoding="utf-8") as f:
                if not f.readline().startswith(f"# wycheproof {path.stem}_test.json commit={PIN} "):
                    yield f"{crate.name}: {name}: unexpected upstream file or commit"
        elif name.startswith("ec-explicit/params-"):
            if not re.fullmatch(r"params-[a-zA-Z0-9]+\.der", path.name):
                yield f"{crate.name}: {name}: invalid explicit parameter filename"
        elif name in ("mldsa/sources.sha256", "upstream.json"):
            continue
        elif path.name not in source:
            yield f"{crate.name}: {name}: no Rust reference"
    for name in sorted(expected):
        yield f"{crate.name}: {name}: missing fixture"


if __name__ == "__main__":
    problems = [
        *origin_errors(json.loads(suffix.ORIGIN.read_bytes()), suffix.TABLE.read_text(encoding="utf-8")),
        *limbo_errors(json.loads((pki / "testdata/limbo-pin.json").read_bytes())),
        *inventory_errors(crypto), *inventory_errors(shared), *inventory_errors(pki),
        *inventory_errors(crates / "straumr-tls"),
        *inventory_errors(crates / "straumr-ssh"),
        *inventory_errors(crates / "straumr-proxy"),
    ]
    if problems:
        sys.exit("\n".join(problems))
    print("fixtures ok")
