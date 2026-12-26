#!/usr/bin/env python3
"""Lets the compiler say what crosses the border between the cryptography and TLS, while both
are one crate.

    python3 notes/crypto-split-border.py on [--closed]
    brokkr clippy -p straumr-tls --all-features --env STRAUMR_TEST_CPU=portable \\
        --env "RUSTFLAGS=--cfg straumr_border"
    python3 notes/crypto-split-border.py off

`on` adds an example, src/border.rs, that is compiled from the modules above alone. It takes
those below from the library, which to an example is another crate. So whatever it cannot reach
would cross the border and is not public. The unit tests of those modules are compiled along, since the
example is a test target as well. `on` also makes public what OPEN names, which is the list
in notes/crypto-split.md, unless it is told --closed. Without the cfg the example is empty, so the
builds of others stay as they are. `off` takes all of it back. Commit nothing in between.

Other crates and code for other platforms than the one compiled for are not covered.
"""

import re
import sys
from pathlib import Path

CRATE = Path(__file__).resolve().parents[1] / "crates/straumr-tls"
MANIFEST = CRATE / "Cargo.toml"
EXAMPLE = CRATE / "src/border.rs"
LIB = CRATE / "src/lib.rs"

LOWER = (
    "algorithm_oid", "bignum", "cipher", "ct", "der", "ec", "hash", "jose", "kdf", "keys",
    "mldsa", "mlkem", "rng", "rsa",
)
INTERNAL = ("cpu", "zeroize", "bench", "probe", "wycheproof", "test_util")

ENTRY = """
[[example]]
name = "border"
path = "src/border.rs"
test = true
"""

CLOSED, PUBLIC = "pub(crate) ", "pub "

# The file, the text in it, and what it becomes.
OPEN: list[tuple[str, str, str]] = [
    ("lib.rs", "\nmod cipher;\n", "\npub mod cipher;\n"),
    ("hash/mod.rs", "\nmacro_rules! with_digest {", "\n#[macro_export]\nmacro_rules! with_digest {"),
    ("ec/boxed.rs", "lives on.\n    pub(crate) fn curve(", "lives on.\n    pub fn curve("),
]
OPEN += [
    (name, CLOSED + item, PUBLIC + item)
    for name, item in (
        ("ct/mod.rs", "use last_nonzero::last_nonzero;"),
        ("hash/mod.rs", "use with_digest;"),
        ("hash/hmac.rs", "fn mac_parts("),
        ("rsa/key.rs", "fn fits_pkcs1v15<"),
        ("rsa/pss.rs", "fn fits("),
        ("rsa/pss.rs", "fn sign_with_salt("),
        ("rsa/mod.rs", "const GENERATION:"),
        ("keys/pss.rs", "fn decode("),
        ("keys/pss.rs", "fn encode("),
        ("keys/mod.rs", "fn spki_key_bits("),
        ("rng/mod.rs", "fn platform_source("),
        ("mldsa/encoding.rs", "const fn oid("),
        ("mldsa/encoding.rs", "fn from_oid("),
        ("ec/boxed.rs", "fn compressed_spki_der("),
        ("der/mod.rs", "use oid::algorithm_identifier;"),
        ("der/mod.rs", "use oid::is_canonical_oid;"),
        ("der/mod.rs", "use writer::encode_unsigned;"),
        ("der/oid.rs", "fn algorithm_identifier("),
        ("der/oid.rs", "fn is_canonical_oid("),
        ("der/writer.rs", "fn encode_unsigned("),
        ("der/mod.rs", "fn is_canonical_bit_string("),
        ("der/mod.rs", "fn integer_magnitude("),
        ("der/mod.rs", "fn unsigned_u32("),
        ("der/mod.rs", "fn only_sequence("),
        ("der/mod.rs", "fn read_set_of("),
        ("der/mod.rs", "fn read_tagged_set_of("),
        ("der/mod.rs", "fn skip_unknown("),
    )
]


def example() -> str:
    lib = LIB.read_text()
    out = [
        "//! Written by notes/crypto-split-border.py, and not to be committed.",
        "#![allow(warnings, clippy::all, clippy::pedantic)]",
        "extern crate alloc;",
        "fn main() {}",
    ]
    for module in LOWER:
        if re.search(rf"^pub mod {module};$", lib, re.M):
            out.append(f"#[cfg(straumr_border)] pub use straumr_tls::{module};")
        elif not re.search(rf"^mod {module};$", lib, re.M):
            sys.exit(f"lib.rs does not declare {module}")
    out.append(
        "#[cfg(straumr_border)] pub use straumr_tls::"
        "{Choice, SharedSecret, Zeroize, ZeroizeOnDrop, Zeroizing};"
    )
    out.append(
        "#[cfg(straumr_border)] mod zeroize { pub use straumr_tls::"
        "{SharedSecret, Zeroize, ZeroizeOnDrop, Zeroizing}; }"
    )
    # Each half has a copy of this one.
    out.append("#[cfg(all(test, straumr_border))] mod test_util;")
    out += [f"#[cfg(straumr_border)] {line}" for line in re.findall(r"^pub const ALPN.*$", lib, re.M)]
    # What is not known to be below is above, with the cfg of its feature.
    for cfg, public, module in re.findall(
        r"^((?:#\[cfg\(.*\)\]\n)?)(pub )?mod (\w+);$", lib, re.M
    ):
        if module in LOWER + INTERNAL:
            continue
        cfg = cfg.strip()
        out.append(f"{cfg}#[cfg(straumr_border)] {public}mod {module};")
        out.append(f"{cfg}#[cfg(straumr_border)] use {module} as border_{module};")
        out.append(f"{cfg}#[cfg(straumr_border)] pub use border_{module}::*;")
    return "\n".join(out) + "\n"


def swap(entries: list[tuple[Path, str, str]]) -> None:
    texts: dict[Path, str] = {}
    for path, old, new in entries:
        text = texts.setdefault(path, path.read_text())
        if text.count(old) != 1:
            sys.exit(f"{path}: {old!r} is there {text.count(old)} times, so nothing was changed")
        texts[path] = text.replace(old, new)
    for path, text in texts.items():
        path.write_text(text)


def main() -> None:
    entries = [(CRATE / "src" / name, old, new) for name, old, new in OPEN]
    # A run that was told --closed has nothing to take back.
    opened = EXAMPLE.with_suffix(".opened")
    if sys.argv[1:2] == ["on"] and not EXAMPLE.exists():
        if "--closed" not in sys.argv:
            for path, _, new in entries:
                if new in path.read_text():
                    sys.exit(f"{path}: {new!r} is there already, so it could not be taken back")
            swap(entries)
            opened.touch()
        EXAMPLE.write_text(example())
        MANIFEST.write_text(MANIFEST.read_text().replace("\n[lints]\n", f"{ENTRY}\n[lints]\n"))
    elif sys.argv[1:] == ["off"] and EXAMPLE.exists():
        if opened.exists():
            swap([(path, new, old) for path, old, new in reversed(entries)])
            opened.unlink()
        EXAMPLE.unlink()
        MANIFEST.write_text(MANIFEST.read_text().replace(ENTRY, ""))
    else:
        sys.exit("on [--closed], and then off")


main()
