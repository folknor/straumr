#!/usr/bin/env python3
"""Convert Wycheproof `testvectors_v1/*.json` into the line format read by
`src/tests/wycheproof/` (the files under `testdata/wycheproof/`).

The unit tests read no JSON, so each applicable file
is re-encoded into flat `key=value` lines that a few lines of Rust can parse:

    # wycheproof <file> commit=<sha> algorithm=<alg> schema=<schema> numberOfTests=<n>
    G <group-level fields>           -- starts a test group
    T <test-level fields>            -- one test case (belongs to the last G)

Fields are space-separated `key=value` pairs. Nested objects are flattened
with `.` (`publicKey.wx=...`); string arrays (flags) are `,`-joined. A
`comment` field, if present, is always last and runs to end of line. Empty
`flags` are omitted. A PEM / JWK rendering of a key that is also given as DER
is dropped, as are top-level `notes`/`header`. Everything else is written
verbatim, except that `%` and whitespace inside a value are percent-encoded
(`%20`). A value that is a JSON object with nested objects/arrays, or an array
of objects, is kept as compact JSON, percent-encoded.

Groups for parameters the crate does not implement (AES-192, SHA-224) are
left out. A file that lost groups that way records the converted count as
`numberOfTests` and the upstream one as `originalNumberOfTests`.

Usage:
    git clone https://github.com/C2SP/wycheproof <checkout>
    git -C <checkout> checkout <commit-from-testdata/upstream.json>
    python3 tools/wycheproof/convert.py <checkout> [--check]

Run it from the crate root. Add a file to `INCLUDE` when the crate gains the
primitive, register it in `src/tests/wycheproof/files.rs` and use it in the matching suite.
"""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vectors import DATA, PIN, arguments, checkout, finish

# Upstream `<stem>_test.json` files the crate implements a primitive for.
INCLUDE = [
    "aes_cbc_pkcs5", "aes_gcm", "chacha20_poly1305", "ec_prime_order_curves",
    "ecdh_secp256r1", "ecdh_secp256r1_ecpoint", "ecdh_secp384r1",
    "ecdh_secp384r1_ecpoint", "ecdh_secp521r1", "ecdh_secp521r1_ecpoint",
    "ecdsa_secp256r1_sha256", "ecdsa_secp256r1_sha512", "ecdsa_secp384r1_sha256",
    "ecdsa_secp384r1_sha384", "ecdsa_secp384r1_sha512", "ecdsa_secp521r1_sha512",
    "hkdf_sha1", "hkdf_sha256", "hkdf_sha384", "hkdf_sha512",
    "hmac_sha1", "hmac_sha256", "hmac_sha384", "hmac_sha3_256", "hmac_sha3_512",
    "hmac_sha512", "mlkem_768", "mlkem_768_encaps", "mlkem_768_keygen_seed",
    "mlkem_768_semi_expanded_decaps", "mlkem_1024", "mlkem_1024_encaps",
    "mlkem_1024_keygen_seed", "mlkem_1024_semi_expanded_decaps",
    "pbes2_hmacsha1_aes_128",
    "pbes2_hmacsha1_aes_256", "pbes2_hmacsha256_aes_128",
    "pbes2_hmacsha256_aes_256", "pbes2_hmacsha384_aes_128",
    "pbes2_hmacsha384_aes_256", "pbes2_hmacsha512_aes_128",
    "pbes2_hmacsha512_aes_256", "pbkdf2_hmacsha1", "pbkdf2_hmacsha256",
    "pbkdf2_hmacsha384", "pbkdf2_hmacsha512", "rsa_pkcs1_1024_sig_gen",
    "rsa_pkcs1_1536_sig_gen", "rsa_pkcs1_2048_sig_gen", "rsa_pkcs1_3072_sig_gen",
    "rsa_pkcs1_4096_sig_gen", "rsa_pss_2048_sha1_mgf1_20",
    "rsa_pss_2048_sha1_mgf1_20_params", "rsa_pss_2048_sha256_mgf1_0",
    "rsa_pss_2048_sha256_mgf1_0_params", "rsa_pss_2048_sha256_mgf1_32",
    "rsa_pss_2048_sha256_mgf1_32_params", "rsa_pss_2048_sha256_mgf1sha1_20",
    "rsa_pss_2048_sha384_mgf1_48", "rsa_pss_2048_sha512_mgf1sha256_32_params",
    "rsa_pss_3072_sha256_mgf1_32", "rsa_pss_3072_sha256_mgf1_32_params",
    "rsa_pss_4096_sha256_mgf1_32", "rsa_pss_4096_sha384_mgf1_48",
    "rsa_pss_4096_sha512_mgf1_32", "rsa_pss_4096_sha512_mgf1_32_params",
    "rsa_pss_4096_sha512_mgf1_64", "rsa_pss_4096_sha512_mgf1_64_params",
    "rsa_pss_misc", "rsa_pss_misc_params", "rsa_signature_2048_sha256",
    "rsa_signature_2048_sha384", "rsa_signature_2048_sha512",
    "rsa_signature_3072_sha256", "rsa_signature_3072_sha384",
    "rsa_signature_3072_sha512", "rsa_signature_4096_sha256",
    "rsa_signature_4096_sha384", "rsa_signature_4096_sha512",
    "rsa_signature_8192_sha256", "rsa_signature_8192_sha384",
    "rsa_signature_8192_sha512", "x25519", "x25519_asn",
]


def unsupported_group(fields):
    """Whether a group (its flattened fields) needs AES-192 or SHA-224."""
    group = dict(fields)
    if group.get("keySize") == "192" and group.get("type") in ("AeadTest", "IndCpaTest"):
        return True
    return "SHA-224" in (group.get("sha"), group.get("mgfSha"))


def flatten(obj, prefix, out):
    for k, v in obj.items():
        # A PEM or JWK rendering of a key that is also given as DER is
        # redundant (the DER is what the harness parses).
        if (k.endswith("Pem") and k[:-3] + "Der" in obj) or (
            k.endswith("Jwk") and k[:-3] + "Der" in obj
        ):
            continue
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            if any(isinstance(x, (dict, list)) for x in v.values()):
                out.append((key, json.dumps(v, separators=(",", ":"))))
            else:
                flatten(v, key + ".", out)
        elif isinstance(v, list):
            if all(isinstance(x, (str, int, bool)) for x in v):
                out.append((key, ",".join(str(x) for x in v)))
            else:
                out.append((key, json.dumps(v, separators=(",", ":"))))
        elif isinstance(v, bool):
            out.append((key, "true" if v else "false"))
        elif v is None:
            out.append((key, ""))
        else:
            out.append((key, str(v)))


def enc(v):
    """Percent-encode `%` and whitespace so a value never contains a space."""
    return "".join(f"%{ord(c):02X}" if c == "%" or c.isspace() else c for c in v)


def fields_to_line(tag, fields):
    parts = [tag]
    comment = None
    for k, v in fields:
        if k == "comment":
            comment = " ".join(v.split()) or None
            continue
        if k == "flags" and v == "":
            continue
        if "=" in k or any(c.isspace() for c in k):
            raise ValueError(f"bad key {k!r}")
        parts.append(f"{k}={enc(v)}")
    if comment is not None:
        parts.append(f"comment={comment}")
    return " ".join(parts)


def convert(name, data):
    doc = json.loads(data)
    body = []
    kept = 0
    for group in doc["testGroups"]:
        gf = []
        flatten({k: v for k, v in group.items() if k != "tests"}, "", gf)
        if unsupported_group(gf):
            continue
        body.append(fields_to_line("G", gf))
        for t in group["tests"]:
            tf = []
            flatten(t, "", tf)
            body.append(fields_to_line("T", tf))
            kept += 1
    total = doc.get("numberOfTests", "")
    count = f"numberOfTests={total}"
    if kept != total:
        count = f"numberOfTests={kept} originalNumberOfTests={total}"
    header = (
        f"# wycheproof {name} commit={PIN} algorithm={doc.get('algorithm', '')} "
        f"schema={doc.get('schema', '')} {count}"
    )
    return ("\n".join([header] + body) + "\n").encode()


def main():
    args = arguments("wycheproof")
    read = checkout(args.wycheproof, "wycheproof")
    files = {}
    for stem in INCLUDE:
        name = stem + "_test.json"
        files[stem + ".txt"] = convert(name, read("testvectors_v1/" + name))
    finish(DATA / "wycheproof", files, args.check)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError) as error:
        sys.exit(f"Wycheproof conversion failed: {error}")
