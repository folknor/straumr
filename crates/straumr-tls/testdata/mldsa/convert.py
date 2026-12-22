"""Rebuild the vector files from the pinned upstream inputs named in NOTICE.

Run with the rscrypto testdata/mldsa directory as argument. The test harness
reads records of eight header bytes and nine u32 indices into a byte dictionary.
The dictionary avoids duplicating public keys and nearly identical test groups.
"""
import hashlib
import json
from pathlib import Path
import struct
import sys

root = Path(sys.argv[1])
out = Path(__file__).parent
pins = dict(line.split()[::-1] for line in (out / "sources.sha256").read_text().splitlines())


def groups(name):
    data = (root / name).read_bytes()
    assert hashlib.sha256(data).hexdigest() == pins[name]
    return json.loads(data)["testGroups"]


def prehash(name, ctx, msg):
    # FIPS 204 Algorithm 4, with NIST hash OIDs in 2.16.840.1.101.3.4.2.
    algorithms = ["sha256", "sha384", "sha512", "sha224", "sha512_224",
                  "sha512_256", "sha3_224", "sha3_256", "sha3_384",
                  "sha3_512", "shake_128", "shake_256"]
    alg = name.lower().replace("sha2-", "sha").replace("-", "_").replace("/", "_")
    oid = bytes.fromhex("06096086480165030402") + bytes([1 + algorithms.index(alg)])
    h = hashlib.new(alg, msg)
    digest = h.digest() if h.digest_size else h.digest(32 if alg == "shake_128" else 64)
    return bytes([1, len(ctx)]) + ctx + oid + digest


def record(level, op, group, t, result, sk="", pk="", der=""):
    # mode 0 = pure, 1 = preformatted internal, 2 = external mu, 3 = prehash.
    msg = bytes.fromhex(t.get("msg", t.get("message", "")))
    ctx = bytes.fromhex(t.get("ctx", t.get("context", "")))
    mode = 0
    if "hashAlg" in t:
        mode, msg = 3, prehash(t["hashAlg"], ctx, msg)
    elif "mu" in t and "msg" not in t:
        mode = 2
    elif op in (1, 2) and "context" not in t:
        mode = 1
    header = (level, op, mode, result, group, t["tcId"])
    fields = (sk, pk, der, t.get("rnd", "00" * 32), t.get("mu", ""),
              t.get("sig", t.get("signature", "")))
    return header, [bytes.fromhex(f) for f in fields] + [ctx, msg, bytes.fromhex(t.get("seed", ""))]


def cases():
    for op, name in enumerate(["keyGen", "sigGen", "sigVer"]):
        src = groups(f"acvp/{name}-prompt.json")
        dst = groups(f"acvp/{name}-expectedResults.json")
        for g, answer in zip(src, dst, strict=True):
            assert g["tgId"] == answer["tgId"]
            level = int(g["parameterSet"][-2:])
            for t, expected in zip(g["tests"], answer["tests"], strict=True):
                assert t["tcId"] == expected["tcId"]
                t = t | expected
                yield record(level, op, g["tgId"], t, int(not t.get("testPassed", True)),
                             t.get("sk", ""), t.get("pk", ""))
    for level in [44, 65, 87]:
        for op, name in enumerate(["sign_seed", "sign_noseed", "verify"], 3):
            for i, g in enumerate(groups(f"wycheproof/mldsa_{level}_{name}_test.json"), 1):
                for t in g["tests"]:
                    assert t["result"] in ("valid", "invalid")
                    result = 0
                    if t["result"] == "invalid":
                        flags = t["flags"]
                        if "InvalidContext" in flags:
                            result = 2
                        elif op != 5 or "IncorrectPublicKeyLength" in flags:
                            result = 3
                        elif "InvalidHintsEncoding" in flags or "IncorrectSignatureLength" in flags:
                            result = 4
                        else:
                            result = 1
                    yield record(level, op, i, t, result,
                                 g.get("privateSeed", g.get("privateKey", "")), g["publicKey"] or "",
                                 g.get("privateKeyPkcs8", g.get("publicKeyDer", "")))


def write(name, rows):
    blobs = {}
    records = bytearray()
    for header, fields in rows:
        indices = [blobs.setdefault(b, len(blobs)) for b in fields]
        records.extend(struct.pack("<4B2H9I", *header, *indices))
    with (out / name).open("wb") as f:
        f.write(struct.pack("<I", len(blobs)))
        for b in blobs:
            f.write(struct.pack("<I", len(b)))
            f.write(b)
        f.write(records)


rows = list(cases())
write("full.bin", rows)
# One short case per set/operation/result, including malformed inputs.
short = {}
for row in sorted(rows, key=lambda r: sum(map(len, r[1]))):
    (level, op, mode, result, _, _), _ = row
    if mode == 0:
        short.setdefault((level, op, result), row)
write("sample.bin", short.values())
