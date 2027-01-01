# Structural findings from the design hunt

1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, verified incorrect, or whose outcome is that no
   action is taken owes comments at the code sites it names - and, where the
   claim touches a documented contract, the relevant `reference/` or `docs/`
   page - before the entry is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents. They are
   stable only until this document is drained; the next hunt writes new ones,
   and they are never deduplicated through git history. Carry the context
   inline instead.

Shape and placement: facts that should be types, and moves, splits and rewrites.

The hunters read the code and ran nothing, so an entry may be wrong. The text is theirs. An
entry with several accounts was reported from several scopes. `BUG`, `CON` and `STR` entries
are in `bugs.md`, `consolidations.md` and `structural.md`. The raw report of a scope is
`git show 8c91961c:notes/hunt-SCOPE.md`.

## STR-021 - Measure single-block x86 GHASH against the last POLYVAL power

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

Measure the existing `gf_mul_x86` path and a version that calls `clmul_x86::dot` through
a `WideXmm` entry with the last table element read little-endian. That element already
holds the first power. Use the same host and build for both measurements:

```sh
brokkr bench --versus mask --rounds 5 tls-bulk --build x86-64 --suite tls13-aes128-gcm --record-bytes 4 --bytes 4194304 --mask westmere,sandybridge
```

Compare each mask with itself across builds. A mask on a newer host checks dispatch
and measures that host only. If small records hold their speed, remove `gf_mul_x86.rs`
and the extra `h` in `gcm/engine.rs` and its wipe. Keep the table wipe and cover the
new entry in `gcm/tests/engines.rs` and against the bitwise oracle in `gcm/ghash/mod.rs`.

## STR-065 - Compare compact X.509 document views with the measured baseline

Measure actual compact layouts against `crates/straumr-pki/tests/document_storage.rs`.
On 64-bit Linux, requested heap bytes including one DER, with a projection for validated u32
ranges into shared DER and u32 CRL positions, were

| input | rows | retained | peak | projected retained |
|---|---:|---:|---:|---:|
| standard CRL | 262144 | 25133420 | 25133420 | 19890540 |
| large CRL | 4194304 | 402620783 | 402620783 | 318734703 |
| OCSP with SHA-1 sized hashes | 212368 | 70373990 | 70373990 | 44040214 |
| dense OCSP with empty hashes | 262144 | 55574694 | 55574694 | 37486758 |
| Name | 986894 | 82899138 | 150008002 | 44410267 |

Index alone projects 24084844 and 385843567 bytes for the CRLs. Try ranges with the index,
which together clear 20% savings, and measure peak during construction too. Cost the change
from public owned rows to borrowed views, including callers that need an owned copy. Keep
wide offsets for larger custom budgets, all validation at admission and infallible lookups.

## STR-079 - Work per handshake on platforms with many extra roots

Measure handshakes with up to 4096 extras on native Windows and macOS. Before sharing a
Windows extras store, demonstrate isolation from each call's peer chain, stapled responses
and mutable certificate properties under concurrent validation. Check collection order and
chain selection. On macOS establish a safe shared lifetime and thread contract for retained
SecCertificate objects before caching them. Re-read trust settings in every domain per check.
Compare expired pins, changed settings, errors and concurrent use on both native bindings.

## STR-921 - Single tests stand between production items in most crates

A `#[test]` at the left margin of a file that is not named `tests.rs` or `*_tests.rs` is found in straumr-ws,
straumr-host and other crates. Some of those files are test modules under another name. The textlint
`tests-in-modules` keeps the paths that it names free of them. The same rule can take in the others one by one,
until its path is `crates/*/src/**/*.rs`.
