# Performance findings from the design hunt

Hot-path costs the design hunters noticed while reading for structure. They
were not the question asked, and none of them was measured: each is a hunter's
reading of the code and may be wrong. Costs that are a side effect of a
structural or consolidation finding are recorded with that finding rather than
here.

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

Paths are relative to the crate's `src/` unless they name the crate.

Every finding has a script bench (`brokkr bench NAME`; `brokkr.d/benches.toml`
says how they measure), with calibration figures from this host noted:

| Finding | Benches | First reading |
|---|---|---|
| PERF-001 | `tls-bulk`, `tls-handshake`, `digest`, `mlkem` | under the sandybridge build and mask, ChaCha20-Poly1305 257 MB/s against AES-GCM 3.3 GB/s; SHA-256 270 MB/s; the evidence build counts every ChaCha20 and Poly1305 byte scalar |
| PERF-002 | `ct-eq` | 13 ns per 48-byte compare |
| PERF-003 | `crl-ingest`, `crl-verify` | 7.8 ms per verify against a 100k-entry CRL, 0.26 ms against 1k |
| PERF-004 | `chain-verify` | `alternate`: 1 memo hit and 4 SPKI encodings per verify |
| PERF-005 | `rsa-public-key` | 9.5 us per `public_key()` at 2048 bits, 34 us at 4096 |
| PERF-006 | `http-send` | 15 us per h1 request, 17 us per h2; allocations per request in the evidence build |
| PERF-007 | `http-idle` | one timer armed per idle connection per second, none fired |
| PERF-008 | `sftp-decode` | straddled 32 KiB replies move 0.45 bytes per byte fed, exactly as planned |
| PERF-009 | `sftp-idle` | 20.2 stderr-worker wakes per idle session per second |

---

## PERF-001 - Sandy Bridge, the declared target, gets scalar code for everything except AES and GHASH

Reported by the tls-crypto-sym hunter, as one of its top findings.

Every non-AES kernel is gated on a feature Sandy Bridge lacks. ChaCha20 needs
AVX2 or AVX-512. Poly1305 needs AVX2 or IFMA. SHA-512 needs AVX2+BMI1+BMI2.
SHA-256 and SHA-1 need SHA-NI. Keccak needs AVX2. `cpu.rs` now exports
`sse2`, `sse3`, `ssse3` and `sse41`, but only AES and GHASH use them.

The hunter proposes three kernels on top of the capability-token harness
(`consolidations.md`, the CPU-capability entry):
- an SSSE3/AVX 4-way ChaCha20 (the classic `vpshufb`-rotate kernel);
- an SSE/AVX SHA-256 and SHA-512 message-schedule kernel (the Intel "AVX1"
  SHA-2 paths);
- a 2^26-radix Poly1305 on SSE2/AVX.

Together these would make ChaCha20-Poly1305 and SHA-2 competitive on the
machine the project promises to run on. The `cpu_seals` measurement
(`cipher/mod.rs:190`) under `STRAUMR_TEST_CPU=sandybridge` would show the gap.

Related: at the hunt, the TLS 1.2 suite order was static and never consulted
`cpu::aes()`; the rationale comment calling ChaCha20 "the no-AES-NI fallback"
is gone, and where the order is decided now has not been rechecked. With ChaCha scalar-only on Sandy Bridge, putting AES-GCM
first is correct there. On a CPU without AES-NI, though, the stack still prefers
software AES-GCM, which is far slower than scalar ChaCha. The preference could
come from the same capability owner.

## PERF-002 - `[T]::ct_eq` runs one barrier per byte

Reported by the tls-crypto-sym hunter.

`[T]::ct_eq` (`ct/eq.rs:73`) builds a `Choice` per element, and each
`Choice::from` goes through `barrier::opaque`. So a 48-byte HMAC tag compare is
48 barriers and 48 byte-wise and-folds. The hunter proposes the standard shape:
OR-accumulate `a ^ b` over `u64` words and run one barrier at the end. It is no
less constant-time.

## PERF-003 - CRL lookup re-parses every entry, per certificate, per path edge

Reported by the tls-pki hunter.

`CertificateRevocationList::is_revoked` re-parses `entries()` on every call
(`x509/crl.rs`), and so does `contains_serial`. That is O(entries) parsing per
certificate per handshake. With a 100k-entry CRL configured on a busy listener,
every entry is re-decoded on every path edge. Fix proposed: pre-index the
serials as a sorted `Vec<SerialNumber>` at `CrlStore::add_der`
(`tls/pki/crls.rs`), which already calls `entries()` once as a validation check
and throws the result away.

## PERF-004 - The chain search re-encodes the key for every signature memo

Reported by the tls-pki hunter.

`Work::signature` (`tls/pki/search.rs`) hashes `key.to_spki_der()` on every
call, re-encoding a key whose SPKI bytes the certificate already holds. The
same re-encoding happens elsewhere in `search.rs` and in
`tls/pki/revocation.rs`.

## PERF-005 - `BoxedRsaPrivateKey::public_key()` rebuilds a Montgomery context on every call

Reported by the tls-crypto-asym hunter.

At the hunt it went through `BoxedRsaPublicKey::new`, which rebuilt a
`BoxedMontModulus` (R² mod n, quoted at 16-34 µs for a 2048-bit key) on every
call. It now lives in `rsa/key.rs` and calls
`BoxedRsaPublicKey::from_checked_components`; whether that still builds the
context per call is unverified. Read it before acting. The private key already
holds `n`'s context, or could.

## PERF-006 - Per-request allocations on the HTTP client's h2 send path

Reported by the http-client hunter, as minor.

`Engine::begin` for HTTP/2 (`session/http2.rs`) builds a `Vec<HeaderField>`
per request, and the `HeaderMap` to `h1::Request` conversion rebuilds the
request through a builder chain, one call per field (not rechecked since the
hunt). The hunter does not think these are hot enough to matter.

## PERF-007 - A periodic wake per HTTP client connection that no deadline needs

Reported by the http-client hunter, as a smell.

`tick` defaults the next wake to `total_timeout.max(1s)` (`session.rs`),
which schedules a periodic wake for every connection even when no deadline is
pending.

## PERF-008 - The SFTP decoder memmoves its unconsumed bytes on every feed

Reported by the sftp hunter.

`Decoder::feed` (`proto/codec.rs`) drains the consumed prefix on every feed
that has one, which is a memmove of all unconsumed bytes for each 64 KiB read. With 256 KiB
packets this is bounded. The hunter proposes a ring buffer, or compacting only
once past half capacity.

## PERF-009 - The blocking SFTP stderr thread polls 20 times a second for the session's life

Reported by the sftp hunter, who notes it may be intended.

The blocking stderr thread (`driver/blocking.rs`) polls a non-blocking fd with
a backoff capped at 50 ms for the whole life of the session: 20 wake-ups a
second per idle connection. On Unix a blocking read would do, as long as `stop`
can interrupt it. The catch is that a `ProxyCommand` grandchild can keep stderr
open.
