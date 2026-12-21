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

---

## PERF-001 - Sandy Bridge, the declared target, gets scalar code for everything except AES and GHASH

Reported by the tls-crypto-sym hunter, as one of its top findings.

Every non-AES kernel is gated on a feature Sandy Bridge lacks. ChaCha20 needs
AVX2 or AVX-512. Poly1305 needs AVX2 or IFMA. SHA-512 needs AVX2+BMI1+BMI2.
SHA-256 and SHA-1 need SHA-NI. Keccak needs AVX2. `cpu.rs` probes `avx` and
`sse41` but does not export them.

The hunter proposes three kernels on top of the capability-token harness
(`consolidations.md`, the CPU-capability entry):
- an SSSE3/AVX 4-way ChaCha20 (the classic `vpshufb`-rotate kernel);
- an SSE/AVX SHA-256 and SHA-512 message-schedule kernel (the Intel "AVX1"
  SHA-2 paths);
- a 2^26-radix Poly1305 on SSE2/AVX.

Together these would make ChaCha20-Poly1305 and SHA-2 competitive on the
machine the project promises to run on. The `cpu_seals` measurement
(`cipher/mod.rs:190`) under `STRAUMR_TEST_CPU=sandybridge` would show the gap.

Related: the TLS 1.2 suite-order rationale (`tls/conn/client12.rs:516-519`)
calls ChaCha20 "the no-AES-NI fallback", but the order is static and never
consults `cpu::aes()`. With ChaCha scalar-only on Sandy Bridge, putting AES-GCM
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
(`x509/crl.rs:786`). That is O(entries) parsing per certificate per handshake.
With a 100k-entry CRL configured on a busy listener, every entry is re-decoded
on every path edge. Fix proposed: pre-index the serials as a sorted
`Vec<SerialNumber>` at `CrlStore::add_der`, which already calls `entries()` once
and throws the result away.

## PERF-004 - Signature policy re-parses and re-encodes the key for every chain signature

Reported by the tls-pki hunter.

`SignaturePolicy::permits()` re-parses the SPKI (`rsa_modulus_bits(spki)`), and
`check_signature_policy` re-encodes the key via `key.to_spki_der()`, for every
chain signature. `Work::signature` also hashes `key.to_spki_der()` on every
call. The parsed key already knows its size and its SPKI. The `ParsedCert` move
in `structural.md` would carry both.

## PERF-005 - `BoxedRsaPrivateKey::public_key()` rebuilds a Montgomery context on every call

Reported by the tls-crypto-asym hunter.

`rsa/boxed.rs:1423-1425` goes through `BoxedRsaPublicKey::new`, which rebuilds
a `BoxedMontModulus` (R² mod n, quoted at 16-34 µs for a 2048-bit key) on every
call. The private key already holds `n`'s context, or could.

## PERF-006 - Per-request allocations on the HTTP client's h2 send path

Reported by the http-client hunter, as minor.

`Wire::begin` builds a `Vec` of fields plus a `Vec<bool>` per HTTP/2 request,
and the `HeaderMap` to `h1::Request` conversion rebuilds the request through a
builder chain, one call per field. The hunter does not think these are hot
enough to matter. Carrying sensitivity in the field (see `types.md`) removes the
second `Vec`.

## PERF-007 - A periodic wake per HTTP client connection that no deadline needs

Reported by the http-client hunter, as a smell.

`tick` defaults the next wake to `total_timeout.max(1s)` (`session.rs:726`),
which schedules a periodic wake for every connection even when no deadline is
pending.

## PERF-008 - The SFTP decoder memmoves its unconsumed bytes on every feed

Reported by the sftp hunter.

`Decoder::feed` drains the consumed prefix on every feed (`wire.rs:733-736`),
which is a memmove of all unconsumed bytes for each 64 KiB read. With 256 KiB
packets this is bounded. The hunter proposes a ring buffer, or compacting only
once past half capacity.

## PERF-009 - The blocking SFTP stderr thread polls 20 times a second for the session's life

Reported by the sftp hunter, who notes it may be intended.

The blocking stderr thread (`blocking.rs:591-620`) polls a non-blocking fd with
a backoff capped at 50 ms for the whole life of the session: 20 wake-ups a
second per idle connection. On Unix a blocking read would do, as long as `stop`
can interrupt it. The catch is that a `ProxyCommand` grandchild can keep stderr
open.
