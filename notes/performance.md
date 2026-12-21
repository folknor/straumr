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
| PERF-001 | `tls-bulk`, `tls-handshake`, `digest`, `mlkem` | Poly1305 is still scalar under the sandybridge mask; measure with `--build x86-64`, see the entry |
| PERF-002 | `ct-eq` | 13 ns per 48-byte compare |
| PERF-006 | `http-send` | 15 us per h1 request, 17 us per h2 |
| PERF-008 | `sftp-decode` | straddled 32 KiB replies: `planned_surviving_bytes_moved` / `bytes` = 0.45 |

---

## PERF-001 - Sandy Bridge, the declared target, gets scalar code for everything except AES and GHASH

Reported by the tls-crypto-sym hunter, as one of its top findings.

**Measure with `--build x86-64`, not the sandybridge build.** LLVM's Sandy
Bridge tuning (`x86-64-v2` has it too) writes scalar rotates as `shld`, cheap on
that CPU and slow on this AMD host. It made rotate-heavy scalar code look two to
three times slower than the same code in a plain build, so the first figures
here (ChaCha20-Poly1305 257 MB/s, SHA-256 270 MB/s) and the gains measured
against them were inflated.

Done, under the sandybridge mask on this host with the plain build:

- **ChaCha20**, the 4-way SSSE3/AVX kernel: ChaCha20-Poly1305 bulk 2.4 s to
  1.7 s per GiB (`tls-bulk`). The sandybridge build had said 16.7 s to 6.7 s
  per 4 GiB.
- **SHA-256**: 5.1 s to 2.3 s per 2 GiB (`digest`). Rewriting the scalar path
  (ring schedule, rotating names) gives 3.1 s of that; the SSSE3/AVX schedule
  the rest. One block per call: 3.3 s scalar, 2.4 s with the kernel. Scheduling
  four blocks at once was not built: with its schedule work removed the kernel
  takes 2.20 s against 2.27 s, so on this host the schedule costs it about 3%.
  That is a sign there is little to win, not a bound on other layouts.
- **SHA-512**: 2.0 s to 1.8 s per 2 GiB with the AVX schedule, 2.1 s to 1.9 s
  at one block per call. An SSSE3 build gained nothing and is not there. The
  same kernel takes over one-block calls from the AVX2 one (2.1 s to 1.9 s).

On a real Sandy Bridge (the Xeon E5-1650) the numbers are still to be taken: `brokkr bench digest
--build sandybridge --mask none`, with `--algo sha256` and `sha512`, against the
same with `--mask portable`, and again with `--chunk 64` (`128` for SHA-512).

What is left, as sparred and agreed:

- **Poly1305.** After the ChaCha kernel, the scalar radix-2^44 MAC is about
  37% of the AEAD's primitive time under the mask (256 MiB: Poly1305 63 ms,
  ChaCha20 107 ms, release build, this host). A two-lane radix-2^26 SSE2/AVX
  kernel at the gain published for this generation would make the AEAD about
  15% faster, the bar agreed for doing it. Measure seal and open at record
  sizes, not the raw MAC; prove the `pmuludq` input bounds and keep the final
  reduction branch-free. The 37% was not taken with the plain build: take it
  again before deciding, since it decides whether 15% is reachable.
- **TLS 1.2 suite order.** Static today: AES-128-GCM, ChaCha20-Poly1305,
  AES-256-GCM (`tls/crypto/suite.rs`). A CPU-aware default must key on the
  AEAD tier actually available, not `cpu::aes()`: the accelerated AES-GCM
  tier (`wide_x86::detect`) also needs PCLMULQDQ and SSSE3. It is local
  policy: honour explicit suite lists, the configured ordering authority and
  a resumed session's suite.

Sandy Bridge figures here come from masked runs on a newer host; crossover
and throughput claims still want a run on the real machine.

## PERF-002 - `[T]::ct_eq` runs one barrier per byte

Reported by the tls-crypto-sym hunter.

`[T]::ct_eq` (`ct/eq.rs:73`) builds a `Choice` per element, and each
`Choice::from` goes through `barrier::opaque`. So a 48-byte HMAC tag compare is
48 barriers and 48 byte-wise and-folds. The hunter proposes the standard shape:
OR-accumulate `a ^ b` over `u64` words and run one barrier at the end. It is no
less constant-time.

## PERF-006 - Per-request allocations on the HTTP client's h2 send path

Reported by the http-client hunter, as minor.

`Engine::begin` for HTTP/2 (`session/http2.rs`) builds a `Vec<HeaderField>`
per request, and the `HeaderMap` to `h1::Request` conversion rebuilds the
request through a builder chain, one call per field (not rechecked since the
hunt). The hunter does not think these are hot enough to matter.

## PERF-008 - The SFTP decoder memmoves its unconsumed bytes on every feed

Reported by the sftp hunter.

`Decoder::feed` (`proto/codec.rs`) drains the consumed prefix on every feed
that has one, which is a memmove of all unconsumed bytes for each 64 KiB read. With 256 KiB
packets this is bounded. The hunter proposes a ring buffer, or compacting only
once past half capacity.

