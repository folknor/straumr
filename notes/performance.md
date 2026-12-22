# Performance findings from the design hunt

Hot-path costs the design hunters noticed while reading for structure. They
were not the question asked, and the hunters measured none of them: each began
as a reading of the code and may be wrong. Measurements taken since are given
with the finding. Costs that are a side effect of a structural or consolidation
finding are recorded with that finding rather than here.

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
| PERF-001 | `tls-bulk`, `tls-handshake`, `digest`, `mlkem` | what is left needs a real Sandy Bridge; measure with `--build x86-64` elsewhere, see the entry |
| PERF-180 | `http-send` | h2: 14 us per request with 8 fields, 20 us with 32 |

---

## PERF-001 - Sandy Bridge, the declared target, still gets scalar Poly1305, and its new kernels are unmeasured there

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

- **Default suite order** follows the AES-GCM backend, for both TLS versions:
  AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 with hardware AES-GCM, and
  ChaCha20-Poly1305 first without it. `tls-bulk`: AES-256-GCM 0.70 s against
  ChaCha20 3.3 s per 2 GiB under the sandybridge mask; AES-128-GCM 2.4 s
  against ChaCha20 0.15 s per 64 MiB under the portable one. On AArch64 the
  order is an extrapolation, nothing was measured there.

On a real Sandy Bridge (the Xeon E5-1650) the numbers are still to be taken:
`brokkr bench digest --build sandybridge --mask none`, with `--algo sha256` and
`sha512`, against the same with `--mask portable`, and again with `--chunk 64`
(`128` for SHA-512).

Decided against, for now: **a two-lane radix-2^26 SSE2/AVX Poly1305 kernel.**
The bar was 15% on the whole AEAD. With the MAC made a no-op, `tls-bulk` goes
from 3.3 s to 2.4 s per 2 GiB (16 KiB records) and from 526 ms to 388 ms per
256 MiB (1 KiB records), so the MAC is about 27% of that wall. 15% less wall
needs a MAC 2.2 to 2.3 times as fast, 15% more throughput about twice as fast.
The schoolbook kernel needs 25 `pmuludq` per two blocks, 12.5 a block, against
nine 64-bit multiplies a block in the scalar code, which already runs four
stripes; Sandy Bridge starts one of either per cycle. Those are floors, not
measured speeds: the kernel could still win if the scalar loop runs far above
its floor there.

What is left all needs a real Sandy Bridge:

- The digest numbers above.
- Cycles per block of the scalar Poly1305 loop. Near nine, the vector kernel is
  dead; far above it, look again at that kernel, a Karatsuba form with fewer
  multiplies, and tuning the scalar loop.
- Stitching scalar Poly1305 into the XMM ChaCha20 kernel, so that integer
  multiplies and vector work overlap. It depends on spare issue width, which
  this host cannot show. Measure seal and open at both record sizes.

A server could also follow a client that lists ChaCha20 first, as OpenSSL's
`SSL_OP_PRIORITIZE_CHACHA` does, which spares a phone without AES instructions.
That is a new server mode, left out of the default-order change.

Sandy Bridge figures here come from masked runs on a newer host; crossover
and throughput claims still want a run on the real machine.

## PERF-180 - The HPACK encoder scans every field name for credentials, even on a table hit

`Encoder::field` in `straumr-http-core` (`h2/hpack/encoder.rs`) calls
`credential_bytes` on every regular field not already marked sensitive, before
it looks the field up. That tries 12 substrings at each position of the name,
also when the field then goes out as one index byte.

Measured by repeating the same scan (`fields::is_credential` over the request's
fields) 20 times in the client's `Engine::begin`, under `http-send --protocol
h2`: one walk takes about 0.63 us with 8 fields and 2.6 us with 32, of 13.7 and
20.2 us per request. That estimates the encoder's own scan; a changed encoder
was not measured. Servers pay it for response fields too.

Move: look the field up first. An exact match in the dynamic table proves that
the name passed the scan before, since the encoder inserts nothing else, so a
field not marked sensitive can be sent as that index at once. What must hold:

- A field marked sensitive is still a never-indexed literal, whatever the table
  holds.
- An exact match in the static table proves nothing (`authorization` with an
  empty value is there), so it still needs the scan, or a rule per entry.
- An indexed name is allowed for a sensitive field; its value is not.

Test the same name and value sent ordinary, sensitive and ordinary again:
representations, decoded sensitivity and table state.
