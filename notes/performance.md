# Performance findings from the design hunt

Hot-path costs the design hunters noticed while reading for structure. They
were not the question asked, and the hunters measured none of them: each began
as a reading of the code and may be wrong. Measurements taken since are given
with the finding. Costs caused by a structural issue are recorded with
that issue in `structural.md`.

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
| PERF-001 | `tls-bulk`, `chacha20poly1305`, `tls-handshake`, `digest`, `mlkem`, `signature`, `key-agreement` | what is left needs a real Sandy Bridge; measure with `--build x86-64` elsewhere, see the entry |

---

## PERF-001 - Sandy Bridge, the declared target, still gets scalar Poly1305, and its new kernels are unmeasured there

Reported by the tls-crypto-sym hunter, as one of its top findings.

**Measure with `--build x86-64`, not the sandybridge build.** LLVM's Sandy
Bridge tuning (`x86-64-v2` has it too) writes scalar rotates as `shld`, cheap on
that CPU and slow on this AMD host. It made rotate-heavy scalar code look two to
three times slower than the same code in a plain build, so the first figures
here (ChaCha20-Poly1305 257 MB/s, SHA-256 270 MB/s) and the gains measured
against them were inflated.

**All timings below are of 2026-12-21** and older than two changes to what they
measure: 539806d rewrote the kernels and their dispatch, and 3989edf took a slow
scan for the content type out of TLS 1.3 records, which was about 30% of the
cycles of AES-GCM in bulk. Take them again before deciding anything by them.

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
its floor there. The share of the MAC is likely larger since 3989edf, which made
the rest of the record cheaper, so a slower kernel than that may reach the bar.

What is left all needs a real Sandy Bridge:

- The digest numbers above.
- Cycles per block of the scalar Poly1305 loop. Near nine, the vector kernel is
  dead; far above it, look again at that kernel, a Karatsuba form with fewer
  multiplies, and tuning the scalar loop.
- Stitching scalar Poly1305 into the XMM ChaCha20 kernel, so that integer
  multiplies and vector work overlap. It depends on spare issue width, which
  this host cannot show. Measure seal and open at both record sizes.

Never looked at: **Keccak**, which ML-KEM and ML-DSA spend their time in. Its
kernels need AVX2 or AVX-512, so a Sandy Bridge runs it scalar. The hunter named
that, and nobody has decided whether a kernel for SSE or AVX is worth it. `mlkem`,
`digest` and, with an ML-DSA key, `signature` measure it.

Nor has the **portable X25519 ladder** been looked at for speed (`ladder` in `ec/x25519.rs` of straumr-crypto), which every
CPU without AVX-512 IFMA runs, so a Sandy Bridge too. Under the sandybridge mask on bygg, one exchange of
`key-agreement --group x25519` takes about 142,000 cycles and 650,000 instructions; that includes making the public key
and two inversions. By a count in one build that nobody checked, about a third of the instructions in the loop have an
operand on the stack. The order of the field operations and of the partial products may keep more in registers. What
that would give is not known.

A server could also follow a client that lists ChaCha20 first, as OpenSSL's
`SSL_OP_PRIORITIZE_CHACHA` does, which spares a phone without AES instructions.
`ServerPolicy::follow_client_cipher_order` does that already, but follows the
whole order of every client. A mode for ChaCha20 alone does not exist.

Sandy Bridge figures here come from masked runs on a newer host; crossover
and throughput claims still want a run on the real machine.

Bench: PARTLY - the runs named above; for Keccak `brokkr bench mlkem --op keygen,encapsulate,decapsulate`, `brokkr bench digest --algo sha3-256,shake128` and `brokkr bench signature --key mldsa65`, for the AEAD in records `brokkr bench tls-bulk --suite tls13-chacha20 --build x86-64 --record-bytes 1024,16384`, wall, and for Poly1305 by itself `brokkr bench chacha20poly1305 --part poly1305 --build x86-64 --message 1024,16384`, kv.ns_per_byte (cycles per block are 16 times that, times the clock in GHz), and for the X25519 ladder `brokkr bench key-agreement --group x25519 --mask sandybridge`, kv.us_per_op. Missed: everything that needs a real Sandy Bridge.
