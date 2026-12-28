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
| PERF-001 | `tls-bulk`, `chacha20poly1305`, `tls-handshake`, `digest`, `mlkem`, `signature` | what is left needs a real Sandy Bridge; measure with `--build x86-64` elsewhere, see the entry |
| PERF-182 | `server-connect`, `server-reply` | the blocking server about 8% slower for each new connection, 3% for each reply |
| PERF-183 | `key-agreement` | portable X25519 takes 25.7 us in most builds and 38.5 in some |
| PERF-184 | `crl-ingest` | sorting was about 40% of the cycles of reading a list of 5,000 random serial numbers |
| PERF-185 | `server-reply` | 14.8 KB allocated for each HTTP/2 request on Tokio |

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

A server could also follow a client that lists ChaCha20 first, as OpenSSL's
`SSL_OP_PRIORITIZE_CHACHA` does, which spares a phone without AES instructions.
`ServerPolicy::follow_client_cipher_order` does that already, but follows the
whole order of every client. A mode for ChaCha20 alone does not exist.

Sandy Bridge figures here come from masked runs on a newer host; crossover
and throughput claims still want a run on the real machine.

Bench: PARTLY - the runs named above; for Keccak `brokkr bench mlkem --op keygen,encapsulate,decapsulate`, `brokkr bench digest --algo sha3-256,shake128` and `brokkr bench signature --key mldsa65`, for the AEAD in records `brokkr bench tls-bulk --suite tls13-chacha20 --build x86-64 --record-bytes 1024,16384`, wall, and for Poly1305 by itself `brokkr bench chacha20poly1305 --part poly1305 --build x86-64 --message 1024,16384`, kv.ns_per_byte (cycles per block are 16 times that, times the clock in GHz). Missed: everything that needs a real Sandy Bridge.

## PERF-182 - The blocking web server spends about 10% more CPU on a connection with one request than at d38be541

Measured on the host bygg on 2026-12-28, three interleaved rounds, d38be541 against 5ef7de22, slower in all three rounds
of both. The cause is not known.

- `server-connect --driver blocking`: median 7.36 s before, 7.97 s after, 8% (invocation
  ee525c1f0acc4957897e1d0bbba07ec0). In one run of each, 69.9 and 77.0 us of server CPU for a connection.
- `server-reply --driver blocking`, on standing connections: median 12.67 s before, 13.09 s after, 3%
  (6fd250f917414261b1646dc2d460d2ad).
- The Tokio server is about 2% faster in both.

27 commits touch the server, its clock, its base and its diagnostics in the range. f6770b70, the one admission core, is
among them, and nothing says that it is the one. The server also tells of more than it did, and `server-connect` is
built with the observer, so in that bench a part may be events that an application without an observer does not pay for.
`server-reply` is built without it only since abaaf72e, so both sides of that comparison have it too.

The server benches cannot run at the commits from 6fe025c1 to cb1d762b: their instrument takes the server's word that it
listens for a failure. A bisection there has to put `devtools/bench` of 5ef7de22 or later into each.

The figures are from before 8258ffcd, which prepares the head of a reply once where it was prepared twice, on every
driver. What that gives back here was not measured.

Move: measure again, with `server-reply` built without the observer, to see what is left of the 3%, then bisect it.

Bench: COVERED - `brokkr bench --rounds 3 --commit d38be541 --commit REV server-connect --driver blocking,tokio` and the same with `server-reply`, wall and server_cpu_us_per_request. straumr#120 to #124 ask about single costs of the same server.

## PERF-183 - Portable X25519 takes 50% longer in some builds, with the same machine code

*Paths relative to `crates/straumr-crypto/src/`. Measured on the host bygg on 2026-12-28. The cause is inferred.*

`brokkr bench key-agreement --group x25519` runs the portable code, `x25519` and `ladder` in `ec/x25519.rs`. One key
exchange takes 25.7 us or 38.5, always the same for one binary, and again in a second invocation.

- Slow: 1c6310ff and 3760b6fd, one binary of a changed tree.
- Fast: d6db4f3a (20ff7597, 9104d7ae), a later binary of the changed tree (f936f925), and both with `--build x86-64`
  (3685607f, 39b6cd07).

In the slow binary and that of d6db4f3a, `diffie_hellman` (10.6 KB, with the ladder in it), `public_key`,
`Point::add_niels` and `Fe::invert` are the same instruction for instruction and lie elsewhere: `diffie_hellman` began 16
bytes into a cache line in the slow one, and 0 or 48 in fast ones. `SafegcdModulus::invert`, which both use, did differ
between those two, since the tree changed it. But the tree was fast once it was linked again after an edit of a crate above
straumr-crypto alone. So the position in the binary is the likely cause. No performance counters were read, so what it
upsets in the CPU is not known, nor whether any CPU but that of bygg has it.

It takes a CPU without AVX-512 IFMA and an unlucky position, which any change anywhere can bring or take away. The portable
code is what the declared target runs, and X25519 is a part of X25519MLKEM768, the first choice of the public profile. It
also means that this bench cannot compare two revisions unless the position is looked at too.

Move: read the counters of a slow and a fast binary (`perf stat`), then see whether an alignment of the loop or a ladder
that is not inlined ends it.

Bench: PARTLY - `brokkr bench key-agreement --group x25519`, kv.us_per_op, shows which kind a binary is. It cannot bring the slow one about.

## PERF-184 - Sorting the serial numbers takes a large part of reading a revocation list

*Paths relative to `crates/straumr-tls/src/`. Seen in a profile on the host bygg on 2026-12-28. The cure is not tried.*

`CertificateRevocationList::from_der` in `x509/crl.rs` sorts the serial numbers, to refuse one that is listed twice and to
find one later. In a profile of `crl-ingest --size 5k-random` at dc496be6, 5,000 random numbers of 16 octets, the sort and
the `memcmp` that it calls were about 40% of the cycles. Since 0dd83ef2 the rest is cheaper, so the share should be larger.
Each comparison follows a slice into the list and calls `memcmp`.

It takes a list of thousands of entries whose numbers are not in order already, as those of a large public CA are not. It is
paid once for each list that is read, and is no slower than it was in earlier versions.

Move: sort pairs of the first eight octets, as a big-endian number padded with zeros, and the slice. That is the same
order, and calls `memcmp` only where the numbers are equal. It takes 8 octets more for each entry while the list is read.

Bench: COVERED - `brokkr bench crl-ingest --size 5k-random`, wall, 8.1 s with 0dd83ef2.

## PERF-185 - Each HTTP/2 request on the Tokio server allocates about 14.8 KB

*Paths relative to `crates/straumr-server/src/`. The total is measured, what it consists of is not.*

`server-reply --protocol h2 --driver tokio` with a buffered reply of 64 bytes allocates 14,795 bytes for each request, in
15 allocations (run 3f65454f, with the code of 8258ffcd). It was 15,138 before that change (0b97fb85). With 64 requests
open at a time the peak was 0.9 MB, about 14 KB for each. So the time of the allocations may be the smaller part of it, and what an
open request holds the larger, for a server with many long replies open, as event streams are.

Which allocation has most of it is not known. A guess is the future of the task that `Conn::start` in `web/h2.rs` spawns
for each request: it holds all of `Job::run`, with every kind of reply that there is.

Move: find the sizes of the single allocations. If it is the future, box the parts that a buffered reply does not need.

Bench: COVERED - `brokkr bench server-reply --protocol h2 --driver tokio --build allocations --requests 64000`, kv.bytes_per_op and kv.peak_bytes. What the bytes belong to needs a count by size, as straumr#109 does, which asks the same of idle connections.
