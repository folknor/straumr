# CPU dispatch and memory audit

The review covered every accelerated kernel and unsafe block in the source,
including tests and non-host targets.

## Dispatch

Build distributable binaries with the baseline CPU. A global native target
can generate unsupported instructions outside any guarded function and can
make a standard feature probe a compile-time constant. The unit test
`build_stays_within_sandy_bridge` fails a test build compiled with any of the
later features it lists unless `STRAUMR_NATIVE_BUILD` declares it native
(see `docs/test-environment.md`).

`src/cpu.rs` uses Rust's OS-aware feature detection. On x86-64 this includes
the XCR0 requirements for AVX (XMM and YMM) and AVX-512 (also opmask and
both ZMM components). On big-endian AArch64 it reports nothing: the Arm kernels
assume little-endian vectors, and that target takes the portable paths.

A kernel runs only on a token, a zero-sized proof that the CPU has the
kernel's features. A token's features are listed once, in the table in
`src/cpu.rs`. The run-time check and the `#[target_feature]` attribute of the
kernel's entry point are both generated from that row, and the compiler checks
the rest: a kernel does not compile if it enables a feature its token does not
prove, or uses an intrinsic its features do not cover. `src/cpu.rs` describes
the two forms a kernel can take. Keys, moduli and sponges carry the token of
the kernel they were made for, so nothing is probed again.

A token requires the whole of its row, and whatever
[rustc implies](https://doc.rust-lang.org/reference/attributes/codegen.html#x86-or-x86_64)
by it: AVX-512F also needs AVX2, FMA and F16C, which rustc enables inside such
a function. This matters for guests with individual CPUID bits hidden. Unit
tests remove each feature in turn, and compare the table of implied features
with the installed compiler.

Unit tests run the known answers of each primitive at every capability level
the host can stand in for, from no features to all of them
(`src/cpu/levels.rs`), and fail if a level the host covers is not routed to the kernel it
should get. The Arm SHA-512 kernel also runs on every other host, over a
model of its instructions in plain Rust. On an AArch64 CPU that has
them the tests compare the model with the instructions. A newer CPU standing in for an older one tests the dispatch
and the arithmetic. That no newer instruction runs there rests on the
compiler's check, and on building for the baseline.

| Source under src | Entry requirements and memory bounds |
|---|---|
| cipher/aes/{mod,soft,x86,x86_wide,arm} | The private backend comes from AES plus SSE2 on x86 or AES plus NEON on Arm. The sealed schedules store 11 or 15 round keys of 16 bytes each. The round count is fixed by the schedule type. Batch entry points check for whole blocks. Single blocks and round inputs have fixed array sizes. |
| cipher/wide_x86 | XMM requires AES, PCLMULQDQ, SSE2 and SSSE3. YMM adds AVX2, VAES and VPCLMULQDQ. ZMM adds AVX-512F and BW. Key expansion captures the supported tier for ECB, CBC, GHASH and fused GCM. Loads and stores are unaligned, with 1, 2 or 4 blocks per vector. Groups shrink for the tail, down to one XMM block. The power table covers eight vectors at the widest width. |
| cipher/{ghash,gcm} | The key's tier builds the reflected key table and runs GHASH. The Arm path needs AES including PMULL and NEON. GCM checks the payload and associated data limits before entering either backend. Whole blocks go to bulk kernels. Tails use bounded local blocks. Fused GCM takes the same typed AES schedule as the block kernels. |
| cipher/{chacha20,poly1305,chacha20poly1305} | ChaCha uses AVX-512F, AVX2, a four-block XMM kernel that requires AVX or SSSE3, or NEON. Short buffers and short tails take the scalar loop. Poly1305 uses the same scalar state on both x86-64 pointer widths. Its vector batches require IFMA or AVX2 and nonempty multiples of 128 bytes. Stitching requires IFMA, an empty MAC buffer and complete 1024-byte groups. The remainder uses the ordinary streaming path. |
| hash/{sha1,sha256,sha512,sha512_arm,sha_hw} | SHA-1/256 require SHA and SSE through SSE4.1, or Arm SHA2 and NEON; without SHA, SHA-256 schedules in XMM and requires AVX or SSSE3. SHA-512 requires AVX2 and both BMI features, plus F and VL for the wider schedule, or Arm SHA3 including SHA2; its XMM schedule requires AVX. Whole 64/128-byte blocks, fixed state arrays and a separate final single block bound the loads. |
| hash/keccak_x4 | AVX2 or AVX-512F. The interleaved permutation borrows exactly 25 × 4 or 25 × 8 words. Absorption checks the rate and leaves room for padding. |
| bignum/ifma, ec/curve25519/ifma | IFMA requires Foundation. Curve25519 also needs VL. Montgomery batches check matching digit widths. Vector transfers copy fixed arrays of eight or four u64 lanes respectively. |
| bignum/safegcd, ec/p256_field | Empty assembly barriers constrain register optimization. They access no memory and issue no optional instructions. |
| zeroize | Exclusive slices provide the extent. Volatile byte stores reach word alignment, whole words stay within the slice, then a byte tail. Spare storage uses MaybeUninit. String erasure leaves valid UTF-8. |
| rng/{mod,linux_getrandom,wasm} | Writable slices supply the pointer and byte count to the platform RNG or host import. Linux handles short reads and EINTR and rejects zero or oversized progress. The syscall assembly declares register inputs, outputs and clobbers. The test writer uses the supplied remaining buffer. |
| tls/signer | poll receives one live repr(C) pollfd. The token now shares an OwnedFd across clones. A raw descriptor borrowed only until the next resume could be recycled while safe code still held a token. A retained token delays close. The device test reads the original byte after dropping the operation. |

## Secret-dependent work

The Sandy Bridge record path uses AES-NI and carryless multiplication,
ChaCha add/XOR/rotate rounds (four blocks at a time in XMM, scalar for short
input) and fixed-width scalar Poly1305 arithmetic.
Software AES uses Boolean S-box circuits and software GHASH uses 128
masked steps. GHASH and Poly1305 use the shared mask barrier in
`src/ct/barrier.rs`. Tag comparisons scan the full fixed tag. SHA-2 and Keccak
index by round and message position. ML-KEM uses reciprocal arithmetic,
re-encryption and masked selection on decapsulation.

Secret EC multiplications use ladders or full table scans. Scalar sampling
uses the constant-time range check. RSA private powers use width-bounded
loops, masked window selection and a public-key result check. Keys with
prime factors also use base blinding. Keys built from the modulus and
exponents alone lack the factors needed by this blinding implementation.
Variable-time public verification, parsing, public lengths, sampling retries
and final success/failure are outside that claim. The release disassembly
spot check included division in AES expansion (word index modulo key width)
and Montgomery reduction (limb counts). This is a source review and selected
machine-code checks, without a compiler-level constant-time proof, a timing
or taint study, or execution on Arm, Windows or Wasm.

## Hardware run

The commands, the fixtures and the converter below are in the repository and not in
the published package. The figures are of the build of that time.

From the workspace root, set `RUSTFLAGS=-Ctarget-cpu=x86-64` before running
`brokkr test -p straumr-tls --release cpu_`, `tls_gcm_dispatch` and
`public_versions` as separate filters. The all-feature release test
executables were built locally. All three fingerprints had that baseline.
The two machines used the same binaries. On the Xeon the fixture root
`STRAUMR_TEST_ROOT` pointed to the copied crate directory containing
`testdata/wycheproof`. See the [test environment](../../docs/test-environment.md)
for current fixture and scratch settings.

With `STRAUMR_EXPECT_XMM=1` on the Xeon, `tls_gcm_dispatch` checked the
baseline and recorded completion inside the fused kernel for both seal
and open of TLS 1.2 and 1.3 records. Each processed 1,024 whole blocks
at one block per vector. The matching unit binary on both machines had
SHA-256 `0e43f722b0be5a263b909ab8fa1aa63ef1d3d10f2bd8427defdb3984db0fb4ff`.
`objdump -d -C` shows AESENC and PCLMUL instructions in both
`wide_x86::xmm::gcm::<10, ...>` specializations. The Ryzen ran the ZMM
kernel. Both hosts also negotiated each version separately with example.com
using configured trust roots and received HTTP 200.

| Processor | TLS 1.2 pairs/s | TLS 1.3 pairs/s | AES-128-GCM MiB/s | ChaCha20-Poly1305 MiB/s |
|---|---:|---:|---:|---:|
| Xeon E5-1650 | 1750.3 | 1534.1 | 1152.0 | 314.2 |
| Ryzen 9 9950X3D2 | 3273.4 | 3928.8 | 17672.1 | 5223.6 |

Medians of three two-second runs per metric on shared, unpinned machines.
Local results varied substantially with load. Each full handshake uses
fresh in-memory client and server connections, X25519, a verified P-256
identity, AES-128-GCM and no resumption. The AEAD unit benchmark seals
16 KiB in place with five bytes of AAD and distinct nonces, reusing the
expanded key. It includes the unit-test dispatch instrumentation.
The Xeon's ChaCha20-Poly1305 figure predates the XMM ChaCha kernel.
After measurement we checked vector counts, removed unused curve accessors
and updated comments. The dispatch evidence above is from the final build.

`STRAUMR_TEST_CPU` holds a unit-test process to one capability level; the
level tests above need no mask. Integration tests link production
dispatch. The retained corpus is `testdata/wycheproof/`, regenerated by
`tools/wycheproof/convert.py`. Filtered headers retain the upstream count
alongside the checked local count.
