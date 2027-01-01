# Runtime CPU dispatch and baseline target

## RSA work limits

Parsing and signature verification apply separate bounds. Sizes are in bits.

| Boundary | Minimum modulus | Maximum modulus |
|---|---:|---:|
| Default RSA parser (`ModulusSizes::DEFAULT`) | 1024 | 16384 |
| Every size that the parser can be told to take (`ModulusSizes::SUPPORTED`) | 256 | 16384 |
| Standalone JOSE PS256 | 2048 | 16384 |

Whatever sizes a caller takes, a public exponent has at most 256 bits and a private key
at most eight primes. A caller that verifies for strangers wants a lower ceiling
than the parser's, to bound the cost. `SignaturePolicy` of `straumr-pki` has one.

## Dispatch

Every CPU on which the process can run must support the features reported
at detection for the lifetime of the process. This includes migration between
cores and VM hosts. Expose a stable common feature set or restrict scheduling
before starting the process. Detection is cached and a key can move between
threads with its original capability tokens. `straumr_crypto::kernels`
reports the dispatch choices for the current profile, by the instruction set that
each kernel needs.

Build distributable binaries with the baseline CPU. A global native target
can generate unsupported instructions outside any guarded function and can
make a standard feature probe a compile-time constant. The unit test
`build_stays_within_sandy_bridge` fails a test build compiled with any of the
later features it lists. It also compares Cargo's complete set of enabled target
features for the test build to the output of its own compiler for the target
with the Sandy Bridge CPU. These checks apply unless `STRAUMR_NATIVE_BUILD` declares it native
(see [test environment](https://github.com/folknor/straumr/blob/main/docs/test-environment.md)).

`src/cpu.rs` uses Rust's OS-aware feature detection. On x86-64 this includes
the XCR0 requirements for AVX (XMM and YMM) and AVX-512 (also opmask and
both ZMM components). On big-endian AArch64 it reports nothing: the Arm kernels
assume little-endian vectors, and that target takes the portable paths.
The crate supports the AArch64 targets whose ABI passes vectors in registers, so a kernel
may use NEON whatever the build enables. No module asks for it when it is compiled, and a
kernel still asks for its token when it runs.

A kernel runs only on a token, a zero-sized proof that the CPU has the
kernel's features. A token's features are listed once, in the table in
`src/cpu.rs`. The run-time check and the `#[target_feature]` attribute of the
kernel's entry point are both generated from that row, and the compiler checks
the rest: a kernel does not compile if it enables a feature its token does not
prove, or uses an intrinsic its features do not cover. No kernel has an `unsafe`
block, in which such an intrinsic could hide: vectors are read and written through
references to whole arrays. `src/cpu.rs` describes the two forms a kernel can take.

A state holds the kernel it was made with, and the proof that it can run. That goes for
keys, moduli, authenticators, digests and the pads of HMAC alike, and for a request of
parallel SHAKE streams as a whole. Whoever makes one asks the CPU, and whoever goes on
with it does not, a clone or a resumed HMAC included. What is held is the best kernel of
that CPU. ChaCha20, Poly1305 and SHA-512 also choose by the length of each piece of input.
There the token that is held proves the weaker kernels too. In tests, make every state
inside the capability level being exercised.

A token requires the whole of its row, and whatever
[rustc implies](https://doc.rust-lang.org/reference/attributes/codegen.html#x86-or-x86_64)
by it: AVX-512F also needs AVX2, FMA and F16C, which rustc enables inside such
a function. This matters for guests with individual CPUID bits hidden. Unit
tests remove each feature in turn, and compare the table of implied features
with the installed compiler.

Unit tests run the known answers of each primitive at every capability level
the host can stand in for, from no features to all of them
(`src/cpu/levels/profiles.rs`), and fail if a level the host covers is not routed to the kernel it
should get. The Arm SHA-512 kernel also runs on every other host, over a
model of its instructions in plain Rust. On an AArch64 CPU that has
them the tests compare the model with the instructions. A newer CPU standing in for an older one tests the dispatch
and the arithmetic. That no newer instruction runs there rests on the
compiler's check, and on building for the baseline.

| Source under src | Entry requirements and memory bounds |
|---|---|
| cipher/aes/{mod,soft,x86,x86_wide,arm} | The private backend comes from AES plus SSE2 on x86 or AES plus NEON on Arm. The sealed schedules store 11 or 15 round keys of 16 bytes each. The round count is fixed by the schedule type. Batch entry points take slices of whole blocks. Single blocks have a fixed array size. |
| cipher/wide_x86 | XMM requires AES, PCLMULQDQ, SSE2 and SSSE3. YMM adds AVX2, VAES and VPCLMULQDQ. ZMM adds AVX-512F and BW. A GCM key takes the widest supported tier for GHASH and the fused loop when it is made. The AES key below it holds only the backend of its blocks, which is all that CBC and the separate GCTR loop use. Loads and stores are unaligned, with 1, 2 or 4 blocks per vector. Groups shrink for the tail, down to one XMM block. The power table covers eight vectors at the widest width. |
| cipher/gcm, with ghash below it | The key's tier builds the reflected key table and runs GHASH. The Arm path needs AES including PMULL and NEON. GCM checks the payload and associated data limits before entering either backend. Whole blocks go to bulk kernels. Tails use bounded local blocks. Fused GCM takes the same typed AES schedule as the block kernels. |
| cipher/{chacha20,poly1305,chacha20poly1305} | ChaCha uses AVX-512F, AVX2, a four-block XMM kernel that requires AVX or SSSE3, or NEON. Short buffers and short tails take the scalar loop. Poly1305 uses the same scalar state on both x86-64 pointer widths. Its vector batches require IFMA or AVX2 and take groups of 128 bytes. Stitching requires IFMA and complete 1024-byte groups, and its type an empty MAC buffer. The remainder uses the ordinary streaming path. |
| hash/{sha1,sha256,sha512} | SHA-1/256 require SHA and SSE through SSE4.1, or Arm SHA2 and NEON; without SHA, SHA-256 schedules in XMM and requires AVX or SSSE3. SHA-512 requires AVX2 and both BMI features, plus F and VL for the wider schedule, or Arm SHA3 including SHA2; its XMM schedule requires AVX. Whole 64/128-byte blocks, fixed state arrays and a separate final single block bound the loads. |
| hash/keccak/batch | AVX2 or AVX-512F. The interleaved permutation borrows exactly 25 × 4 or 25 × 8 words. The types fix the rate, and a message that leaves no room for padding does not compile. hash/batches gives the lanes their streams. A last batch that is not full leaves lanes idle, and one stream alone takes the scalar permutation. |
| bignum/ifma, ec/curve25519/ifma | IFMA requires Foundation. Curve25519 also needs VL. Montgomery batches check matching digit widths. Vector transfers copy fixed arrays of eight or four u64 lanes respectively. |
| ct/barrier | x86-64 and AArch64 use empty assembly to constrain register optimization. Other targets use `core::hint::black_box` as a best-effort barrier. |
| `straumr_base::wipe` | Wipes what is in memory, for every module here. Exclusive slices provide the extent, which is filled at once and then given to an empty block of assembly that may read it. Other platforms than x86-64 and AArch64 take volatile stores: bytes up to word alignment, whole words within the slice, then a byte tail. Spare storage uses MaybeUninit. String erasure leaves valid UTF-8. |

## Secret-dependent work

The Sandy Bridge record path uses AES-NI and carryless multiplication,
ChaCha add/XOR/rotate rounds (four blocks at a time in XMM, scalar for short
input) and fixed-width scalar Poly1305 arithmetic.
Software AES uses Boolean S-box circuits. Software GHASH separates
coefficients into four lanes and uses widening integer multiplication.
Like Poly1305, it assumes that multiplication takes constant time at the
chosen word size. The 64-bit path handles four bits of one factor per product
separately to keep carries within lanes. It and Poly1305 use the mask barrier in
`src/ct/barrier.rs`. Tag comparisons scan the full fixed tag. The search for
the last byte that is not zero (`src/ct/last_nonzero.rs`), with which TLS 1.3 finds
the end of its padding, reads the whole buffer, and until it has its verdict its work
and its addresses depend on the public length of that buffer alone. SHA-2 and Keccak
index by round and message position. ML-KEM uses reciprocal arithmetic,
re-encryption and masked selection on decapsulation.

Secret EC multiplications use ladders or full table scans. Scalar sampling
uses the constant-time range check. RSA private powers use base blinding,
width-bounded loops and masked window selection, and each result is checked with the
public exponent. The inverse of each blinder, and those among the factors of a key, take a
number of masked steps that follows from the width of the modulus (`src/bignum/safegcd.rs`).
A private key always has its factors. A key of which two have a divisor in common is refused.
The factors of a key that is read are not tested for being prime, those of a generated one are.
No result is released that does not give its input back under the public exponent, whatever the
key. That says nothing about the factors.
Variable-time public verification, parsing, public lengths, the verdicts on the parts of a key,
sampling retries and final success/failure are outside that claim. ML-DSA signing scans whole
polynomials. A signature shows how many candidates were rejected before it, and an error
that the search for one was given up. The expansion of an ML-DSA seed samples by
rejection and is outside the claim. These claims describe
source-level control flow and memory access. Compiler transformations can affect timing.

The ignored `memcheck` tests look at compiled code. On Linux x86-64 they mark keys,
seeds, signing randomness, messages and plaintexts as uninitialized memory and run the
operations under Valgrind Memcheck, which reports a conditional jump or an address that
depends on such memory. They cover HMAC and its key derivations, AES-GCM,
ChaCha20-Poly1305, AES-CBC and its padding, the search for the last byte that is not
zero, ECDSA, ECDH, X25519, ML-KEM, ML-DSA signing, and making and using RSA keys. The
sources call `ct::declassify` where a value becomes public, and there the marks end. The
tests also ask Memcheck whether selected inputs, intermediate values and results carry
marks where they should. That does not establish that every secret reached every
operation that should have used it.

A pass means that Memcheck reported nothing on the paths that these inputs took in this
optimized build of the unit tests. The tests select kernels up to `haswell` at run time, or
up to a lower level in `STRAUMR_TEST_CPU`. One that has more is refused. Levels that choose the same kernels share a run. This limit
does not restrict the instructions the compiler emits for the test binary. Build for
`-Ctarget-cpu=x86-64`, as the sweep `crypto-baseline-cpu` of `brokkr.toml` does, so a
native build setting cannot introduce instructions that Valgrind cannot execute. A build with features beyond Sandy Bridge is refused.

The tests measure no time. Memcheck does not report a conditional move or an instruction that takes longer
for some operands only because these are marked, and it cannot tell whether a value was
rightly declared public. A pass says nothing about other builds, the wider and the Arm
kernels, what `straumr-tls` does with secrets, or reading keys from DER.

The IFMA Montgomery kernel accepts up to 6654 modulus bits and 6656 bits
of limb storage. Paired operations allow 3326 bits per factor, enough for
balanced RSA-6144. RSA-8192 uses the portable path for the full modulus
and can still use separate IFMA calls for its 4096-bit factors.

`STRAUMR_TEST_CPU` holds a process with the unit tests of this crate to one
capability level; the level tests above need no mask. `STRAUMR_EXPECT_CPU` fails them unless the
CPU has exactly the features of a level, for a run on the real machine. The tests of `straumr-tls`
link production dispatch, which knows no levels, but for a build with
`--cfg straumr_probe`. There `src/probe.rs` lets `tests/probe.rs` of `straumr-tls`
run handshakes and records at a lesser CPU and see which AES-GCM kernel they used. No feature turns that on,
and a published crate is never built with it unless somebody passes the flag.
The retained corpus is `testdata/wycheproof/`, regenerated by
`tools/wycheproof/convert.py`. Filtered headers retain the upstream count
alongside the checked local count.
