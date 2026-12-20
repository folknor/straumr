# Runtime dispatch

Build for the baseline target. CPU-specific code belongs inside guarded
kernels. A global compiler setting such as `-C target-cpu=native` may emit
instructions outside those kernels.

## Guard inventory

* `cpu.rs` probes x86-64 CPUID leaves 1 and 7 after excluding SGX and
  non-SSE targets. XGETBV requires XSAVE, OSXSAVE and AVX. AVX2, VAES and
  VPCLMULQDQ require XMM and YMM OS state. AVX-512 also requires opmask and
  both ZMM state components. BW, VL and IFMA require Foundation. The probe
  suppresses Intel BMI reports without usable AVX.
* `cipher/aes/mod.rs` selects AES-NI with SSE2 or Arm AES with NEON.
  `aesni.rs` and `aes_arm.rs` consume that selection. The wide x86 entry
  points check the requested tier against detection. XMM needs AES, SSE2,
  SSSE3 and PCLMULQDQ. YMM adds AVX2, VAES and VPCLMULQDQ. ZMM adds
  AVX-512F and BW. `gcm.rs` retains the chosen tier and computes the
  hardware table only with that tier present. `clmul.rs` supplies the
  single product and Arm PMULL path. Tests compare ECB, CTR, CBC for key
  storage, GHASH and fused GCM against portable implementations.
* ChaCha20 selects AVX-512F, AVX2 or NEON. Poly1305 selects AVX-512IFMA
  or AVX2. The combined ChaCha20-Poly1305 kernel requires the IFMA
  accumulator. Length and streaming tests compare against scalar results.
* SHA-1 and SHA-256 check SHA, SSE2, SSSE3 and SSE4.1 on x86. SHA-512
  checks AVX2, BMI1 and BMI2, plus AVX-512F and VL for the wider kernel.
  ARM SHA-1 and SHA-256 check NEON and SHA2. SHA-512 checks SHA3 too.
  Parallel Keccak uses AVX2, AVX-512F or Arm SHA3. Tests include
  `x86_kernels_match_portable` and the Keccak permutation comparisons.
* Multiprecision IFMA entry points require Foundation and IFMA. Curve25519
  additionally requires VL. The field and inverse barriers in
  `ec/p256_field.rs` and `bignum/safegcd.rs` execute no instructions.
* Other unsafe code handles volatile erasure, Linux entropy syscalls,
  platform entropy APIs, descriptor polling and test fixtures. These
  operations have no optional CPU extension requirement. The crate denies
  unsafe code outside explicitly marked scopes.

## Exercising dispatch

Set `STRAUMR_TEST_CPU=portable` or `STRAUMR_TEST_CPU=sandybridge` before
starting a brokkr unit test process. The mask only removes detected
capabilities. The latter preserves the XMM AES/GHASH tier where supported.
The mask applies to the unit-test build, not to production libraries linked
by integration tests. The test `cpu_profile_tier` checks the selected tier.
Actual execution of a hardware kernel still requires a suitable host.

## Source inventory

Counts are lexical, before macro expansion, with tests and all architectures
included. The table records the CPU feature boundary for each file. It does
not establish the memory safety of the pointer operations.

| File under src | Unsafe blocks | Target attributes | Dispatch or operation |
|---|---:|---:|---|
| `bignum/ifma.rs` | 5 | 8 | run, pow_public_u64 and normalize test check enabled() |
| `bignum/safegcd.rs` | 1 | 0 | Compiler barrier only |
| `cipher/aes/aes_arm.rs` | 12 | 12 | Hardware backend selected with Arm AES and NEON |
| `cipher/aes/aesni.rs` | 7 | 8 | Hardware backend selected with AES and SSE2 |
| `cipher/aes/mod.rs` | 12 | 0 | Private backend discriminator stored by key setup |
| `cipher/aes/wide_x86.rs` | 115 | 7 | Tier dispatch and GHASH table setup as described above |
| `cipher/chacha20.rs` | 24 | 3 | simd512, simd or neon supported() before keystream and tests |
| `cipher/chacha20poly1305.rs` | 2 | 1 | stitch_ready() before entering stitched_avx512 |
| `cipher/clmul.rs` | 24 | 23 | GCM tier or clmul::supported(), including direct tests |
| `cipher/gcm.rs` | 9 | 0 | Stored hardware tier, test_cap::caps or clmul::supported() |
| `cipher/poly1305.rs` | 19 | 2 | IFMA and AVX2 supported() before block dispatch |
| `cpu.rs` | 5 | 1 | CPUID on x86-64, XSAVE and OSXSAVE before XGETBV |
| `ec/curve25519/ifma.rs` | 27 | 4 | cpu_has_ifma() at kernel entry |
| `ec/p256_field.rs` | 1 | 0 | Compiler barrier only |
| `hash/keccak_x4.rs` | 16 | 3 | supported2, supported or supported8 asserted on entry |
| `hash/sha1.rs` | 4 | 0 | sha1_supported() for dispatch and direct tests |
| `hash/sha256.rs` | 4 | 0 | sha256_supported() for dispatch and direct tests |
| `hash/sha512.rs` | 12 | 5 | SHA-512 backend probe and matching direct test guards |
| `hash/sha_hw.rs` | 12 | 5 | SHA probes above for single and multi-block paths |
| `rng/linux_getrandom.rs` | 7 | 0 | Architecture-specific syscall ABI and test writes |
| `rng/mod.rs` | 3 | 0 | Platform entropy API and file descriptor test |
| `rng/wasm.rs` | 1 | 0 | Host entropy import |
| `tls/connection.rs` | 1 | 0 | Test file descriptor borrow |
| `tls/signer.rs` | 2 | 0 | Platform polling and descriptor API |
| `zeroize.rs` | 12 | 0 | Volatile memory accesses, slice and container handling |
| Total | 337 | 82 | |
