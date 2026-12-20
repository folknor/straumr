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
