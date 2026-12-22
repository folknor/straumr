# W6 ML-DSA

Chain for the ML-DSA item in `notes/post-quantum-plan.md`. Update the state
after each link. Move lasting contracts into the crate and remove this note
when W6 closes. Design spar with 01a29f30-a5ff-7ab1-a86f-cac2823086af.

## Decisions for the primitive

One runtime ParameterSet binds each PrivateKey and PublicKey. TLS and X.509
already select algorithms at runtime. A family of generic key types would
need a second dispatch layer. Derive widths and sizes from one table. The
public key owns bytes and tr. The private key shares one immutable allocation
across clones and prepares A and the transforms of s1, s2 and t0 once. A is
16, 30 or 56 KiB. Verification expands a single entry at a time, since each
entry is used once. Heap arrays keep stack use independent of matrix size.

Keep the seed when known and the canonical expanded form for raw export.
Generate and import through the same computation of t, low bits, public key
and tr. Expanded import checks coefficient ranges and recomputes t0 and tr.
K has no independent check in that form. Authenticate stored keys separately.
For both, regenerate and compare *every* expanded byte including K. A seed
has no intrinsic set. The OID selects the expansion and any supplied public
key must agree. Export seed when known. Require absent parameters, exact
tags, sizes and complete DER, version zero without public field or one with
implicit aligned public field, no attributes. The shared parser also permits
explicit public fields for older EC encoders. Keep that out of ML-DSA.

Sign and verify pure ML-DSA. The public operation frames an empty context.
Only vector tests supply contexts, preformatted input, mu or fixed randomness.
Require a cryptographic RNG, propagate partial fill failures and guard secrets
including the random buffer from allocation. No new kernels. Ring coefficients,
ordinary transforms and inverse-Montgomery products have distinct types.
Only a product accumulator may enter the rescaling inverse.

### Timing boundary

Keep all unpublished commitments private, even those of rejected attempts.
SampleInBall uses two SHAKE256 blocks including signs. Each round scans
candidate bytes and coefficient destinations in public order, even after a
match or exhaustion. Fail on exhaustion. Compute all three norm tests and
dense hints before releasing one aggregate decision. Only then can accepted
hint positions drive sparse encoding. Retry count, exhaustion and signature
are observable. The cap of 821 follows the July 2026 proposed correction to
FIPS 204 Appendix C. The last mask nonce fits in 16 bits (821 × 7 − 1).
This is a fixed-work claim per signing attempt. No fixed total latency,
no physical leakage claim. Key import and generation are separate. Rejection
in eta sampling reveals acceptance positions, independent of the accepted
values under uniform XOF output. Matrix sampling depends on public rho.

## Keys and X.509 after link 2

The primitive owns the RFC 9881 OIDs. The registry has a separate AlgorithmId
for each set. Raw verification and policy both require the exact set. PEM and
PBES2 import pass the original PKCS#8 through the strict ML-DSA decoder.
CertSigner uses OsRng for ML-DSA. External issuance takes the complete TBS
and a raw signature. Certificate::loopback_mldsa_with_rng uses the caller's
RNG for the seed, serial and signature.

An offline CertificatePolicy can opt in through SignaturePolicy::permit.
That enables both uses because an offline leaf is admitted under Handshake.
The comparison against x509-limbo does this and pins all six RFC 9881
verdicts, including the three leaf errors. The public and private profiles
still exclude every set. ML-DSA has no TLS scheme or local SigningKey.
An external device cannot change that. The profile tests exercise real
ML-DSA keys as leaves, intermediate and root authorities and OCSP responders.

Check forbidden bits on the subject even when a permitted bit is present.
Role checks still require the relevant usage. A direct ML-DSA OCSP signer
needs digitalSignature or nonRepudiation when usage is present. An issuer
authorizing a delegate needs keyCertSign. The issuer's certificate decides
this outside the signature cache, which identifies only the key. Bare issuer
SPKI callers establish usage themselves. Classical direct issuer behavior
is unchanged so existing platform revocation checks keep their coverage.

## Remaining links

3. **TLS 1.3 and profiles.** Start here with the handshake and profile
   decisions below. Verify current scheme assignments before binding the three
   schemes in find_by_tls_scheme. Match the exact leaf and offered scheme.
   Carry CryptoRng through local signers and reserve entropy in SigningSeed
   for both roles (currently RSA only). External signers receive the complete
   CertificateVerify content. Its TLS context string stays in that message.
   Use empty FIPS context. Support CertificateRequest, client authentication
   and fragmented ML-DSA-87 chains. Refuse in TLS 1.2 including mixed offers
   and chain checks. Keep chain advice separate from handshake permissions.
   **Profiles and proof of use.** Resolve the W4 policies for both roles.
   Add P-384 or ML-DSA and ML-DSA only to PRIVATE. Preserve narrowing,
   trust contracts and issuer constraints. Enforce restrictions on the
   chosen path and actual signature. Expose evidence of the negotiated
   authentication. Test PUBLIC, PRIVATE, mixed paths and refusal matrices.
4. **Qualification.** Fuzz the raw, signature, DER and integrated decoders
   through devtools. Require OpenSSL peers with support in qualification,
   including Windows, and handshake both directions with and without client
   certificates. Run baseline hardware on real Sandy Bridge and AVX2 without
   AES-NI. The existing avx2-only mask includes AES and PCLMUL. Coordinate a
   separate CPU level with its owner for shared dispatch tests. Record the
   evidence before closing W6.

## Link 1 qualification

The new `straumr_tls::mldsa` module owns the primitive and both key
containers. No registry, profile or handshake changes in this link.
The three-set CPU suite uses a short sample. The full checkout test reads
`testdata/mldsa/full.bin` through the fixture resolver. Regenerate both
from the crate root with
`python3 testdata/mldsa/convert.py ../../research/rscrypto/testdata/mldsa`.
The generator checks the 15 original JSON digests. It converts the
HashML-DSA groups to formatted messages with independent Python hash
functions. They exercise the internal primitive only. The RFC test pins
the hashes of 12 DER encodings. The local instrument imports those examples
and the three inconsistent keys directly from the research checkout.

Run all the instruments on Linux x86-64 with Valgrind and the local RFC
files using

```sh
RUSTFLAGS=-Ctarget-cpu=sandybridge brokkr test -p straumr-tls --sweep all --release mldsa:: --timings
```

This needs a baseline build. With the local native flags, Valgrind 3.27.1
stopped on a ZMM store in the address control. The trace marks K, all three
secret transform buffers and rnd undefined. It requires both a first-try
signature and one with multiple rejections per set. The two independent
positive controls must produce the expected Memcheck diagnostics. The
checker follows executed branches and addresses in an instrumented release
build. It cannot establish timing across compilers or processors.

On each real server run the following without requiring the ignored
instruments, the research checkout or Valgrind. Keep the baseline flags
even on AVX2, and require OpenSSL 3.5 or newer.

```sh
RUSTFLAGS=-Ctarget-cpu=sandybridge brokkr test -p straumr-tls --sweep all --release mldsa::vectors
RUSTFLAGS=-Ctarget-cpu=sandybridge brokkr test -p straumr-tls --sweep all --release mldsa::tests::openssl
```

On this Linux x86-64 host the Sandy Bridge release run passed all 15
tests with rustc 1.102.0-nightly (61893d563), OpenSSL 3.6.5 and Valgrind
3.27.1. That covers 615 ACVP and 1,138 Wycheproof cases, RFC imports,
the small stack, decoder mutations, exhaustive rounding and the checker
with both controls. OpenSSL generated keys, derived public keys, verified
our signatures and signed for our verifier. Its deterministic and supplied
nonzero randomness signatures matched byte for byte through try_sign.

I inspected the uninstrumented `libstraumr_tls-7cf83459b0a220c6.rlib`
from that target with `objdump -dC`. The challenge reads candidate bytes
sequentially and selects destinations with masks. The transforms loop on
public indices. In sign_mu the division is on matrix dimensions. Norm
results accumulate through the hint-weight comparison before the retry
branch. Sparse position stores occur on the success path. This review
covers those sites in one build. Repeat it when changing the compiler,
flags or arithmetic.
