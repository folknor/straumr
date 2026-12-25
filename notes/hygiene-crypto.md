# Hygiene findings: the cryptography of straumr-tls

Everything whose fix lands in the primitives of `straumr-tls`: ciphers, hashes,
randomness, constant time, wiping, CPU dispatch, big integers, curves, RSA and
the lattice schemes, with their vectors.

These are the readings of hunters, not verified, and may be wrong. Where several
reported one mechanism, each account is kept, also where they disagree. Inside
an account, "this scope" is what that hunter was given to read, and a number in
square brackets is a question of the hunt's brief.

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

---

## CRY-001 - Even without `getrandom`, the Linux system call is a copy of a dependency

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`linux_getrandom.rs` holds 414 lines of assembly for four architectures. `rustix`
is already an unconditional dependency of this crate on Unix, for `event`, and has
`rustix::rand::getrandom` behind its `rand` feature, for every Linux architecture
and for Android. The file's own comment on `r7` says that it repeats the
workaround of `rustix` and `linux-raw-sys`. `notes/todo.md` lists this as an idea.
It is listed here because the existing dependency removes the usual reason
against it.

The same file states ENOSYS, EINTR and the syscall numbers itself, and
`urandom_fd_is_cloexec` in `rng/mod.rs` declares `fcntl` by hand with the comment
that no libc dependency is wanted. `rustix::io::fcntl_getfd` is that without a libc.

Enforceable: with finding SHR-002's rule.

## CRY-002 - The targets with an OS entropy source are listed again and again

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*
*The list of supported targets is written many times.*

In `linux_getrandom.rs` the predicate "x86_64 or aarch64 with 64-bit pointers, arm,
riscv64" appears about ten times: on the function, on its loop, on the stub, on two
error variants, on four tests, in the module text. "`OsRng` exists" (`unix`,
`windows`, `wasm32` with `unknown`) is spelled in `rng/mod.rs` twice,
in `tls/config.rs` three times, one of them with a comment that it "matches the
targets for which `rng::OsRng` is defined".

The copies have not diverged, but they are incomplete, see finding CRY-005. Move: one
`cfg` on a `mod imp` (or `cfg_if`-like selection) and an `OsRng` that exists on every
target, returning `RngError::Unavailable` where there is no source. Then
`try_os_entropy` needs one body and `Common::default` no `cfg` at all.

Enforceable: with `OsRng` unconditional, there is nothing left to restate. For the
architecture list, module-level `cfg` does the same.

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`any(unix, windows, all(target_arch = "wasm32", target_os = "unknown"))` is in `tls/config.rs` three times (once negated) and in
`rng/mod.rs` twice (once negated). A comment says "matches the targets for which `rng::OsRng` is defined". A new
target needs all of them changed, and if one is missed the build falls back to "no source" at run time: `build` then fails with
`MissingEntropySource` on a platform that has one. Move: `rng::platform_source() -> Option<Arc<dyn EntropySource>>`
beside `OsRng`, and the `EntropySource` impl there too. Enforced by: a textlint for that predicate outside `rng/`.

## CRY-003 - An entropy error names neither its source nor its subject

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`RngError` in `rng/mod.rs`:

- `Os(i32)` prints `OS entropy failed (error 2)`. The number is not explained, and
  it does not say what failed. On the fallback path the subject is known and thrown
  away: `open_seeded` can fail on `/dev/random` (the seed) or on `/dev/urandom`, by
  open or by read, and `try_fill_bytes` keeps only the errno. An operator in a
  chroot sees "error 2" and not "`/dev/random` is missing".
- An `io::Error` without an errno, such as `UnexpectedEof` from a device that is
  really a file, becomes `Unavailable`, "entropy source unavailable".
- `rng/wasm.rs` puts the embedder's own status into `Os` too. Status 1, which the
  example in the same file returns, prints as if it were errno 1.
- `ProcessPrngFailed` names a function of the platform, the others name none.

Move: a variant for the device path with the `io::ErrorKind` or errno, and a
separate `Host(i32)`. Show the system's text for an errno (`io::Error::from_raw_os_error`
does that; the crate has `std`).

Enforceable: the separation by the type. The quality of the text only by a test
that lists the messages.

## CRY-004 - The cached `/dev/urandom` descriptor trusts the rest of the process

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`URANDOM` in `rng/mod.rs` keeps one open file for the life of the process. A host
program that closes all descriptors, as daemonizing code does, and then opens
something else can leave that number pointing at another file. `urandom_fill` would
read "random" bytes from it and report success. Safe Rust cannot do that, but this
library runs in other people's programs, C included, and nothing checks the
identity of the file. Here safety rests on what the host happens not to do.

It affects only the fallback: unsupported Linux architectures, Android, the BSDs,
kernels without the call. Move: SHR-002 or CRY-001 makes the fallback nearly
unreachable. If it stays, compare device and inode before use, or open per draw.

Enforceable: a test that closes the descriptor could pin the check, no lint can.

## CRY-005 - The branches for targets without an entropy source cannot be reached

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`rng/mod.rs` has a second `try_os_entropy` for targets such as `wasm32-wasip1`, and
`tls/config.rs` a `rng: None`. But `x509/signer.rs`, `x509/identity.rs` and
`rsa/jose.rs` name `crate::rng::OsRng` without a `cfg`. On such a target the name
does not exist, so by reading the crate does not compile there. The branches,
their documentation and the promise that RSA degrades there describe a build that
cannot exist.

The wasm backend that does exist (`rng/wasm.rs`, and `host_fill.rs` with about 400
lines) is also in no check: no `[[lint_sweep]]` names a wasm target, and
`docs/security.md` says only that some other targets are type-checked by hand.

Move: decide which targets are meant. Either an unconditional `OsRng` as in
finding CRY-002 with a sweep for `wasm32-unknown-unknown` and `wasm32-wasip1`, or remove
the branches.

Enforceable: yes, by a `[[lint_sweep]]` for each target claimed.

## CRY-006 - Signing reaches for the operating system's randomness by itself

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*
*Ambient `OsRng` in signing code that has no failure path of its own.*

The configuration of a connection injects entropy (`EntropySource`), and
`salt_from` in `rsa/private_op.rs` says that an injected source governs everything.
These still reach for the system's:

- `CertSigner::sign` in `x509/signer.rs` (ML-DSA), with no variant that takes a
  source.
- `ambient_salt` in `rsa/private_op.rs`, through `rng::try_os_entropy`, for
  `sign_pkcs1v15` and `sign_with_public_salt`.

The second degrades instead of failing: with no entropy the blinding salt is zero.
It does report `EntropyUnavailable`, so it is not silent. But the reason written at
`try_os_entropy` is that the callers are infallible, "deliberately not a `Result`",
while `sign_pkcs1v15` returns a `Result` and has an `Entropy` variant in its error
type. The contract and the caller no longer agree. The convenience functions that
name `OsRng` beside a `_with_rng` sibling (`x509/identity.rs`, `Ps256Signer::sign`)
are fine.

Move: `CertSigner::sign` takes the source, and an RSA private operation without
entropy fails.

Enforceable: a textlint that lists the files which may name `OsRng`.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*RSA signing reaches for the operating system by itself.*

`sign_pkcs1v15` and `PssSpec::sign_with_public_salt` draw the blinding salt with
`ambient_salt()`, which calls the OS and falls back to zero. `CertSigner::sign`
uses them, and calls ML-DSA with a hard-wired `OsRng`. `Ps256Signer::sign` does the
same but has `sign_with_rng` beside it.

So issuing a certificate cannot be given an entropy source, although a TLS
connection can (`EntropySource`), and the fallback to a zero salt cannot be
exercised by a test, because the failure cannot be injected. `sign_pkcs1v15`
returns `Result` and could report the failure; it logs and goes on instead. The
result of an unlucky boot is thus different per path: with a source the signature
fails, without one it is made with weaker blinding.

Make the source a parameter everywhere and let `CertSigner` take one. Enforceable
by a textlint: no `OsRng` or `try_os_entropy` in `rsa/`, `ec/`, `mldsa/`, `mlkem/`
outside tests and `rsa/jose.rs`.

The doc of `rng::try_os_entropy` says its callers "sit inside infallible key
constructors". Keys hold no salt any more, and both callers return `Result`.

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*One draw of randomness cannot be handed in.*

`CertSigner::sign` with ML-DSA uses `crate::rng::OsRng`. `loopback_mldsa_with_rng` therefore cannot use `self_signed_with_extensions` and goes
through `prepare`, `try_sign` and `finish` by hand, while `loopback_server_with_rng` beside it uses the normal way. The rustdoc
points others to the same detour. RSA and ECDSA are deterministic here (with the blinding aside). Move: `CertSigner::MlDsa(&key, &mut dyn CryptoRng)` or
`sign_with(rng)`. Enforce: the signature. Otherwise this scope is clean: the clock is always passed in, and nothing reads the
environment, the working directory or a file.

## CRY-007 - Four ways to wipe in one scope, with contradicting reasons

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

1. `Zeroize` and `Zeroizing` (`zeroize.rs`): volatile, word at a time, one fence.
2. `cpu::wipe` and `WordBuffer::wipe` (`cpu.rs`): volatile, a vector at a time, a
   fence written out again.
3. `wipe_words` in `cipher/chacha20.rs`: a plain store and `black_box`.
4. The same by hand, `x = [0; N]; let _ = black_box(&x);`: once in
   `ChaCha20::xor_ctr32`, once in each of the four ChaCha20 kernels' tails, and in
   `poly1305.rs` in `blocks4` (eight times), `blocks2` (two) and the AVX2 kernel
   (the lanes, `sum`, `h_in` and eight powers).

Rust promises nothing for `black_box`, and `zeroize.rs` exists because of that. The
reasons given for the fourth form contradict each other:

- `poly_key` in `chacha20poly1305.rs` and `Drop` of `Poly1305` say that the
  word-wise volatile wipe "makes it free", "costs nothing measurable", and that the
  plain store was the old way.
- `blocks4`, `blocks2` and the AVX2 kernel in the same file still have the old way,
  because "the plain-store barrier suffices".
- In the AVX2 kernel `sum`, `h_in` and `r1` to `r8` get the plain store, and three
  lines on the vectors made of the same powers get `cpu::wipe`.
- In the AVX-512 ChaCha20 kernel `tmp`, one block of keystream, gets the plain store,
  and `ks`, from which it was copied, the volatile one.

Move: `Zeroizing` or `cpu::wipe` everywhere except the one site with a measured
cost, `ChaCha20::block`. That one then is the only owner of the weak form.

Enforceable: yes. A textlint on `black_box\(` in `cipher/`, `hash/`, `kdf/`, `rng/`
with `region = "code"` and `test_code = "skip"`, and an allow marker for the one
site.

## CRY-008 - The kernels do not agree on what they wipe

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

- The IFMA kernel of Poly1305 wipes its accumulators and says that the AVX2 kernel
  does likewise. The AVX2 one wipes the powers and leaves `ha` and `hb` (shadowed
  before the fold). The IFMA `fold` leaves `tot` and `f`.
- The narrow AES kernels (`aes/x86.rs`, `aes/arm.rs`) and the fused Arm kernel wipe
  the last group's blocks, "raw keystream when the caller is a CTR mode". `ecb_group`,
  `ctr_group` and `gcm_group` on the wide x86 path do not, with the note that the
  array is meant to stay in registers. Both are arguable, one of them is the rule.
- `encrypt_many` in `aes/x86.rs` wipes the groups and not `s` in its tail loop,
  while the Arm twin copies the tail back into `b` so that it is covered.
- The Keccak kernels and SHA-NI leave their state vectors unmentioned. SHA-256 and
  SHA-512 explain why theirs are not covered.

Two tests count wiped vectors (`bulk_kernel_wipes_its_powers`,
`avx2_kernel_wipes_its_powers`). There is none for IFMA, for the round keys of AES,
or for ChaCha20's state.

Move: write the rule once, in `cpu.rs` beside `wipe`: which named arrays a kernel
wipes, and that registers and spills are not covered. Then the comments at each
kernel can go.

Enforceable: partly. `count_wiped` in the level tests could demand a minimum for
each kernel. A lint cannot see it.

## CRY-009 - `Digest::zeroize` does nothing by default, and hashers have no `Drop`

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`Digest` is public, and its `zeroize` is a method with an empty body. `Hmac`,
`HmacKey` and `HmacDrbg` are generic over it and declare `ZeroizeOnDrop`. For a
digest from another crate that did not override the method, `Hmac<D>` still claims
to wipe and does not. A forgotten override is silent.

The crate's own hashers do not wipe when dropped before `finalize`. `Sha3_*`,
`Shake128`, `Shake256` and everything on `MdBuffer` have no `Drop`, only
`KeccakReader` and `KeccakXn` do. `finalize_xof(self)` moves a sponge that has
absorbed a secret into the reader and leaves the old copy, and ML-DSA and ML-KEM
absorb secret seeds that way (`mldsa/sample.rs`, `mldsa/mod.rs` `shake`,
`mlkem/kem.rs`).

Move: make `zeroize` a required method, or give the state types (`MdBuffer`,
`Keccak`) a `Drop` and remove the method from the trait. The second makes
`Drop for Hmac` and the call in `finalize` unnecessary too. Then `xof.zeroize()` in
`mlkem/indcpa.rs`, already redundant beside `Drop for KeccakXn`, also goes.

Enforceable: by the type in both variants.

## CRY-010 - Spare capacity is wiped a byte at a time

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`volatile::zero_uninit` in `zeroize.rs` does one volatile store for each byte, and
`Vec::zeroize` calls it for the whole capacity left after `clear`, so the live part
is wiped twice, the second time bytewise. The module's text explains at length why
`zero_bytes_of` goes word by word. `CPU.md` says of `zeroize` that whole words are
used. Move: one routine over raw pointers for both, called once over the capacity.

Enforceable: no, and it needs none once there is one routine.

## CRY-011 - Text in `zeroize.rs` that is no longer true

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

- The documentation of `volatile` names `zero_bulk` and one `read_volatile`. Neither
  exists.
- It is called "the module's only `unsafe`", and the macro above it has an `unsafe`
  call as well.
- `SharedSecret`, a key agreement type, stands between the `Zeroize` impls for
  `Box<[Z]>` and `Box<str>`. It belongs with the key exchange.

Enforceable: the link by rustdoc's `private_intra_doc_links` and
`broken_intra_doc_links`, which `docs/lints.md` says are not adopted for want of a
rustdoc phase.

## CRY-012 - The bench report restates the dispatch order that it claims to read

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`bench.rs`, `cipher::bench_kernels` and `hash::bench_kernels` say that each name
"comes from the dispatcher's own probe, so it cannot drift from what the dispatch
selects". That holds for AES, GHASH, GCM, SHA-256 and SHA-512, which have one
`Backend` enum for both. It does not hold for:

- ChaCha20: `bench_kernel` repeats the chain of `xor_ctr32`.
- Poly1305: `bench_kernel` repeats the chain in `update`.
- ChaCha20-Poly1305: a comparison of the string `"avx512ifma"`, in another file than
  `stitched`.
- Keccak: a chain in `hash/mod.rs` that repeats `mlkem/indcpa.rs`, which has it twice
  (`gen_matrix`, `fill_noise`).
- SHA-1: a repeated probe.

A reordered chain would leave the benches naming the wrong kernel for a result that
is then compared across revisions.

The list is also out of step with itself. The documentation of `kernels` names ten
primitives. The code returns an eleventh, `sha512_one_block`. The IFMA kernels of
`bignum` and X25519, which decide the handshake benches, are not reported at all.

Move: a `Backend` enum with one `backend(len)` for each, as in `sha256.rs`, matched
by both the caller and the report.

Enforceable: mostly by structure. A test under `straumr_bench` could compare the
report with the kernels that `levels::entered` recorded.

## CRY-013 - Selection thresholds are spread out and mostly unnamed

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

What the set of tunables is, nothing says. By reading it is:

| Where | Value | Named |
|---|---|---|
| `ChaCha20::xor_ctr32` | more than 64 bytes for AVX-512, more than 128 for AVX2, AVX, SSSE3, NEON | no |
| the four ChaCha20 kernels | the same 64 or 128 again, as the tail they leave | no |
| `every_kernel_matches_scalar` | the same as test arguments | no |
| `poly1305::ifma::MIN_LEN`, `poly1305::simd::MIN_LEN` | 384, 256 | yes |
| `Poly1305::update` | 512 for four stripes, 64 for two | no |
| `stitched` | 1024, by the type of a pass | no |
| `x86_backend` in `sha512.rs` | more than one block for AVX2 | no |
| `fused_x86::LAG` | 2 | yes |
| `Gcm::gctr`, `Cbc::decrypt` | windows of 1024 and 256 bytes | the second |

The caller's threshold and the kernel's tail must be equal: if the caller admits
less than the kernel handles, the kernel returns `done = 0` and the scalar loop does
the work, correct and slower, with nothing noticing. For ChaCha20 that pair is
written out for every kernel.

All that carry a reason were measured on Zen 5 (`sha512.rs` says "the one CPU this
order was measured on"). The crate's declared target is Sandy Bridge.

Move: a constant for each kernel, `MIN_LEN` beside the kernel as Poly1305 has it,
read by the caller, the kernel and the test. The comment there says on which CPU it
was measured.

Enforceable: `const { assert!(..) }` where the two are used. A textlint against
`\.len\(\) (>|>=) \d+` in the dispatchers would be cheap.

## CRY-014 - `CPU.md` says that nothing is probed again, and the hashes and ChaCha20 do

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

"Keys, moduli and sponges carry the token of the kernel they were made for, so
nothing is probed again." AES, GHASH, `KeccakXn` and the moduli do. `ChaCha20` and
`Poly1305` ask `Token::get` on every record, SHA-1, SHA-256 and SHA-512 on every
run of blocks, and `hmac_iterate_with` through them twice per PBKDF2 round. The cost
is small (an atomic load), the statement is wrong, and the two policies have a
practical side: a key made under one level and used under another keeps its kernel
for AES and changes it for ChaCha20, which the notes at `at_every_level` have to
work around.

Move: let `ChaCha20Poly1305` hold its backend as `Aes*` does, and correct the text
for the hashes.

Enforceable: by structure for the ciphers.

## CRY-015 - No operator can find out which kernel runs

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

Whether AES runs on instructions or on the bitsliced circuit is a difference of
orders of magnitude, and `aes_gcm_accelerated` also changes the order of suites in
the ClientHello. A guest whose hypervisor hides one CPUID bit drops to software in
silence: `detect` in `cpu.rs` requires the whole set, rightly. The only report,
`bench::kernels`, exists under `cfg(straumr_bench)`, and there is no diagnostic
event. This is the silent degradation on a host that differs, and it costs a
support case each time.

Move: make the report a normal public function, or report one event at the first
use. `kernels()` as it is discloses nothing secret.

Enforceable: not needed beyond the function being there.

## CRY-016 - The check of implied features passes without checking

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`implied_features_match_the_compiler` in `cpu.rs` returns early if no `rustc` can be
started, with a line on stderr in a third format, which nextest hides. It compares
the table that the soundness of every kernel entry rests on. The test is in no
required list. Move: fail unless the run says that there is no compiler, or name it
in `REQUIRED`.

Enforceable: yes, with `ci_required_tests.py`.

## CRY-017 - Test generators are written out again in every file

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*
*Seventeen generators for test bytes.*

xorshift is written out in at least these places in the crate: `cipher/aes/mod.rs`
(`fill`), `cipher/wide_x86.rs` (`fill`, the same function letter for letter),
`cipher/ghash/mod.rs`, `cipher/poly1305.rs`, `hash/sha1.rs`, `hash/sha256.rs`,
`hash/sha512.rs` (twice), `hash/sha512_arm.rs`, `hash/keccak_x4.rs`,
`rng/hmac_drbg.rs`, `rng/host_fill.rs`, and outside the scope
`bignum/uint.rs`, `bignum/test_support/inverse_oracle.rs`, `tls/crypto/aead.rs`,
`x509/name.rs` and `rsa/tests/boxed.rs`. `lib.rs` has a `test_util` module where one
belongs.

`hmac_drbg.rs` also has two textbook references for the same generator, `Ref<D>` in
one test and `RefDrbg` for SHA-256 in another. The generic one covers both.

Enforceable: a textlint on `<< 13;` outside `test_util`.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*SplitMix64 is implemented ten times.*

As a function in `bignum/boxed.rs`, `boxed_montgomery.rs`, `montgomery.rs`,
`modpow.rs`, `ifma.rs`, `ec/boxed.rs` and `ec/weierstrass.rs`, as a struct in
`bignum/safegcd.rs` and `ec/p256_field.rs`, and inline in `ec/x25519.rs`.
`bignum/inverse.rs` has another generator of its own. `lib.rs` has a `test_util`
for this, with the hex decoders in it. A textlint on the constant
`9e37_?79b9_?7f4a_?7c15` with one owner would hold it.

## CRY-018 - SHAKE's rates and domain byte are typed into the lattice code

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*
*SHAKE's rate and domain byte.*

The rates 168 and 136 and the byte `0x1F` are arguments of the macro in
`hash/shake.rs` and are published as `ExtendableOutput::BLOCK_LEN`. They are written
again as `MAX_RATE` in `keccak.rs`, as `XOF_BLOCK`, `136` and `0x1F`/`0x1f` in
`mlkem/indcpa.rs`, and as `[0; 168]` and `[0; 136]` in `mldsa/sample.rs`. A wrong
pair in `KeccakXn::new(kernel, rate, msgs, pad)` compiles and gives another function
on AVX2 hosts only, the failure its own comment warns about.

Move: `KeccakXn::new` takes a type (`Shake128`, `Shake256`) and reads rate and byte
from it. The buffers use `Shake128::BLOCK_LEN`.

Enforceable: by the signature.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*SHAKE rates and the domain byte are typed into the lattice code.*

168 is `XOF_BLOCK` in `mlkem/indcpa.rs`, a literal in `mldsa/sample.rs`, and an
argument in `hash/shake.rs`. 136 is a literal in `getnoise_xn`
(`mlkem/indcpa.rs`), in `mldsa/sample.rs`, and implied by the 272 of
`mldsa/sample.rs::challenge`. The SHAKE domain byte is passed by hand to
`KeccakXn::new`, as `0x1F` in one ML-KEM call and `0x1f` in the other. A wrong rate
there would give a different, self-consistent hash; only the known answers would
catch it.

`Shake128::RATE` and `Shake256::RATE`, and `KeccakXn::shake128(kernel, msgs)` /
`shake256`, would make the bad call impossible to write.

## CRY-019 - The reasons on `allow` attributes are copied and do not fit

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

"limb, lane and byte arithmetic: each truncation takes the low bits on purpose" and
"two's-complement reinterpretation in constant-time and carry arithmetic" stand on
nearly every file of the scope, also where nothing of the kind happens:
`linux_getrandom.rs` (an errno and a byte count), `cbc.rs` (casts only in the
tests), `host_fill.rs`, `hmac_drbg.rs` and `nist_kat.rs`. In
`linux_getrandom.rs` the module scope covers the cast of a length returned by the
kernel, the very kind for which `docs/lints.md` wants a sited `expect` with its
proof. The two `allow(clippy::manual_rotate)` in `sha256.rs` and `sha512.rs`, and
`allow(clippy::too_many_arguments)` in `fused_x86.rs`, have no `reason`.

Move: remove the module `allow` where only a test casts, and use sited `expect`s in
`rng/`.

Enforceable: the missing reasons by clippy's `allow_attributes_without_reason`. The
fit of a reason only by reading.

## CRY-020 - Small duplicates in the symmetric code

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

- `rotr` in `sha256.rs` and `sha512.rs`, with the same argument about debug builds.
  `Cargo.toml` now builds this crate with `opt-level = 1` in dev, which may have made
  the argument moot (not measured).
- The multiplication mod 2^130 - 5 on 26-bit limbs exists as `radix26::State::block`
  and as `simd::mul_mod` in `poly1305.rs`, the carry chain a third time at the end of
  the AVX2 kernel.
- `clmul_halves` and `reduce` in `gf_mul_x86.rs` are a second GHASH reduction beside
  the one in `clmul_x86.rs`. `Engine::Clmul` keeps `h` only for it. The table has
  `H` too, and `ghash_run` with one block computes the same, so the file could go
  if the single-block cost is acceptable (to be measured).
- `sha1::compress` and `sha512::compress512` only call their `_blocks` twin. The
  trait `Compress` could have `block` default to `blocks`.
- `AeadError::TagMismatch` and the struct `TagMismatch` carry the same text. The
  struct lives between two functions of `chacha20poly1305.rs`.

Enforceable: no, and not worth a rule.

## CRY-021 - Every AEAD has a panicking and a fallible form, and the wrong one is used

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`Gcm` and `ChaCha20Poly1305` have `encrypt`, which panics on an oversized input, and
`try_encrypt`. Production calls only the panicking one (`tls/crypto/aead.rs`,
`der/pkcs8/pbes2.rs`), and `try_encrypt` is called by `encrypt` and tests. Both
documentations tell a caller with untrusted sizes to use the fallible form.
Opening has only the fallible form, sealing in TLS is bounded by the record size,
and in PBES2 the limit is out of reach, so nothing can panic today. It is the shape
that is off: the caller that is right by argument uses the form that aborts.

The same pairs: `ChaCha20::apply_keystream` with `try_apply_keystream`, and
`hkdf_expand` with `try_hkdf_expand`. `pbkdf2` has one fallible form under the plain
name. Three conventions in one scope. `Prk::from_secret` panics on a wrong length
and has no fallible form, although it is public.

Move: one form, fallible, under the plain name. The module `cipher` is private, so
this touches three callers.

Enforceable: by there being no second form.

## CRY-022 - Error types written for a public that the module does not have

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`cipher` is private (`mod cipher;` in `lib.rs`). `InvalidLength`, `TagMismatch`,
`AeadError` and `CounterOverflow` have `Display` and `core::error::Error`,
`AeadError` is `#[non_exhaustive]`, and long `# Panics` and `# Errors` sections
address outside callers. Every caller maps them away (`map_err(|_| ..)`, `.is_err()`),
and `CounterOverflow` reaches only an `expect`. The texts can never be shown.
`InvalidNonceLength` is a variant under `cfg(test)`.

rustc does not call any of it dead because `pub` items and trait impls are exempt.
Move: `pub(crate)`, no `Display`, one unit error for a tag that does not match.

Enforceable: `unreachable_pub` would show the visibility. `docs/lints.md` lists it as
not adopted. For this crate alone it may be worth it.

## CRY-023 - `HmacDrbg` panics on empty entropy

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`HmacDrbg::new` and `reseed` are public and `assert!` on an empty slice. The length
of a seed is data for a caller who reads it from a file or a device. The type
already returns `RngError` from `generate`. `rfc6979` passes a fixed-width secret and
cannot hit it. Move: return an error, or take a type for the seed.

Enforceable: by the signature.

## CRY-024 - Fast paths of this crate are methods of a public trait

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`Digest` is public and has `hmac_iterate`, `hmac_short` and `zeroize`, two of them
`#[doc(hidden)]` and "not part of the stable API". An implementation outside the
crate can override them, and then decides what `Hmac` returns. `DefaultIsZeroes`
has `zeroize_slice_impl` and `Zeroize` has `zeroize_slice` on the same terms. Move: a
sealed supertrait inside the crate, or seal `Digest`, which nobody else has a reason
to implement (a guess about users, not known).

Enforceable: by the type.

## CRY-025 - The wide x86 kernels for ECB and CBC serve one private key file

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`cipher/aes/x86_wide.rs` holds ECB and CBC in three widths on raw pointers, with
most of the file's `unsafe`. Who calls them:

- CBC: only `der/pkcs8/pbes2.rs`, to read or write one encrypted private key of a few
  KiB, after hundreds of thousands of PBKDF2 iterations. TLS has no CBC suites.
- ECB, inverse: `AesKey::decrypt_blocks` is called only by the generic loop of
  `Cbc::decrypt`, which is not reached when there is a wide tier. So
  `ecb::<_, true>` runs in tests only.
- ECB, forward: `Gcm::gctr` on a wide tier gets the tail of less than one block, and
  the whole buffer only when a tag did not match and the rollback runs.

So several hundred lines of unsafe vector code speed up nothing that anyone waits
for. `enc_keys`, `encrypt_n` and `round_fence` in the same file are needed by the
fused GCM kernel. The rest can go: CBC over `encrypt_block` and the narrow
`decrypt_blocks`, `gctr` over the narrow `encrypt_blocks`. AES-128 in CBC is used by
tests only, since PBES2 here is AES-256.

What tells that it is dead: `cipher` is private, and the calls above are all that
`grep` finds in the workspace.

Enforceable: `cpu::levels` records which kernels were entered. A test that runs the
TLS and PBES2 paths and lists the entries never reached would find this kind again.

## CRY-026 - Macro arguments that nothing uses

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`sha512_variant!` (`$tag`, given `SHA512` and `SHA384`), `keccak_hash!` (`$tag`) and
`shake!` (`$tag`) take an identifier that their bodies never mention.

Enforceable: rustc has the lint `unused_macro_rules` for arms, none I know of for
parameters.

## CRY-027 - No-op markers beside a checker that exists

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`ct/mod.rs` has `declassify`, `declassify_val` and `declassify_value`, all empty,
and says that "no taint checker consumes them". One does exist now:
`mldsa/memcheck.rs` marks memory for Valgrind, and `mldsa/mod.rs` has its own
`release` and `release_bit`, which mark and then call the empty ones. A comment in
`bignum/montgomery.rs` still speaks of declassifying "for the taint" run. So there
are two sets for one idea, and the instrumented one covers ML-DSA alone, while
`docs/security.md` lists as missing a taint study across the primitives.

Move: put the Memcheck request into `ct::declassify*` under the same `cfg` and drop
`release`. Then each place in EC, RSA, ML-KEM, HMAC and the AEAD opens that is
already annotated becomes checkable by the same ignored test with more secrets
marked. This turns documentation into a check, and is the largest gain in this
report for its size.

Enforceable: by the Valgrind test, by hand, and by removing the second pair.

## CRY-028 - `CPU.md` mixes a contract with the diary of one run

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

It is published with the crate and linked from the README as "runtime CPU dispatch
and baseline target notes". Stale or uncheckable in it:

- "without ... execution on Arm, Windows or Wasm": `docs/security.md` says that
  Windows on x86-64 and macOS on AArch64 are tested before each release.
- "Keys, moduli and sponges carry the token ..., so nothing is probed again": see
  finding CRY-014.
- The SHA-256 of a test binary that nobody has, benchmark figures, two CPU models,
  and "The dispatch evidence above is from the final build". The text itself says
  that the figures are of the build of that time, and that one of them predates the
  kernel that is there now.
- The row on `rng` speaks of the test writer, the row on `ct/barrier` of empty
  assembly only and not of the `black_box` fallback, which is what every other
  target and the `const fn`s of `bignum::montgomery` get.
- "The review covered every accelerated kernel and unsafe block": undated. It cannot
  hold for code added since.
- It links to `../../docs/test-environment.md`, which is not in the package. The
  README uses absolute links for this.

`AGENTS.md` asks for wording without specifics that drift. Move: keep the dispatch
contract and the table of requirements, much of which `cpu.rs` says better. Drop the
section "Hardware run", or give the benches the job.

Enforceable: `scripts/check_package_files.py` could refuse relative links that leave
the crate. The rest only by reading.

## CRY-029 - Comments describe an ancestor of this crate

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*
*Comments that describe an ancestor of this crate.*

- `hash/hmac.rs`: "HMAC-DRBG and KBKDF". There is no KBKDF.
- `hash/keccak_x4.rs`: "the FIPS 203/204/205 expansion XOFs". There is no SLH-DSA,
  and ML-DSA uses the scalar SHAKE.
- `cipher/aes/x86.rs`: "The AEGIS/AEZ round primitive".
- `hash/sha512.rs`, `check_all_variants`: "for all four variants". There are two.
- `hash/keccak.rs`: tests rates 104 and 144 "used in the crate", which are those of
  SHA3-384 and SHA3-224. Also "see git history", where the package has none.
- `rng/hmac_drbg.rs`: "byte-identical output to previous releases" (twice). 0.0.1 is
  the first release.
- `rng/mod.rs` and `rng/host_fill.rs` explain when tests have `alloc`, from a time
  with an `alloc` feature. `lib.rs` says that the crate needs `std`.
- `cipher/gcm/mod.rs`: "Until now the AES-256 instantiation was only pinned
  differentially".
- `sha1.rs`: the use for the "TLS PRF legacy", which this crate does not have.

`scripts/check_tls_features.py` was written for the same cause, and catches
feature names only.

Enforceable: `previous releases|git history|Until now|used to` as a textlint would
catch many, with false alarms.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*Prose about things that are not here.*

Each of these is read as a description of the crate:

- `bignum/montgomery.rs`: the constructors are "`new` directly, `new_secret` on a
  declassified bit". There is no `new_secret`.
- `bignum/mod.rs`, `modpow.rs`, `boxed.rs`, `boxed_montgomery.rs`: Diffie-Hellman
  groups, DSA nonces and `priv_bits`. Neither algorithm exists here.
- `modpow.rs`: "small no-`alloc` targets". The crate needs `std`.
- `boxed_montgomery.rs` and `montgomery.rs`: "the taint harness below" and "cannot
  declassify its scan for the taint harness". `ct/mod.rs` says there is none and
  that the markers do nothing.
- `ec/x25519.rs`, `ec/curve25519/point.rs`, `ec/p256.rs`: "NOT a variable-time
  extended-Euclidean inverse", against a function that is only a test oracle now.
  `derive_crt_boxed` explains why it does not use `inv_mod_boxed` ("fine for the
  one-time DER export"), which is under `cfg(test)`, and the export does not use it.
- `wycheproof/rsa.rs`: OAEP ciphertexts in `policy`, and a flag from those files.
  `with_mgf_digest!` is said to cover fewer digests than `with_digest!`; the two
  macros are identical, so one can go.
- `wycheproof/ec_agree.rs`: "The secp224r1 file's compressed point is the
  Tonelli-Shanks decompression", and "Under `x509` the named-curve OID is pinned
  too". Neither the file nor the feature exists.
- `signature_registry/mod.rs`: "≈10-20 entries" for a table of 27. Drop the number.
  The paragraph before it tells how two switches used to be, which CRY-033 contradicts.
- `signature_registry/rsa.rs`: the block `const _` "keeps the `PssShake` bound in
  use". It asserts two literals of `emsa.rs` against themselves and exists so that
  an import is not unused. Delete both.
- `rsa/key.rs`, `boxed_montgomery.rs`: a redacting `Debug` is kept because removing
  it "would be a breaking change". These crates have no compatibility to keep.
- `ec/p256.rs`: "Defined without the table too, for its generator test" and "With
  the comb table, library code ..." describe a feature switch that is gone.
- `signature_registry/mod.rs` cites the IANA registry for the ML-DSA code points,
  `tls/codec/primitives.rs` cites the draft for the same ones.
- `ec/weierstrass.rs::decompress` has a sentence cut in half by an edit
  ("Verify the root before selecting its parity. (`y² == rhs`, ...").

`check_tls_features.py` could take a list of words that must not appear in the
crate outside NOTICE: `new_secret`, `DSA nonce`, `OAEP`, `secp224r1` in the harness,
`taint harness`. Crude, but the crate has shown that this kind of remainder comes
back with each import.

## CRY-030 - A borrowed circuit with no notice

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`cipher/aes/gf.rs` says that the S-box circuit is "in the gate order of BearSSL's
`aes_ct`". `AGENTS.md` wants every borrowed piece in `NOTICE` with source, commit and
licence. `NOTICE` names purecrypto, from which the file came, and not BearSSL. The
Poly1305 code calls itself poly1305-donna in three places, and the AVX2 SHA-512
kernel has "the layout of OpenSSL's". Whether any of these is a copy or only the
same algorithm cannot be read off the files. Move: settle it for each and write it
down, or reword.

Enforceable: `check_workspace.py` could ask that a project named in a source comment
of a list is also in `NOTICE`.

## CRY-031 - `unsafe` without its proof

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*

`docs/lints.md` says that each exception has its `SAFETY` comments. These have none:

- `ProcessPrng` and the test's `fcntl` in `rng/mod.rs`.
- The four `getrandom_syscall` bodies in `linux_getrandom.rs`, which also have no
  `# Safety` section.
- `ecb_group`, `ecb_run`, `cbc_dec_group`, `cbc_dec_run` in `aes/x86_wide.rs`,
  `ctr_group`, `ctr_run`, `gcm_group` in `gcm/fused_x86.rs`, and `load_powers`,
  `load_data`, `ghash_chunk`, `ghash_run` in `ghash/clmul_x86.rs`: no contract for
  the pointers, and one `unsafe` block around the whole body, so the memory accesses
  that need an argument are not set apart from the arithmetic that needs none.
  `load_powers` guards its bounds with a `debug_assert!`.

Move: with finding CRY-025 four of these go. For the others, state the range of `p` and
`n`, or take slices, as the Arm kernels already do without any `unsafe`.

Enforceable: yes, by clippy's `undocumented_unsafe_blocks` and `missing_safety_doc`
(the latter for private items with its configuration key). Neither is in
`[workspace.lints.clippy]`.

## CRY-032 - The barrier rule does not see `black_box` used as a barrier

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*
*The barrier rule does not see `black_box` masks.*

`ct-barrier-owner` in `brokkr.toml` matches only the assembly template.
`bignum/montgomery.rs` builds masks with `black_box` in `select` and
`mont_final_sub`, on every target, because they are `const fn`. `ct/barrier.rs`
admits that. At run time on RSA primes those masks have the weaker, best-effort
form, on x86-64 too. `core::intrinsics::const_eval_select` is not stable, but the
functions could be split into a `const` one for the curve constants and a run-time
one with the barrier.

Enforceable: extend the rule to `black_box\(.*wrapping_neg`.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

The masks differ for a stated reason: `bignum/montgomery.rs` uses `black_box`
because the assembly barrier cannot run in a `const fn`. So `ct::barrier` is not
quite the one barrier that the lint `ct-barrier-owner` describes. The rule looks
only for the assembly string and does not see `black_box` used as a barrier in
`bignum/montgomery.rs` and `bignum/ifma.rs`. Extend it, with those two named as
exceptions.

## CRY-033 - What a signature algorithm is, is spread over about ten matches

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`signature_registry/mod.rs` opens by saying that a single static table replaced
the hand-rolled switches. The `registry!` table holds the entry and its name.
Everything else is a separate match that has to be edited with it:

| Fact | Where |
|---|---|
| scheme to algorithm | `find_by_tls_scheme` |
| schemes and offer order | `SCHEMES` (15 entries, literal length) |
| RSA signing preference | `RSA_SCHEMES`, `tls/crypto/sign.rs` |
| PSS scheme to digest | `rsa_pss_digest`, `tls/crypto/sign.rs` |
| digest to the pair of PSS schemes | `tls12_names` |
| digest and key form to PSS entry | `AnyPublicKey::signature_algorithm`, `x509/pubkey.rs` |
| any-curve entry to its pairs | `operations` |
| pair to curve | `curve` |
| which key makes it | `operation` |
| digest and encoding size | `rsa_fits` |
| ML-DSA set to scheme | `SigningKey::schemes`, `tls/crypto/sign.rs` |
| ML-DSA set to entry | the `entries!` macro in `signature_registry/mldsa.rs` |
| issuance identifier | `SignatureAlgId`, `x509/signer.rs` |

Several end in a wildcard, so the compiler does not ask about a new entry:
`rsa_fits` answers `false`, `curve` answers `None`, and `operation` treats
anything unknown as ECDSA. A forgotten arm therefore gives an algorithm that is
registered and permitted but silently never usable.

The copies agree today, and `a_tls_scheme_has_one_meaning_for_a_version_and_use`
pins the scheme mapping, including that whatever verifies is in `SCHEMES`.

Better shape: one row per algorithm in `registry!`, with family, digest, curve or
parameter set, key form, TLS 1.3 scheme, TLS 1.2 scheme and OID. The matches
become lookups in it. `SignatureAlgId` could be `AlgorithmId` plus PSS parameters.

Enforceable: yes, by type. With the fields in the row, a missing fact does not
compile. As a first step, remove the `_` arms on `AlgorithmId`;
`clippy::wildcard_enum_match_arm` on this module would hold that.

## CRY-034 - `rsa_fits` restates the size rules of the encoder

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`rsa_fits` has `+ 11` for PKCS#1, `hash + 2` for PSS, and 32, 48 and 64 for the
digests and both SHAKEs. `rsa/emsa.rs` has the same rules in `encode_pkcs1v15`
(`t_len + 11`) and `emsa_pss_encode` (`h_len + s_len + 2`), with the lengths in
`PssHasher::H_LEN` and `PssShake::OUTPUT_LEN`. If they part, a key is offered for
a signature it cannot make, or refused for one it can.

`rsa_contract_signature_capacity` checks the policy against literal minimums, not
against the encoder. Put `fits(mod_bits)` on `PssSpec` and beside
`encode_pkcs1v15`, use it in the encoder, and have `rsa_fits` call it. Enforceable
by having only one function, or by a test that signs at the minimum size and one
bit below.

## CRY-035 - Matching a `HashId` to its digest type is written out per operation

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

The three-armed `match hash { Sha256 => f::<Sha256>(), ... }` that turns a runtime
hash into a type is in `BoxedEcdsaPrivateKey::sign_natural` (`ec/boxed.rs`),
`verify_with_params` (`signature_registry/rsa.rs`), `sign_rsa_pss`
(`tls/crypto/sign.rs`) and `CertSigner::sign` (`x509/signer.rs`). `sign_rsa_tls12`
does it on the scheme. `ec/curves.rs` already solves the same problem for curves
with `with_curve!`. A `with_digest!` beside `HashId` would leave one. A text rule
on `HashId::Sha256 =>` outside its owner could hold it, with exceptions for the
matches that yield data.

## CRY-036 - "Give up after 128 draws" has no name and two owners

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`random_scalar` (`ec/boxed.rs`) and `random_base` (`bignum/prime.rs`) both loop
`0..128`, mask the top byte to the bit length (written differently), test the
range and return `RetryLimitExceeded`. The number is repeated in three doc
comments and three test assertions. The RSA key generator next door names all its
bounds (`ROUNDS`, `WINDOW`, `WINDOWS`, `PAIRS`).

One `uniform_below(low, n, rng)` in `bignum` would own the sampling and the limit.
Enforceable by having only one sampler; no lint finds a second one reliably.

## CRY-037 - The strength floor of the TLS policy doubles as the PS256 rule

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`rsa/jose.rs` takes `DEFAULT_MIN_RSA_BITS` from `signature_registry` as the
minimum for PS256 and cites RFC 7518, which demands 2048. `rsa/keygen.rs` takes
the same constant as the smallest size it generates. These are three facts that
happen to be 2048: the default policy of a TLS verifier, a requirement of a
standard, and what key generation offers. Raising the TLS default to 3072 would
make `Ps256Signer` refuse keys that the RFC allows, under a comment that says the
RFC demands it.

It also points the wrong way: `rsa/` is a primitive and depends on the policy
layer above it, which depends on `rsa/`. Give PS256 its own constant. Let
`RsaPolicy` hold the sizes and have the policy read them. A rule that `rsa/`, `ec/`,
`bignum/`, `mldsa/` and `mlkem/` do not name `crate::signature_registry` or
`crate::tls` is a one-line textlint.

## CRY-038 - The largest RSA modulus has four answers

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

- `RsaPolicy::max_bits` is 16384, for parsing and for `Ps256Signer`.
- `SignaturePolicy::MAX_RSA_BITS` is 8192, for peers and key generation.
- The IFMA kernels stop at 6654 bits (`MAX_V` in `bignum/ifma.rs`).
- Paired CRT halves stop at RSA-6144 (`MAX_PAIR_V`).

The first two are explained where they stand. The last two mean that a permitted
RSA-8192 key falls back to the portable ladder on a CPU that has IFMA:
`IfmaModulus::new` returns `None` and nothing says so. The sources state it, and
`CPU.md` does not. A `const` assertion relating `MAX_V` to `MAX_RSA_BITS`, or a
sentence in `CPU.md`, would make the choice visible.

## CRY-039 - The size of an ML-KEM polynomial is a constant and a literal

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`POLYBYTES = 384` lives in `mlkem/indcpa.rs`, while `encode`, `is_canonical` and
`from_bytes` in `mlkem/poly.rs` take `[u8; 384]`. The array types keep them in
step at compile time, so this is only naming. ML-DSA has no names at all for its
packed sizes: 320 (t1), 416 (t0), 96 and 128 (noise), 192 and 128 (w1) are spread
over `mldsa/mod.rs` and `mldsa/sign.rs`, and 640 in `mldsa/sample.rs` is the largest
`z_bytes()`.

## CRY-040 - `mlkem` exports the ML-KEM-768 sizes twice

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`ENCAPS_KEY_BYTES`, `DECAPS_KEY_BYTES` and `CIPHERTEXT_BYTES` are public free
constants of the module and equal the `BYTES` of the 768 types. Their names do not
say 768, and the module covers 1024 too. Outside the module only a test
(`tls/conn/tests/retry.rs`) uses one. Production uses `BYTES`. Remove them;
nothing needs enforcing afterwards.

## CRY-041 - Field constants of P-256 exist twice

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`ec/p256.rs` reads `b`, `gx`, `gy` and `n` from the table in `ec/curves.rs`. The
prime comes from `P_LIMBS` in `ec/p256_field.rs`, typed separately. That module
needs it in a special form, but nothing compares the two directly. The tests of
the field use `P` itself for the oracle, so a wrong prime would show only through
the curve-level tests. Add `const _: () = assert!(...)` comparing `P` with
`CurveId::P256.params().p`.

## CRY-042 - Limb helpers were copied instead of imported

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

- `mac`, `adc`, `sbb`: `bignum/mul.rs` and `bignum/uint.rs`, and again in
  `ec/weierstrass.rs` with identical bodies.
- `neg_inv_mod_2_64` in `ec/weierstrass.rs` is `inv_mod_2_64` of
  `bignum/montgomery.rs` plus a negation.
- `bit_len` in `ec/weierstrass.rs` exists because `Uint::bit_len` is not `const`.
  Making that one `const` removes the copy.
- CIOS multiplication: `mont_mul_kernel` in `bignum/montgomery.rs` and `mont_mul`
  in `ec/weierstrass.rs`. The second exists so that the modulus is an immediate.
- `add_mod` / `sub_mod`: `bignum/montgomery.rs`, `ec/weierstrass.rs`, and the
  slice forms in `bignum/boxed_montgomery.rs` and `bignum/inverse.rs`.

The last pair is a trap. `sub_mod_limbs(n, a, b)` in `boxed_montgomery.rs` and
`sub_mod_limbs(a, b, m)` in `inverse.rs` have the same body, name and types, and
the modulus at opposite ends. Keep one.

## CRY-043 - `mask_from_bit` has three wrappers

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`ct::barrier::mask_from_bit` is re-exported by `ec/p256_field.rs`, wrapped by
`ec/p256.rs`, wrapped by `ec/curve25519/field.rs` and wrapped as `mask` in
`ec/weierstrass.rs`. The equality mask is written twice, `mask_eq` in `p256.rs`
and `eq_mask` in `field.rs`, with one barrier and two. If the second barrier is
needed for the reason given in `field.rs`, P-256's scan of its table has the same
reason. One `ct::barrier::eq_mask` settles it.

## CRY-044 - The range check of a scalar is written twice

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`in_range` is in `ec/boxed.rs` for `BoxedUint` and in `ec/ecdsa.rs` for `Uint`,
since keys and signatures are heap integers and the arithmetic is on the stack
(see CRY-072). `der_magnitude_len` in `ec/boxed.rs` is a second version of
`der::unsigned_magnitude`, which `ec/parameters.rs` next to it uses.

## CRY-045 - X25519 clamping is written twice

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`x25519` and `x25519_base` in `ec/x25519.rs` each clamp with the same three
lines, and a test has a third copy. A `clamped()` on the key would do. Harmless
today; the two paths must agree, or public key and secret stop matching.
`base_comb_matches_ladder` would notice.

## CRY-046 - Nothing says what the tunables of the public-key code are

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

They are, as far as I found:

| Tunable | Value | Where |
|---|---|---|
| `RsaPolicy` | 1024 or 256 to 16384 bits, `e` below 2^256, 8 primes | `rsa/mod.rs` |
| `MAX_RSA_BITS`, `DEFAULT_MIN_RSA_BITS` | 8192, 2048 | `signature_registry/mod.rs` |
| `REFRESH_INTERVAL`, `TABLE` | 64 operations, 16 | `rsa/private_op.rs` |
| `ROUNDS`, `WINDOW`, `WINDOWS`, `PAIRS` | 64, 2^15, 8, 512 | `rsa/keygen.rs` |
| `TRIAL_DIVISION_BOUND`, `MR_FIXED_SQUARINGS` | 2^14, 64 | `bignum/prime.rs` |
| `ATTEMPTS` | 821 | `mldsa/sign.rs` |
| draws per scalar or base | 128 | `ec/boxed.rs`, `bignum/prime.rs` |
| `COMB_W` | 5 | `ec/p256.rs` |
| `MAX_V`, `MAX_PAIR_V` | 16, 8 | `bignum/ifma.rs` |

Most are explained well where they stand, and most are nobody's to change. Two
matter to an operator and are hard to find: the ceiling on a peer's RSA key and
the parse floor. `docs/security.md` lists limits for HTTP/2 and none of these. A
short table there or in `CPU.md` would answer the question. The TLS engines have
`tls/limits.rs` with a lint; the sizes a peer can choose here have no equal.

## CRY-047 - `MAX_RSA_BITS` cannot be changed

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`min_rsa_bits` is a field that callers can set. The maximum is a constant with no
way in. A caller with an RSA-16384 root cannot admit it, and one who wants to cap
verification cost at 4096 cannot either. The minimum can also be set above the
maximum. Then no RSA is left, which is documented and not refused where it is set.

## CRY-048 - `BLINDING_REFRESH_INTERVAL` is public and informs nobody

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`rsa/mod.rs` exports it. No crate, bench or doc names it. It reports a constant
that a caller can neither set nor act on. Make it private again.

## CRY-049 - A CRT fault while signing leaves no trace

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`raw_private_checked_boxed` (`rsa/private_op.rs`) computes the signature by CRT
and checks it with the public exponent. If the check fails it runs the full-width
path and returns that. The caller gets a correct signature, and nothing is
reported.

A key that passed import does not fail that check unless the machine
miscomputed, memory was damaged, a kernel is wrong, or somebody is injecting
faults. The comment in the code names the attack (Boneh, DeMillo, Lipton). It is
the most significant thing that can happen in this file, and the operator's only
hint is that signing got slower. The full-width power is several times the work,
and if the damage is in the key's CRT values it is paid on every signature from
then on.

The same function's failure to take a lock is reported as an event. So the trivial
case has a diagnostic and the serious one has none. `keygen.rs` knows it: "Signing
goes on without that path if its result is wrong, so a signature would not tell
that it does not work."

Add `Event::TlsRsaCrtFault` at `Level::Warn` or `Error`, and consider whether a key
that has done this once should go on using the CRT. Enforceable by a test:
`corrupted_crt_half_falls_back_to_correct_signature` already builds the case and
could require the event.

## CRY-050 - `Debug` of post-quantum keys fills the log

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`MlKem*EncapsKey` prints its 1184 or 1568 bytes as a list of decimals, the
ciphertext types derive the same, and `mldsa::PublicKey` derives `Debug` and prints
1312 to 2592 bytes plus `tr`. `AnyPublicKey` carries the last one along. These are
public values, so nothing leaks. But one `{key:?}` becomes a line of many
kilobytes, while the RSA and EC types print a width. Print the set and a short
digest. A test over the public key types that bounds the length of `{:?}` would
hold it.

## CRY-051 - Two test prints go past the owner of their channel

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`wycheproof/common.rs` prints its tally with `println!`, and `mldsa/tests.rs`
prints the OpenSSL version with `eprintln!`, beside `cpu::report_kernel`, the owner
for kernel lines. This is test output and only matters if the logs are read by a
tool.

## CRY-052 - Oversized and out-of-range signature numbers are told apart by accident

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`BoxedEcdsaSignature::from_der` returns `Malformed` if `r` or `s` has more bytes
than the order, and `Verification` if it is above the order but not longer. Both
are well-formed DER for a number out of range. Through BUG-016 the peer gets two
different alerts for one fault. The test
`der_signature_components_must_be_nonzero_and_below_the_order` pins this. The
bound on the allocation is right; only the error should be the same.

## CRY-053 - The unchecked constructors panic on an even modulus

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`from_components`, `from_components_with_primes` and
`from_components_with_other_primes` panic for an even or zero `n`, which is
documented, and check nothing else. The checked constructor from components,
`from_crt_components`, exists only in `rsa/fixtures.rs` for tests. So a caller with
raw numbers has the choice of a panic or writing DER to reach a check.
`Ps256Signer::new` documents that it relies on signing to find a bad key. Promote
the checked one to the public API and make the unchecked ones crate-private.

## CRY-054 - A PSS salt that can only be verified is refused at run time

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`PssSpec::sign` returns `InvalidSaltPolicy` for `PssSalt::Any`. The error variant
exists for this alone. Verification takes `Option<usize>` anyway, so `sign` could
take a type without `Any`, and the variant goes away.

## CRY-055 - `EncapsKeyCheckError` names one of three faults

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

It is a unit struct returned for a bad coefficient in an encapsulation key, for one
inside a decapsulation key, and for a wrong hash in a decapsulation key. Its name
is about encapsulation keys, and `from_bytes_validated` of a decapsulation key
returns it. It is also a public type without `#[non_exhaustive]` that anybody can
construct (rule 9). The TLS code drops it, so only direct callers notice.

## CRY-056 - Four shapes for "it did not verify"

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`rsa`, `ec` and `mldsa` have an `Error` enum each, `ec::x25519` has
`X25519Error`, a one-variant enum outside `ec::Error`, and `mlkem` a unit struct.
Display texts of `ec::Error` say "ECDSA" for a type that ECDH returns as well. No
harm, but BUG-016, TLS-005 and TLS-008 come from each module deciding alone.

## CRY-057 - Wiping is done by the type and again by hand

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`BoxedUint` implements `Drop` and wipes itself. On top of that:

- `rsa/private_op.rs` calls `.zeroize()` on `BoxedUint` locals about forty times,
  including `core::mem::swap` dances whose only purpose is to wipe the old value.
- `BoxedRsaCrt`, `BoxedRsaOtherPrime`, `BoxedRsaPrivateKey`,
  `BoxedEcdsaPrivateKey` and `BoxedEcdhPrivateKey` have `Drop` impls that wipe
  fields which wipe themselves. For the two EC keys and the two CRT structs that is
  all the impl does.

The cost is not the second write. It is that the code reads as if forgetting a line
were a leak, so each new local gets one, and the arithmetic is hard to see.
`invertible_blinder`, `raw_private_full_width` and `derive_crt_boxed` in the same
file rely on the drop and are correct.

Where the type does not wipe, the hand-written calls do matter, and there the style
varies too: `mlkem/indcpa.rs::pke_keygen` wipes `g_in`, `g` and `sigma32` at the
end of the function, and an unwinding panic before that skips it. The rest of the
file uses `Zeroizing`. `boxed_montgomery.rs` calls `zeroize_limbs` at the end of
each function on plain `Vec<Limb>`, over twenty times, where `Zeroizing` or a
scratch type would do it once. `BoxedMontModulus` itself holds `Vec<Limb>`.

Rule to adopt: a secret is held in a type that wipes on drop. Then `.zeroize()` is
needed only inside such types. Enforceable by a textlint on `\.zeroize\(\)` in
`rsa/`, and by making `BoxedUint::zeroize` private to `bignum`.

## CRY-058 - The search for a blinder has no limit, unlike every other search

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`invertible_blinder` (`rsa/private_op.rs`) loops until it finds a blinder that is a
unit. With a real key it ends at once. All other searches of this kind have a limit
and an error (key generation, scalars, Miller-Rabin bases, ML-DSA attempts), and
`rsa/keygen.rs` says why. The unchecked constructors of CRY-053 accept tiny factors,
where this can spin for a while; I found no input for which it never ends. Each
round also takes a number from the shared counter. A limit with
`RetryLimitExceeded` would complete the rule. `rng::rfc6979` is likewise bounded
only by the reseed interval of its DRBG.

## CRY-059 - What a signature does about faults and randomness depends on the algorithm

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

RSA checks each result with the public key, twice in TLS. ML-DSA always mixes in
fresh randomness. ECDSA is deterministic (RFC 6979), unchecked, and has no way to
add randomness. Each choice is defensible, and none is written down as a choice.
`CPU.md` describes the RSA side. Deterministic ECDSA without a check is the case
that fault attacks are usually described for, so either a check in
`BoxedEcdsaPrivateKey::sign_prehash` or a line in `docs/security.md` under the
known trade-offs is due.

## CRY-060 - The blinding cache is guarded by convention

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`BlindingCache` (`rsa/private_op.rs`) keeps a try-lock in one atomic and the
protected words in a `Vec<AtomicU32>` that anybody with `&self` can read or write.
`load`, `store`, `gather` and `take_locked` need the lock and do not ask for it.
`try_lock` returns a guard with no access to the data, so the guard and the data
meet only because `take` calls both in the right order. All of it is private to the
file and the one caller is correct.

`BlindingLock` could own the operations: move `load`, `store`, `gather` and
`take_locked` onto it, and the safety is structural. The crate requires `std`
(`lib.rs` says so), so `std::sync::Mutex::try_lock` around a plain
`Vec<BoxedUint>` would do the same without splitting limbs into halves. The module
doc presents "no `std::sync` lock" as a feature; the reason for it left with
`no_std`. A poisoned mutex can count as busy.

## CRY-061 - A panic in `refresh` releases a half-written cache

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`uses_left` is zero until the refresh has stored everything, so the next caller
starts over. For the update path, `SLOT_A` is stored, then `SLOT_B`, then the count.
A panic between them would leave a pair that does not match. Nothing there is
expected to panic, and the public check catches a wrong result, at the price of CRY-049
on every operation until the next refresh. Setting `uses_left` to zero first and to
the new value last would make it safe by order.

## CRY-062 - The width of the blinding cache is computed in two ways

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

The constructors use `BlindingCache::new(k.div_ceil(8))`, `Clone` uses
`mont.limbs()`. `take` returns `None` if the width does not fit the modulus, which
means the slow path for the life of the key and no message. They are equal for
every key the constructors build. Use `mont.limbs()` in both.

## CRY-063 - Every RSA private key allocates its blinding cache when it is made

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

Nothing found that a peer can grow. Sizes are checked before numbers are built (RSA
and EC parsers), ML-DSA and ML-KEM inputs have exact lengths, and the searches of
key generation are bounded, except the one in CRY-058.

One fixed cost is larger than it has to be. Every RSA private key allocates the
whole blinding cache on construction, 34 values of the size of the modulus: 8.5 KiB
for RSA-2048 and 34 KiB for RSA-8192. Keys without primes and multi-prime keys never
use it, and neither does a key loaded only to read its public half. Allocate on
first use.

## CRY-064 - Nothing keeps a printing `Debug` off the secret key types

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

Nothing found. The integer types, both Montgomery contexts, `BoxedRsaPrivateKey`
and `BoxedRsaCrt` have `Debug` impls that show widths, with tests.
`BoxedEcdsaPrivateKey`, `BoxedEcdhPrivateKey`, `X25519PrivateKey`,
`mldsa::PrivateKey` and the ML-KEM decapsulation keys have none. No error carries
key material.

What is missing is something that keeps it so: adding `#[derive(Debug)]` to
`X25519PrivateKey` would compile and print the scalar. A compile-time assertion
that these types do not implement `Debug`, or one redacting impl for all with a
test, would close it. `AnyPrivateKey` has the redacting form already.

## CRY-065 - Modular exponentiation on fixed-width integers has no production caller

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`impl MontModulus` in `bignum/modpow.rs`: `pow`, `pow_bits`, `pow2`, `pow2_bits`,
`reduce`, `reduce_mont`, `pow_public`, `inv_prime`. I searched the crate, the other
crates and `devtools`. The only calls are in tests, where `inv_prime` and `pow`
serve as oracles for the field inversions. What production uses of `MontModulus` is
`new`, `to_mont`, `mont_mul` and `mul_mod` (P-256's scalar ring and the constants
of the curves). RSA runs on `BoxedMontModulus`. Of this file production needs only
the function `window`.

Also with callers only in tests: `MontModulus::{mont_sqr, sub_mod, limbs}` outside
`modpow.rs`, its `Zeroize` impl (whose comment describes "the fixed-width CRT path",
which does not exist), `Uint::reduce`, `BoxedUint::divrem` and
`BoxedMontModulus::sub_mod`.

The compiler cannot say so, because `bignum` is a `pub mod`. No crate in the
workspace uses `straumr_tls::bignum`. The brief is right that public items are not
dead for lack of a caller here. But a TLS crate that publishes a general big
integer library is a decision someone should make, and it costs: this code is
maintained, documented at length and audited as if signatures ran on it.

Suggested: make `bignum` `pub(crate)`, expose what the RSA key API needs
(`BoxedUint`, or byte slices in its place), and let `dead_code` report the rest,
then move what the tests need under `cfg(test)`. After that rustc enforces it. A
rough estimate from reading is several hundred lines including their own tests.

`SecretExponent` and `PublicExponent` stay useful either way.

## CRY-066 - The RSA padding layer is generic over one key type and avoids allocations that happen anyway

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`rsa/emsa.rs` has three traits, `RawPublic`, `RawPrivate` and `PublicModulus`. Each
has exactly one implementor, in `rsa/key.rs`. They were for a key of fixed size
beside the "boxed" one. That key is gone.

The same goes for the buffers. `rsa/mod.rs` calls the module "Allocation-free:
works entirely in caller-supplied buffers". The callers are `vec![0; k]` in
`key.rs` and `pss.rs`, and `raw_public_in_place` builds `BoxedUint`s from the buffer
and writes back. So the caller-supplied scratch, the length checks that return
`InvalidLength` for the crate's own mistakes, the trait that writes the modulus as
bytes, and `ct_lt_be`, a second big-integer comparison over bytes (since
`BoxedUint::ct_lt` cannot be reached through the trait), all serve a property that
the module does not have.

Rewrite as plain functions on `BoxedRsaPublicKey` and `BoxedRsaPrivateKey`. The
`s < n` check becomes `s.ct_lt(&self.n)`.

## CRY-067 - "Boxed" no longer distinguishes anything

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`BoxedRsaPublicKey`, `BoxedRsaPrivateKey`, `BoxedEcPublicKey`,
`BoxedEcdsaPrivateKey`, `BoxedEcdhPrivateKey`, `BoxedEcdsaSignature`,
`ec::boxed`, `derive_crt_boxed`, `miller_rabin_boxed`, `inv_mod_ct_boxed` and more
were named against const-generic siblings. There are none left except
`Uint` / `BoxedUint` and `MontModulus` / `BoxedMontModulus`. The prefix is in the
public API and says how the number is stored. AGENTS.md asks for renames of this
kind while the crates are new.

The test `ecdh_p256_matches_const_generic` (`ec/boxed.rs`) says it compares with
the const-generic implementation. It checks that two parties agree.

## CRY-068 - The generic P-256 engine, and point formulas written twice

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`curve_params!` builds `P256_ENGINE`, a complete generic engine. Production uses it
for decoding a point (`is_on_curve`, `decompress`) and for its constants. All its
scalar multiplication on P-256 is for tests, as an oracle. That is a fair use, but
the code does not say that the P-256 instance is half a test tool.

The complete addition formulas for `a = -3` (Renes, Costello, Batina, algorithms 4,
5 and 6) are transcribed twice, in `ec/weierstrass.rs` (`add_complete`, `double`)
and in `ec/p256.rs` (`point_add`, `add_mixed`, `double`), step for step. Only the
field differs. A small `Field` trait would leave one transcription, and `CurveArith`
shows the crate knows how. `P256` as a struct holds only the constant `b` and is
built with `new()` for each operation; it could be a unit type.

## CRY-069 - `safegcd` supports sizes that only its tests use

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`SafegcdModulus` is instantiated three times in production: the prime and order of
P-256 and the prime of curve25519, all of four limbs. P-384 and P-521 invert with
Fermat in `ec/weierstrass.rs`. The support for up to nine limbs, the closed-form
bound and its extra round, `MAX_FIELD_LIMBS` and arrays of ten limbs where five
would do ("the 256-bit path only pays the larger stack frame") serve tests alone.
The doc of `MAX_FIELD_LIMBS` in `ec/mod.rs` says the field inversion is sized by
it, which is true and has no reason.

Either use it: `p256.rs` claims about six times over Fermat for its order, and
P-384 is the preferred curve of the private profile. Or cut it to four limbs. This
is the one place where the dead generality is probably worth making live; I have not
measured it, and there is no bench for ECDSA or ECDH on P-384.

## CRY-070 - Constants of a curve are stored in a struct that already has them as a type

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`Engine<C, L>` copies sixteen constants of `C: CurveParams` into fields, in a
`static`, while `mul` uses `C::P` directly for speed. Whether `add` uses `self.p`
and `mul` uses `C::P` is then a matter of habit. The engine could be a zero-sized
type over `C`.

## CRY-071 - The type-erased oracle

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`weierstrass::oracle` (`Curve`, `AnyPoint`, about 230 lines under `cfg(test)`)
describes itself as what "the runtime-curve layers see". It was that; now only
tests see it, and it still wipes test scalars. A macro like `with_curve!` over the
generic functions would let the tests run on `Engine` itself.

## CRY-072 - Keys on the heap, arithmetic on the stack

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

EC keys and signatures are `BoxedUint`, and every operation converts with `narrow`
and `widen`. `narrow` cuts off high limbs silently and its doc says why that is
safe. This boundary is the reason for the second range check (CRY-044), and for the
`expect("validated nonzero scalar")` in `ecdsa::public_key`. A
`[u8; 66]`-backed or `Uint<9>` scalar with a private constructor would carry the
validation in the type. A larger change; I note it because three findings come from
it.

## CRY-073 - Two tests repeat what others hold

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

- `registry_has_modern_entries` checks `find_by_id(x).id() == x` for five values.
  `registry_keys_are_unique_and_round_trip` does it for all.
- The Solinas kernel (`mod solinas`, `ec/p256_field.rs`) and `invert_chain` are
  former implementations kept as further oracles beside `MontModulus`. Three
  independent answers for one product are more than the other fields have.

## CRY-074 - Files that look like production code hold only tests

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`rsa/pkcs1.rs` and `rsa/fixtures.rs` look like production files and are
`cfg(test)`. `ec/ecdh.rs` is only tests, inside a second `cfg(test)`; the ECDH code
is in `ec/ecdsa.rs`. `rsa/mod.rs` mounts `tests/encoding.rs` as `encoding`, beside
the production module `codec`. `BoxedEcdhPrivateKey` has five `pub` methods under
`cfg(test)` between its production ones, so a reader takes for API what users do
not have. One convention (`mod tests;` in `tests.rs`) would let a script
check that no other file is all test.

## CRY-075 - A test asserts wall time where it means work

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

- `from_pkcs1_der_rejects_oversized_primes_quickly` (`rsa/tests/boxed.rs`) asserts
  that debug code finishes in two seconds of wall time. On a loaded machine that is
  a false alarm. The property is "refused before any multiplication", which could
  be shown by counting, as `ct::barrier::count_masks` does for barriers.

## CRY-076 - The OpenSSL version is checked in two ways

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`docs/test-environment.md` requires 3.6. `mldsa/tests.rs::openssl` parses
`openssl version` itself and requires 3.5. `mlkem/tests.rs` checks nothing and would
fail inside `pkeyutl`. The minimum belongs into
`straumr_test_support::require_peer("openssl")`, once.

No production code in scope reads files, the environment, the clock or the core
count. The CPU goes through `crate::cpu` tokens throughout.

## CRY-077 - Nothing says that every vector file is used

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`INCLUDE` in the converter, the files in `testdata/wycheproof/`, and the names in
`src/wycheproof/*.rs` are three lists kept by hand. Reading them side by side, the
public-key files are all used. But dropping a line from the array in
`pss_verify`, or never adding one, leaves a file that no test opens and a green
gate. A script check that each `*.txt` stem occurs in `src/wycheproof/` and in
`INCLUDE` is a few lines. (The symmetric files belong to another hunter; the check
would cover them.)

## CRY-078 - An undecided case would pass either way

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`run_with` lets an `acceptable` case pass either way unless the caller tightens it.
RSA, ECDH and X25519 do. `ecdsa_file` and the ML-KEM suites use `check` or
`check_at_every_level`, which do not. Their files have no `acceptable` case at the
pinned commit, so nothing is loose today, and a refresh of the vectors could change
that without a word. For ECDH, `ecdh_strict` returns `None` for flags it does not
know. Requiring a strictness function from every caller, or failing on an
`acceptable` case that nobody decided, settles it.

## CRY-079 - The big tables are checked; how to make them differs

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

- P-256: `gen_p256_gen_table` prints, `gen_table_matches_computed` re-derives on
  every run.
- edwards25519: `gen_ed25519_base_table` prints, `base_table_matches_computed`
  re-derives with separate formulas, including that entries are canonical.
- P-384: `generate_p384_table` prints, `table_and_every_signed_gather` re-derives.

That is the right shape, and I have nothing against the checks. The instructions
have drifted: P-256 and edwards25519 say `cargo test --release ... -- --ignored`
and `cargo fmt` (in the tests and in both table headers), which AGENTS.md forbids
and the harness blocks; P-384 says `brokkr test` and `brokkr fmt`. Two of three ask
for pasting between header and end of file. One generator that writes the three
files, as `public_suffix_list.py` does for its table, would be better. A textlint on
`cargo test|cargo fmt` in `crates/**/*.rs` would have found the drift.

ML-KEM's `ZETAS` in `mlkem/poly.rs` is 128 typed numbers with no generator. ML-DSA
computes its table at compile time from the root of unity, in twenty lines. The same
would do here. Today the table is covered by the NTT tests and known answers.

## CRY-080 - Curve names are mapped twice in the harness

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

`curve_id` in `wycheproof/ec_agree.rs` and `curve_of` in `wycheproof/ecdsa.rs`. The
first is public and does the job of the second.

## CRY-081 - Smaller findings in the public-key code

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

- **`MontModulus::to_mont` checks its precondition in debug builds only.** It is a
  public function and `x < N` is the caller's duty, which the doc says. If `bignum`
  stays public this should be an assertion or a reduction.
- **`RsaPolicy` accepts nonsense.** All fields are public: `min_bits` above
  `max_bits`, or `max_primes` below 2, which the private parser answers with
  `PrimeCount` for each key. A constructor that checks once would turn it into one
  refusal where the policy is made.
- **`Ps256Verifier::new` takes the key by value** and re-checks what
  `subject_public_key` has checked, by design. Fine; only the size limit (16384) is
  above that of the policy (8192), so a certificate that TLS refuses can still
  verify a PS256 token.
- **Two small checks repeat in TLS signing.** After the private operation has
  checked its result with the public exponent, `SigningKey::sign` verifies the whole
  signature again. The comment gives the reason. For RSA it costs a second public
  operation, which is cheap.
- **`rsa/key.rs`** has a `use super::RsaPolicy;` in the middle of the file, and
  `ec/boxed.rs` a constant above its imports. rustfmt does not mind.
