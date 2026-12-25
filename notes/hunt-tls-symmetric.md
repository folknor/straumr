# Hygiene hunt: tls-symmetric

Scope: `crates/straumr-tls/src/{cipher,hash,kdf,rng,ct,cpu}/`, `cpu.rs`,
`zeroize.rs`, `bench.rs`, `CPU.md`, and the parts of `Cargo.toml` and `README.md`
about them. Paths are relative to `crates/straumr-tls/src/` unless they say
otherwise. Everything here is from reading. Nothing was built, run or measured.
Where a claim rests on inference rather than on the text, it says so.

I read all production code in the scope in full, and the tests in it. I read only
the call sites outside it (TLS record layer, ML-KEM, ML-DSA, RSA blinding, PBES2,
the other crates' entropy and wiping).

What is already sound, so that nobody hunts it again: the token scheme in
`cpu.rs`, the shared mask barrier, the tables of record and AEAD limits, the
rollback of stitched opens, and production code writing nothing to stdout or
stderr. No secret reaches diagnostic output that I found: `Zeroizing`,
`SharedSecret` and `Uint` redact, `HmacDrbg`, `Gcm`, `Prk` and `HmacKey` have no
`Debug`. Nothing in the scope grows without bound.

The findings are numbered for reference and are not ranked.

---

## Entropy

### 1. The workspace has two entropy providers, and they already differ

`rng/` implements the operating system's generator by hand. `straumr-ws`
(`src/keys.rs`), `straumr-http` (`src/body.rs`) and `straumr-sftp`
(`src/client.rs`) use the `getrandom` crate (0.4.4 in the root `Cargo.toml`).
`straumr-ws` depends on `straumr-tls` as well and takes its SHA-1 from there, so
one WebSocket connection draws its TLS keys from one provider and its masking keys
from the other.

They have diverged. From `getrandom` 0.4.4's `src/backends.rs` against `rng/mod.rs`:

| Target | `straumr_tls::rng::OsRng` | `getrandom` |
|---|---|---|
| Apple | `getentropy` | `CCRandomGenerateBytes` |
| Android | `/dev/urandom` after `/dev/random` | `getrandom(2)`, file as fallback |
| Linux on x86, powerpc64, s390x and others | `/dev/urandom` after `/dev/random` | `getrandom(2)`, file as fallback |
| FreeBSD, DragonFly, illumos | `/dev/urandom` | `getrandom` |
| OpenBSD | `/dev/urandom` | `getentropy` |
| wasm32-unknown-unknown | import `straumr_tls.random_get` | feature `wasm_js`, or a compile error |
| WASI | no `OsRng` | supported |

So in a chroot or sandbox without `/dev` on Android, a BSD or 32-bit x86 Linux, SFTP
and WebSocket keys work and TLS fails. On `wasm32-unknown-unknown` an embedder
would have to satisfy two unrelated mechanisms.

Move: one provider. Either `straumr-tls` uses `getrandom` (which removes
`linux_getrandom.rs`, the Apple and Windows FFI, the urandom fallback and its
tests, roughly 700 lines with most of the crate's non-kernel `unsafe`), or the
other crates take `OsRng`. The first is the better one: `getrandom` is pure Rust,
already in the lockfile and in the closure of three published crates. `host_fill.rs`
has checks that `getrandom` does not claim, and can stay as an `EntropySource` or a
custom backend if the wasm target is wanted at all (finding 6).

Enforceable: yes. A textlint in the style of `tls-cpu-probe-owner` on
`getrandom::|getentropy|ProcessPrng|/dev/u?random` with the one owner excluded, or a
ban of the losing crate in `deny.toml`.

### 2. Even without `getrandom`, the Linux system call is a copy of a dependency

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

Enforceable: with finding 1's rule.

### 3. The list of supported targets is written many times

In `linux_getrandom.rs` the predicate "x86_64 or aarch64 with 64-bit pointers, arm,
riscv64" appears about ten times: on the function, on its loop, on the stub, on two
error variants, on four tests, in the module text. "`OsRng` exists" (`unix`,
`windows`, `wasm32` with `unknown`) is spelled in `rng/mod.rs` twice,
in `tls/config.rs` three times, one of them with a comment that it "matches the
targets for which `rng::OsRng` is defined".

The copies have not diverged, but they are incomplete, see finding 6. Move: one
`cfg` on a `mod imp` (or `cfg_if`-like selection) and an `OsRng` that exists on every
target, returning `RngError::Unavailable` where there is no source. Then
`try_os_entropy` needs one body and `Common::default` no `cfg` at all.

Enforceable: with `OsRng` unconditional, there is nothing left to restate. For the
architecture list, module-level `cfg` does the same.

### 4. An entropy error names neither its source nor its subject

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

### 5. The cached `/dev/urandom` descriptor trusts the rest of the process

`URANDOM` in `rng/mod.rs` keeps one open file for the life of the process. A host
program that closes all descriptors, as daemonizing code does, and then opens
something else can leave that number pointing at another file. `urandom_fill` would
read "random" bytes from it and report success. Safe Rust cannot do that, but this
library runs in other people's programs, C included, and nothing checks the
identity of the file. Here safety rests on what the host happens not to do.

It affects only the fallback: unsupported Linux architectures, Android, the BSDs,
kernels without the call. Move: finding 1 or 2 makes the fallback nearly
unreachable. If it stays, compare device and inode before use, or open per draw.

Enforceable: a test that closes the descriptor could pin the check, no lint can.

### 6. The branches for targets without an entropy source cannot be reached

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
finding 3 with a sweep for `wasm32-unknown-unknown` and `wasm32-wasip1`, or remove
the branches.

Enforceable: yes, by a `[[lint_sweep]]` for each target claimed.

### 7. Ambient `OsRng` in signing code that has no failure path of its own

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

### 8. Two diagnostic events for one condition

`straumr-diagnostics` has `EntropyUnavailable` and `TlsEntropyUnavailable`. The TLS
crate emits the second for a connection and the first for RSA blinding, where a
signature goes on with less protection. An observer cannot tell from the name that
the first, coming from the TLS crate, means "degraded" and in all other crates
"refused". Neither has a field that says what the entropy was for, and
`RngError` is dropped. Each reporting site in ws, http and sftp also writes the
same `inspect_err` and `report!` by hand.

Move: one event with a purpose and an outcome, reported by the one provider of
finding 1.

Enforceable: by the enum, once there is one variant.

---

## Wiping secrets

### 9. Four ways to wipe in one scope, with contradicting reasons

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

### 10. The kernels do not agree on what they wipe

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

### 11. `Digest::zeroize` does nothing by default, and hashers have no `Drop`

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

### 12. Other crates wipe in their own ways

`straumr-ws` has `black_box` wipes in `keys.rs`, `conn/memory.rs` and `conn/send.rs`,
although it depends on `straumr-tls`, whose `Zeroizing` is public. In
`MaskGen::release` the bytes are filled with zeros and freed with no barrier at
all, and on a failed refill filled with none, while `wipe` and `from_source` have one.
`straumr-http-core` has two forms (`buffer.rs`, `h2/hpack/mod.rs`), and
`straumr-sftp` its own volatile loop with its own `unsafe` (`ssh.rs`). The last two
do not depend on the TLS crate, which is the reason for the copies.

Move: a small crate, or a module of an existing leaf crate, that holds the volatile
wipe, used by all. That also takes `unsafe` out of `straumr-sftp`'s `Secret`.

Enforceable: a textlint on `write_volatile|black_box` in `crates/*/src` with one
owner.

### 13. Spare capacity is wiped a byte at a time

`volatile::zero_uninit` in `zeroize.rs` does one volatile store for each byte, and
`Vec::zeroize` calls it for the whole capacity left after `clear`, so the live part
is wiped twice, the second time bytewise. The module's text explains at length why
`zero_bytes_of` goes word by word. `CPU.md` says of `zeroize` that whole words are
used. Move: one routine over raw pointers for both, called once over the capacity.

Enforceable: no, and it needs none once there is one routine.

### 14. Text in `zeroize.rs` that is no longer true

- The documentation of `volatile` names `zero_bulk` and one `read_volatile`. Neither
  exists.
- It is called "the module's only `unsafe`", and the macro above it has an `unsafe`
  call as well.
- `SharedSecret`, a key agreement type, stands between the `Zeroize` impls for
  `Box<[Z]>` and `Box<str>`. It belongs with the key exchange.

Enforceable: the link by rustdoc's `private_intra_doc_links` and
`broken_intra_doc_links`, which `docs/lints.md` says are not adopted for want of a
rustdoc phase.

---

## CPU dispatch

### 15. The bench report restates the dispatch order that it claims to read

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

### 16. Selection thresholds are spread out and mostly unnamed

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

### 17. `CPU.md` says that nothing is probed again, and the hashes and ChaCha20 do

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

### 18. No operator can find out which kernel runs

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

### 19. The level names are kept in five places

`cpu/levels.rs` has the table for x86 and a second list for other targets, whose
comment says that the "sweeps and benches use x86 profile names on every target".
`brokkr.d/benches-crypto.toml` repeats `none, alderlake, haswell, sandybridge,
westmere, portable` in six benches. `docs/test-environment.md` describes the five
with their features. `brokkr.toml` names two.

`workspace_cpu_masks_resolve` exists to keep them in step and checks only
`portable` and `sandybridge`, so a renamed `alderlake` would break a bench at run
time, with a panic from `named`. On AArch64 five different names mean the same
portable paths, so a bench run with `mask = "haswell"` there is labelled with a CPU
it does not stand for.

Move: let the test read the names from `benches-crypto.toml`, or add the comparison
to `scripts/check_workspace.py`. In the TOML, define `params.mask` once if brokkr
can share it, as `data.build` is shared.

Enforceable: yes, as said.

### 20. The test switches are read as presence, one with no user left

`STRAUMR_EXPECT_XMM` and `STRAUMR_NATIVE_BUILD` count as set with any value, `0` and
the empty string included, and `STRAUMR_TEST_CPU` refuses an unknown value. Three
variables of one owner have two rules. It is documented, so this is a trap and not
a bug: `STRAUMR_NATIVE_BUILD=0` turns off the check that a build stays within the
baseline.

`STRAUMR_EXPECT_XMM` is set by no check, script or workflow. It served one run on a
Xeon that `CPU.md` describes.

The variables are read where they are used, inside tests and in `host()`. A typo in
`STRAUMR_TEST_CPU` panics at the first probe, which is the right failure, though in
a bench child it comes from inside the crypto.

Move: one function in `cpu.rs` that parses a switch as unset, `1`, or a panic. Drop
`STRAUMR_EXPECT_XMM` (finding 33).

Enforceable: `test-environment-owners` already holds the names to one file.

---

## Tests and gates that count on this scope

### 21. CI does not notice a kernel test that skipped itself

`scripts/ci_required_tests.py` finds a skip by a line that starts with `SKIPPED:`,
the form of `straumr-test-support`. `cpu::report_kernel`, which the textlint
`tls-kernel-report-owner` makes the only owner of this text, prints
`sha512: SKIPPED armv8-sha512 kernel ... (not supported here)`. The two never match,
so a required test whose kernels were all skipped is reported as passed. Two
spellings of one contract, diverged.

The hole was closed by hand for SHA-512 only, with `assert_granted_on_a_mac`. The
other Arm kernels (AES, GHASH, fused GCM, SHA-1 and SHA-256, ChaCha20 on NEON) have
neither that assertion nor an entry in `REQUIRED`, although the comment on the
function says that a test skipped on a Mac must not pass. macOS is the only place
where they run at all.

Move: one format, produced by one function. For kernels, better: call
`assert_granted_on_a_mac` from `report_kernel` itself and from `Coverage::expect`,
so every Arm kernel is covered at once.

Enforceable: yes, by that call. The format by a test of the script against the
function's output.

### 22. The check of implied features passes without checking

`implied_features_match_the_compiler` in `cpu.rs` returns early if no `rustc` can be
started, with a line on stderr in a third format, which nextest hides. It compares
the table that the soundness of every kernel entry rests on. The test is in no
required list. Move: fail unless the run says that there is no compiler, or name it
in `REQUIRED`.

Enforceable: yes, with `ci_required_tests.py`.

### 23. Seventeen generators for test bytes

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

---

## Values with more than one home

### 24. SHAKE's rate and domain byte

The rates 168 and 136 and the byte `0x1F` are arguments of the macro in
`hash/shake.rs` and are published as `ExtendableOutput::BLOCK_LEN`. They are written
again as `MAX_RATE` in `keccak.rs`, as `XOF_BLOCK`, `136` and `0x1F`/`0x1f` in
`mlkem/indcpa.rs`, and as `[0; 168]` and `[0; 136]` in `mldsa/sample.rs`. A wrong
pair in `KeccakXn::new(kernel, rate, msgs, pad)` compiles and gives another function
on AVX2 hosts only, the failure its own comment warns about.

Move: `KeccakXn::new` takes a type (`Shake128`, `Shake256`) and reads rate and byte
from it. The buffers use `Shake128::BLOCK_LEN`.

Enforceable: by the signature.

### 25. The reasons on `allow` attributes are copied and do not fit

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

### 26. Small duplicates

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

---

## Errors and signatures

### 27. Every AEAD has a panicking and a fallible form, and the wrong one is used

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

### 28. Error types written for a public that the module does not have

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

### 29. `HmacDrbg` panics on empty entropy

`HmacDrbg::new` and `reseed` are public and `assert!` on an empty slice. The length
of a seed is data for a caller who reads it from a file or a device. The type
already returns `RngError` from `generate`. `rfc6979` passes a fixed-width secret and
cannot hit it. Move: return an error, or take a type for the seed.

Enforceable: by the signature.

### 30. Fast paths of this crate are methods of a public trait

`Digest` is public and has `hmac_iterate`, `hmac_short` and `zeroize`, two of them
`#[doc(hidden)]` and "not part of the stable API". An implementation outside the
crate can override them, and then decides what `Hmac` returns. `DefaultIsZeroes`
has `zeroize_slice_impl` and `Zeroize` has `zeroize_slice` on the same terms. Move: a
sealed supertrait inside the crate, or seal `Digest`, which nobody else has a reason
to implement (a guess about users, not known).

Enforceable: by the type.

---

## Code that no longer carries load

### 31. The wide x86 kernels for ECB and CBC serve one private key file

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

### 32. Macro arguments that nothing uses

`sha512_variant!` (`$tag`, given `SHA512` and `SHA384`), `keccak_hash!` (`$tag`) and
`shake!` (`$tag`) take an identifier that their bodies never mention.

Enforceable: rustc has the lint `unused_macro_rules` for arms, none I know of for
parameters.

### 33. A measurement and a switch that were replaced

`cipher::cpu_seals` is an ignored test that measures sealing for two seconds with
`Instant`, "release CPU measurement". `brokkr bench tls-bulk` replaced it, with a
fixed amount of work and a ranking. Its figures in `CPU.md` "include the unit-test
dispatch instrumentation". It stands at the end of `cipher/mod.rs`, outside a `tests`
module. `STRAUMR_EXPECT_XMM` (finding 20) belongs to the same run.

Enforceable: a textlint on `Instant::now` in `crates/straumr-tls/src/{cipher,hash}`.

### 34. No-op markers beside a checker that exists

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

---

## Documentation

### 35. `CPU.md` mixes a contract with the diary of one run

It is published with the crate and linked from the README as "runtime CPU dispatch
and baseline target notes". Stale or uncheckable in it:

- "without ... execution on Arm, Windows or Wasm": `docs/security.md` says that
  Windows on x86-64 and macOS on AArch64 are tested before each release.
- "Keys, moduli and sponges carry the token ..., so nothing is probed again": see
  finding 17.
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

### 36. Comments that describe an ancestor of this crate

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

### 37. A borrowed circuit with no notice

`cipher/aes/gf.rs` says that the S-box circuit is "in the gate order of BearSSL's
`aes_ct`". `AGENTS.md` wants every borrowed piece in `NOTICE` with source, commit and
licence. `NOTICE` names purecrypto, from which the file came, and not BearSSL. The
Poly1305 code calls itself poly1305-donna in three places, and the AVX2 SHA-512
kernel has "the layout of OpenSSL's". Whether any of these is a copy or only the
same algorithm cannot be read off the files. Move: settle it for each and write it
down, or reword.

Enforceable: `check_workspace.py` could ask that a project named in a source comment
of a list is also in `NOTICE`.

### 38. `unsafe` without its proof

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

Move: with finding 31 four of these go. For the others, state the range of `p` and
`n`, or take slices, as the Arm kernels already do without any `unsafe`.

Enforceable: yes, by clippy's `undocumented_unsafe_blocks` and `missing_safety_doc`
(the latter for private items with its configuration key). Neither is in
`[workspace.lints.clippy]`.

---

## Noticed on the way, outside the scope

### 39. The barrier rule does not see `black_box` masks

`ct-barrier-owner` in `brokkr.toml` matches only the assembly template.
`bignum/montgomery.rs` builds masks with `black_box` in `select` and
`mont_final_sub`, on every target, because they are `const fn`. `ct/barrier.rs`
admits that. At run time on RSA primes those masks have the weaker, best-effort
form, on x86-64 too. `core::intrinsics::const_eval_select` is not stable, but the
functions could be split into a `const` one for the curve constants and a run-time
one with the barrier.

Enforceable: extend the rule to `black_box\(.*wrapping_neg`.

### 40. The record size is spelled out beside its owner

`RecordCrypter::encrypt_into` in `tls/crypto/aead.rs` compares with `1usize << 14`.
`tls-record-size-owner` wants the name `MAX_PLAINTEXT_FRAGMENT`, and its `exclude`
leaves out all of `tls/crypto/`. For the hunter of the record layer.

---

## If only the structure is taken up

1. One entropy provider for the workspace (1 to 6, 8).
2. Real declassification marks with the Memcheck run over all primitives (34).
3. Removal of the wide ECB and CBC kernels (31, part of 10 and 38).
4. One wipe, with `Drop` on the hash states (9 to 13).
5. One backend enum for each primitive, holding its thresholds, read by caller,
   report and test (15 to 17), and one skip format that CI understands (21).
