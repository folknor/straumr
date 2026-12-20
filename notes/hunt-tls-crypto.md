# Hygiene hunt: tls-crypto

Scope: `crates/straumr-tls/src/{bignum,cipher,ct,ec,hash,kdf,mlkem,rng,rsa}/`,
`cpu.rs`, `zeroize.rs`, and the Wycheproof harness. The harness lives in
`src/wycheproof/` (unit-test module, `#[cfg(test)] mod wycheproof` in
`lib.rs`) with data in `testdata/wycheproof/`. **There is no `wycheproof/`
directory and no `tests/wycheproof/`**, so the brief's paths are themselves
stale. Read-only pass; nothing was built or run.

The existing enforcement read first: `brokkr.toml` has one `[[check]]`
(the all-features sweep, parallel) and no conventions or text rules.
`docs/check-time.md` lists rules held by brokkr or by review ("Nothing
checks this but review" for the feature list). So the build today enforces
no text rule. Every "lint/text rule" suggested below would be the first
one, and would need a brokkr text-rule or a test that greps the tree
(a `#[test]` that reads `src/**` with `include_str!`/`std::fs` works today
without any new brokkr feature).

---

## A. The crate describes a different, larger crate (dead docs, dead switches)

The largest finding. Big parts of the in-tree documentation describe the
crate this code was cut from (`purecrypto`), with features, modules,
curves and tests that do not exist here. Every later reader takes these for
live facts.

1. **Features that do not exist.** `Cargo.toml` `[features]` is
   `public-suffix, client, server, ureq, webpki-roots, native-roots,
   system-trust, tokio, futures-io`. The docs point at:
   - `linux-getrandom` ("part of the crate's default feature set", "opt out
     with `--no-default-features` to get `/dev/urandom` back"):
     `rng/mod.rs:13-26`, `rng/mod.rs:195`, `rng/linux_getrandom.rs:3`,
     `rng/wasm.rs:6`. In fact the getrandom path is gated only on
     `target_os = "linux"` and an arch list, with no way to opt out. **The
     documented escape for seccomp/gVisor sandboxes that return `EPERM` does
     not exist.** Such a host gets a panic in `OsRng` with no remedy short
     of patching (see C1).
   - `wasi-getrandom` and a WASI preview-1 backend: `rng/mod.rs:37-41`,
     `rng/wasm.rs:26-28,55`. `wasm.rs:86` has the section header
     `// --- WASI preview 1 backend ---` with nothing under it. On
     `wasm32-wasip1` (`target_os = "wasi"`, not unix) there is no `OsRng`
     at all, and `try_os_entropy` silently returns `false`.
   - `legacy-ec`, plus secp160/192/224k1, P-192, P-224, Brainpool,
     secp256k1, SM2, Ed448, X448, ML-DSA, SLH-DSA and FFDH (`dh`):
     `ec/curves.rs:107-117,159-160`, `ec/weierstrass.rs:37,1493`,
     `ec/registry.rs:10-19,123,520,635,673,696`,
     `ec/ed25519.rs:172,201-202,245,764`, `wycheproof/ec_agree.rs:2-3,21-22,178`,
     `bignum/prime.rs:3-6` ("shared by RSA keygen and FFDH `dh`"), and above
     all `signature_registry.rs:31-39,145-156,270-345,447-456,678`, the
     public policy docs a user reads. The code has only P-256/384/521,
     Ed25519, X25519 and ML-KEM-768. `ec/mod.rs:116` names secp256k1 in a
     test whose curve is otherwise absent.
   - `std` / `fullrust` / bare-metal `no_std` (`rng/mod.rs:105-130`,
     `rsa/keys.rs:208-210`, `zeroize.rs:697`, `rsa/blinding.rs:25-26` "no
     `std`"). `lib.rs` is `#![no_std]` but links `extern crate std`
     unconditionally, so the "bare-metal returns false" branch of
     `try_os_entropy`, and the "all-zero salt" fallback it feeds in
     `rsa/keys.rs:211-237`, cannot be reached on any target this crate
     builds for except wasi, where it is reached by accident (above).
2. **The old crate's name in live identifiers.**
   - `rng/wasm.rs:62` `#[link(wasm_import_module = "purecrypto")]`: every
     embedder has to supply an import module named after another project.
     Also in `rng/host_fill.rs:2,118` (the panic text) and `wasm.rs:10,34,53`.
   - The domain-separation label `b"purecrypto-rsa-blinding-seed-v1"` is
     spelled twice, at `rsa/keys.rs:266` and `rsa/boxed.rs:189` (see B3).
   - In prose: `zeroize.rs:5`, `ct/mod.rs:3`, `ct/select.rs:17-19`,
     `signature_registry.rs:4,51,168`.
3. **References to infrastructure that does not exist.**
   - "CI `cargo check`s both arm and thumbv7neon targets so this cannot
     regress" (`rng/linux_getrandom.rs:30-33`) and "the Intel SDE CI job
     runs these on an emulated AVX-512 CPU" (`cipher/aes/wide_x86.rs:1405-1406`).
     There is no `.github/` and no CI config in the repo. Nothing builds the
     armv7/Thumb `asm!` that the comment calls "in the DEFAULT set".
   - The "Valgrind harness, `tests/ct_valgrind.rs`" (`bignum/prime.rs:172-173`,
     `bignum/boxed.rs:161`, `bignum/uint.rs:336`, `bignum/ct_inverse.rs:179`,
     `bignum/safegcd.rs:264`, `ec/weierstrass.rs:145`,
     `ec/p256_field.rs:88`, `ec/curve25519/field.rs:122`) does not exist.
     The `ct::declassify*` markers it hooked are now empty functions
     (`ct/mod.rs:24-32`), and about 60 call sites across 17 files still
     "declassify" for a checker that no longer runs. Constant-time claims
     rest on them (CPU.md "Secret-dependent work").
   - `tools/wycheproof/convert.py` (`wycheproof/common.rs:3-4`, "see that
     script for the line format") does not exist. The 81 converted
     `testdata/wycheproof/*.txt` files can be neither regenerated nor
     updated to a newer upstream, and the line format is documented nowhere.
   - "audit 04-rng.md, F1" (`rng/mod.rs:331`) is not in the repo.
   - `crate::key::Secret` and `crate::key` traits (`zeroize.rs:61-62`,
     `ec/x25519.rs:260-263`) do not exist. They are papered over with a
     `cfg_attr(not(any()), doc = "", doc = "[crate::key::Secret]: crate")`
     link-target hack.
   - `rng/mod.rs:278` says the Windows RNG is "the crate's only use of
     `unsafe` outside the `ffi` module", and `linux_getrandom.rs:40` /
     `wasm.rs:46` say "`rng/` is one of the two unsafe carve-outs". There is
     no `ffi` module, and `allow(unsafe_code)` appears in 23 files in scope
     (cipher, hash, bignum, ec, zeroize, rng).
4. **Constant-condition `cfg`/`cfg_attr` residue.** `not(all())`,
   `not(any())`, `not(all(all(), all()))`, `not(any(all(), all()))`,
   `any(any(unix, windows), ...)`. These are the leftovers of removed
   feature gates, always true or always false. In scope:
   `rng/mod.rs:28,115-116,125-126`, `rng/hmac_drbg.rs:47`,
   `rsa/keys.rs:476-481,508-513` (+2 more), `zeroize.rs:62`,
   `hash/hmac.rs:138,154`, `bignum/ifma.rs:199`,
   `bignum/boxed_montgomery.rs:729,778`, `bignum/modpow.rs`,
   `ec/x25519.rs:263`. Out of scope, the same pattern is in `tls/config.rs`
   (6), `tls/codec/primitives.rs` (6), `tls/conn/server.rs` (4),
   `x509/cert.rs` (3) and others. `#[cfg_attr(not(all()), allow(dead_code))]`
   on `hmac::iterate_xor`, `pow_bits_pair`, `pow2_bits_pair` and
   `pairs_with` never applies, so it says nothing about whether those
   functions are live.
   *Enforceable:* yes, by a text rule rejecting `all()`, `any()` and
   `all(all(), ...)` inside `cfg`/`cfg_attr`. A dead-feature-name rule also
   works: a test that parses `Cargo.toml` `[features]` and rejects any
   `` `name` feature `` or `feature = "name"` in `src/**` that is not
   declared. That rule would also catch the next rename.
5. **Stale doc numbers.** `rsa/blinding.rs` "no `std`".
   `ec/curves.rs:159-160` "the four curves whose order outgrows the field".
   `CPU.md` "79 attributes / 298 unsafe blocks in 23 files" and "17,893
   cases in 81 files". `kdf/pbes2.rs:112,116-117,163` restate
   `10_000` / `10_000_000` / `600_000` in prose next to the constants. Per
   the house rule, reword these so they stop hard-coding the drifting
   number. They cannot be enforced, beyond deleting the restatements.

*Recommendation:* one pass that deletes every reference in A1-A3 or makes
it true. Reinstating the Valgrind harness and the converter is the only way
to make the CT and corpus claims true again. Then add the two text rules
from A4.

## B. One value, one owner

1. **`STRAUMR_TEST_CPU`, the CPU-mask resolution rule, has four sites and
   two meanings.** `cpu.rs:87` (x86, applied once in a `OnceLock`),
   `cpu.rs:122` (`var_os(..).is_none()`, a different test of "unset"),
   `cpu.rs:211` (aarch64, re-read on every `neon()` call, not cached), and
   `cipher/aes/wide_x86.rs:1522` (which restates the expected meaning of
   each profile). The profile names `"portable"` and `"sandybridge"` are
   string literals in each. The two arches have **already diverged**: on
   aarch64 "sandybridge" means "no NEON at all", the same as "portable". An
   unknown value (`STRAUMR_TEST_CPU=portible`) is silently ignored at every
   site, so a typo runs the full-feature path while the log suggests a
   masked run. Next to it, `wide_x86::test_cap` is a second, thread-local
   CPU-capping mechanism, used only for AES/GCM. Two systems, neither aware
   of the other.
   *Fix:* one `cpu::Profile` enum parsed once (unknown value = panic in
   tests) that both arches and `test_cap` consult. A thread-local cap at
   `cpu.rs` level would give every backend (SHA, ChaCha, Poly1305, Keccak,
   IFMA) what AES has now: every tier in one test run, no environment. That
   removes the env var entirely. *Enforceable:* by type. A text rule
   allowing `STRAUMR_TEST_CPU` only in `cpu.rs` holds it.
2. **The masked paths are not in the gate.** CPU.md says to run the
   `cipher::`, `hash::` and `wycheproof::` filters under each mask by hand.
   `brokkr.toml` has no lane that sets the variable. The crate's own
   requirement, "must run on CPUs without AVX2", is tested on the gate host
   only for AES/GCM (via `test_cap`). SHA-256 (no SHA-NI), SHA-512,
   ChaCha20, Poly1305, keccak_x4 and the scalar EC/bignum fallbacks are
   differential-tested only against whichever tier the host has. B1's
   thread-local cap fixes this inside one gate run. *Enforceable:* by test,
   once B1 exists.
3. **Two RSA private-key implementations, two blinding policies.**
   `rsa/keys.rs` (`RsaPrivateKey<LIMBS>`, used by `x509/cert.rs` and
   `x509/identity.rs` in production) and `rsa/boxed.rs`
   (`BoxedRsaPrivateKey`). Each derives its own blinding seed under the
   same copied label (`keys.rs:266` streams limbs, `boxed.rs:189` hashes a
   fixed-width buffer; they agree today only because both are big-endian at
   full width). The fixed key blinds per call from
   counter + salt + `try_os_entropy`. The boxed key uses a cached
   Coron-style pair with a try-lock (`rsa/blinding.rs`). Two answers to one
   side-channel question, plus two CRT paths, two `derive_blinding`s and two
   zeroize-on-drop lists. `keys.rs:779` `to_boxed` already exists.
   *Recommend:* delete the fixed-width key and keep `BoxedRsaPrivateKey`,
   or make the fixed one a thin wrapper. If the fixed width must stay, move
   the seed label into one `const` both read. *Enforceable:* structurally,
   by deletion.
4. **RSA size floor spelled in several places with different values.**
   `rsa/boxed.rs:730` `MIN_RSA_BITS = 1024` (parse floor),
   `MIN_RSA_KEYGEN_BITS = 256`, exported `MIN_RSA_INSECURE_BITS = 256`.
   `signature_registry.rs:390,404` has the literal `min_rsa_bits: 2048`
   twice. `x509/identity.rs:82` has the literal `< 2048`. The floor is also
   restated as a pair of `_with_floor` / `_insecure` entry points on each of
   five parsers (`boxed.rs:961/973, 1681/1688, 1747/1755, 1821/1830,
   2063/2071`), so the policy is re-chosen per call site. `rsa/encoding.rs:136`
   is the fixed-width key's own copy. *Fix:* one `RsaPolicy { min_bits,
   max_bits, max_e_bits }` value passed to a single parser per encoding.
   *Enforceable:* by signature (the floor becomes a required argument).
5. **Curve and algorithm OIDs defined twice.** `ec/curves.rs:122-124`
   versus `x509/mod.rs:74-78` (P-256/384/521). `rsa/encoding.rs:24`
   `RSA_ENCRYPTION_OID` versus `x509/mod.rs:49`. The PBES2/PBKDF2/AES OIDs in
   `kdf/pbes2.rs:142-152` are restated as literals in
   `wycheproof/mac_kdf.rs:236-246`, and the pbes2 floor `10_000` in
   `mac_kdf.rs:252`. The test copies can be defended as independent
   oracles, but the floor copy has to track the private
   `MIN_PBKDF2_ITERATIONS`; nothing keeps it in step. The `x509` copies have
   no such defence. *Enforceable:* text rule (an OID arc literal appears
   once outside tests), or `x509` re-exports the crypto constants.
6. **Curve constants defined twice.** The P-256 `b`, `Gx`, `Gy` and `n`
   are in `ec/curves.rs:37-43` (generic engine) and again in
   `ec/p256.rs:22-37` (fast backend). They agree today, and tests compare
   the generator but not `b` or `n` across the two. *Fix:* `p256.rs` reads
   `CurveId::P256.params()`. *Enforceable:* by type (a single `const`).
7. **Small duplicated constants.** `MAX_RATE = 168` in `hash/keccak.rs:134`
   and `hash/keccak_x4.rs:37`. `MAX_LIMBS = 9` in `ec/weierstrass.rs:27`
   and `bignum/safegcd.rs:89` (the same "P-521 is the widest" fact).
   `ec/boxed.rs:650` `MAX_ORDER_LEN = 66` and the `72`-byte stack buffer
   in `ec/mod.rs:47` restate it again. The `O_CLOEXEC` per-OS table appears
   twice (`rng/mod.rs:233-251`, `rng/mod.rs:352-370`).
8. **Duplicated helpers.**
   - Six hex decoders: `lib.rs:45,63` (`test_util`),
     `wycheproof/common.rs:314`, `mlkem/mod.rs:318`, `ec/boxed.rs:1149`,
     `ec/curves.rs:168`, `bignum/safegcd.rs:398`. They disagree on whitespace
     and on invalid digits: `curves.rs` maps a bad digit to 0 and drops an
     odd trailing nibble.
   - The production const decoder `ec/mod.rs:33` claims to be "the one
     shared copy", but `p256.rs:64` `fe_from_hex` wraps it again.
   - Two byte-identical `mod barrier { fn opaque }` asm optimisation
     barriers: `bignum/safegcd.rs:54-79`, `ec/p256_field.rs:106-131`.
   - Bit-to-mask helpers: `ct::limb_mask` (`ct/select.rs:76`) and private
     re-spellings in `bignum/montgomery.rs:36,70`, `ec/weierstrass.rs:147`,
     `ec/curve25519/field.rs:114,125-128`, `kdf/pbes2.rs:671,684`,
     `bignum/ct_inverse.rs:182`. These rely on `core::hint::black_box`,
     which std documents as best-effort, while the two `barrier::opaque`
     copies use an asm barrier, because black_box "is not enough"
     (Valgrind-found). So the crate has two strengths of CT barrier, chosen
     per file. *Fix:* one `ct::barrier` with `opaque`/`mask_from_bit`, used
     everywhere. *Enforceable:* a text rule that `black_box` and
     `asm!("/* {0} */"` appear only in `ct/` (and in tests or benches).
   - The test "RUNNING x / SKIPPED x" reporting is hand-rolled about 25
     times in 12 files, in three formats (`chacha20.rs:1175-1184`,
     `poly1305.rs:1476`, `sha256.rs:437`, `wide_x86.rs:121`, ...). Only
     `wide_x86::test_cap::caps` is shared. One `cpu::test_tiers(what)`
     helper would also give B2 its one place.

## C. Errors: aborting on caller-controlled input; swallowing

1. **Entropy failure panics, with no fallible path.** `RngCore` has only
   `fill_bytes` (`rng/mod.rs:57-76`), so every failure is a panic:
   `getrandom` errno (`rng/mod.rs:202-207`), `/dev/urandom` open/read
   (`:261,267`), `ProcessPrng` (`:305`), the wasm sentinel
   (`host_fill.rs:118`). The documented escape hatch does not exist (A1).
   The panic texts name no subject a sandboxed operator can act on:
   `"getrandom(2) failed with errno 1"` does not say "the sandbox denies
   getrandom; allow it", and EPERM is not decoded. *Fix:* add
   `try_fill_bytes -> Result<(), RngError>` to `RngCore` (with
   `fill_bytes` as the panicking default), and let TLS handshakes turn
   failure into an alert or connection error rather than killing a server
   thread. *Enforceable:* by signature.
2. **Public constructors that accept bad input and panic later.**
   `RsaPublicKey::new` with an even modulus panics on every later `raw`
   (`rsa/keys.rs:470-521`, documented). `pbkdf2::pbkdf2` panics on 0
   iterations (`kdf/pbkdf2.rs:55-56`). `pbes2::encrypt` panics on salt < 8
   (`kdf/pbes2.rs:182-190`). `HmacDrbg::reseed` panics on empty entropy,
   and `generate` panics after 2^48 requests (`rng/hmac_drbg.rs:157-201`).
   Each has a `try_` twin, or is documented. Pre-1.0 the panicking twins
   can simply go: one fallible API per operation.
3. **`try_os_entropy` swallows absence** (`rng/mod.rs:105-130`,
   `rsa/keys.rs:211-237`). On a target with no OS RNG (today, wasi) RSA
   blinding silently falls back to the deterministic seed plus counter,
   and nothing logs or counts it. That may be acceptable, but it is
   invisible, and the comment justifying it ("cannot be made fallible
   without a breaking change") is a pre-1.0 non-reason.
4. **`ec::uint_from_be_hex` maps a bad digit to 0** (`ec/mod.rs:34-41`) and
   only `debug_assert`s even length. It is `const`, so a typo in a curve
   constant compiles into a wrong curve instead of failing the build.
   *Fix:* `panic!` inside the `const fn`, which is a compile error in const
   context. *Enforceable:* by the compiler, once changed.

## D. Policy invented per call site, and values nobody can tune

1. **PBES2 decrypt policy is fixed and private.**
   `MIN_PBKDF2_ITERATIONS = 10_000` and `MAX = 10_000_000`
   (`kdf/pbes2.rs:158,167`) cannot be set by a caller. The floor rejects
   real OpenSSL-produced keys (`-iter 2048`, the historical default). The
   error names the reason but not the count, so an operator who sees
   "PBES2 KDF parameters below safety floor" does not learn the file's
   iteration count. The encrypt default of 600 000 is a third tunable, in
   `Default`. *Fix:* a `Pbes2Limits` argument (or `decrypt_with`), and an
   error that carries the observed count. The doc comment on CBC padding
   oracles (`pbes2.rs:20-30`) says "a service must not expose this to
   untrusted envelopes", which is policy enforced only by prose.
2. **The set of crypto tunables is not discoverable.** RSA size floors and
   ceilings, RSA prime count (`MAX_RSA_PRIMES = 8`), the public-exponent cap
   (`rsa/mod.rs:32`), the blinding refresh interval (`rsa/blinding.rs:37`),
   the PBKDF2 floor and ceiling, the DRBG reseed interval, and the ECDSA and
   RSA policy in `signature_registry` all sit in the file where they were
   first needed. The only user-facing knob is `signature_registry`'s policy,
   and it does not cover parse floors. Nothing answers "what limits does
   straumr-tls crypto apply to untrusted input". A single `limits.rs` (or
   the `RsaPolicy` of B4 plus `Pbes2Limits`) would.
3. **Wycheproof `acceptable` tightening is per-file closures**
   (`run_with(file, strict, f)`; `xdh_strict` in `ec_agree.rs`, others).
   That is fine as harness design. But which flags the crate tightens is a
   policy statement, and it lives inside test closures rather than next to
   the production code that implements it.

## E. Shared state and locking

1. **`rsa/blinding.rs` hand-rolled try-lock** (`:140-149`). If `refresh()`
   or a `mont_*` call panics while the lock is held, `lock` stays `true`
   for good. Every later operation on that key silently takes the
   stateless path (correct, but about 20% slower, and invisible). The
   release `store(false)` is not in a drop guard. *Fix:* a guard struct
   whose `Drop` releases the lock. *Enforceable:* structurally (the guard
   type is the only way to get `&mut` access).
2. **Two writers to one invariant: `uses_left` and the table.** Both are
   written only under the lock. `Relaxed` loads and stores are sound only
   because of the Acquire/Release on `lock`. That is correct today, but the
   `#[cfg(test)] set_busy` (`:210`) writes `lock` directly, a second writer
   that bypasses the protocol.
3. **`cpu::neon()` re-reads the environment on every call under `cfg(test)`**
   (`cpu.rs:209-215`), while x86 caches. A test that sets the variable
   mid-process gets different answers per arch (B1).
4. **Per-thread `/dev/urandom` fd** (`rng/mod.rs:149-153`). This is one
   open fd per thread that ever drew entropy, never closed until the
   thread exits, so a server with thousands of short-lived threads churns
   fds. It is moot on Linux, where getrandom is used, but it is the path on
   every other Unix. A process-wide `OnceLock<File>` is simpler and
   bounded.

## F. Ambient dependencies

1. **`OsRng` is reached directly**, by `rsa::keys::fresh_blind_salt` and
   `per_op_blind_salt` (through `try_os_entropy`). The boxed RSA key takes
   its `t` the same way (check `boxed.rs`), and so does
   `straumr-proxy/src/{ntlm,digest}.rs` (out of scope). Production RSA
   signing therefore cannot be made deterministic for a test without the
   OS. Everything else in scope takes `&mut impl RngCore`, which is good.
   *Fix:* blinding takes the caller's RNG, or a key holds a `Box<dyn RngCore>`.
2. **`STRAUMR_TEST_ROOT`** resolution (`wycheproof/common.rs:154`) is
   restated in `tls/keylog.rs:478,575,618` and `tests/openssl.rs:48`. An
   empty value means "relative to cwd" at every site. All the non-harness
   sites write into `../../target`, cargo's directory (out of scope, but
   the same helper should own both the root and the scratch dir, and the
   scratch dir should be `CARGO_TARGET_TMPDIR` or a crate-owned
   `target/`-independent path). *Enforceable:* text rule allowing the
   variable in one helper only.

## G. Output and diagnostics

No production `println!`/`eprintln!` in scope (good). All stdout and
stderr use is in tests. The table generators (`ec/p256.rs:1153`,
`ec/curve25519/point.rs:1303`) emit Rust source on stdout from an
`#[ignore]`d test, with a checked-in output verified by
`gen_table_matches_computed`. That is a reasonable pattern, but the
generated files' headers are the only link between the two. There is no
logging channel in this crate. That is defensible for a crypto core, but
it means C3's silent degradations (no OS entropy, blinding cache stuck
busy) can never be observed. A counter or `debug!` hook would make them
visible.

## H. Unbounded growth

Nothing unbounded on untrusted input was found in scope. PBKDF2 iterations
are capped on decrypt, the RSA exponent is capped at 256 bits, the modulus
at 16384 bits, primes at 8, the DRBG request at 64 KiB, and the wasm host
chunk at 64 KiB. `pbes2::try_encrypt` takes `salt_len: usize` without an
upper bound (caller-controlled, allocates `salt_len` bytes). That is minor.

## I. Secrets in diagnostics

`Zeroizing` has a redacted `Debug` (tested). Things to check:
`wycheproof/common.rs` failure listings print only tcId, flags and
comment, which is fine. `Fields::str` panics with the whole record
(`{:?} self.0`), which includes private keys from test vectors. Test-only,
so this is fine. In production, the `Debug` derives on key types were not
exhaustively audited here. `BlindNonce` and `Pbes2Params` derive nothing
secret.
`rsa/keys.rs:269-272` streams `d` limb by limb through a stack
`limb_bytes` that is not wiped (the boxed twin wipes its buffer,
`boxed.rs:197`). This is the B3 divergence again.

## J. Code that is no longer load-bearing

- **`hash/zeroize.rs`** is two one-line wrappers over `Zeroize::zeroize`,
  kept "so impls read nicely". Delete it.
- **`rsa::wipe`** (`rsa/mod.rs:39-41`) is the same kind of wrapper.
- **`cfg(test)`-only production-shaped modules**: `bignum/inverse.rs`,
  `bignum/ct_inverse.rs` (all four exports `#[cfg(test)]`),
  `bignum/prime.rs`, `rsa/prime.rs`, `rsa/pss.rs`, `ec/ecdh.rs`,
  `RsaPrivateKey::generate`, `uint::{SIEVE_*, mod_small_limbs, ...}`.
  `rsa/mod.rs:1` says keygen "is for fixtures". These are thousands of
  lines of production-quality code, with side-channel docs, that ship in
  nothing. The comment at `bignum/mod.rs:40-42` explains a feature gate
  that is now `cfg(test)`. Either move them under `tests/support` or a
  `testkit` module, or say in one place that they are test oracles.
  `inverse.rs` (variable-time Euclid) is at least a sensible oracle;
  `ct_inverse.rs` duplicates `safegcd.rs`'s job.
- **`linux_getrandom::Error::{Other, BadCount}` carry `#[allow(dead_code)]`**
  for unsupported arches. That is fine, but the doc names a variant
  `IoError` that does not exist (`linux_getrandom.rs:48`).
- **`urandom_fd_is_cloexec`** (`rng/mod.rs:339-403`) opens a *new* fd with
  the flag and checks that the flag is set. The cached fd it claims to
  protect is never inspected, so the test passes whatever `urandom_fill`
  does. It is a tautology.
- **The `#[cfg_attr(not(all()), allow(dead_code))]` annotations** (A4)
  decide nothing.
- **The `KdfChoice` enum exists "so scrypt can be added later without an
  API break"** (`pbes2.rs:43-46`). That is a pre-1.0 compatibility
  argument, harmless.
- **`ct/select.rs` `conditional_select_b_if_true`** is a second argument
  order for the same operation, documented by a comparison table with
  `purecrypto`. It is worth checking whether both orders have callers.

## K. Host assumptions

- **Linux getrandom arch list** (`linux_getrandom.rs:77-86`). Other arches
  fall back to `/dev/urandom`. That is a silent degradation on early boot
  (the doc's own concern), and it is untested because no CI builds those
  targets (A3).
- **`/dev/urandom` existing and readable.** In a chroot or container
  without `/dev`, non-Linux Unix panics on the first draw.
- **The CPU dispatch assumes the binary was built for baseline x86-64**
  (CPU.md, "Build distributable binaries with the baseline CPU"). Nothing
  checks this. A `-Ctarget-cpu=native` build silently becomes
  AVX2-requiring. `tls_gcm_dispatch` checks it only with
  `STRAUMR_EXPECT_XMM` set by hand. A `compile_error!` or a startup
  assertion is not possible for a library, but a test that fails when
  `cfg!(target_feature = "avx2")` and an env opt-in are absent would hold
  the distributable build honest.
- **Test fixtures resolve relative to `CARGO_MANIFEST_DIR`** or
  `STRAUMR_TEST_ROOT` (F2). Writes into `../../target` happen out of scope
  (keylog, openssl tests). The owner should be `CARGO_TARGET_TMPDIR`
  (integration tests) or a per-test dir under the crate's own scratch.

## Other things noticed

- **`Zeroize` is not exported** (`lib.rs:26` exports only `ZeroizeOnDrop`
  and `Zeroizing`). The public `Zeroizing<Z: Zeroize>` therefore has a
  bound users cannot name or implement, so they can wrap only std types.
  The module doc promises "mirrors the zeroize crate API".
- **`cpu.rs` probes `fma`/`f16c` only to gate `avx512f`**, which is right,
  but `checked()` does not make `bmi1`/`bmi2` depend on anything. They are
  independent of the vector features, so this is correct. Only noted as
  verified.
- **`linux_getrandom.rs:56-57`** documents EAGAIN with GRND_NONBLOCK "we
  don't pass that flag". Fine.
- **`rsa/blinding.rs:13`**: "`t ∈ 0..16` drawn fresh per operation". Where
  `t` comes from was not traced here. If it comes from `try_os_entropy`,
  then on a no-OS-RNG target it is constant, and the fork-divergence
  argument in the module doc fails silently.
