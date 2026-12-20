# Hygiene findings

```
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
```

Filed from the nine hygiene-hunt reports (scopes: tls-crypto, tls-protocol,
tls-trust, server, http, proxy, ws, sftp, workspace). Every hunter read code
only; nothing was built or run. "Reported by" names the scopes whose reports
carry the finding. Defects found on the way are in `notes/bugs.md`.

Several hunters described the enforcement available today differently. The
tls-crypto, tls-protocol, tls-trust and proxy reports say `brokkr.toml` holds a
single `[[check]] all` sweep and no text rules. The ws, sftp and workspace
reports say it holds `[manifest] lints_workspace_required`, `[[textlint]]`
rules and a `[[script_check]]` (sftp: three textlints and one script check).
The proxy report suspects lint-adoption work in parallel. Both readings stand;
see HYG-060.

---

## HYG-001 - One HTTP/1.1 engine held in three diverged copies

Reported by: http (section 0), workspace (A1, A2, K), server (1l, 10f).
Three scopes reported this.

- `crates/straumr-http/src/h1/` (17 grammar files plus `client.rs`, `mod.rs`),
  `crates/straumr-server/src/` and `crates/straumr-http-core/src/` hold the h1
  engine. http: only `redact.rs` is byte-identical between http and server;
  `git diff --no-index --stat` shows `head.rs` 588 lines, `server.rs` 441,
  `scan.rs` 287, `raw.rs` 233, `buffer.rs` 180, `limits.rs` 148 changed.
  workspace: `h1/server.rs` vs `http-core/src/server.rs` differ by 394+/67-,
  `h1/scan.rs` vs `http-core/src/scan.rs` by 230+/57-. The `Limits` APIs have
  split: straumr-http has `with_max_interim`/`with_pipeline_depth`, the server
  has `with_max_head_bytes`. http-core was mid-creation during the hunt.
- Dead in straumr-http (http): the server half (`h1/server.rs` 1720 lines,
  `write.rs`, `date.rs`/`DateCache`, `forward.rs`, `parse_request_head`,
  `MethodSet`, `message::Response`) has no production caller; `session.rs` uses
  only `ClientConn`, `Request`, `Limits`, `HttpError`, `ClientEvent`; no sibling
  imports `straumr_http::h1`. It is reached only by straumr-http's own tests and
  by `h2/conn/fields.rs` for the h2 server role, which is also unused in
  production. `pub mod h1` is unconditional (workspace), so straumr-http with
  `client` off still exports a server engine and h2.
- `h1::VERSION` and `h2::VERSION` (`h1/mod.rs:50`, `h2/mod.rs:18`) are relics
  of the vendored `http-net`/`h2-net` and now report straumr-http's version;
  each has a test that only checks it equals `CARGO_PKG_VERSION` (http).
- The http-net test suite exists twice (workspace A2): `straumr-http/tests/
  {adversarial, alloc, conformance, connection_control, forwarding, head_only,
  interim, linearity, pipelining_reuse, prop_*, redaction, rfc_cases,
  smuggling, trailers, wipe_growth}.rs` and `straumr-server/tests/upstream_*.rs`,
  diverged (adversarial 6+/224-, conformance 3+/260-, smuggling 85+/88-,
  `tests/common/reference.rs` 107+/2-), each with its own
  `.proptest-regressions` and an `#[allow(unsafe_code)]` in `wipe_growth`.
  http: roughly half of straumr-http's integration tests pin server behaviour
  of a copy nobody ships.
- Server copies to delete when http-core lands (server 1l, 10f): `redact.rs`
  (`CREDENTIAL_PARTS`), `forward.rs` (`HOP_BY_HOP`), much of `head.rs`. Check
  they are deleted, not left beside the new crate.
- `straumr-http/NOTICE` "The server crate also has a copy with its own local
  grammar" is stale (workspace A1, E5).

Fix: http-core is the one owner; delete both other copies; straumr-http keeps
client glue and depends on http-core; h1 server tests move once to http-core;
reconcile the `Limits` split deliberately; decide whether the h2 server role
stays (if so, with the grammar).
Enforcement: `[[dependency_rule]]` requiring straumr-http -> straumr-http-core;
a textlint or script check refusing `src/h1/` under straumr-http, or files named
`scan.rs`/`chunked.rs` outside http-core, or definitions of
`fn parse_request_head`/`struct Limits` elsewhere; a check that no two crates
hold test files with the same upstream stem (workspace, http).

## HYG-002 - parse-net taken three ways at two versions

Reported by: workspace (A3, K), http (1.5, 10).

`straumr-http` pins `parse-net = "=0.7.0"`, used only by `h1/date.rs` and
`h1/scan.rs`; `straumr-http-core` vendors the 0.10.0 form (NOTICE: differs in
the calendar clamp); `straumr-ws` vendors its own rewrite of the token/Host/
Origin rules in `src/grammar.rs`. Client and server therefore disagree on date
clamping for the same input, by construction (workspace). The `ccu` line
parse-net 0.7.0 -> 0.10.0 is this pin. The answer is not to bump it but to drop
the dependency with HYG-001; ws's grammar either reads http-core's or states
why it cannot.
Enforcement: deny.toml `[bans] deny = [{ crate = "parse-net", reason =
"vendored in straumr-http-core" }]`, which `check_deps.py` already enforces.

## HYG-003 - HTTP dates formatted and parsed by several implementations

Reported by: server (1h), http (1.5).

- server: `date.rs` `MAX_SECONDS = 253_402_300_799` and `web/files.rs`
  `Directory::find` `d.as_secs() < 253402300800` spell the year-9999 bound
  twice (agreeing today). `date.rs` `HttpDate` formats `Date`; the `files`
  feature pulls in `httpdate` to format `last-modified` and parse.
- http: `request.rs:retry_after` uses `httpdate`, `h1/date.rs` has its own
  formatter, parse-net supplies a third (`parse_net::HttpDate`,
  `civil_from_days`).

Fix: one implementation (add parsing to `date.rs` / http-core and drop
`httpdate`, or use `httpdate` for both).
Enforcement: dependency rule (`cargo deny` bans or brokkr manifest check)
forbidding `httpdate` once replaced.

## HYG-004 - Documentation describes the crate straumr-tls was cut from

Reported by: tls-crypto (A1, A3, A5), tls-protocol (10.1, 10.2), tls-trust
(10.5, 10.7).

Features, modules, curves and infrastructure that do not exist are described
as live (tls-crypto: "the largest finding"):
- `linux-getrandom` feature with a documented `--no-default-features` escape
  to `/dev/urandom` (`rng/mod.rs:13-26,195`, `rng/linux_getrandom.rs:3`,
  `rng/wasm.rs:6`). The getrandom path is gated only on `target_os = "linux"`
  and an arch list; the documented escape for seccomp/gVisor sandboxes
  returning `EPERM` does not exist (see HYG-014).
- `wasi-getrandom` and a WASI preview-1 backend (`rng/mod.rs:37-41`,
  `rng/wasm.rs:26-28,55`; `wasm.rs:86` header with nothing under it). On
  `wasm32-wasip1` there is no `OsRng` and `try_os_entropy` returns `false`.
- `legacy-ec`, secp160/192/224k1, P-192, P-224, Brainpool, secp256k1, SM2,
  Ed448, X448, ML-DSA, SLH-DSA, FFDH (`ec/curves.rs:107-117,159-160`,
  `ec/weierstrass.rs:37,1493`, `ec/registry.rs:10-19,123,520,635,673,696`,
  `ec/ed25519.rs:172,201-202,245,764`, `wycheproof/ec_agree.rs:2-3,21-22,178`,
  `bignum/prime.rs:3-6`, `signature_registry.rs:31-39,145-156,270-345,447-456,
  678`; `ec/mod.rs:116` test names secp256k1). Code has only P-256/384/521,
  Ed25519, X25519, ML-KEM-768.
- `std`/`fullrust`/bare-metal `no_std` (`rng/mod.rs:105-130`,
  `rsa/keys.rs:208-210`, `zeroize.rs:697`, `rsa/blinding.rs:25-26`;
  tls-protocol: about 20 sites incl. `config.rs:731,957`,
  `client12.rs:103,669,2218,2332,3475`, `signer.rs:7,28,268`). `lib.rs:2` is
  `#![no_std]` but `lib.rs:7` links `extern crate std` unconditionally and
  there is no `std` feature, so the "bare-metal returns false" branch and the
  all-zero salt fallback (`rsa/keys.rs:211-237`) are reachable only on wasi, by
  accident.
- Infrastructure: "CI `cargo check`s both arm and thumbv7neon"
  (`rng/linux_getrandom.rs:30-33`), "the Intel SDE CI job"
  (`cipher/aes/wide_x86.rs:1405-1406`) - there is no `.github/` or CI config;
  the "Valgrind harness, `tests/ct_valgrind.rs`" (`bignum/prime.rs:172-173`,
  `bignum/boxed.rs:161`, `bignum/uint.rs:336`, `bignum/ct_inverse.rs:179`,
  `bignum/safegcd.rs:264`, `ec/weierstrass.rs:145`, `ec/p256_field.rs:88`,
  `ec/curve25519/field.rs:122`) does not exist, `ct::declassify*` are empty
  (`ct/mod.rs:24-32`) and about 60 call sites in 17 files still declassify for
  it; CT claims in CPU.md rest on them; `tools/wycheproof/convert.py`
  (`wycheproof/common.rs:3-4`) does not exist, so the 81 converted vector files
  cannot be regenerated and their line format is undocumented; "audit
  04-rng.md, F1" (`rng/mod.rs:331`); `crate::key::Secret`/`crate::key`
  (`zeroize.rs:61-62`, `ec/x25519.rs:260-263`) papered over with a `cfg_attr`
  link hack; "the crate's only use of `unsafe` outside the `ffi` module"
  (`rng/mod.rs:278`, `linux_getrandom.rs:40`, `wasm.rs:46`) while
  `allow(unsafe_code)` appears in 23 files.
- The brief's own `wycheproof/` paths are stale: the harness is
  `src/wycheproof/` with data in `testdata/wycheproof/` (tls-crypto).
- DTLS/QUIC remnants (tls-protocol 10.2): `ProtocolVersion::{DTLSv1_0,
  DTLSv1_2, DTLSv1_3}` (`version.rs:17-22`), `Error::TooManyConnectionIdsRequested`
  (`error.rs:288`), `handshake::REQUEST_CONNECTION_ID`/`NEW_CONNECTION_ID`,
  DTLS rank arms `config.rs:681-683`, comments at `connection.rs:1010,1976`,
  "TLS / DTLS" in `keylog.rs:1`, "(D)TLS" in Config docs,
  `SigningKey::to_server_key_13` doc naming "the DTLS 1.3 server builder"
  (`config.rs:1126`), `[QuicConfig]: crate` (`secret.rs:33`). A caller can set
  `max_version = DTLSv1_3` and get `UnsupportedVersion` at connect time.
- tls-trust: `store.rs:72` cites `RootCertStore::with_embedded_roots`, feature
  `embedded-roots` and `cacrt`'s blocklist, none of which exist;
  `RootCertStore::native` documented as "The installed Linux system store
  alone" (`roots.rs:22`) while `load` also serves BSDs and macOS.
- Stale numbers (tls-crypto A5): `ec/curves.rs:159-160` "the four curves",
  CPU.md "79 attributes / 298 unsafe blocks in 23 files" and "17,893 cases in 81
  files", `kdf/pbes2.rs:112,116-117,163` restating `10_000`/`10_000_000`/
  `600_000`. Reword per the house rule; not enforceable beyond deleting.

Fix: one pass deleting each reference or making it true; reinstating the
Valgrind harness and the converter is the only way to make the CT and corpus
claims true again (tls-crypto).
Enforcement: a test parsing `Cargo.toml` `[features]` and rejecting any
`` `name` feature `` or `feature = "name"` in `src/**` that is not declared
(tls-crypto).

## HYG-005 - Constant-condition `cfg`/`cfg_attr` residue

Reported by: tls-crypto (A4, J), tls-protocol (10.1), tls-trust (10.2).
Three scopes reported this.

`not(all())`, `not(any())`, `not(all(all(), all()))`, `not(any(all(), all()))`,
`any(any(unix, windows), ...)`, `cfg_attr(all(), ..)`, `#[cfg(all())]`: leftovers
of removed gates, always true or always false.
- tls-crypto: `rng/mod.rs:28,115-116,125-126`, `rng/hmac_drbg.rs:47`,
  `rsa/keys.rs:476-481,508-513` (+2), `zeroize.rs:62`, `hash/hmac.rs:138,154`,
  `bignum/ifma.rs:199`, `bignum/boxed_montgomery.rs:729,778`, `bignum/modpow.rs`,
  `ec/x25519.rs:263`; also `tls/config.rs` (6), `tls/codec/primitives.rs` (6),
  `tls/conn/server.rs` (4), `x509/cert.rs` (3). `#[cfg_attr(not(all()),
  allow(dead_code))]` on `hmac::iterate_xor`, `pow_bits_pair`,
  `pow2_bits_pair`, `pairs_with` never applies and decides nothing.
- tls-protocol: intra-doc link shims `#[cfg_attr(not(all()), doc = "", doc =
  "[..]: crate#no_std")]` at `config.rs:398,559,720,781,960,1091`,
  `connection.rs:90`, `signer.rs:51,75`; `#[cfg_attr(not(any()), allow(...))]`
  (always true, a disguised unconditional allow) at `server.rs:1155,1161,2403`,
  `codec/handshake.rs:52,57,69`, `codec/primitives.rs`; `cfg_attr(all(), ..)`
  `config.rs:397`; `#[cfg(all())]` doctest `connection.rs:1031`.
- tls-trust: `cert.rs:644,1004,1026`, `x509/name.rs:190`.

Enforcement: a text rule rejecting `all()`, `any()`, `not(all())`,
`not(any())`, `cfg(all())` and `all(all(), ...)` inside `cfg`/`cfg_attr`.

## HYG-006 - The predecessor crate's name in live identifiers and on disk

Reported by: tls-crypto (A2), tls-protocol (10.5).

- `rng/wasm.rs:62` `#[link(wasm_import_module = "purecrypto")]`: every
  embedder must supply an import module named after another project; also
  `rng/host_fill.rs:2,118` (panic text), `wasm.rs:10,34,53`.
- Domain-separation label `b"purecrypto-rsa-blinding-seed-v1"` at
  `rsa/keys.rs:266` and `rsa/boxed.rs:189` (see HYG-010).
- Handover magic `"PCTLSEST"` (`handover.rs:57`) - a wire format, renaming
  needs a format bump; keylog probe `.purecrypto-keylog-probe-*`
  (`keylog.rs:256`); test dirs `purecrypto-keylog-*`.
- Prose: `zeroize.rs:5`, `ct/mod.rs:3`, `ct/select.rs:17-19`,
  `signature_registry.rs:4,51,168`, `connection.rs:1615` "purecrypto
  negotiates"; `ct/select.rs` documents `conditional_select_b_if_true` by a
  comparison table with purecrypto.

## HYG-007 - `STRAUMR_TEST_CPU`: four sites, two meanings, plus a second capping mechanism

Reported by: tls-crypto (B1, B2, E3, B8 last item), workspace (H).

`cpu.rs:87` (x86, applied once in a `OnceLock`), `cpu.rs:122`
(`var_os(..).is_none()`, a different test of "unset"), `cpu.rs:211` (aarch64,
re-read on every `neon()` call, not cached; `cpu.rs:209-215`) and
`cipher/aes/wide_x86.rs:1522` (restates each profile's meaning). Profile names
`"portable"`/`"sandybridge"` are literals at each site. The arches have
diverged: on aarch64 "sandybridge" means no NEON, same as "portable". An
unknown value (`portible`) is silently ignored. `wide_x86::test_cap` is a
second, thread-local capping mechanism used only for AES/GCM.
- The masked paths are not in the gate: CPU.md says to run `cipher::`,
  `hash::`, `wycheproof::` under each mask by hand; no brokkr lane sets the
  variable. SHA-256 (no SHA-NI), SHA-512, ChaCha20, Poly1305, keccak_x4 and
  scalar EC/bignum fallbacks are differential-tested only against the host's
  tier (tls-crypto B2).
- "RUNNING x / SKIPPED x" reporting is hand-rolled about 25 times in 12 files
  in three formats (`chacha20.rs:1175-1184`, `poly1305.rs:1476`,
  `sha256.rs:437`, `wide_x86.rs:121`, ...).

Fix: one `cpu::Profile` enum parsed once (unknown = panic in tests); a
thread-local cap at `cpu.rs` level for every backend, which removes the env var
and puts every tier in one gate run; one `cpu::test_tiers(what)` helper.
Enforcement: by type; a text rule allowing `STRAUMR_TEST_CPU` only in `cpu.rs`;
by test once the cap exists.

## HYG-008 - `STRAUMR_TEST_ROOT` resolution copied at five sites, meanings split

Reported by: tls-crypto (F2, K), tls-protocol (1.8), workspace (H).
Three scopes reported this.

`wycheproof/common.rs:154`, `tls/keylog.rs:478,575,618`, `tests/openssl.rs:48`,
each `var_os(..).unwrap_or_else(|| CARGO_MANIFEST_DIR)`. wycheproof joins
`testdata/...`; keylog and openssl join `../../target`, assuming the crate is
exactly two levels below a writable `target/`. An empty value becomes
cwd-relative everywhere. Only `CPU.md:62` documents it, incidentally.
Fix: one dev-only `test_root()` helper rejecting empty values and returning
separate `fixtures()` and `scratch()` paths (scratch = `CARGO_TARGET_TMPDIR` or
a crate-owned path; see HYG-009).
Enforcement: text rule allowing `STRAUMR_TEST_ROOT` in one file only.

## HYG-009 - Tests and tools write into cargo's `target/` or the source tree

Reported by: tls-protocol (11.3), tls-trust (11.1, 11.2), tls-crypto (K),
server (11d), workspace (I). Several scopes reported this.

- `tests/openssl.rs:51` writes `../../target/peer-*` holding private keys,
  removed only on success (`:304`); keylog tests write
  `../../target/purecrypto-*` (tls-protocol).
- `roots.rs:367-374` `scratch` does `CARGO_MANIFEST_DIR/../../target/
  test-native-roots/<name>` then `remove_dir_all`/`create_dir_all`; with
  `CARGO_TARGET_DIR` set or as a packaged crate it writes beside the registry
  source; two `parallel` processes running `skips_and_reports` collide on the
  fixed name (tls-trust).
- `public_suffix_list.py:12-16` tells the operator to download into
  `target/public_suffix_list.dat` (tls-trust 11.2).
- `crates/straumr-server/tests/web.rs` `disk_variants_and_traversal` creates
  `test-tree-<pid>` in the cwd (the crate root, beside `src/`), cleaned in
  `Drop` only, and a symlink to `../Cargo.toml` that couples it to the cwd;
  `tests/tls.rs` already uses `CARGO_TARGET_TMPDIR` (server 11d).
- `crates/straumr/examples/tls_server.rs` writes `localhost.pem` into the cwd
  (repo root per README), not in `.gitignore` (workspace I).

`target/` belongs to cargo: `cargo clean` destroys it, review never sees it, a
failed run leaves PEM keys behind; `../../target` breaks under
`CARGO_TARGET_DIR`.
Fix: `env!("CARGO_TARGET_TMPDIR")`, a project-owned scratch dir through the
helper of HYG-008, or in-memory data (`load` taking `&dyn Fs` or bytes); the PSL
input piped in or placed in a project-owned directory; the example printing the
PEM to stdout.
Enforcement: grep rule against `"target/` and `../../target` in sources; a
textlint against relative `create_dir(`/`fs::write(` in `tests/`, or against
`std::process::id()` in path construction outside `CARGO_TARGET_TMPDIR`.

## HYG-010 - RSA: two private-key implementations, two blinding policies

Reported by: tls-crypto (B3, I, J, other).

`rsa/keys.rs` `RsaPrivateKey<LIMBS>` (used in production by `x509/cert.rs`,
`x509/identity.rs`) and `rsa/boxed.rs` `BoxedRsaPrivateKey`. Each derives its
blinding seed under the same copied label (`keys.rs:266` streams limbs,
`boxed.rs:189` hashes a fixed-width buffer; they agree only because both are
big-endian at full width). The fixed key blinds per call from counter + salt +
`try_os_entropy`; the boxed key uses a cached Coron-style pair with a try-lock.
Two CRT paths, two `derive_blinding`s, two zeroize lists. `keys.rs:269-272`
streams `d` through a stack `limb_bytes` that is not wiped (the boxed twin
wipes, `boxed.rs:197`). `keys.rs:779` `to_boxed` exists. `rsa/blinding.rs:13`
says `t` is drawn fresh per operation; its source was not traced - if it is
`try_os_entropy`, on a no-OS-RNG target it is constant and the fork-divergence
argument fails silently.
Fix: delete the fixed-width key or make it a thin wrapper; otherwise move the
label into one `const`.
Enforcement: structural, by deletion.

## HYG-011 - RSA size floor spelled in several places with different values

Reported by: tls-crypto (B4, D2).

`rsa/boxed.rs:730` `MIN_RSA_BITS = 1024` (parse), `MIN_RSA_KEYGEN_BITS = 256`,
exported `MIN_RSA_INSECURE_BITS = 256`; `signature_registry.rs:390,404` literal
`min_rsa_bits: 2048` twice; `x509/identity.rs:82` literal `< 2048`;
`_with_floor`/`_insecure` pairs on five parsers (`boxed.rs:961/973, 1681/1688,
1747/1755, 1821/1830, 2063/2071`); `rsa/encoding.rs:136` is the fixed key's
copy.
Fix: one `RsaPolicy { min_bits, max_bits, max_e_bits }` passed to a single
parser per encoding.
Enforcement: by signature (the floor becomes a required argument).

## HYG-012 - Curve and algorithm OIDs and constants defined twice

Reported by: tls-crypto (B5, B6, B7).

- OIDs: `ec/curves.rs:122-124` vs `x509/mod.rs:74-78` (P-256/384/521);
  `rsa/encoding.rs:24` `RSA_ENCRYPTION_OID` vs `x509/mod.rs:49`; PBES2/PBKDF2/
  AES OIDs `kdf/pbes2.rs:142-152` restated in `wycheproof/mac_kdf.rs:236-246`
  and the floor `10_000` in `mac_kdf.rs:252` (must track private
  `MIN_PBKDF2_ITERATIONS`; test copies defensible as oracles, the x509 copies
  not).
- P-256 `b`, `Gx`, `Gy`, `n` in `ec/curves.rs:37-43` and `ec/p256.rs:22-37`;
  tests compare the generator but not `b` or `n`. Fix: `p256.rs` reads
  `CurveId::P256.params()`.
- `MAX_RATE = 168` in `hash/keccak.rs:134` and `hash/keccak_x4.rs:37`;
  `MAX_LIMBS = 9` in `ec/weierstrass.rs:27` and `bignum/safegcd.rs:89`;
  `ec/boxed.rs:650` `MAX_ORDER_LEN = 66` and the 72-byte buffer in
  `ec/mod.rs:47`; the `O_CLOEXEC` per-OS table twice (`rng/mod.rs:233-251`,
  `352-370`).

Enforcement: text rule that an OID arc literal appears once outside tests, or
x509 re-exports the crypto constants; single `const` by type.

## HYG-013 - Duplicated crypto helpers and two strengths of constant-time barrier

Reported by: tls-crypto (B8, J).

- Six hex decoders: `lib.rs:45,63` (`test_util`), `wycheproof/common.rs:314`,
  `mlkem/mod.rs:318`, `ec/boxed.rs:1149`, `ec/curves.rs:168`,
  `bignum/safegcd.rs:398`, disagreeing on whitespace and bad digits
  (`curves.rs` maps a bad digit to 0 and drops an odd nibble). `ec/mod.rs:33`
  claims to be "the one shared copy" but `p256.rs:64` `fe_from_hex` wraps it.
- Two byte-identical `mod barrier { fn opaque }` asm barriers
  (`bignum/safegcd.rs:54-79`, `ec/p256_field.rs:106-131`), while bit-to-mask
  helpers `ct::limb_mask` (`ct/select.rs:76`) and re-spellings in
  `bignum/montgomery.rs:36,70`, `ec/weierstrass.rs:147`,
  `ec/curve25519/field.rs:114,125-128`, `kdf/pbes2.rs:671,684`,
  `bignum/ct_inverse.rs:182` rely on `black_box`, which std calls best-effort
  and which the asm copies say "is not enough" (Valgrind-found).
- `hash/zeroize.rs` (two one-line wrappers) and `rsa::wipe`
  (`rsa/mod.rs:39-41`): delete.
- `ct/select.rs` `conditional_select_b_if_true` is a second argument order;
  check whether both have callers.

Fix: one `ct::barrier` with `opaque`/`mask_from_bit` used everywhere.
Enforcement: text rule that `black_box` and `asm!("/* {0} */"` appear only in
`ct/` (and tests/benches).

## HYG-014 - Entropy failure panics, with no fallible path; absence swallowed

Reported by: tls-crypto (C1, C3, G, K).

`RngCore` has only `fill_bytes` (`rng/mod.rs:57-76`): `getrandom` errno
(`rng/mod.rs:202-207`), `/dev/urandom` open/read (`:261,267`), `ProcessPrng`
(`:305`) and the wasm sentinel (`host_fill.rs:118`) all panic. The texts name
nothing an operator can act on (`"getrandom(2) failed with errno 1"`; EPERM not
decoded) and the documented escape hatch does not exist (HYG-004).
`try_os_entropy` (`rng/mod.rs:105-130`, `rsa/keys.rs:211-237`) silently falls
back to the deterministic seed plus counter on a target with no OS RNG (today
wasi), logged and counted nowhere; its comment ("cannot be made fallible
without a breaking change") is a pre-1.0 non-reason. Host side: the Linux
getrandom arch list (`linux_getrandom.rs:77-86`) falls back to `/dev/urandom`
silently on other arches (untested, no lane builds them); without `/dev`,
non-Linux Unix panics on first draw. The crate has no logging channel, so these
degradations can never be observed (a counter or `debug!` hook would).
Fix: `try_fill_bytes -> Result<(), RngError>` with `fill_bytes` as the
panicking default; TLS handshakes turn failure into an alert or connection
error.
Enforcement: by signature.

## HYG-015 - Public crypto constructors that accept bad input and panic later

Reported by: tls-crypto (C2, C4).

`RsaPublicKey::new` with an even modulus panics on every later `raw`
(`rsa/keys.rs:470-521`, documented); `pbkdf2::pbkdf2` on 0 iterations
(`kdf/pbkdf2.rs:55-56`); `pbes2::encrypt` on salt < 8 (`kdf/pbes2.rs:182-190`);
`HmacDrbg::reseed` on empty entropy and `generate` after 2^48 requests
(`rng/hmac_drbg.rs:157-201`). Each has a `try_` twin or is documented; pre-1.0
the panicking twins can go. `ec::uint_from_be_hex` (`ec/mod.rs:34-41`) maps a
bad digit to 0 and only `debug_assert`s even length; it is `const`, so a typo
in a curve constant compiles into a wrong curve. Fix: `panic!` inside the
`const fn` (a compile error in const context).
Enforcement: by the compiler once changed; one fallible API per operation.

## HYG-016 - Crypto tunables fixed, private and not discoverable

Reported by: tls-crypto (D1, D2, D3, H).

`MIN_PBKDF2_ITERATIONS = 10_000`, `MAX = 10_000_000` (`kdf/pbes2.rs:158,167`)
cannot be set; the floor rejects real OpenSSL keys (`-iter 2048`); the error
("PBES2 KDF parameters below safety floor") omits the file's count; the encrypt
default 600 000 is a third tunable. `pbes2.rs:20-30` says "a service must not
expose this to untrusted envelopes": policy by prose. RSA floors/ceilings,
`MAX_RSA_PRIMES = 8`, exponent cap (`rsa/mod.rs:32`), blinding refresh
(`rsa/blinding.rs:37`), DRBG reseed interval and the `signature_registry`
policy each sit where first needed; only the registry policy is user-facing and
it does not cover parse floors. Wycheproof `acceptable` tightening lives in
per-file closures (`run_with(file, strict, f)`, `xdh_strict`), a policy
statement inside tests. `pbes2::try_encrypt` takes `salt_len: usize` unbounded
(minor). Nothing else unbounded on untrusted input in scope.
Fix: `Pbes2Limits` (or `decrypt_with`) and an error carrying the observed
count; one `limits.rs` (or `RsaPolicy` of HYG-011 plus `Pbes2Limits`).

## HYG-017 - RSA blinding try-lock and other crypto shared state

Reported by: tls-crypto (E2, E4).

(The lock-stuck-on-panic defect is BUG entry "RSA blinding try-lock stays held
after a panic".) `uses_left` and the table are written only under the lock and
`Relaxed` is sound only because of Acquire/Release on `lock`; the
`#[cfg(test)] set_busy` (`rsa/blinding.rs:210`) writes `lock` directly, a second
writer bypassing the protocol. Per-thread `/dev/urandom` fd
(`rng/mod.rs:149-153`) is one fd per thread that drew entropy, kept until thread
exit; moot on Linux, the path on every other Unix; a process-wide
`OnceLock<File>` is simpler and bounded.

## HYG-018 - Ambient OS randomness bypassing injected RNGs

Reported by: tls-crypto (F1), tls-protocol (6.2), http (6), proxy (6.2),
ws (6), sftp (6.2), server (6c). Several scopes reported this.

- tls-crypto: `rsa::keys::fresh_blind_salt`/`per_op_blind_salt` reach `OsRng`
  through `try_os_entropy`; the boxed key takes `t` the same way (check
  `boxed.rs`); production RSA signing cannot be made deterministic. Fix:
  blinding takes the caller's RNG or a key holds `Box<dyn RngCore>`.
- tls-protocol: `keylog.rs` uses pid + nanos + a static counter for the probe
  name. (The `LocalSigner` PSS-salt bypass is a BUG entry.)
- http: `getrandom::fill` for the multipart boundary (`body.rs:455`) and
  `.os_rng()` in every `TlsPolicy` constructor (`tls.rs:31,46,58,126`);
  multipart output untestable byte for byte. Inject via
  `Multipart::with_boundary` or a config RNG.
- proxy: `OsRng` directly in `digest.rs` `Session::authorization` (cnonce) and
  `ntlm.rs` `Client::step`; inner functions take the value, so low cost.
  Enforceable with `disallowed_methods` on `OsRng::fill_bytes` outside those
  wrappers.
- ws: `keys.rs` and `handshake.rs` have injection (`with_nonce`,
  `connection_with_seed`, `client_with_seed`) and a typed failure - good;
  `ClientHandshake::renewed()` inside `dial` always reaches the OS.
- sftp: `temporary_name` takes unpredictability from `std::hash::RandomState`,
  an undocumented std detail (each thread seeds once and increments `k0`, so
  the two halves come from related keys); not injectable. Use `getrandom` or a
  handed-in generator; textlint banning `RandomState` in `crates/*/src/`.
- server 6c (`Acceptor::set_identity`) is a BUG entry.

## HYG-019 - straumr-tls: wall clock read directly in several places, with different fallbacks

Reported by: tls-protocol (2.5, 6.1, 11.5), tls-trust (1.4, 5.3, 6.1, 6.3).
Two scopes reported this.

Sites: `connection.rs:142`/`143` `clock()`, `conn/client.rs:584` `system_now()`,
`conn/client12.rs:670` (verbatim copy), `conn/server.rs:146` `Instant::now()`
for the replay window, `keylog.rs:247`, `verify.rs:374 system_now`,
`conn/mod.rs:2450`. Fallbacks differ: `client.rs:4055/4104` fall back to
`Time::from_unix(0)`, `verify.rs` fails closed. `Config::verification_time`
injects time for certificates only (`config.rs:223`: "Ticket lifetimes always
use the live system clock"), so certificate validity, ticket age and replay
expiry can be judged against different clocks in one handshake; workarounds at
`conn/mod.rs:2449`, `client12.rs:3676`. Fixed wall-clock timeouts in tests
(`ureq_projects.rs:28-29,224` 3 s/250 ms/30 ms, `drivers.rs:447,460` 1 s, 12 s
in tokio tests) follow from it. Windows passes null time and engine
(`windows.rs:218-231`, documented), so `verification_time` cannot apply there.
The verify entry-point fan-out carries three clock rules (HYG-030).
Fix: `Time::now() -> Option<Time>` in `x509/time.rs` as only reader, and a
`Clock` trait on `Config` (`unix_secs()`, `monotonic()`) used by tests and
`verification_time` alike.
Enforcement: text rule banning `SystemTime::now`/`Instant::now` in `src/tls/**`
(tls-trust: outside `x509/time.rs`) outside the default `Clock`.

## HYG-020 - Ticket lifetime and session caps spelled in several places, already diverged

Reported by: tls-protocol (1.1, 1.2, 2.4).

7 days: `conn/server.rs:660` `const MAX`, `conn/server12.rs:443` same local
const, `conn/client.rs:941` `MAX_LIFETIME`, `client.rs:1298` literal `604800`,
`connection.rs:154` literal `604800`. TLS 1.2: the server issues tickets valid
7 days, the client discards after 24 h (`client12.rs:433` `age >= 86400`,
`connection.rs:153`); may be deliberate, nothing says so. Ticket size: server
issues up to `MAX_NST_TICKET_LEN = u16::MAX` (`conn/server.rs:3844`); client
silently drops anything over `MAX_SESSION_TICKET_LEN = 16 KiB`
(`conn/client.rs:85`, read at `client.rs:1303,1346,2130`,
`client12.rs:440,2668`); with `ticket12.rs:118` `MAX_CLIENT_LEAF_LEN = u16::MAX`
an mTLS ticket can exceed 16 KiB and a straumr server is then never resumed by
a straumr client, unreported. Server ticket lifetime (`server.rs:658`,
`server12.rs:441`, both `#[allow(dead_code)]`) cannot be set from `Config` (2 h
default, doc `server.rs:262`).
Fix: `TICKET_LIFETIME_MAX_13`, `SESSION_LIFETIME_MAX_12` in one module with a
doc on whether 1.2 servers clamp to the client cap.
Enforcement: text rule banning `604800`, `86400`, `24 * 60 * 60` in
`src/tls/`; const assertion `MAX_NST_TICKET_LEN <= MAX_SESSION_TICKET_LEN`.

## HYG-021 - TLS record-size and codepoint values spelled beside their named owners

Reported by: tls-protocol (1.3, 1.4, 8.3, 9 other).

`codec/record.rs:16` `MAX_PLAINTEXT_FRAGMENT` is ignored at about ten sites:
`conn/client12.rs:606` `const PROTOCOL_MAX = 1 << 14`, `conn/common.rs:611`
`(1 << 14)`, `crypto/aead.rs:288` `(1 << 14) + 1` (really
`RECORD_SIZE_LIMIT_MAX`, `codec/extension.rs:271`), `src/stream.rs:171,215`
`16384`, `src/stream/asynchronous.rs:177,257,310` `16384`, `conn/stream.rs:131`
`16 * 1024 + 512`. Each driver picks its own read buffer and write chunk;
`handshake_off_thread` allocates a fresh `vec![0; 16384]` every poll
(`asynchronous.rs:177`). `TLS_FALLBACK_SCSV` 0x5600 named in
`client12.rs:375`, literal at `server12.rs:1350`, `server.rs:1825`; `0x002a`
named `EARLY_DATA` (`codec/primitives.rs:266`), literal at `client.rs:948`.
Fix: export `MAX_PLAINTEXT_FRAGMENT` (and `MAX_FRAGMENT` for a whole-record
read buffer) to the drivers; use named codepoints.
Enforcement: text rule banning `1 << 14`, `16384`, `16 * 1024` outside
`codec/record.rs`; a rule flagging hex literals equal to a named codepoint,
generated from the `primitives.rs` tables.

## HYG-022 - TLS engine rules restated per constructor

Reported by: tls-protocol (1.5, 1.6, other: `Platform::check`).

The version-spanning test `max_version == TLSv1_3 && min_version != TLSv1_3`
in `Connection::client` (`connection.rs:850`), `Connection::server` (`:925`) and
`tls13_client_config` (`:2098`). The `Connection { .. }` literal built five
times in `connection.rs:864-993`. `Platform::check` (`connection.rs:228`) builds
`SignaturePolicy::modern()` instead of reading `config.signature_policy`,
correct only because `prepare_client` requires modern under Platform.
Fix: `Config::version_plan() -> Plan` shared with `check_versions`; one
constructor.

## HYG-023 - TLS peer-facing limits scattered; three overlapping "quiet peer" budgets

Reported by: tls-protocol (2.1, 2.2, 2.4, 5.4).

Module-local consts in eight files: `MAX_QUIET` (1 MiB, `stream.rs:13`),
`MAX_HS_PEEK` (64 KiB, `connection.rs:347`), `MAX_HANDSHAKE_REASSEMBLY`
(128 KiB, `common.rs:29`), `MAX_CONSECUTIVE_KEY_UPDATES` (64, defined in
`client.rs:67`, imported by `server.rs:49`), `MAX_HRR_COOKIE_LEN`,
`MAX_OFFERED_EXTERNAL_PSKS`, `MAX_PSK_IDENTITIES`, `MAX_EXTENSIONS`,
`MIN_SKIP_EARLY_DATA_BUDGET`, `SKIP_EARLY_DATA_OVERHEAD`, `REPLAY_WINDOW_*`,
`MAX_TICKET_AGE_DEVIATION_MS`, PSK bounds in `psk.rs`. `ReceiveBudget`
(`common.rs:42,55,63`) has unnamed `1024`, `32`, `4 * 1024 * 1024`; the test at
`conn/mod.rs:10436` copies the last. Three layers bound a useless peer in three
units (driver bytes `MAX_QUIET` at `stream.rs:73`, core messages 1024, engines
KeyUpdates 64), none referencing the others. Knobs with no injection point:
`ReplayWindow::with_capacity` `#[allow(dead_code)] // not yet surfaced`
(`server.rs:131`), so the public window is always 16 Ki;
`REPLAY_WINDOW_RETENTION_MS`, `MAX_TICKET_AGE_DEVIATION_MS` fixed; tests use
private `check_and_insert_at` or real time. Two unnamed "poll at most 32 times
then self-wake" budgets (`asynchronous.rs:130,273`).
Fix: one `tls/limits.rs` with every bound documented and const-assert
relationships beside them; the sans-IO core owns the quiet-peer budget, delete
`MAX_QUIET` or document why the driver needs it.
Enforcement: no `const MAX_*`/`MIN_*` in `src/tls/conn/**` outside `limits.rs`.

## HYG-024 - TLS configuration validated and translated per connection, not at `build()`

Reported by: tls-protocol (2.3, 4.2, 8.4, 9.1, other: connector).

`ConfigBuilder::build` (`config.rs:1115`) checks nothing; `min > max`, a cipher
restriction matching nothing, a server without identity (`connection.rs:912`),
platform verifier mixed with roots/CRLs/verification time
(`connection.rs:259`), a missing RNG surface on the first connection, possibly
hours after boot. Each connection repeats the translation to internal configs
(`connection.rs:2035-2587`) including `config.clone()` (`:837`, `:965`);
`ServerConnectionAuto`/`ClientConnectionAuto` hold a full `Config`
(`connection.rs:859,965`) including the `RootCertStore` and `Secret32` ticket
key, so per-connection memory scales with the trust store unless it is
`Arc`-backed (pki scope, unchecked) and live ticket-key copies multiply with
connection count. `Config` has `pub` fields and `#[non_exhaustive]`, so fields
can change after `build()`. `Error::InappropriateState` ("operation not valid in
this state", `error.rs:333`) is returned about 200 times, including for these
config problems, naming neither field nor conflict; `Decode` is overloaded too
(e.g. NST lifetime over 7 days, `client.rs:943`, really `IllegalParameter`).
`connector.rs` builds the TLS `Config` (roots clone, `RootCertStore::mozilla()`)
on every connect; whether that reparses the bundle depends on `roots.rs`.
Fix: `build() -> Result<Config, ConfigError>` validating and translating once
behind an `Arc`, private fields; a separate `ConfigError`; `InappropriateState`
reserved for run-time misuse; build the connector config once.
Enforcement: by type (a `Config` that exists is valid).

## HYG-025 - TLS panics and poisoning policy

Reported by: tls-protocol (4.1).

(The ClientHello `expect`s are a BUG entry.) `conn/server.rs:152`
`.lock().expect("replay window poisoned")` panics every later handshake once any
thread panicked under the lock; `keylog.rs:91` silently stops logging forever on
poison. The two disagree and the hunter calls both wrong: use
`unwrap_or_else(PoisonError::into_inner)` as `asynchronous.rs:97` does.
`connector.rs:147,158,165` `Mutex::get_mut().unwrap()` panics on poison; map to
`io::Error`.

## HYG-026 - TLS driver behaviour diverged between blocking and async

Reported by: tls-protocol (4.3, 4.4, 7.2, 7.3, 7.4, 8.1, 8.2, other).

- Close_notify: blocking `Read::read` (`stream.rs:229-231`) answers with
  `self.close()?` on every version, so a gone peer yields an error instead of
  EOF; async `poll_plain` (`asynchronous.rs:286`) closes only on TLS 1.2 and
  returns `Ok`; `writable()` (`stream.rs:141`) tests `!= TLSv1_3`, the async read
  `== TLSv1_2`, differing when version is `None`. Fix: one
  `on_peer_close(&mut self) -> CloseAction` in shared `TlsStream`; a test running
  the same scenario through both drivers in `tests/drivers.rs`.
- The connector drops the host: `connector.rs:111` and `stream::invalid` wrap
  errors in `InvalidData` with no server name ("certificate name mismatch" with
  no hostname through ureq). Wrap with the host from `d.uri`.
- `off_thread` (`asynchronous.rs:88`) spawns an OS thread per handshake read
  while the verifier blocks; cancelling does not end it (documented); under
  Windows `SystemTrust` load, unbounded threads.
- `TlsStream.failed` is safe only by call order (`stream.rs:91-93,188`); a guard
  type would make it structural.
- `WantSigner(None)` spins: `stream.rs:157` `yield_now()` hot loop,
  `asynchronous.rs:165` `yield_now().await` loop - a full core for an HSM
  signature.
- Outbound queue unbounded when the caller does not `pop` (caller-controlled;
  async depends on `poll_send` draining first, `asynchronous.rs:309`).
- `Read::read` calls `self.flush()` after every `receive()` (`stream.rs:234`).
- `Poll::Pending if received_close_notify` (`asynchronous.rs:145`) depends on
  `drain_wire` having registered a waker; the invariant is unstated.

## HYG-027 - TLS 1.2 engines re-implement the record layer; engine state as `Option` plus `expect`

Reported by: tls-protocol (5.1, 5.2, 5.3, 10.6).

`ClientConnection12`/`ServerConnection12` each carry their own `hs_pending`,
`budget`, reassembly check (`client12.rs:1825`, `server12.rs:1281`, vs
`common.rs:446`) and `read_tls`/`write_tls`/`process_new_packets`, while TLS 1.3
shares `ConnectionCore`; `client12.rs` initialises them twice (`:974`, `:1118`);
the same bound is tested three times (`server12.rs:2806`, `client12.rs:3020`,
`common.rs:993`). Recommended rewrite: one version-parameterised record and
reassembly core, four handshake state machines over it. About 40 production
`expect("suite set")`/`expect("master set")`/`server_random.expect` sites
(`server.rs:1642,3027,3106`, `server12.rs:1888-2408`, `client.rs:3090-3491`,
`client12.rs:2241-2705`) rest on call order; a reorder turns one into a
peer-triggerable panic. Fix: typestate (`State::KeysDerived{suite, master,
randoms}`); enforcement: text rule banning `.expect("... set")` in `conn/`.
`handover.rs`: `F_KNOWN` masks bit 6 "belonged to v1" (`:102-103`) though v1 is
rejected (doc line 30), a dead carve-out; line 59 ("keep accepting every older
version") contradicts line 30. `server.rs:842` `#[test] fn
retry_keeps_unknown_extensions_and_psk_order` sits at file level outside
`mod tests`.

## HYG-028 - ReplayWindow is shared only by documentation

Reported by: tls-protocol (7.1, 3.1).

The binder is stored twice per entry (`seen: HashSet<Vec<u8>>` plus `order:
VecDeque<(Vec<u8>, Instant)>`), doubling the documented "few megabytes". The doc
says one window "should be shared across all `ServerConfig`s in the same
process" (`server.rs:273`); two separately built `Config`s get independent
windows and a replay across them succeeds. 0-RTT refused because the window is
full (`server.rs:164`) is silent. Fix: process-wide default window or a type
forcing the choice.

## HYG-029 - Keylog: kernel ABI flags per arch, written twice, and a probe outside the keylog path

Reported by: tls-protocol (1.7, 4.5, 6.3, 11.1, 11.2).

`keylog.rs:o_nofollow` (`:290`) hard-codes flag values per arch, once as
positive `any(...)` lists (`:297-331`) and once negated (`:333-355`); on an
unlisted Linux arch it returns `None` and symlink protection silently degrades
to a racy pre-check. `file_keylog` creates and deletes probe files beside the
target or in `env::temp_dir()` (`keylog.rs:222-279`, reads `TMPDIR`) to learn
its uid "without libc", writing into a directory the caller did not name.
Keylog write errors are deliberately swallowed (`keylog.rs:89-93`), so a broken
keylog looks like an unconfigured one. Fix: a `cfg_if`-style match with one
fallback arm; compare `meta.uid()` against a file this call created, or refuse
any pre-existing file not created by `create_new`.

## HYG-030 - Verify entry points multiply, each defaulting time, CRLs and policy differently

Reported by: tls-trust (5.3, 2.4, 4.1, 10.1).

`verify_chain`, `verify_chain_with_crls`, `verify_chain_with_crls_verified`,
`verify_chain_for_purpose`, `verify_chain_with_policy`,
`verify_chain_with_crls_for_purpose`, `verify_client_chain`, plus
`Config::verify_server_path`, `Config::verify_server_chain`,
`Config::verify_client_chain`, `RootCertStore::verify_server`, all ending in
`verify_chain_inner`. Clock rule variants: `Option` passed through,
`ok_or(CertificateExpired)`, `.or_else(system_now)`. A missing clock reports as
`CertificateExpired` (`verify.rs:243`, `:369`): an operator with a pre-1970 clock
is told the peer's certificate expired; owed `Error::NoClock` or similar.
`RootCertStore::verify_server` hard-codes `SignaturePolicy::modern()` and no CRLs
(`verify.rs:1444-1450`), a hidden third policy source beside
`Config::signature_policy`. Stale `#[allow(dead_code)]` in `verify.rs`:
`verify_chain` (218) is called by `verify_server` (`:1445`);
`verify_chain_with_crls_verified` (253) only by `#[cfg(test)] leaf_issuer`;
`verify_chain_for_purpose` (291) only by `verify_chain`;
`verify_chain_with_policy` (310) only by `policy.rs` tests (`:616,702`); all
re-exported from `pki/mod.rs:24-25`.
Fix: one `ChainRequest { roots, crls, time: TimeSource, policy, purpose,
options }` and one function (a rewrite worth doing); test-only entry points
`#[cfg(test)]`; `verify_server` takes `&SignaturePolicy` or documents a fixed
profile.
Enforcement: `#![deny(dead_code)]` and a grep rule against `allow(dead_code)` in
`pki/`.

## HYG-031 - Peer-chain size limits spelled twice as bare literals

Reported by: tls-trust (1.1).

`tls/pki/search.rs:136-138` uses `MAX_CERTIFICATE_ENTRIES`, `128 * 1024`,
`512 * 1024`; `system/decide.rs:101-108` re-spells them as `64`, `128 * 1024`,
`512 * 1024`, so changing `pki::MAX_CERTIFICATE_ENTRIES` splits the Windows
path from the built-in. `128 * 1024` equals `conn/common.rs:29`
`MAX_HANDSHAKE_REASSEMBLY` by coincidence.
Fix: one `ChainLimits` in `pki/mod.rs`; `check_size` and `Search::verify` call
one `check_chain_size`.
Enforcement: structure, plus a test feeding both paths a chain one over each
limit.

## HYG-032 - "May this root issue?" rule and key-usage bits written twice

Reported by: tls-trust (1.2, 1.6, 10.6).

`store.rs:150-162` (`is_ca`, `may_issue`, `pinned`) and `system/mod.rs:163-183`
(`Extra::parse`, doc "The same rule as in `RootCertStore`"), equivalent by care.
keyCertSign spelled `verify::KU_KEY_CERT_SIGN = 0x04` (`verify.rs:37`) and
`x509::KeyUsageBits::KEY_CERT_SIGN.0` (`extension.rs:109`). On non-Windows
`Extra::issues` is computed and discarded (`system/mod.rs:159` cfg_attr), then
`add_der` recomputes it. Anchor fingerprint by two routes:
`crate::hash::sha256(cert.to_der())` (`store.rs:134`, `:243`) vs
`cert.sha256_thumbprint()` (`search.rs:267`).
Fix: one `anchor_may_issue(&Certificate)` in `pki/store.rs`; delete
`KU_DIGITAL_SIGNATURE`/`KU_KEY_CERT_SIGN`/`KU_CRL_SIGN` (`verify.rs:35-39`) for
`KeyUsageBits`; use `sha256_thumbprint` everywhere.
Enforcement: grep rule banning `0x80`/`0x04`/`0x02` key-usage literals outside
`extension.rs`, or a `KeyUsageBits` newtype end to end; a `Fingerprint` newtype.

## HYG-033 - Path-search work budget and x509 caps are bare numbers nothing lists

Reported by: tls-trust (2.1, 1.7, 1.5).

`search.rs:41` `>= 64` signature/CRL verifications, `search.rs:209,226` `> 512`
expansions, `search.rs:292` `> 32` closures (unnamed), `verify.rs:43`
`MAX_CHAIN_LEN = 10`, `policy.rs:41` 1000 policy-tree nodes; tests cannot lower
them. Caps: `cert.rs:47 MAX_CERT_EXTENSIONS = 64`, `crl.rs:81
MAX_CRL_EXTENSIONS = 32`, `csr.rs:24 MAX_REQUESTED_EXTENSIONS = 64`,
`cert.rs:30 MAX_POLICY_ENTRIES = 256`, `sct.rs:43 MAX_SCTS = 32`,
`verify.rs:1215 MAX_RDN_ATTRS = 8`; the CRL 32 vs certificate 64 split is
unexplained. Windows revocation budget: `windows.rs:24 REVOCATION_MILLIS =
5_000` and `system/mod.rs:30` "at most five seconds in total" (reword to refer
to the constant; a doc test cannot hold it).
Fix: `PathBudget { signatures, expansions, closures, depth, policy_nodes }`
with `const DEFAULT`, held by `Search`, overridable in tests, documented beside
`MAX_CERTIFICATE_ENTRIES`.
Enforcement: magic numbers vanish from `search.rs`; a grep for numeric literals
in comparisons there.

## HYG-034 - Four critical-extension allowlists and three signature-under-policy checks

Reported by: tls-trust (5.1, 5.2).

Allowlists: `verify.rs:1287 check_critical_extensions_recognized`,
`x509/ocsp.rs:1097 check_responder_critical_extensions` ("replicates" the first,
already different: adds `ocsp-nocheck`, refuses nameConstraints and policy
extensions), `x509/ocsp.rs:1000 reject_unknown_critical_exts`,
`x509/crl.rs:~600-650`. The certificate list was copied because the original is
private to `tls::pki`. Fix: a `CertProfile` in `x509` chosen by role; test
iterating every OID constant against every role. (The divergence in signature
checking under policy, where OCSP and CRL skip `check_key`, is a BUG entry.)

## HYG-035 - Trust environment read at use; `SSL_CERT_*` resolution

Reported by: tls-trust (2.3, 6.2, 11.3).

`Sources::from_env` runs inside every `add_native_roots*`, `configured()` and
`SystemTrust::new()`, so configs built at different times can see different
stores. The resolution rule lives only in `roots.rs` (good); no second reader of
`SSL_CERT_*` found by grep in proxy or http. `Sources` is already separated from
`load` but the public API cannot hand one in. Unix trust paths hard-coded
(`roots.rs:153-182`), documented; unlisted distro yields `NotFound`. macOS
ignores keychain trust (documented): admin-removed roots stay trusted, a silent
degradation the hunter calls the significant one, worth surfacing at runtime.
Fix: expose `Sources` so callers read the env once.
Enforcement: grep rule, `SSL_CERT_` only in `roots.rs`. (The silent
`SSL_CERT_FILE` fallback is a BUG entry.)

## HYG-036 - Trust failures shed their subject

Reported by: tls-trust (3.1, 4.2, 4.3, 4.4, 4.5, 4.6).

`.map_err(|_| Error::BadCertificate)` throughout `store.rs`, `search.rs`,
`verify.rs`, `crls.rs`, `system/mod.rs`; `native::add_file` records "bad
certificate"; `SystemTrust::with_extra_roots` (`system/mod.rs:73-77`) returns
`InvalidInput(BadCertificate)` without which root or why. CRLs skipped for
algorithm, missing cRLNumber, staleness or bad signature are `continue`d
silently (`verify.rs:449-479`), final verdict indistinguishable from a malformed
certificate. `remember()` (`search.rs:307`) keeps one of several failures;
Windows verdicts lose `dwError`/`dwErrorStatus` in `decide::alert`.
`CrlStore::crls_with_issuer` swallows a parse error (`crls.rs:96`,
`.unwrap_or(false)`), unreachable in practice; cache `issuer_der` at insertion.
`oid.rs:54` `.expect("OID first sub-identifier overflows u64")` in production:
check whether wire bytes reach it. `windows.rs:60-63` maps a missing
`server_name` or client-verifier use to `InternalError` on the wire; confirm
unreachable or map to a local error.
Fix: carry index and reason through `Extra::parse`; `x509::Error` gets a
`Display` the TLS error wraps; a `VerifyReport` or optional observer recording
candidate rejections, CRL decisions and platform codes. Not mechanically
enforceable beyond "errors carry a report" as a type.

## HYG-037 - Trust shared state and growth

Reported by: tls-trust (7.1, 7.2, 7.3, 8.1, 8.2, 8.3, other).

`RootCertStore::mozilla()` `OnceLock`, cloned cheaply: fine.
`CERT_CHAIN_CACHE_END_CERT` (`windows.rs:227`) caches chains process-wide while
`windows.rs:1-4` says every handle is released within one verification; a
distrust or revocation change between handshakes may be masked: state it or
drop the flag. `search::Work` keys its CRL cache by `ptr::from_ref(crl).addr()`
(`search.rs:53`), correct by call order; key by the digest in
`CrlStore::digests`. Distrust lists are unbounded `Vec`s with linear `contains`
(`store.rs:199-220`), hashing full DER per candidate. `CrlStore`/`RootCertStore`
uncapped with linear scans; stapled CRLs via `merged_with` are peer-controlled -
check the handshake bounds them (out of scope). `native::load` reads every
hashed file without a size cap or `is_file()` check (`roots.rs:250`); a FIFO
`00000000.0` blocks. `decide::verdict` accepts a supplied root only if
`report.chains == 1` (probably intended, uncommented). `search.rs:145` O(n^2) over
at most 64: fine.

## HYG-038 - Dead and misleading trust API surface

Reported by: tls-trust (10.2, 10.3, 10.4).

Plain `#[allow(dead_code)]` at `x509/cert.rs:575`, `cert.rs:788`,
`der/mod.rs:349` (each needs a caller check). `PolicyOptions` is re-exported
(`tls/mod.rs:46`) with no public consumer; production always passes
`PolicyOptions::none()`; wire it into `ConfigBuilder` or make it `pub(crate)`.
`RootCertStore::clone_store`/`CrlStore::clone_store` (`store.rs:287`,
`crls.rs:85`) are shims identical to `Clone::clone` (callers in
`connection.rs`, `tests_options.rs`).

## HYG-039 - PSL data: generator unchecked, input version unrecorded

Reported by: tls-trust (11.2), workspace (G).

The generated file records the input SHA-256 but not the upstream commit or
fetch date; NOTICE does not record it either; nothing checks the generated `.rs`
matches the generator. Fix: record the commit/date; a script check regenerating
in memory and comparing (given a recorded input); a brokkr check could warn
against upstream head but cannot fail offline.

## HYG-040 - Crypto code that is no longer load-bearing

Reported by: tls-crypto (J, other).

- `cfg(test)`-only production-shaped modules: `bignum/inverse.rs`,
  `bignum/ct_inverse.rs` (all four exports `#[cfg(test)]`, duplicating
  `safegcd.rs`'s job), `bignum/prime.rs`, `rsa/prime.rs`, `rsa/pss.rs`,
  `ec/ecdh.rs`, `RsaPrivateKey::generate`, `uint::{SIEVE_*, mod_small_limbs,
  ...}`; thousands of lines with side-channel docs shipping in nothing;
  `bignum/mod.rs:40-42` explains a feature gate that is now `cfg(test)`. Move
  under `tests/support`/a `testkit` module or say once that they are oracles.
- `linux_getrandom::Error::{Other, BadCount}` `#[allow(dead_code)]` is fine, but
  the doc names a nonexistent `IoError` (`linux_getrandom.rs:48`).
- `urandom_fd_is_cloexec` (`rng/mod.rs:339-403`) opens a new fd with the flag
  and checks the flag; the cached fd is never inspected, so it passes whatever
  `urandom_fill` does: a tautology.
- `KdfChoice` exists "so scrypt can be added later without an API break"
  (`pbes2.rs:43-46`): harmless pre-1.0 compatibility argument.
- `wycheproof/common.rs` `Fields::str` panics with the whole record (`{:?}
  self.0`), which includes test-vector private keys; test-only, judged fine.
  Production key-type `Debug` derives were not exhaustively audited
  (tls-crypto I).
- `Zeroize` is not exported (`lib.rs:26` exports only `ZeroizeOnDrop`,
  `Zeroizing`), so `Zeroizing<Z: Zeroize>` has a bound users cannot name; the
  module doc promises it "mirrors the zeroize crate API".

## HYG-041 - CPU dispatch assumes a baseline x86-64 build, unchecked

Reported by: tls-crypto (K, other).

CPU.md says build distributables with the baseline CPU; nothing checks it; a
`-Ctarget-cpu=native` build silently becomes AVX2-requiring;
`tls_gcm_dispatch` checks only with `STRAUMR_EXPECT_XMM` set by hand. A test
failing when `cfg!(target_feature = "avx2")` and an env opt-in are absent would
hold it. (`cpu.rs` probing `fma`/`f16c` only to gate `avx512f` and `bmi1`/`bmi2`
independence were verified correct by the hunter.)

## HYG-042 - straumr-server: five configuration surfaces with diverged defaults

Reported by: server (overview, 1c, 1m, 2c, 10d), workspace-adjacent.

Four connection loops (`blocking::Driver`, `web::drive::drive`, tokio
`runtime::Server::run`, `stub::serve_call`), three listener loops, five config
surfaces (`blocking::Config`, `web::drive::Config`, `web::blocking::Server`
fields, `runtime::Server` fields, `Limits`) sharing no definitions.
Defaults: max_connections 64 / 256 / 1024; head timeout 10 s
(`blocking::Config`, includes keep-alive idle) vs 30 s (`web::drive::Config`,
head after first byte, separate `idle_timeout`) - name and meaning differ and the
default triples; body/upload 30 s; handshake 10 s; drain 30 s; admission none
(`ZERO` forced in `serve_with_context`) vs 5 s vs 5 s; max_pending 0 forced vs
16 vs 16; linger 1 MiB, write/linger 10 s/1 s. `collection_limit` and
`limits.max_body` are two independent 1 MiB literals (`Config::default`,
`Limits::new`) whose relation changes silently; `stub.rs` reads
`collection_limit` and ignores `max_body`. `runtime::Server::run` returns bare
`InvalidInput` with no message for zero `max_connections`/`max_pending`
(`web::blocking::Server::serve` has a message). `handshake_timeout` is a field
nothing reads without `tls` ("Unused without TLS"); leave it, but it is a dead
knob in the default build. (The `max_connections == 0` opposite meanings are a
BUG entry.)
Fix: one `Transport`/`Admission` sub-struct embedded in all three servers with
one `Default`; hunter thinks the rewrite is worth doing before other projects
depend on today's field names.
Enforcement: structural; a defaults-agreement test; `NonZeroUsize` where zero is
an error and an enum variant for "zero rejects all". The default values
themselves are not mechanically holdable.

## HYG-043 - Server time caps and retry values spelled at each site

Reported by: server (1a, 1b, 5a, 5b, 5c).

"A day at most": `blocking.rs` `Driver::attempt` and `Driver::close`
`.min(Duration::from_secs(86400))`, `tls/stream.rs` `const LONG`,
`web/blocking.rs` `Worker::run` `read: from_secs(86400)`, the upgraded `Stream`
write path, `web/park.rs` `timespec` (the only copy giving the reason: old
kernels refuse timeouts past 24 days), kqueue `Sys::wait`. "An hour at most" in
`listener.rs` (`wait_until`, `StopToken::wait`) and `park.rs` `watch`. Accept
retry: `blocking::Config::accept_retry` 25 ms; `web/blocking.rs`
`Server::serve` literal 25 ms (no field, so the documented tunable does not
exist there); `web/runtime.rs` literal; `web/park.rs` `RETRY = 25ms` is a
different event with the same number. WouldBlock/TimedOut handling with a 1 ms
sleep written twice (`Driver::attempt`, `tls/stream.rs` `Wire::bounded`).
Timeout budgets in three idioms (`Deadline::new`, `drive::budget`, raw
`tokio::time::timeout` beside `timed(Deadline, ..)`); the tokio handshake's raw
`timeout` ignores the drain budget and connection deadline. Accept backoff
twice: per-source `Backoff` with reporting (`listener.rs`) vs one
`retry: Option<Instant>` without (`runtime.rs`); `retryable_accept` shared.
Fix: `pub(crate) const MAX_OS_TIMEOUT` and `clamp_os(d)`; a shared admission
config.
Enforcement: `[[textlint]]` forbidding `from_secs(86400)`, `from_secs(3600)`,
`from_millis(25)` under `crates/straumr-server/src`.

## HYG-044 - Server buffer sizes and probe bounds without one owner

Reported by: server (1d, 1e, 4d).

16 KiB: `limits.rs` `BODY_WINDOW`, `web/drive.rs` `BLOCK = 16384` and the
`Meter` doc, `web/sync.rs` (uses `BLOCK`), `web/compress.rs` `[0; 16384]` twice,
`web.rs` `Body::collect` `cap.clamp(1, 16384)`, `runtime::sse`
`tokio::io::duplex(16384)`; `web.rs` `Unblock::with_capacity(32768, ..)` with no
reason. 4096 discard buffers in `Driver::close`, `runtime.rs` `Socket::close`,
`context.rs` `probe`, `tls/stream.rs` `probe`; `context.rs` loops
`for _ in 0..16` while `tls/stream.rs` names `const PROBES = 16`. `drive.rs`
`assert_eq!(c.feed(&first[..n]), n)` holds by arithmetic between `MIN_ALLOC =
4096` in `buffer.rs` and the 512 literal of `idle_read`; make it a debug
assertion with a fallback or derive 512 from the buffer. No panics reachable
from the wire found in the engine.
Enforcement: `BLOCK` the one constant and textlint `16384` under `src/web`;
share the probe constant from `blocking`.

## HYG-045 - Server tunables with no injection point; monotonic clock read directly

Reported by: server (2a, 2d, 6b, 10c).

Hard-coded: `park.rs` `SPARE` (10 s) and `RETRY`; `web/blocking.rs` `SLICE`
(100 ms); `runtime.rs` `Setup for TcpStream` keepalive 60 s and
`TCP_USER_TIMEOUT = max(write, 90 s)` (Linux only); `sync.rs` `Workers::default`
(256) and `wait_stop` 50 ms poll; `listener.rs` accept `pause(5 ms)`;
`context.rs` `Context::wait` 5 ms poll; 1 ms WouldBlock sleep; `Upload::run`
yield every 128 events; `idle_read` 512 bytes; zstd level 1; gzip header bytes;
`Unblock` 32768. The 5 ms polls are latency floors an operator would want to
know. `blocking::Driver` takes a clock (`&dyn Fn() -> Instant`, used by
`blocking/tests.rs`; production passes `&Instant::now` at every call) but the
socket timeouts it sets are real; everything else (`listener.rs`, `park.rs`,
`runtime.rs`, `drive.rs`, `tls/stream.rs`, `stub.rs`, `sync.rs`) reads
`Instant::now()`, so `tests/threads.rs`, `tests/tls.rs`, `tests/blocking.rs`
sleep 20-200 ms dozens of times with `elapsed() < 1-2 s` asserts; `SPARE` cannot
be exercised without waiting 10 s.
Fix: fields on a struct (a struct cannot be missing a field; a table of
tunables is not enforceable); extend the clock injection.
Enforcement: textlint on `Instant::now` in `web/` and `blocking/listener.rs`
once a clock is threaded.

## HYG-046 - Server `Limits` clamp instead of refusing

Reported by: server (2b).

`Limits::with_max_head_bytes` clamps to `24..=32 MiB`, `with_max_start_line` to
`16..=16 MiB`, others likewise; the doc example `with_max_start_line(1)` gets 16
silently. Fix: `Limits::validate() -> Result` called at `Server::bind` and
`Server::new().serve()`. Enforcement: a test.

## HYG-047 - Server diagnostics: `ListenerEvent` lacks subjects, moments and severity

Reported by: server (3b, 3c, 3d, 3e, 9c).

(The tokio server having no channel at all is a BUG entry.) `Failure { id,
phase, error }` names no peer or listener; only `Rejected` carries `peer`; no
`Accepted { id, peer, listener }` event; `web::blocking::Server` serves several
listeners. No events for stop requested, drain started/expired with N survivors
(only returned from `serve`), forced abort, poller wait error (`park.rs`
`watch` sleeps silently), `Poller::park` registration failure (silent thread
fallback), thread-spawn failure in `dispatch` (silent backlog), worker spawn
failure in `sync.rs` `launch` (silent 503), `pipe` producer spawn failure, zstd
construction failure (silent 500), idle keep-alive eviction. No `Display` and no
severity: `Rejected` and `Panicked` are the same kind of value. `dropped_events`
counted but never surfaced; do not add a "dropped" event that itself drops.
`HttpError` values embedded in `Failure` were not found to carry field values.
Fix: `peer` and `listener` in `Failure`/`Panicked` or an `Accepted` event; a
`level()` or `Display` owned by the crate.
Enforcement: a test formatting every `HttpError::ALL` and asserting no input
bytes.

## HYG-048 - Server Date header from `SystemTime::now()` at four sites; `DateCache` unused

Reported by: server (1g, 6a).

`blocking.rs` `Driver::send`, `web/drive.rs` `answer`, `stub.rs`
`Reply::reply`, and as raw seconds `tls.rs` `Identity::self_signed`. The crate
exports `DateCache` and recommends one per driver thread (`server.rs`,
`respond_head_dated`); none of its drivers use it, each formats per response,
and driver tests must mask the Date.
Enforcement: textlint on `SystemTime::now` outside one clock module.

## HYG-049 - Server per-site policies: fallback responses, upgrade validity, method strings, Unix bind

Reported by: server (1j, 1k, 4c, 5d, 5e, 5f).

- "Invalid response" fallback three ways: `Driver::send`
  `Response::text(500, "Invalid response").close()`, `stub.rs` without
  `close()`, `drive.rs` `answer` `Response::new(500).close()` (empty). `answer`
  replaces any `respond_head_dated` error with a 500 and drops it, while the
  blocking driver reports `Failure { phase: Response }`: the drivers diverged.
  `compress.rs` `Reply::compress` returns `Response::new(500)` when
  `self.source` is `None` or zstd fails, dropping the original headers.
- Upgrade/tunnel validity in `drive.rs` `answer` (`tunnel !=
  reply.upgrade.is_some()`) plus `unreachable!("refused before the 101")` in
  `web/blocking.rs` `Worker::run` and `unreachable!("only the blocking server
  takes it")` in `web.rs`, relying on `Wire::takes`: a three-site invariant;
  per-driver types would make the `unreachable!`s unrepresentable.
- HEAD by string: `drive.rs` `h.method_str() == "HEAD"`, `files.rs`
  `matches!(h.method_str(), "GET" | "HEAD")`, `stub.rs` `Method::Head`; use the
  enum. Textlint `"HEAD"`/`"GET"` compares where `Method` exists.
- Unix-socket binding implemented twice (`web/blocking.rs` `Server::bind_unix`,
  `web/runtime.rs` `Local::bind`); both inherit the leak in the BUG entry.
- Poller platform cfg list spelled three times in `web/park.rs` (kqueue `mod
  sys`, `fallback`, `use fallback as sys`), which must stay complements; a
  `build.rs` `cfg(kqueue)` alias, or one `macro_rules!` plus a test that exactly
  one `Sys` exists.

## HYG-050 - Server errors without a subject

Reported by: server (4a, 4b).

`bind_unix`/`Local::bind`: `UnixListener::bind` errors and `SocketFile::new`'s
`InvalidInput` (`local.rs` `identity`, "not a socket") carry no path.
`files.rs` `Directory::open` `NotADirectory` without path. `tls.rs`
`invalid(..)`: `Identity::from_pem` errors do not say which certificate or
whether chain or key. `stub.rs` `Drop for Stub` asserts "unmet HTTP
expectations, unmatched call or worker failure" - three causes, naming none,
though `counts.remaining`, the 404 path and the `join()` result are known; the
worker's `io::Error` is discarded by `matches!(.., Ok(Ok(())))` and
per-connection `serve_call` errors by `let _ =`. `runtime.rs`'s
`request_timeout` layer turns any `timed` error into 503
(`unwrap_or_else(|_| ..)`), hiding future error kinds.

## HYG-051 - Server shared descriptor mode, call-order invariants and hook locking

Reported by: server (7a, 7b, 7c, 7d, 7e).

- `Endpoint` (an `Arc` shared by registry `Entry`, `Slot`, poller table,
  `Transport`) has `set_nonblocking(true/false)` toggled by `endpoint.rs`
  `try_read`, `context.rs` `probe`, `tls/stream.rs` `probe`/`try_read`/
  `Wire::write`, safe by the convention "only the driving thread performs I/O";
  `Wire::write` returns early on the first `set_nonblocking(false)?` failure
  leaving the wrong mode. Fix: per-call `MSG_DONTWAIT` (rustix `recv` with
  `RecvFlags::DONTWAIT`).
- `Driver` rebuilt per I/O op in `blocking/adapter.rs` (`Socket::driver()`,
  `Link::with`) with `start = Instant::now()`; `connection_timeout` would
  silently become per-operation if ever set (latent; held only by `transport()`
  using `..Config::default()`).
- `expect("registered")` in `Slot::transition`/`Slot::idle`,
  `expect("registered socket")` in `Slot::socket`, `expect("socket monitor")` in
  `Driver::probe`/`Context::check`, `expect("stopped")` in `Listen::serve` rest
  on call order across `admit`, `Drop for Slot`, `validate_simple`; `probe`'s is
  the most fragile.
- `park.rs` `Poller::park` inserts and `sys.add`s under the table lock; `take`
  `sys.delete`s outside; the epoll ONESHOT plus delete-after-unlock ordering
  needs a protocol comment; a loom-style model test would hold it.
- `ShutdownHandle::stop` runs `on_stop` while holding its mutex; a hook calling
  `stop()` again would self-deadlock. Clone the hook (`Arc<dyn Fn>`) out first.

## HYG-052 - Server thread pools and growth outside the crate's caps

Reported by: server (6d, 6e, 8a, 8b, 8c, 8d, 8e).

`web.rs` wraps readers in `::blocking::Unblock`; the `blocking` crate's global
pool is sized by `BLOCKING_MAX_THREADS` (default 500), an env knob nobody in the
crate defines or documents, outside `max_workers` and `max_connections`. Drop
the dependency for the crate's own `pipe`-style thread or document the variable.
`sync.rs` `pipe` spawns one thread per streamed producer response with no
permit. `sync.rs` `launch` captures `Handle::try_current()` ambiently.
`Poller::dispatch` spawning is bounded by `max_connections` (recorded so nobody
worries). `tls::Info::client_certificates` copies the chain per connection
(bounded cost). `stub.rs` `calls` grows forever; `Stub` is a published feature.

## HYG-053 - Server Debug output: no redacting `Debug` on requests; client certificates printed

Reported by: server (9a, 9b).

Engine `Debug` goes through `redact.rs` (good). `web::Request`, `ContextInfo`
and `Reply` have no `Debug`, so downstream code will format heads itself and
bypass redaction; a redacting `Debug` on `web::Request` would fix that.
`tls::Info` derives `Debug`, printing `server_name` and full DER
`client_certificates` (personal data in most mTLS deployments); print lengths or
fingerprints.

## HYG-054 - Server host assumptions

Reported by: server (11b, 11e, 11f, 11g, 11h).

- Poller wake bell is a loopback UDP socket (`park.rs` `Bell::new`,
  `127.0.0.1:0` else `[::1]:0`); without `lo` (some containers, systemd
  `PrivateNetwork=`) `web::blocking::Server::serve` refuses to start with a bind
  error not hinting at the poller; pipe or `eventfd` on Linux/BSD.
- `files.rs` precompressed siblings require `mtime(sibling) >= mtime(original)`;
  coarse mtimes or mtime-preserving deploys skip a fresh `.gz` silently; weak
  ETag includes `dev` and `ino`, so replicas and restores differ.
- `bind_unix` documents "a directory that only the operator can write to" but
  does not check it.
- Linux-only `TCP_USER_TIMEOUT` in `runtime.rs` undocumented on
  `runtime::Server`; blocking servers set no keepalive or user timeout, unlike
  tokio's 60 s.
- `Entry::wake` relies on `shutdown(SHUT_RD)` waking a blocked `recv`, true on
  Linux, only some states on macOS/BSD; the gate is Linux-only.

## HYG-055 - TCP keepalive 60 s and connect timeout defaults restated across crates

Reported by: proxy (1.6), ws (1.10, 1.7), server (2a).

`ProxyConnector::new` `timeout: 9 s`, `keepalive: Some(60 s)`;
`straumr-http/src/client.rs` `Config::default` `connect_timeout: 10 s`,
`tcp_keepalive: Some(60 s)`; ws `Dialer::new()` `keepalive:
Some(Duration::from_secs(60))`; `straumr-server/src/web/runtime.rs` 60 s. The
9 vs 10 looks deliberate (proxy error reported first) but nothing says or keeps
it. ws docs restate defaults: `Keepalive` 5 s close / 60 s message
(`keepalive.rs`) as "60 s by default" in `lib.rs`; `Dialer::new()` doc "30
seconds ... TCP keepalive after 60" - hard-coded drifting specifics.
Fix: one `pub const` in straumr-http's socket layer read by proxy and ws;
derive the proxy timeout (`DEFAULT_CONNECT_TIMEOUT - 1 s`) or always use
`request.deadline`; public constants such as `Dialer::DEFAULT_TIMEOUT`.
Enforcement: a test asserting the ordering.

## HYG-056 - ALPN id `http/1.1` spelled in several crates

Reported by: server (1l), tls-protocol (1.9).

`straumr-server/src/tls.rs` `const HTTP = b"http/1.1"`,
`straumr-http/src/transport.rs`, `straumr-proxy/src/connector.rs`, the TLS
crate (`connector.rs:95`, right for ureq; copy in `tests/openssl.rs:84,145`,
fine). Belongs in http-core or straumr-tls as a named constant. tls-protocol
notes the connector gives no way to offer `h2`.

## HYG-057 - No diagnostic channel in any crate; significant events leave no trace

Reported by: tls-crypto (G), tls-protocol (3.1, 3.2), tls-trust (3.1, 3.2),
http (3.1, 3.2, 3.3), proxy (3.1, 3.2), ws (3), sftp (3.1, 3.2), server (3,
overview), workspace (L). Every library scope reported this.

No `log`, `tracing` or hook in any manifest; the ledger has no ruling (sftp);
`docs/lints.md` records straumr has no output owner (proxy). No stray
`println!`/`eprintln!` in production `src/` in any scope; test and example
prints only (`tests/openssl.rs:45`, `roots.rs:455,467`, `tests/pki.rs:373,376`,
`tests/limbo.rs:97,102`, `examples/straumr-fetch.rs:16`, the proxy README
`on_failure` example, the sftp README, ws `fuzz/src/{main,engine}.rs` which is
a CLI). Events invisible today, per scope:
- tls-protocol: dropped resumption (`prepare_client` sets
  `cfg.resumption = None` at `connection.rs:272,281` for about six reasons), a
  discarded oversized ticket, 0-RTT refused because the replay window is full,
  keylog write failure, `ClientTlsAuto`'s 1.3-to-1.2 decision. Fix: optional
  event sink on `Config` (`Arc<dyn TlsEvents>`) with typed reasons, so a new
  drop site must pick one.
- tls-trust: see HYG-036 (`VerifyReport` or observer).
- tls-crypto: no OS entropy, blinding cache stuck busy (a counter or `debug!`
  hook).
- http: connection retirement, GOAWAY (`session.rs:581`), ping timeout, TLS
  failure cause, origin eviction at 256, a dial failure cached and replayed to
  other waiters (`client.rs:192-197,237`), Happy Eyeballs fallback, decoder
  rejection, redirect hops. `Display for Error` is `write!(f, "HTTP
  {self:?}")` (`request.rs:45`), so operator text is derived `Debug` (`HTTP
  Reset(8)`). Fix: `Config::observer: Option<Arc<dyn Fn(&Event)>>`.
- proxy: only `ProxyConnector::on_failure(target, error)`, with the final error
  and no route; silent: a proxy marked down for 300 s, earlier failover errors
  (`open` keeps `last = error`), a system PAC script unreachable and routing
  silently falling back to manual proxies or DIRECT (`PacFailure::NextSource`,
  default; the hunter calls this the most security-relevant routing decision
  the crate makes), each failed WPAD candidate, a quarantined PAC worker, a
  password refused or in backoff, settings re-read and which desktop won,
  skipped bypass entries, a missing helper program. `Proxy`'s `Display` is safe
  to print, so the route can be passed. Fix: `on_event(&Event)` with
  `ProxyDown`, `RouteFailed`, `PacFallback`, ...; `on_failure` becomes one
  variant. Enforcement once it exists: `disallowed_macros` for
  `eprintln!`/`println!`/`log::*` in the crate.
- ws: auto Pong suppressed, keepalive Ping timeout, close-timeout fired, a
  refusal not written (`let _ = stream.write_all(&response)`); `Stats`
  (`message.rs`) could carry counters. `DialError` deliberately quotes no URL
  (right for secrets) so an operator line names no host; document "add the
  host yourself"; `Stage` and resolved `SocketAddr` are safe to carry.
- sftp: ssh killed on timeout/drop (`Pipes::stop`, tokio `abort`), `AcceptNew`
  key recorded, transient handle close refused, interrupt/reap thread spawn
  failure, temp file left behind, ssh warnings during a successful session kept
  in `Tail` and dropped. Until a channel exists, a test can assert `Failure`
  carries non-fatal warnings on request. Not enforceable until the workspace
  adopts a channel.
- server: see HYG-047 and the BUG entry on the tokio server.

## HYG-058 - Tests depending on host programs: silent pass, unnamed panic, or no skip

Reported by: server (4b, 11c), http (11), proxy (6.5), sftp (11.6),
tls-protocol (11.4, 11.6), tls-trust (11.4), workspace (G). Several scopes
reported this; they describe different failure shapes per site.

- Silently pass when the tool is missing: straumr-http `tests/interop.rs:60,
  162,291,331` (`return;` when `node`/`curl` absent; `tests/peer.js` resolved
  from cwd); proxy `tests/http.rs` `node_forward_and_curl_through_local_routes`.
  workspace: the `Command::new("node").arg("--version").output().is_err()` then
  return pattern recurs for openssl/ssh/curl in tls, server, proxy and sftp
  tests (seven files).
- Panic with an unnamed `NotFound`: server `Command::new("curl"|"node"|
  "openssl"|"gzip"|"zstd").output().unwrap()` in `tests/blocking.rs`,
  `tests/peers.rs`, `tests/tls.rs`, `tests/web.rs` (`independent_codecs`); none
  `#[ignore]`d.
- Panic with a message: sftp `openssh.rs`, `interop.rs`
  (`expect("these tests need ...")`) without `sshd`/`sftp-server`; `World::new`
  runs `id -un`, `ssh-keygen`, `sshd -i` with `UsePAM no`, `StrictModes no`.
- Fail: tls `tests/openssl.rs` needs OpenSSL 3.5+ (ML-KEM groups, `-no_ems`),
  not ignored; it binds `127.0.0.1:0`, drops the listener (`listen.take()`,
  `:92`) and tells `s_server` the port (TOCTOU under `parallel`); polls
  `sleep(10ms)` under a 4 s budget (`:184`).
- Ignored, acceptable: tls `drivers.rs:495` `public_https` (public internet);
  `tests/pki.rs:382` `openssl s_client` (gate it or skip with a message instead
  of `unwrap()` on spawn).
- Real host state in the gate: proxy `tests/tunnel.rs`
  `this_machine_can_be_read` runs `SystemSettings::read(5 s)` against real
  gsettings/nmcli/`kioslaverc`.

`docs/check-time.md` says "the gate needs no internet" and covers
public-internet tests, but nothing states the gate needs node, openssl, curl,
gzip, zstd, ssh; a gate that passes without them is not the gate that ran on
the build host (workspace).
Fix: one `require_peer("node")`/`tool("node")` helper that names the tool and
either panics or is `#[ignore]`-driven; a documented list of required peers in
`docs/`.
Enforcement: textlint refusing the `--version").output().is_err()` idiom
outside the helper; a `script_check` verifying tools exist before the test
phase.

## HYG-059 - The gate compiles one configuration: feature subsets and other targets never built

Reported by: tls-protocol (10.3), server (10e), proxy (10), tls-crypto (A3, K).

- straumr-tls `client`/`server` gate exactly three items
  (`connection.rs:834,904,1410`) and `tests/openssl.rs:1`; engine code compiles
  either way (`lib.rs:22` blanket-allows the dead code); no build has them off;
  `connector.rs:102` `not(feature = "webpki-roots")` is never compiled. Make
  them gate the engines or delete them.
- straumr-server: `#[cfg(not(feature = "tls"))] tls: false` branches
  (`listener.rs`, `web/blocking.rs`), `web` without `tokio`, `stub` alone and
  the default build are never compiled; `files` on Windows compiles to a feature
  with no `Directory` (`#[cfg(unix)]`); the `lib.rs` README doctest runs only
  with `tokio` and `tls`. Fix: `[[check]]` entries for default features, `web`
  only and `stub` only (cost note in `docs/check-time.md`).
- straumr-proxy: `system/winhttp.rs`, `sspi.rs`, `wininet::read`'s caller and
  the `#[cfg(windows)]` arms are never type-checked, not since the
  `windows-sys` bump to 0.101 (and a 0.61 -> 0.101 outdated listing is
  pending). The macOS switch `straumr_check_macos` (declared in
  `unexpected_cfgs`, documented in cfnetwork.rs) is passed by no lane; under it
  `pac::Engine` still does not call cfnetwork (`cfg(target_os = "macos")`), and
  `#![cfg_attr(not(target_os = "macos"), allow(dead_code))]` hides the whole of
  cfnetwork.rs from the dead-code lint. WPAD, script fetching, `Source::Location`
  under Boa and `system/process.rs` are compiled but unreachable on Windows and
  macOS with `pac` on. Fix: a `[[lint_sweep]]` with `--target
  x86_64-pc-windows-gnu` and `aarch64-apple-darwin` (if brokkr's sweep takes a
  target; pure-Rust `windows-sys` needs no linker), or delete the cfg; `cfg` on
  the unreachable arms.
- straumr-tls armv7/Thumb `asm!` "in the DEFAULT set" and non-listed getrandom
  arches are built by nothing (tls-crypto).

## HYG-060 - `docs/lints.md` and the enforcement in place disagree

Reported by: proxy (intro, other, 4.3), workspace (J, intro), and the intro
sections of tls-crypto, tls-protocol, tls-trust, ws, sftp, http. The reports
disagree on what `brokkr.toml` holds.

- proxy: `docs/lints.md` says `brokkr.toml` has a `[manifest]` check
  (`lints_workspace_required`), a `deps` script check and text rules
  (`gremlins`, `docs-cite-no-line-numbers`, `durable-text-never-cites-notes`,
  `build-scripts-set-no-rustc-env`); the `brokkr.toml` the proxy hunter read
  holds only `[[check]] all`, `[test]` and `[bin]`, possibly because of
  parallel lint-adoption work. tls-crypto, tls-protocol and tls-trust also read
  a single `[[check]]` and no text rules. ws, sftp and workspace read
  `[manifest] lints_workspace_required`, `[[textlint]]` rules (sftp: three) and
  a `[[script_check]]`; workspace adds `[[dependency_rule]]`, `member-check`
  and `--audit` per `brokkr check --help`, and notes brokkr treats every
  warning as an error. http names workspace clippy lints, the single sweep and
  `docs/check-time.md`.
- `docs/lints.md` says `unfulfilled_lint_expectations` "is denied";
  `Cargo.toml` has `warn` (true in effect under brokkr; the text should say so
  once) (proxy, workspace).
- `docs/lints.md` "unsafe" lists `forbid` crates as straumr, straumr-http,
  straumr-sftp, straumr-ws; straumr-http-core also forbids; straumr-proxy is
  `deny` with exceptions in `sspi.rs`, `system/cfnetwork.rs`,
  `system/winhttp.rs` (workspace). Script check comparing each `lib.rs`
  attribute to the doc, or reword to "every crate without an exception".
- `docs/lints.md` left out natle's `disallowed_methods`, `print_stdout`,
  `print_stderr` because "straumr has no such owners yet"; proxy argues several
  findings need those owners.
- Unverified (proxy 4.3): the workspace sets `cast_possible_truncation = "warn"`
  and straumr-proxy has no `#[expect]`, yet `as u8`/`as u16`/`as u32` appear in
  `handshake.rs` (`socks5_request` `name.len() as u8`, relying on
  `parse_host`'s 255 cap in `proxy.rs`), `ntlm.rs` `authenticate`, `sspi.rs`,
  `winhttp.rs`; either clippy is not run over it in the gate or the warnings are
  tolerated. Worth one `brokkr check`. ws 4.4 similarly asks to check
  `base64.rs`'s `String::from_utf8(out).unwrap()` against an apparent
  `unwrap_used` deny.

## HYG-061 - Blanket and stale `allow(dead_code)` instead of per-item `expect`

Reported by: tls-protocol (10.4), tls-trust (10.1, 10.2), proxy (10), sftp
(10.4). Several scopes reported this.

- tls-protocol: module-wide `#![allow(dead_code, unreachable_pub)]` on
  `conn/client.rs:4`, `conn/client12.rs:1`, `conn/stream.rs:1`,
  `codec/handshake12.rs:13`, and `lib.rs:22` over all of `tls`. Hidden:
  `conn/stream.rs` (`ConnectionIo`, `Stream`, a second blocking driver used only
  by its own tests; impls in `client12.rs:2853`, `server12.rs:2577`; superseded
  by `src/stream.rs::TlsStream`); `ClientConnection::new_with_offer`
  (`client.rs:1210`, about 80 test callers in `conn/mod.rs`, not
  `#[cfg(test)]`, ships an `expect`); `server12.rs:782-852` five
  `// not yet surfaced` methods; `ReplayWindow::with_capacity` and ticket
  builders; about 20 `codec/primitives.rs` codepoints.
- tls-trust: see HYG-030 and HYG-038.
- proxy: `#[cfg_attr(not(any(windows, target_os="macos", feature="pac")),
  allow(dead_code))]` on `Pac`, `Target::pac_url`, `Engine.timeout`, and
  `#[cfg_attr(not(feature = "http"), allow(dead_code))]` on `origin_tls`,
  `Forward`: `allow` where `docs/lints.md` requires `expect`.
- sftp: `#![allow(dead_code, ...)]` over all of `tests/common/mod.rs`.

Fix: remove the blanket allows and let the compiler list what is dead;
per-item `#[expect(dead_code)]`.
Enforcement: clippy `allow_attributes` (restriction, at warn) or
`allow_attributes_without_reason`; a text rule banning crate/module-level
`allow(dead_code)` and `allow\(dead_code` in `crates/**/tests/`.

## HYG-062 - Dependency versions spelled per crate, some drifted

Reported by: workspace (B).

No `[workspace.dependencies]`. `mzstd` `0.2.17` (straumr-http) vs `0.2.18`
(straumr-server), lock has 0.2.18 so http's floor is a lie; `straumr-*` path
deps `version = "0.1.0"` (umbrella, http, proxy, ws) vs `"0.1"` (server) vs none
(dev-deps); `windows-sys` `0.101` in tls and proxy with different feature lists,
lock also carries 0.61.2 transitively (the `ccu` line); `tokio "1"` in eight
places; `base64 0.23`, `getrandom 0.4`, `socket2 0.6`, `serde`, `serde_json`,
`serde_urlencoded 0.7`, `httpdate`, `async-io 2`, `async-lock 3`,
`async-channel 2`, `blocking 1`, `futures-lite 2`, `url 2`, `http 1`,
`tokio-util 0.7` in two to three crates each; `ureq 3.6` umbrella dev and tls
normal+dev; `proptest 1` five crates; `httparse 1.10` http and server dev;
`rustix 1` twice inside straumr-server (`[dependencies]` event,net and
`[target.'cfg(unix)']` fs, both switched by `dep:rustix`). `deny.toml`
`multiple-versions = "warn"` with two `windows-sys` and two `hashbrown` in the
lock, surfaced by nothing since `check_deps.py` ignores the key.
Fix: `[workspace.dependencies]` with versions and every member's path+version;
`foo.workspace = true`.
Enforcement: a script check (in `check_deps.py`) reading each manifest with
`tomllib` refusing entries without `workspace = true`, or a textlint over
`crates/*/Cargo.toml` (not the fuzz manifest).

## HYG-063 - Features that mean different things in different crates

Reported by: workspace (B smell, C, K), server (10a, 10b).

- `client`: TLS client role (tls); client half of the h1 engine (http-core);
  "everything" in straumr-http (default-on; without it the crate still builds
  sockets, TLS, h1 server and h2 with parse-net, async-io, async-net, blocking,
  socket2 non-optional).
- `tokio`: a driver toggle everywhere except straumr-server, where it implies
  `web` and names `straumr-ws/tokio`, though straumr-ws is only a
  dev-dependency: a production feature carrying a test switch, doing nothing for
  a downstream user (server and workspace both report this). Fix:
  `[[test]] required-features` or a dev-only feature.
- `webpki-roots`/`native-roots`/`system-trust` on straumr-ws imply `dial`; the
  umbrella default includes `webpki-roots` forwarding `straumr-ws?/webpki-roots`,
  so any umbrella user enabling `ws` gets `dial` (straumr-http, async-io,
  futures-lite); the README documents rather than fixes it. Forward weakly
  without `dial`.
- `native-roots` in straumr-tls is empty (`native-roots = []`), gating
  `any(native-roots, system-trust)`, forwarding elsewhere; umbrella
  `system-trust` forces `tls` on, `native-roots`/`webpki-roots` do not.
- `public-suffix`: pure forwarding in ws and server. In ws it compiles nothing
  without `dial`, yet is ws's only default. In straumr-server it forwards to
  `straumr-tls?/public-suffix`, a client-side wildcard name check; the server's
  `Acceptor` does no peer host-name verification, no server code mentions it,
  and the server enables tls with `default-features = false, features =
  ["server"]`; it still has to be enumerated in `brokkr.toml`. Before deleting,
  confirm with the TLS owner whether `ClientAuth` name checks read the list
  (server).
- `http` in straumr-proxy means "the straumr-http Connector", though straumr-http
  is non-optional (proxy takes `socket` and `tls` from it); umbrella `proxy`
  forces `straumr-proxy/http`, so proxy discovery needs the whole client.
- Umbrella `http` enables `straumr-http-core?/client` though straumr-http does
  not depend on http-core; the README line describes a coupling only the
  umbrella has (real after HYG-001).
- Umbrella `tls` forces both `client` and `server`; no client-only spelling.

Enforcement: partly; a script check that same-named features share a shape
(forwarding-only or listed exceptions) and no feature names a dev-only
dependency. The naming is review-only.

## HYG-064 - The `brokkr.toml` feature list is a hand-kept copy of every manifest

Reported by: workspace (D, J).

`[[check]] all` lists every feature of every crate; `docs/check-time.md`: "A
feature added to a crate is added here too. Nothing checks this but review."
Complete today. `packages` restates `members = ["crates/*"]`. `[test]
default_package = "straumr-server"` is undocumented and arbitrary;
`[profile.dev.package."*"] opt-level = 2` undocumented.
Enforcement: a `[[script_check]]` comparing each manifest's `[features]` with the
`all` entry, or a brokkr `all_features = true` key (docs/lints.md notes brokkr
has none).

## HYG-065 - Licence, NOTICE and attribution drift

Reported by: workspace (E, K).

1. `straumr-server/LICENSES/parse-net-{APACHE,MIT}` remain while the server
   NOTICE no longer mentions parse-net; git shows them staged-deleted and
   re-added untracked, so a deletion was reversed.
2. parse-net 611f418 copyright differs: ws `Apache-2.0: Copyright 2025 James
   Gober.`; http-core `Apache-2.0: Copyright (C) 2025 James Gober.
   [https://jamesgober.com]`. One is not upstream's text.
3. Three LICENSES naming conventions (`h2-net-LICENSE-APACHE` in http, proxy,
   sftp; `http-net-APACHE` in server, http-core, ws; `purecrypto-MIT` in tls);
   NOTICE entries vary on carrying a `License:` line.
4. `straumr-http-core/NOTICE` says "src/h1: ..." but http-core has a flat
   `src/` (being written now; flag for its author).
5. `straumr-http/NOTICE` stale (HYG-001).
6. The project's own licence text is nowhere, though every crate publishes
   `MIT OR Apache-2.0`.
7. straumr-ws and straumr-http-core have no README.md.
8. No manifest has `include`/`exclude`: ws would ship `fuzz/` and `autobahn/`;
   tls ships `testdata/` and the `.py` generator; `proptest-regressions` ship
   everywhere (the MPL-2.0 note in tls's manifest is right because of this).

Enforcement: a script check that every `LICENSES/` file is named by its NOTICE
and vice versa, one name pattern, each entry carries `License:`; same `URL +
commit` pairs carry identical copyright lines; existence of root licences and
READMEs; `include` lists plus brokkr's publish-cycle phase.

## HYG-066 - `scripts/check_deps.py` enforces less than it and the docs claim

Reported by: workspace (F, J).

Ignores `wildcards = "deny"`, `multiple-versions`, `[sources] allow-registry`
(hard-codes `CRATES_IO`), `allow-org`, `[graph]`; a `*` version would pass.
Never reads `crates/straumr-ws/fuzz/Cargo.lock` (with `tungstenite`), though
AGENTS.md says the rule includes dev-dependencies; glob every `Cargo.lock`.
Windows- and macOS-only packages are "unread" on the Linux gate host, so their
licences and `links` keys are never checked ("cargo deny check covers them where
it is installed" - nothing runs it). `CARGO_HOME` empty is treated as a relative
`""` (cargo treats it as unset). `glob(...)[0]` across registry index dirs picks
an arbitrary copy. `PURE_RUST_SYS` lives in the script while deny.toml holds
every other policy list; move it into deny.toml.

## HYG-067 - ws fuzz workspace: duplicate target list, cwd-relative writes, pinned triple

Reported by: ws (6, 11, other), workspace (G). Two scopes reported this.

- `fuzz/run_all.py` `TARGETS` duplicates `fuzz/src/main.rs` `TARGETS`
  (identical today, 12 in order); a target added only to `main.rs` is never
  fuzzed by run-all. The binary prints its list with no args; read it from
  there or add an `all` mode.
- `MOST = 120` seconds in run_all.py restates AGENTS.md's "a couple of minutes"
  and is bypassed by `brokkr run straumr-ws-fuzz -- NAME 9999`; ws calls it a
  second owner if brokkr has a run timeout.
- Two spellings of the invocation (Cargo.toml comment `brokkr run TARGET SECONDS
  [SEED]` vs run_all.py `brokkr run straumr-ws-fuzz -- NAME SECS SEED`).
- `engine.rs` writes `Path::new("corpus")`/`Path::new("artifacts")` relative to
  the cwd; `run_all.py` sets `cwd=HERE` but `replay` or a direct `brokkr run`
  writes wherever started. Anchor on `CARGO_MANIFEST_DIR` or an argument.
  `fuzz/.gitignore` ignores `/corpus` (and `/.brokkr`, a second brokkr state
  dir), so corpora meant to "add up" are invisible to review and lost on clean.
- `fuzz/.cargo/config.toml` pins `target = "x86_64-unknown-linux-gnu"` (to keep
  sancov rustflags off build scripts); on aarch64 or macOS it fails to build, a
  refusal nothing documents. Document or select the triple in `run_all.py`.

## HYG-068 - Autobahn harness: Python 3.12 only, fixed ports, sleeps, no entry point

Reported by: ws (10, 11), workspace (G). Two scopes reported this.

`autobahn/run.py` needs `lib2to3` (removed in 3.13), spelled `python3.12` in two
docstrings and enforced nowhere; on current distros it fails at import. Fixed
ports `all.py` 19022-19025, `node.mjs` 19011/19012; startup by `time.sleep(1)`
/ `setTimeout(300)` rather than a readiness line (the client role already reads
"listening"). Needs an external suite checkout (`CASES`) with no recorded
location or commit. Nothing in brokkr.toml runs it; `tests/autobahn.rs`
transcribes the cases and runs in the check. `node.mjs` is referenced by no
check or doc found. Decide whether `autobahn/` is load-bearing; if so, vendor a
minimal translator (seven fixers), bind port 0 and print it, and add a brokkr
alias or a docs line.

## HYG-069 - `STRAUMR_*` environment variables have no registry

Reported by: workspace (H), tls-crypto (B1, F2, K), tls-protocol (1.8).

Test-only knobs: `STRAUMR_TEST_ROOT` (HYG-008), `STRAUMR_TEST_CPU` (HYG-007),
`STRAUMR_EXPECT_XMM`, `STRAUMR_WS_MODEL_SEEDS`, `STRAUMR_WS_SOAK_PAIRS`,
`STRAUMR_WS_SOAK_SECS`; only CPU.md and `soak.rs` comments mention them.
Fix: one `test_env` helper per crate and a table in `docs/` of every
`STRAUMR_*` variable.
Enforcement: textlint refusing `"STRAUMR_` outside the helper files.

## HYG-070 - Umbrella crate tests and examples

Reported by: workspace (I).

`tests/family.rs` gates itself with `#![cfg(all(feature = ...))]`, compiling to
an empty passing binary otherwise; use `[[test]] required-features` as the
examples and straumr-ws do. Example ports `8080`, `8081`, `8443` spelled in
examples and README (`8081` in both `async_server.rs` and `ws_client.rs`).
Timeouts `LIMIT = 5s` in family.rs, `5s` three times in ws_client.rs, `10s` in
`examples/support/ureq.rs` (shared by test and example). `examples/support/*.rs`
pulled into the test with `#[path = ...]`. README
`straumr::ws::blocking::connect(socket, "localhost", "/ws")` vs family.rs
`localhost:PORT`: the README form may be wrong for a non-default port; verify
with the ws owner. (`localhost.pem` written to the cwd is in HYG-009.)

## HYG-071 - Repository files and durable docs

Reported by: workspace (J).

`AGENTS.md` Layout has no row for `crates/straumr-http-core`, and "Start with
`research/STRAUMR-PROMPT.md`" points a durable doc at a gitignored path (extend
the `durable-text-never-cites-notes` textlint to `\bresearch/` in AGENTS.md and
READMEs, or say the pointer is local). `.gitignore` lacks `/notes` (transient by
rule, untracked by discipline only) and example artefacts (`localhost.pem`).
Empty `.agents/`, `.aws/`, `.codex/` at the root, used by nothing (an `.aws/` is
surprising; worth knowing who creates it). `CLAUDE.md` 11 bytes (fine).
`.hrafnar.toml` holds only `[_audit] id` (read by the tool; configures nothing).

## HYG-072 - straumr-http limits are literals at each site, several not tunable

Reported by: http (1.2, 2.1, 8.4, 8.5).

16384 block (`session.rs:25 BLOCK`, `client.rs:515` `chunk()` buffer,
`client.rs:551` per-read cap; h2 `DEFAULT_MAX_FRAME_SIZE`); 65536 as outgoing
URL and header-bytes cap (`client.rs:349,355`), incoming h1 head cap
(`session.rs:828`, overriding `h1/limits.rs:239`'s 16384) and h2
`max_header_list_size` (`session.rs:836`); 65535 as H1 read-ahead
(`session.rs:800`) and h2 `stream_window` (`:834`), equality unstated;
`2 << 30` for `wire_limit` and `body_limit` (`client.rs:74,76`); 256 pooled
origins (`client.rs:144,150`, twice in one function), 2048 headers
(`client.rs:335`), 16 interim (h2 only, `session.rs:608`; h1 uses
`Limits::max_interim`), 32 streams (`session.rs:24`), `1 << 23` window
(`:835`); 250 ms Happy Eyeballs (`socket.rs:169`), 32-iteration pump
(`session.rs:885`), 16 decoder yields (`decode.rs` `Bounded`); `Body::reader`
32768 `Unblock` (`body.rs:40`); zstd `max_window_log(24)` (`decode.rs:35`);
`after()`'s 315360000 s fallback (`request.rs:181`). `Config` holds about 20
tunables; users hit `Error::Limit` at 257 origins, 2049 headers, 17 h2 interim,
and 32 streams regardless of the peer; the README names only "the origin cap".
Default `body_limit` 2 GiB with `bytes`/`text`/`json` buffering whole bodies
(README says lower it; a smaller default for buffering helpers is the
structural fix). Origin eviction runs only at 257 and keeps non-idle origins
(bounded).
Fix: one `limits.rs` with reasoned named constants; tunable ones onto `Config`.
Enforcement: partly; a text rule forbidding integer literals >= 1024 outside
`limits.rs` and tests.

## HYG-073 - straumr-http: lists and predicates restated at call sites

Reported by: http (1.3, 1.4, 1.7, 1.8, 5.1, 5.3).

- Accept-Encoding offer `"gzip, br, zstd"` (`client.rs:347`) vs decoder match
  `identity|gzip|br|zstd` (`decode.rs:530-556`); derive the header from one
  `const CODINGS: &[(&str, ctor)]` or a unit test.
- Status sets: `client.rs:394` (`301|302|303|307|308`), `:403` (rewrite),
  `:463` (`204|206|304`), `session.rs:218-223`; the engine owns
  `status_allows_body`/`status_class`; which 204 check is authoritative was not
  confirmed. Add `is_redirect` and a "body is representation" predicate next to
  `status.rs`.
- Authority/host slicing three ways (`Target::authority` `transport.rs:27`,
  `Wire::begin` `session.rs:286`, `Target::host` `transport.rs:139`);
  `TlsPolicy::client` strips a trailing dot (`tls.rs:95`) but the pool key
  (`url.origin()`) and `Config::addresses` (`host_str()`) do not, so
  `example.com.` and `example.com` are different pool entries and override keys
  but the same TLS name. One normalised `Authority` per request.
- `Config::addresses` lookup duplicated (`client.rs:212-215`, `:320-323`),
  applied differently for dialing and the loopback check.
- Body framing twice: h1 sends `Content-Length` only for non-empty and chunked
  for unknown (`session.rs:306-310`); h2 adds `content-length: 0` for empty
  POST/PUT/PATCH (`:325-330`); whether `h1::Request` adds one was not confirmed.
  One outgoing-framing function.
- Response header validation (`session.rs:392-402`) separate from the engine's;
  engine-accepted bytes can fail `HeaderValue::from_bytes` as `Protocol`.

## HYG-074 - straumr-http `Config` never validated; TLS defaults load at first use

Reported by: http (2.2, 2.3, 11).

`Client::new`/`BlockingClient::new` accept anything: `max_connections_per_host:
0` fails every request `NotSent`; zero `ping_timeout` with pings times every h2
connection out; `https_only` plus `https_or_loopback` silently means
`https_only`; `Redirect::Follow(0)` returns `Error::Redirect` on the first
redirect; `max_idle_per_host: 0` and `pool_idle: 0` are two spellings of no
reuse checked separately (`client.rs:182-183`, `session.rs:477`).
`TlsPolicy::default()` loads `RootCertStore::configured` on the first HTTPS
connect (`tls.rs:121-124`, on the blocking pool), so a broken bundle appears as
`OriginTls` hours in, retried on every connect since the error is not cached.
Fix: `Config::validate()` in the constructor (`Client::new -> Result`) or a
builder; an eager `TlsPolicy::system() -> Result`, caching a lazy failure.
Enforcement: by signature.

## HYG-075 - straumr-http `Error` is a `Copy` unit enum that sheds context

Reported by: http (4.1, 4.2, 4.3, other: proxy vocabulary).

`Error::Connect` covers NXDOMAIN, refused, unreachable, socket tuning
(`transport.rs:146-151`), the `io::Error` discarded by `map_err(|_|
Error::Connect)` at four sites. `Direct` and `Unix` map every TLS failure to
`OriginTls` (`transport.rs:85,128`), discarding what `tls::is_certificate_error`
(`tls.rs:141`) inspects. All h1 parse errors become `Protocol`
(`session.rs:526-531`, keeping `UnexpectedEof`), all h2 errors `Protocol`
(`:571`), other `io::Error`s `Transport` (`request.rs:51-57`). No error names
URL, host, address or stream. `Copy` is load-bearing: `p.failure`
(`client.rs:87,196`) replays one error to many waiters. Misfiled: multipart
`getrandom` failure as `Invalid` (`body.rs:455`); thread-spawn failure as
`Connect` (`session.rs:868`); origin cap and body limit both `Limit`; `NotSent`
for admission refused, origin evicted mid-acquire (`client.rs:169,245`), deadline
passed (`session.rs:415`), and the pump's normal idle exit
(`session.rs:708,713`), which then reaches `x.finish(result)`
(`session.rs:974`) though `active` should be empty. `let _ =
job.tx.try_send(..)` at `session.rs:207,234,415,419,429,972` (intentional), but
`Exchange::head` also ignores a full channel - safe by count, not type. The
proxy error vocabulary (`Proxy`, `ProxyTls`, `ProxyAuthentication*`,
`ProxyRefused`, `Socks`) lives in straumr-http's `Error`, forced by `Connector`
returning `straumr_http::Result`.
Fix (hunter: big, worth it): `Error { kind, url: Option<Url>, source:
Option<Arc<dyn std::error::Error>> }` with `kind()`; the connector could then
carry its own error type.
Enforcement: by the type, and a text rule against `map_err(|_|` in non-test
code.

## HYG-076 - straumr-http pool locking and shared-state invariants

Reported by: http (4.4, 7.1, 7.2, 7.4, 8.1, 8.2, 8.3).

Every pool/pipe `std::sync::Mutex` is `.lock().unwrap()` (`client.rs:93,143,
168,236,244`, `session.rs:121,171,212,243,253,680,800`); a panic while one is
held poisons the pool for every clone and `Dial::drop` would panic during unwind
and abort; use non-poisoning or `unwrap_or_else(|e| e.into_inner())`. Eviction
uses `Arc::strong_count(&p.gate) > 1` to mean "someone is waiting"
(`client.rs:147`), held by a clone across `.await`; unnamed invariant whose loss
yields spurious `NotSent`. `uploads()` copies `active` keys into `[H1; STREAMS]`
(`session.rs:728`) and would index out of bounds if `active.len() > 32`; held
only by `Capacity::max <= STREAMS` and `reserve_initial` being the only path,
while `drain()` lowers `max` under live reservations; use a `Vec`/`SmallVec` or
assert at `admit`. `Exchange::deadline` locks `pipe.data` every tick per stream
(`session.rs:253`). One OS thread per connection with the blocking driver
(`session.rs:865`): 256 origins x 64 per host, about 16k threads. DNS lookups
are not cancelled: `async_net::resolve` runs `getaddrinfo` on the `blocking`
pool and a hung resolver fills it (500 cap), with `Body::reader` uploads
queueing behind. `p.failure` is never cleared except by overwrite (bounded).
(The `Capacity` accounting race is a BUG entry.)

## HYG-077 - straumr-http ambient I/O and redundant runtime machinery

Reported by: http (5.2, 6, 10, 11, other).

Timeout budgets in five places (`until()` `client.rs:107`, `send()` total timer
`:257`, `acquire` re-check `:229-234`, `Response::poll_read` own `Timer` and
`now >= end` `:542`, `Session::tick`); no type owns a `Deadline`. DNS
(`socket.rs:122`) has no resolver injection. The tokio driver still uses
`async_io::Timer` for every deadline (`client.rs:110,258,502`,
`session.rs:880`, `socket.rs:169`) and needs `async-io`, `async-net`, `blocking`
unconditionally, so tokio users get async-io's reactor thread and the
`blocking` pool. `Driver::Blocking` and `Socket::AsyncIo` are two names for one
thing. `Socket::into_std` (`socket.rs:79`) has only its own test as caller (proxy
use unconfirmed). `Unix` connector silently ignores `Target::address` and
`keepalive` (`transport.rs:110-130`). Unix-socket tests in `CARGO_TARGET_TMPDIR`
(`tests/driver.rs:889`) are not removed and accumulate per PID. Core count,
locale and timezone not assumed. `Wire::One` output consumed with `drain(..n)`
(`session.rs:275`, O(len) per partial write); `Response::chunk` allocates 16 KiB
per call (`client.rs:515`); `follow()` clones `req.headers` per hop
(`client.rs:374`) to rebuild a `Request` (`:439-454`); a reusable head plus
one-shot body would remove both.

## HYG-078 - straumr-http types without a redacting `Debug`

Reported by: http (9).

`TlsPolicy` Debug opaque, `Error` carries no data, h1 Debug redacts via
`redact.rs` (good). `Request`, `Config`, `Response` have no `Debug`, so users
will `{:?}` `headers` (`HeaderMap` prints values); add a redacting `Debug`
reusing `redact.rs`'s rule. (The HPACK credential leak is a BUG entry.)

## HYG-079 - straumr-http has no clock injection

Reported by: http (2.4).

Every timeout reads `Instant::now()` (`client.rs:138,229,233,237,253,378,542`,
`session.rs:886`) and arms `async_io::Timer`; `tests/driver.rs` runs on wall
time with `T = 70 ms` and `thread::sleep(T * 3)` (lines 14, 156, 167, 182, 378,
444, 535, 627, 635, 719), slow and race-prone under the parallel gate. The
sans-IO `Session` takes `now` everywhere except `pump()` and `Client::acquire`.
Fix: a `Clock` from `Config` into `pump`/`acquire`/`Response`; test `Session`
with a synthetic clock.
Enforcement: clippy `disallowed-methods` for `std::time::Instant::now` outside
one `clock.rs` (clippy.toml supports it).

## HYG-080 - straumr-proxy: two parsers of the proxy environment variables, already diverged

Reported by: proxy (1.1, 2.3).

`resolver.rs` `Resolver::explicit` (from `ProxyConfig`) and `environment()`
each implement the HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY rule. Unreadable
value: `explicit` fails at construction (`Proxy::parse(value)?`); `environment`
stores `None` and fails each affected lookup with `Error::Invalid("proxy
environment variable")`, so a typo in `HTTPS_PROXY` surfaces at the first https
call. Emptiness: `explicit` trims a `&str`; `environment` treats empty
`OsString` as unset and skips whitespace-only UTF-8, but non-UTF-8 becomes
unreadable, while non-UTF-8 `NO_PROXY` goes through `to_string_lossy` into
U+FFFD entries `Bypass` skips. Loopback: `explicit` clears `bypass.loopback`,
`environment` keeps it (documented). Key-to-variable and key-to-field tables
are separate. `Bypass::parse` keeps unreadable `NO_PROXY` entries in `skipped`
and nothing but its unit test reads `Bypass::skipped()`, so
`NO_PROXY=10.0.0.0/33` silently proxies that range forever. System settings are
read at first lookup and every 60 s; unreadable settings surface per target.
Fix: one function from four optional texts plus a source to `Table`, each
source stating loopback default and read-error policy as data;
`ResolverBuilder::build -> Result<Resolver, Vec<Problem>>` or
`Resolver::problems()` naming variables (never values) and skipped entries;
`try_build` primary, used by the README.
Enforcement: a table test through both entry points.

## HYG-081 - straumr-proxy: scheme slots, loopback and suffix rules written several ways

Reported by: proxy (1.2, 1.10, 7.2).

`http`|`ws` -> http slot, `https`|`wss` -> https slot, else fallback in
`Table::routes`, `SystemSettings::manual`, `Target::pac_url` (as ports 80/443);
fallbacks differ legitimately (`all` vs `socks`). Fix: `Target::slot() -> Slot
{ Http, Https, Other }` with its port; index `Table` and `SystemSettings` by
the enum, not `HashMap<&'static str, ...>`. Loopback: `Bypass::matches` treats
`localhost`, `*.localhost` and loopback addresses as loopback;
`LoginPolicy::allows` only addresses (its test asserts `http://localhost:1` is
not plain-HTTP-safe). Suffix: `Bypass` `Rule::Suffix`, `LoginPolicy` `*.x`
(excludes the bare domain), PAC `dnsDomainIs` (plain `ends_with`). Report-only:
say in each place why it differs; not enforceable. Proxy identity three ways:
`Shared.down` keyed by `proxy.to_string()` rebuilt on every sort comparison,
`logins::Key`, `Resolver::lookup` login matching; a `ProxyAddr` with `Hash +
Eq`, enforceable by type.

## HYG-082 - straumr-proxy timeouts derived from `pac_timeout` per call site

Reported by: proxy (1.5, 2.2, 6.1).

`pac/script.rs` `fetch`: connect `t + 500 ms`, total `2t`, inner
`ProxyConnector::with_timeout(t)`; `winhttp.rs`: `recv_timeout(self.timeout *
2)` plus `WinHttpSetTimeouts(t, t, t, t)`; `cfnetwork.rs` `run`: `t` per script;
`PacScript::new`: `t` to load and per call; `process::run`: `t` per program,
posix `read` runs gsettings x2 + kioslaverc + nmcli x (1 + active connections),
so k x t with k unbounded; `wpad::candidates`: `t` for nmcli then 2t per
candidate; Windows `SystemSettings::read` ignores `t` (`let _ = timeout`);
`DNS_TIMEOUT` fixed 2 s. `Inner.timeout` stores the same value again
(`Options::build` copies it into `Engine::new` and `Inner.timeout`), doubling as
the settings-program timeout. `Instant::now()` directly in connector.rs (`until`,
`open`, `down`), logins.rs (`not_before`), resolver.rs, pac/script.rs,
process.rs, cfnetwork.rs; `SystemTime::now()` in ntlm.rs `filetime` (inner
`authenticate` takes `now`, `Client::step` fills it ambiently). Untestable
without waiting: 300 s down memory, 30 s PAC quarantine recovery, 2^n s password
backoff ceiling and reset, 300/30 s cache TTLs, 60 s refresh; `PacScript::new`
uses one timeout for load and calls.
Fix: one `Budget` passed down from `lookup`; a `Clock` carried by
`Resolver`/`ProxyConnector` (timers through `Clock::sleep_until`).
Enforcement: partly, a signature rule that `pac/` and `system/` take
`Instant`/`Budget`; `disallowed_methods = ["std::time::Instant::now",
"std::time::SystemTime::now"]` in a crate `clippy.toml` with one `#[expect]`.

## HYG-083 - straumr-proxy tunables hard-coded with no injection point

Reported by: proxy (2.1, 1.7).

Public: `ResolverBuilder` `refresh` (60 s), `pac_timeout` (3 s), `pac_failure`,
`pac_auto_logon`; `ProxyConnector` `with_timeout` (9 s), `with_keepalive` (60 s),
`with_limits` (head 16 KiB, total 128 KiB, legs 6). Hard-coded: connector down
memory 300 s, SOCKS local-resolve fan-out `.take(4)`; logins `MAX = 64`,
backoff `1 << doubts.min(6)` s; script.rs `MAX_SCRIPT` 1 MiB, `DNS_TIMEOUT` 2 s,
name cache 30 s/256, quarantine 30 s, script cache 300 s/30 s, Boa loop limit
20,000,000, recursion 400, 16 MiB worker stack, `Redirect::Follow(3)`;
process.rs `MAX` 1 MiB, 1 ms `try_wait` poll; handshake.rs 1024-byte chunk-line
limit (not in `Limits`); cfnetwork.rs 2048-byte string buffer (`text()`), so a
longer PAC URL (one carrying a token) becomes `None` and `Error::Pac("script
location")`, and a 0.05 s run-loop slice; winhttp.rs bare codes 12180, 12167,
12002, 12007, 12029, 12030, 12015. 4096 read size three times
(`Step::Receive` `left.min(4096)`, `drive`, `negotiate`).
Fix: a `Tuning` struct (or extended `Limits`) for operational values; protocol
limits as named consts in one `limits.rs`; WinHTTP codes from `windows-sys`
`ERROR_WINHTTP_*`.
Enforcement: partly, a text rule forbidding `Duration::from_secs(`/
`from_millis(` literals in `crates/straumr-proxy/src/` outside the defaults
module and `#[cfg(test)]`.

## HYG-084 - straumr-proxy errors: reused strings, no subject, swallowed causes

Reported by: proxy (1.8, 3.2, 4.1, 4.2).

`Error::Invalid("system proxy settings")` for an unparseable manual proxy,
`WinHttpGetIEProxyConfig` failure and missing/failed `scutil`;
`Error::Pac("the script cannot be reached")` twice in resolver.rs;
`Invalid("proxy environment variable")` without which; `Invalid("answer from a
settings program")` (process.rs `FAILED`) for gsettings/nmcli/scutil, timeout,
too long or not UTF-8; `Pac("...")` without whose script; `Dial(io::Error)`/
`Timeout` without proxy vs origin; `on_failure` gets no route. Swallowed:
connector `open` drops all but the last route error; `pac/script.rs` `fetch`
sets `unreachable` by whichever `on_failure` ran last, so with
`Redirect::Follow(3)` a reachable PAC server redirecting to an unreachable host
counts as "no way to the server" and the request goes around the proxy
(arguable, implicit); `wpad::candidates` swallows nmcli errors (by design);
posix `kioslaverc` maps every non-NotFound error to `Invalid("kioslaverc")`,
losing EACCES vs EISDIR. The rule that `Error` never quotes a URL, credential,
script or proxy output is deliberate and good. (The cfnetwork panic and WinHTTP
timeout routing around the PAC are a BUG entry.)
Fix: `Invalid { what: Subject }` with `Subject` an enum (`EnvVar(&'static
str)`, `Program(&'static str)`, `Bypass`, ...) and `Dial { to: Hop }` with
`Hop::Proxy(Proxy)`/`Hop::Origin`.
Enforcement: by type (a subject that cannot hold a `String` cannot leak one),
with `errors_hold_no_secrets` covering the rest.

## HYG-085 - straumr-proxy: two handshake drivers and two password-refusal verdicts

Reported by: proxy (5.1, 5.2, 5.3, 4.3, 7.3, 1.9).

`handshake::drive` (blocking, public) vs `connector::negotiate` (async): `drive`
maps `TimedOut`/`WouldBlock` to `Error::Timeout`, `negotiate` everything to
`Error::Io` (differing in `full_budget`'s check); `drive` retries `Interrupted`
(unexplained); only `negotiate` checks the login permit and updates `pending`,
so `drive` users with credentials get no refusal memory. `negotiate` uses
`max == 0` as a Send sentinel in a `(Vec<u8>, usize)` tuple; use an enum.
"Did the proxy refuse the password": `Handshake::digest` (CONNECT) uses
`Fields::offers("basic")` (quote-aware split, first-word compare);
`http.rs` `Exchange::response` (forwarded) uses `digest::parse(c)...any(|c|
c.scheme == "basic")`; for a malformed `Proxy-Authenticate` they can disagree.
Three backoff policies (password 2^n s, down memory 300 s, PAC 30/300 s) each with
own clock and map. `Logins::refused`/`check` create entries (and can trigger the
eviction sweep) to answer a query; split `get`/`get_or_insert`. Duplicated
helpers: `wide()` in `system/winhttp.rs` and `sspi.rs`; `DOMAIN\user` split in
`ntlm.rs` and `sspi.rs` `Client::new`, both promising `user@domain` and neither
parsing it (works because NTLMv2/SSPI accept a UPN with empty domain); hex in
`digest.rs` `Hash::hex` (a `format!` per byte), `md.rs` `hex`, `tests/logins.rs`;
`.lock().unwrap_or_else(|e| e.into_inner())` about a dozen times (one
`lock_ignoring_poison`; `disallowed_methods` on `Mutex::lock` is heavy, a text
rule more realistic).
Fix: one generic driver over a small `Io` trait with optional permit hooks; one
challenge parser (`digest::parse` in its own `challenge.rs`) and one pure
`verdict(sent, offered, last) -> Verdict`.
Enforcement: same scripted transcript through both drivers; a challenge/verdict
table test from both paths.

## HYG-086 - straumr-proxy settings sources validate values on their own

Reported by: proxy (5.4, other: KDE trim, NetworkManager).

macOS marks "enabled with an empty host" `unreadable`; GNOME and KDE skip an
empty host as unset. KDE `ProxyType=2` with an empty script URL becomes
"nothing configured" while macOS `ProxyAutoConfigEnable=1` with empty URL is
`unreadable`: the same misconfiguration fails closed on macOS and open (direct)
on KDE. `gsettings` `autoconfig-url` is trimmed, KDE `Proxy Config Script` is
not, NetworkManager's is unescaped but not trimmed after. `posix::network`
honours only `auto` (documented); NetworkManager manual browser-only settings
are ignored, worth a README note. (KDE's own host:port join is a BUG entry.)
Fix: readers emit raw `(slot, Option<&str>, enabled)` triples and one function
in `system/mod.rs` applies the fail-closed rule.
Enforcement: a table test over the three readers with the same
misconfigurations.

## HYG-087 - straumr-proxy environment and host reached around the builder

Reported by: proxy (6.3, 6.4, 11).

`ResolverBuilder::environment(vars)` promises "these variables and not those of
the process", but `system/posix.rs` `read` calls `env::var("XDG_CURRENT_DESKTOP")`,
`env::var_os("XDG_CONFIG_HOME")`, `env::var_os("HOME")` and `process::run`
inherits `PATH`; a service resolving for another user's session gets that
user's variables but its own desktop and home. Fix: pass the environment to
`SystemSettings::read(&Env, timeout)`; enforce with `disallowed_methods` on
`std::env::var`, `var_os`, `vars_os` outside the builder. `pac/wpad.rs` `fqdn`
reads `/proc/sys/kernel/hostname`, `/etc/hostname`, `/etc/resolv.conf` (first
`search`/`domain` word): on FreeBSD/OpenBSD it returns `None` and WPAD's DNS
search silently does nothing; with several search domains only the first is
used; `gethostname(2)` is not pure Rust under libc and `std::net` has none, so
stating the limitation may be the answer; `candidates(fqdn, dhcp)` would make it
testable. `own_address` opens UDP sockets for `myIpAddress`; `resolve` uses the
system resolver on its own thread. Helpers found via `PATH` (`gsettings`,
`nmcli`, `scutil`, `LC_ALL=C` forced); a hostile `PATH` (CGI) runs anything;
try `/usr/sbin/scutil` first on macOS. Desktop detected only from
`XDG_CURRENT_DESKTOP`, usually unset under sudo/cron/systemd/SSH, so every
reader runs and a leftover KDE file can win on GNOME (acknowledged at
`choose`). Windows `SystemSettings::read` ignores `timeout` and reads the user's
settings via `WinHttpGetIEProxyConfigForCurrentUser`; under a service account
silently direct, undocumented. `src/` writes nothing; `tests/http.rs`
`scripts_from_files_and_text` writes a fixed `proxy-test.pac` into
`CARGO_TARGET_TMPDIR` (fine today). No CPU-specific code.

## HYG-088 - straumr-proxy locks held across blocking work; failures not cached

Reported by: proxy (7.1).

`Resolver::settings` holds `system.read` (`std::sync::Mutex`) while
`SystemSettings::read` spawns and waits on helpers (k x timeout); a failed read
leaves `*read` unchanged, so every later lookup repeats the slow read under the
lock and fails ("every connection waits k x 3 s and then fails"); cache the error
with a shorter TTL like `pac::script::Cache` does. `Cache::evaluate` holds the
cache mutex across `load_source` (a fetch, or nmcli plus WPAD fetches), blocking
lookups of other sources; use a per-key once-cell. `PacScript::find_proxy`
holds the worker mutex across `recv_timeout` by design. `logins.rs` `admit`
holds the per-login `MutexGuardArc` across the backoff `Timer::at` (up to 64 s,
intended). `lookup` runs all this on `blocking` threads and `until(end, ...)`
abandons the future but not the thread, so a stuck read parks threads up to the
pool ceiling (500). `await_holding_lock` catches only the async cases; a test
with a slow fake reader needs HYG-087's fix.

## HYG-089 - straumr-proxy unbounded growth

Reported by: proxy (8).

logins `MAX = 64` is soft: the sweep keeps every `Refused`, backoff and in-use
entry, so many distinct wrong passwords grow it without bound, with a linear
scan and credential compare per `entry()`, no knob, no visibility. Script
`resolve` spawns a thread per uncached name abandoned after `DNS_TIMEOUT`; the
256-entry cache expires in 30 s, so a hung resolver leaks up to about 256
threads every 30 s. A worker stuck in a native call is never joined; each 30 s
cycle adds a 16 MiB-stack thread. process.rs `run` does not join the stdout
reader ("a grandchild can hold the pipe open"): one leaked thread per hung
helper per refresh, and per lookup after a failure (HYG-088). connector `down`
`HashMap<String, Instant>` bounded by time only (low risk).
`pac::script::Cache` keys `Source::Text` by the whole script (up to 1 MiB,
300 s; few sources in practice).
Enforcement: hard caps as named constants with eviction and a test pushing 10x
cap entries; a thread counter in test builds or one bounded pool.

## HYG-090 - straumr-proxy secrets in memory and Debug

Reported by: proxy (9).

Debug for `Credentials`, `Proxy`, `ProxyConfig`, `SystemSettings`, `Resolver`,
`Tunnel`, `PacScript` redacts; `Error` carries no outside strings. `digest.rs`
`Session` derives `Debug` (prints `realm`, `nonce`, `opaque`); nothing prints it
today but a future derive on `Permit`/`Forward`/`Login` would pull the nonce in;
manual Debug plus the `errors_hold_no_secrets` pattern. `ntlm.rs` keeps user,
domain and key in `Zeroizing`; `Credentials` (`Vec<u8>`), the Basic `pair` in
`basic_authorization`, `sspi.rs`'s UTF-16 password, the gsettings dump holding
`authentication-password` (`process::run`'s `String`) and `logins::Key` copies
are plain; make `Credentials.password` `Zeroizing<Vec<u8>>`. `Bypass` derives
`Debug` printing rules and `skipped` (host names; not secret only by
convention).

## HYG-091 - straumr-proxy dead or misleading surface and docs

Reported by: proxy (10, other).

`Bypass::skipped()` public, read only by its unit test (HYG-080).
`Handshake::answered()` public, no caller or test (connector uses
`Progress.answered`). `Ntlm::start`'s `Err(Error::Unsupported("Negotiate outside
Windows"))` unreachable through the handshake (`Ntlm::schemes()` returns only
`[Ntlm]`). `handshake::Progress` (public enum) and `connector::Progress`
(private struct of atomics) collide in name. README: "`ResolverBuilder::login`
adds a login to a discovered proxy" is narrower than the mechanism (applied to
every route `lookup` returns; harmless). README failover paragraph has a hard
wrap mid-sentence. `connector.rs` `open`: the forward path sets
`seen.contacted` but never `seen.connected`, so a non-certificate forward TLS
failure marks the proxy down; in the tunnel path `connected` is set only after
`reach` succeeds, so `connected` means "reached and TLS done", and the name
misleads. `digest.rs`: a shared `Session` hands out `nc` atomically but can send
out of order; Squid with `nonce_strictness on` rejects that (comment or one
nonce per connection).

## HYG-092 - straumr-ws drivers duplicate the accept loop, write loop and read size

Reported by: ws (1.2, 1.3, 4.3, 5).

`blocking::accept_with` and `tokio::accept_with` are the same loop (read,
`Acceptor::accept`, write the 101 or a best-effort refusal); docs drifted (tokio
says "There is no timeout on the peer's request: wrap this in
`tokio::time::timeout`", blocking says nothing). `read_some` twice (blocking
retries `Interrupted`). Refusal writes `let _ = stream.write_all(&response)`
in both (documented). "Write all, then flush, WriteZero on 0" three times
(`tokio::write_all`, the `poll_fn` atop `dial::upgrade`, std `write_all`); the
async two identical. `blocking::HEAD_CHUNK = 4096`, `dial::HEAD_CHUNK = 4096`,
`tokio::STACK_READ = 4096`, beside `conn::INPUT_MIN`/`MOVE_MIN = 4096` (other
knobs). `error::is_timeout` is a single owner, handled well.
Fix: the loop as a sans-IO step both drivers call; one head-read constant in
`head.rs`.
Enforcement: beyond the sans-IO step none; a textlint banning `const
HEAD_CHUNK` outside `head.rs`, though removing the sites is cheaper.

## HYG-093 - straumr-ws handshake deadlines exist only in `dial`; blocking accept is open to slowloris

Reported by: ws (5, 8.1).

`dial` has a budget from lookup to 101 with a `Stage`; `blocking::accept`,
`blocking::connect`, `tokio::accept`, `tokio::connect` have none (only tokio
accept says so). `blocking::accept_with` reads until the head completes with no
time bound; memory is bounded by `MAX_HEAD` but one peer sending a byte a minute
holds a thread, and a thread-per-connection server can be exhausted by idle
sockets.
Fix: the deadline in sans-IO `Acceptor` and `ClientHandshake` as `Millis`.

## HYG-094 - straumr-ws control-frame sizes and `MAX_HEAD` restated as literals and prose

Reported by: ws (1.4, 1.5, 10).

`frame::MAX_CONTROL_PAYLOAD = 125`, `frame::MAX_HEADER_LEN = 14` exist;
`conn::WAITING_MAX = 131` and `conn::CONTROL_MAX = 131` are the same literal
under two names (one redundant); `limits.rs` literal `125` four times
(`with_max_frame`, `with_send_frame`, docs); `Limits::MIN_INPUT_BUFFER` doc
restates 131 and 14; `with_max_output` doc "may use 407 bytes more" is
`CONTROL_HEADROOM` (131+14+131+131) by hand, stale when `AUTOMATIC` changes.
`HandshakeError::HeadTooLarge` Display hard-codes "exceeds 16 KiB"
(`src/error.rs`); a doctest checks `MAX_HEAD == 16 * 1024` but not the string.
Fix: `MAX_CONTROL_PAYLOAD + 2 + 4` once, a public `CONTROL_HEADROOM` the doc
points at; format the Display from the constant or drop the number.
Enforcement: crate-local `[[textlint]]` on `\b(125|131|407)\b` in `src/`
outside `frame.rs`.

## HYG-095 - straumr-ws refusal status writers and reason tables

Reported by: ws (1.6).

`HandshakeError::write_response` (`src/error.rs`) and `write_refusal`
(`src/policy.rs`) each hold a status-to-reason table and write
`content-length: 0`, `connection: close`; the canonical table is
`straumr-http-core/src/status.rs` with a copy in `straumr-http/src/h1/status.rs`
(HYG-001). ws without `dial` does not depend on http-core.
Fix: `write_response` calls `write_refusal`.
Enforcement: a test that every status ws writes matches http-core's reason.

## HYG-096 - straumr-ws: two URL parsers, and sha1/base64 re-implemented

Reported by: ws (1.8, 1.9).

`WsUrl::parse` (own grammar in `url.rs`/`grammar.rs`) then `dial::http_url`
re-serialises and re-parses with `straumr_http::Url`, comparing host and port
to catch disagreement; fails closed but as `InvalidRequest`; the fuzz `url`
target covers one side. Fix: parse once with `straumr_http::Url` in dial and
keep `WsUrl` a thin scheme mapping, or add a differential fuzz target
`url_vs_http`. `src/sha1.rs` and `src/base64.rs` duplicate
`straumr-tls/src/hash/sha1` and `der/pem.rs` `base64_*`, with a good reason (ws
without `dial` does not pull in TLS) and nothing keeping them in step. Fix: a
tiny shared leaf crate (or http-core, if that is the low leaf); else shared RFC
vectors in both suites.

## HYG-097 - straumr-ws tunables outside `Limits`; limits clamp silently

Reported by: ws (2.1, 2.2, other: `with_max_frame`).

Private consts that are policy: `tokio::QUEUE = 64 KiB` (send-ahead,
independent of `max_output`), `tokio::BUDGET = 64`, `ending::SEARCH = 1 MiB`
and `SEARCH_READ = 1024` (peer-controlled reading on close), `conn::OUT_COMPACT
= 64 KiB`, `AHEAD_FACTOR = 8`, `keys::OS_BATCH = 1024`; `QUEUE` and `SEARCH`
are what an operator wants (QUEUE into `Limits` or a driver config).
`with_max_frame(1)` and `with_send_frame(0)` yield 125, `with_input_buffer`
clamps to 256..1 MiB, silently; `with_max_message(0)` is accepted, so a message
cap below 125 is legal while a frame cap is not. A 125 frame cap with a 16 MiB
message cap means 134k frames per message (legal). The builders are `const fn`.
Fix: `Limits::validate() -> Result<Self, InvalidLimit>` called by
`AcceptPolicy::with_limits` and `ClientHandshake::with_limits`.
Enforcement: textlint on `const [A-Z_]+: usize = \d+ \* 1024` outside
`limits.rs` (approximate).

## HYG-098 - straumr-ws clocks: blocking driver not injectable, tokio dial on async-io

Reported by: ws (2.3, 6, other).

`blocking::WebSocket` holds `start: Instant` and every deadline is
`self.start.elapsed()`; `tests/blocking_driver.rs` uses real sleeps (300 ms,
200 ms, 400 ms, 120 ms) and upper bounds a loaded host misses ("< 600 ms",
"< 5 s"). The engine is clock-free (`on_time(Millis)`). `dial` uses
`std::time::Instant::now()` and `async_io::Timer` even under `Driver::Tokio`
(through `until`), so `tokio::time::pause()` does not affect it (likely why
`tests/dial.rs` has `LIMIT = 20 s`, `SHORT = 200 ms`) and async-io starts a
second hidden reactor thread in a tokio process.
Fix: a `Clock` (`fn now() -> Millis`) on the blocking driver defaulting to
`Instant`; the tokio dial path on `tokio::time`; the blocking path a plain
deadline on socket timeouts.

## HYG-099 - straumr-ws error variants that mislabel their cause

Reported by: ws (4.1, 4.2, 4.4, other).

`HandshakeError::InvalidRequest` Display ("host, path, or origin is empty or
contains whitespace or control characters") is also returned for
`write_refusal` with a status outside 400..=599, a buffer shorter than last time
given to `HeadReader`/`Acceptor`, `WsUrl`/`Url` disagreement, a handshake
carrying `proxy-authorization`, and (per the doctest) a wrong scheme
`blocking::dial("http://...")`. Split into `InvalidScheme`,
`ProxyCredentialToServer`, `ParserDisagreement`, `BufferShrank`,
`InvalidStatus` (the enum is `#[non_exhaustive]`); a test that each variant's
Display is produced by a reachable path; the review rule is not mechanical.
`dial` maps `handshake.connection()` errors with `.map_err(|_|
DialError::Invalid(HandshakeError::RandomUnavailable))`, true today only
because `Connection::try_client` fails only on the RNG; map by variant or
return `HandshakeError`. `base64.rs` `String::from_utf8(out).unwrap()` is
infallible by construction. `DialError` `Refused`/`Timeout` without a source is
fine.

## HYG-100 - straumr-ws locking, growth audit and secrets

Reported by: ws (7, 8.2, 8.3, 9).

`tokio.rs` `Mutex<Core<S>>` plus `Wakers { Mutex<Slots> }`: lock order
connection then wakers is a comment, not a type; `Turn::watch_read` takes
`wakers.lock()` under `core` through `drive`; say in `Turn`'s doc it is valid
only inside `drive`; keep `clippy::await_holding_lock`. Poison is ignored
deliberately, but a panic mid-`run` can leave `Core` half-updated and in use;
a sentence, or `phase = Ended` on a poisoned lock. `PreparedMessage` broadcast:
subscriber queues are the caller's; say in its doc that `max_output` bounds only
the connection's. `tests/budget_audit.rs` misses `write!(` into a `String`,
`.join(`, `.concat(`, `.repeat(`; add them to `GROWTH`. Debug of
`ClientHandshake`, `Refusal`, `DialError`, `Dialer` is deliberate and good;
`Refusal` being `Clone + PartialEq` makes it easy to embed in a derived-Debug
struct (the Debug holds). Unchecked: whether `ServerHandshake`'s Debug is
derived over stored headers (`Cookie`, `Authorization` into server logs) - the
hunter found no manual impl by grep and says check it first.
Enforcement: a test building each public type with a sentinel secret in every
header and URL field and asserting it is absent from `{:?}` and `{}`.

## HYG-101 - straumr-ws `Accepted::consumed` carries no information

Reported by: ws (10).

Always `bytes.len()` (`consumed: head_len + rest.len()`, `rest` all of
`bytes[head_len..]`); its doc says "all of them". Delete it.
`HeadReader::server`/`client` storing and replaying `failed` is live.

## HYG-102 - straumr-sftp constants spelled per site and unlisted

Reported by: sftp (1.1, 1.2, 2.1, 8.2, 8.3, 8.4).

64 KiB I/O buffer in `blocking.rs` `Shared::read_loop` (`vec![0; 64 * 1024]`),
`write_loop` (`rest.len().min(64 * 1024)`), `tokio.rs` `Sftp::start`; stderr
`[0; 4096]` in each driver's `from_process`. `client.rs` `DEFAULT_CHUNK = 32 *
1024` vs `types.rs` `SessionOptions::default` literal `chunk_size: 32 * 1024`.
Unlisted tunables: `RECEIVE_BUFFER` (1 MiB) and `SEND_BUFFER` (4 MiB),
blocking-only; `OVERHEAD`, `MAX_LISTING` (256 MiB, described in
`SessionOptions::max_entries` only as "a fixed limit on its memory"),
`LAST_WORDS` (2 s); `session.rs` `MAX_OUTSTANDING` (1024), `CLOSE_RESERVE`
(1024); `ssh.rs` `Tail::KEEP` (16 KiB); `poll_until` backoff 1-50 ms; `window`
clamp to `MAX_OUTSTANDING / 2`. README "Time limits" names only three timeouts.
Outgoing buffer: tokio has no `SEND_BUFFER` equivalent; the bound is indirect
(`MAX_OUTSTANDING` x `MAX_PACKET`, about 256 MiB; a raised `window` with large
server write limits reaches about 128 MiB) and written nowhere. `Decoder::feed`,
`Tail`, `read_dir`, `replies`, `close_abandoned` are bounded.
Fix: a `limits.rs` owning every constant with a doc table.
Enforcement: textlint banning `\d+ \* 1024` and `const [A-Z_]+: (usize|u64|
Duration)` in `crates/straumr-sftp/src/` outside it.

## HYG-103 - straumr-sftp extension names and versions restated at call sites

Reported by: sftp (1.3, 1.4).

`need(extension::FSYNC, b"1", "fsync@openssh.com")` three times (`sync_file`,
`upload`, `upload_atomic`), `POSIX_RENAME, b"1", "posix-rename@openssh.com"`
twice, `LIMITS, b"1"` in `handshake`, `STATVFS, b"2"` in `stat_vfs`; a typo makes
the crate decide a server lacks an extension, reported as `Unsupported` with no
reason. `wire::kind` is private, so `tests/common/mod.rs` re-declares `OPEN = 3`
... `EXTENDED = 200` and reply builders hard-code `101`-`105` and `2`; status
codes are public but tests pass raw numbers; a wrong code in both would agree.
Fix: `pub struct Extension { name, version }` constants and `need(Extension)`
deriving display text; public (or `#[doc(hidden)]`) `wire::kind`.
Enforcement: textlint banning `@openssh\.com` in `src/` outside `wire.rs`;
textlint banning `pub const [A-Z_]+: u8 = \d+` under `tests/`.

## HYG-104 - straumr-sftp drivers duplicate process startup and convenience methods

Reported by: sftp (1.6, 1.7, 1.8, 5.4).

`SshConfig::command` sets all three stdio pipes and both `from_process` set
them again; `"the pipes are missing"`, the stderr loop, `Tail` setup and
`is_ssh` appear in both and have diverged (blocking keeps `is_ssh` on `Pipes`,
set after construction so `false` during `Pipes::new`; tokio on `Process`;
`startup_error` in two shapes). `shared_methods!` exists, yet `download`,
`download_with`, `read`, `upload`, `upload_with`, `upload_atomic`, `close`,
`Drop`, `Debug` are written in both with copied docs; tokio lacks
`download_file`/`upload_file` (resume-to-local-file lost on moving to tokio);
both carry the same overlong pasted line. "Kill then reap" twice (blocking
`stop`; tokio `abort` relying on `kill_on_drop`). "First existing absolute path
from a list" twice in production (`ssh_program`: `/usr/bin/ssh` then `PATH`;
`set_askpass`: `/usr/bin/printenv`, `/bin/printenv`) and twice in tests
(`common::sftp_server` four paths, `openssh.rs` `World::proxy`), each with its
own fallback and failure.
Fix: a sans-IO launch plan (command, `Tail`, `is_ssh`) each driver only spawns;
methods into `shared_methods!` with the sink/source type as a parameter; one
`find_program(candidates, fallback)` per side (structural only).
Enforcement: a test comparing `startup_error` classification of both drivers; a
method-list parity test.

## HYG-105 - straumr-sftp settings checked at use; environment and cwd read at connect

Reported by: sftp (2.2, 2.3, 2.4, 6.1, 6.3, 6.4, other: idle timeout).

`SessionOptions` never validated: `idle_timeout: 0` passes the handshake then
gives `TimedOut("no progress from the server")`; `chunk_size: 0` and `window: 0`
clamped silently. `SshConfig` is plain data until `command()` inside
`connect_with`: bad option names, `port(0)`, a user without password, a missing
key file reported at connect (in a service, the first reconnect); an unknown
option passing the alphanumeric check (`ConectTimeout`) returns `Error::Connect`
with ssh's stderr, never `InvalidConfig`. `ssh_program` and `set_askpass`
re-resolve on every connect. `isolate_environment` reads `std::env::var_os` at
connect; `SshConfigFile::User`/`File` pass the whole environment; `absolute()`
resolves relative key, config, known-hosts and askpass paths against the cwd at
connect, not when set. `Client`, both drivers and `blocking::poll_until` read
`Instant::now()` directly (the `Session` has no clock, good); `LAST_WORDS` and
`poll_until` are not injectable, so each `Error::Closed` with a process may wait
2 s, and `tests/common::quick()` uses 5 s timeouts. `Client::start` ids from a
process-global `static NEXT: AtomicU64` (harmless); `tests/common::Scratch`
pid+counter likewise. Default `idle_timeout` (60 s) also bounds `close()`
(README says so): shutdown borrows another knob.
Fix: `SshConfig::validate()`/`build() -> ValidatedSshConfig` required by
`connect`, resolving paths there and taking the environment as input to
`command()`; a `Clock` into `Client::start`; `LAST_WORDS` into
`SessionOptions` or a hidden test knob.
Enforcement: by type; textlints banning `Instant::now` and `std::env::` outside
one module each.

## HYG-106 - straumr-sftp errors swallowed or without subject

Reported by: sftp (1.9, 4.1, 4.2, 4.3, 4.4, 4.5).

`read_loop` `retry(...).unwrap_or(0)` turns any read error into EOF, giving
`Error::Closed(Failure::default())` ("no further detail"); `write_loop` and
tokio `poll_output` keep only `write_failed: bool`; stderr readers likewise;
tokio `poll_failure` drops `child.wait()` errors with `.ok()`; for `from_io` the
dropped `io::Error` was the only diagnostic. `Pipes::stop` `let _ =`s
`child.kill()` and the interrupt and reap thread spawns; if the interrupt thread
cannot spawn, reader and writer threads stay blocked for good, unreported.
No subject: `Protocol("a reply that does not fit request {id}")`, `"a reply to
unknown request {id}"`, `refused`'s `"an unfit reply to {operation}"`,
`LimitExceeded(&'static str)` (and one message "too many entries in a
directory" for both `max_entries` and the `MAX_LISTING` byte budget),
`Changed(String)`, `SizeMismatch`, `Error::Local(io::Error)` from
`download_file`/`upload_file`, `Error::Spawn(io::Error)` not naming the program.
Wrong variant: `InvalidPath` for "the file belongs to another session"
(`check_file`) and "the checkpoint is for another file" (both `InvalidInput`
via `From`); `Connect` and `HostKey` both `ConnectionRefused`. Placeholders:
transports return `Error::TimedOut("")` rewritten by `Client::step`/`start`;
`Failure::default()` likewise. No panic reachable from wire or settings found.
Fix: keep the first `io::Error` and attach it to `Closed`; `path` fields;
`LimitExceeded` a struct with a subject; a private transport `Step` enum.
Enforcement: by signature; a test with an erroring reader.

## HYG-107 - straumr-sftp path checks and server-value checks per call site

Reported by: sftp (5.1, 5.2).

"Settle, call, judge the reply" hand-rolled about 15 times (`simple`, `attrs`,
`name`, `simple_file` cover most; `stat_vfs`, `open`, `file_attrs`, `read_at`,
`write_at`, transfers, `close_file` repeat variants); `check_path` is called
before `simple` by some methods, inside `attrs`/`name`, by `symlink`/`rename`
themselves; one forgotten call sends an empty path. Server values checked in
`session::accept`, `RemoteName::new` in `read_dir_inner`, and
`fstat_if_possible` (`FAILURE | OP_UNSUPPORTED` = unknown).
Fix: a `RemotePath<'_>` newtype checked once at the public boundary and required
by `Request` fields (a type rule).

## HYG-108 - straumr-sftp threads and tasks outliving their session

Reported by: sftp (7.1, 7.2, 7.3, 7.4, 8.1, other: tokio process).

Blocking `State` shared by three writers under one mutex with one condvar
`notify_all` per change; `written` updated per 64 KiB part, waking every waiter
(sound, cheap, unstructured). `sftp-stderr` thread never told to stop; ends when
the pipe closes, which a `ProxyCommand` grandchild can keep open, so it and its
`Arc<Mutex<Tail>>` live on; `sftp-reap` waits without limit; the detached tokio
stderr task has the same problem, and `tokio::spawn` ties `from_process` to a
runtime context (documented only as "for processes its I/O driver"). These
accumulate per session in a reconnecting service. Tokio `Tail` keeps one waker
(fine by `&mut self`). `Transport::poll_deadline` says "`cx` is woken then, if
the driver can"; the blocking driver returns `Pending` without a wake-up, safe
only because `Client::local` always reaches a `Ready` blocking source; the
`run()` error "a blocking operation did not finish" is the only guard. The
`tokio` feature pulls in `process` even for `from_io` users (minor).
Enforcement: a test where a `ProxyCommand` keeps stderr open, checking the
thread/task count returns to its earlier level.

## HYG-109 - straumr-sftp OpenSSH copies, version floor and host files

Reported by: sftp (1.10, 11.1, 11.2, 11.3, 11.4, 11.5).

Copies of OpenSSH text and limits that must stay copies: `password_prompts`/
`passphrase_prompts` with `%.*s` widths 30, 128, 100; the 1023-byte limit in
`Secret::checked`; `classify` lines (`Host key verification failed.`,
`Permission denied (`, `Too many authentication failures`); the 8.5/8.7 version
requirements in `SshConfig` docs and README. Prompts and classify lines are held
by real-ssh tests only on the host's OpenSSH; the 1023 limit and widths by
nothing that runs OpenSSH (`secrets_ssh_would_garble_are_refused` tests our own
constant). Add a real-ssh test with a 1023-byte password and a user over 30
bytes; comment each copy with the OpenSSH function it mirrors. No version
detection: RHEL 8 ships 8.0, where `StdinNull`, `ForkAfterAuthentication`
(before 8.7) and `KnownHostsCommand` (before 8.5) make ssh exit and the crate
reports `Error::Connect` "Bad configuration option"; run `ssh -V` once per
program path and return `InvalidConfig("OpenSSH x.y is older than 8.5")`.
`/usr/bin/ssh` preferred over `PATH`: a newer Homebrew/`~/.local` OpenSSH is
silently ignored; `printenv` only at `/usr/bin` and `/bin` (NixOS/Guix: password
auth refused with a clear message - the right kind); Windows uses `PATH`.
`HostKeyPolicy::AcceptNew` without `known_hosts(...)` makes ssh record into the
user's `~/.ssh/known_hosts` even in `Isolated` mode (HOME passed on); docs say
"Accept and record it" but not where; require `AcceptNew(PathBuf)` or name the
file. `upload_atomic` temp `.straumr-<hex>.part` in the target dir, documented.
`HostKeyAlias` lowercasing matches OpenSSH.

## HYG-110 - straumr-sftp secrets and API surface

Reported by: sftp (9.2, 9.3, 9.4, 10, other).

`SshConfig` derives `Debug` including `options: Vec<(String, String)>` (free-form,
e.g. a `ProxyCommand` with a token), user and host; only `Secret` redacted.
`Secret` derives `PartialEq` (not constant-time) and `Clone` and does not zero
on drop (minor under the model). `Failure.message` includes `user@host` and
banner text, sanitized not redacted (documented). Dead inside the crate but
public: `wire::status::NO_CONNECTION`, `CONNECTION_LOST`, `Limits::handles`
(parsed, unused), `open::APPEND` (fine). The private `Interrupt` alias exists
while `from_io` spells `Option<Box<dyn FnOnce() + Send>>`; make it public or drop
it. `block!` only forwards to `run` to fit `$run:ident`; a `$run:path` slot would
remove it. `#[non_exhaustive]` on `Auth`, `Error` but not `HostKeyPolicy`,
`SshConfigFile`, unexplained. The download "changed" check compares only size
and whole-second mtime and `Length::UntilEof` skips it (documented).
`Message::decode` of VERSION is the one decoder without an explicit `finish()`;
correct because the loop consumes everything.
