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
carry the finding.

---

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
  `bignum/prime.rs:3-6`; `ec/mod.rs:116` test names secp256k1). Code has only P-256/384/521,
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
- DTLS/QUIC remnants: the `DTLSv1_*` versions, the connection-ID error and
  handshake types are gone, and `config.rs`, `keylog.rs`, `connection.rs`
  prose fixed; DTLS mentions remain in comments across `conn/`, `opts.rs`
  (`DtlsOpts`), `crypto/`, `codec/primitives.rs` and `secret.rs`.
- Stale numbers (tls-crypto A5): CPU.md "79 attributes / 298 unsafe blocks in 23 files" and "17,893 cases in 81
  files", `kdf/pbes2.rs:112,116-117,163` restating `10_000`/`10_000_000`/
  `600_000`. Reword per the house rule; not enforceable beyond deleting.

Fix: one pass deleting each reference or making it true; reinstating the
Valgrind harness and the converter is the only way to make the CT and corpus
claims true again (tls-crypto).
Enforcement: a test parsing `Cargo.toml` `[features]` and rejecting any
`` `name` feature `` or `feature = "name"` in `src/**` that is not declared
(tls-crypto).

## HYG-006 - Predecessor names in TLS formats, crypto labels and prose

Nothing left in tls-protocol. Remaining for tls-crypto: RSA blinding labels;
for tls-trust: X.509 PSS salt labels; predecessor names in test fixtures of
those scopes.

## HYG-027 - TLS 1.2 engines re-implement the record layer; engine state as `Option` plus `expect`

Handshake reassembly is one `HandshakeReassembly` (`conn/common.rs`) used by
all four engines. Remaining: the TLS 1.2 engines still carry their own record
layer (`read_tls`/`write_tls`/`process_new_packets`, inbuf/outbuf, alert
emission) beside `ConnectionCore`; about 40 production `expect("suite set")` /
`expect("master set")` / `server_random.expect` sites rest on call order
(typestate `KeysDerived{suite, master, randoms}` plus a text rule banning
`.expect("... set")` in `conn/`).

## HYG-035 - macOS system trust ignores keychain trust settings

`SystemTrust` on macOS reads the bundle file the system ships, so roots an
administrator adds to or distrusts in the keychain are invisible. Fixing it
means calling Security.framework (`SecTrustEvaluateWithError` or the trust
settings API) through hand-declared bindings, as `system/windows.rs` does for
CryptoAPI. Not done here: the gate never builds macOS, so such code could not
even be compiled; it needs the macOS workflow (Actions -> macOS testing).

## HYG-059 - Platform portability gaps

Proxy platform reachability and the server files API on Windows remain
separate portability work (proxy and server scopes).

## HYG-061 - Blanket and stale `allow(dead_code)` instead of per-item `expect`

Reported by: tls-protocol (10.4).

- tls-crypto: `rng/linux_getrandom.rs` keeps a module-level
  `cfg_attr(miri, allow(dead_code))` and two per-item `allow(dead_code)`.

Enforcement: clippy `allow_attributes` (restriction, at warn) or
`allow_attributes_without_reason`; a text rule banning crate/module-level
`allow(dead_code)` and `allow\(dead_code` in `crates/**/tests/`.

## HYG-093 - Generic TLS blocking handshake deadlines

The TLS scope owns the generic blocking `Read + Write` handshake entry
points. They depend on caller-supplied transport deadlines because those
operations cannot be cancelled by the handshake driver. HTTP connectors
use the asynchronous TLS stream with the client's absolute dial budget.
