# Structural findings from the design hunt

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

Shape and placement: facts that should be types, and moves, splits and rewrites.

The hunters read the code and ran nothing, so an entry may be wrong. The text is theirs. An
entry with several accounts was reported from several scopes. `BUG`, `CON` and `STR` entries
are in `bugs.md`, `consolidations.md` and `structural.md`. The raw report of a scope is
`git show 8c91961c:notes/hunt-SCOPE.md`.

## STR-021 - Measure single-block x86 GHASH against the last POLYVAL power

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

Measure the existing `gf_mul_x86` path and a version that calls `clmul_x86::dot` through
a `WideXmm` entry with the last table element read little-endian. That element already
holds the first power. Use the same host and build for both measurements:

```sh
brokkr bench --versus mask --rounds 5 tls-bulk --build x86-64 --suite tls13-aes128-gcm --record-bytes 4 --bytes 4194304 --mask westmere,sandybridge
```

Compare each mask with itself across builds. A mask on a newer host checks dispatch
and measures that host only. If small records hold their speed, remove `gf_mul_x86.rs`
and the extra `h` in `gcm/engine.rs` and its wipe. Keep the table wipe and cover the
new entry in `gcm/tests/engines.rs` and against the bitwise oracle in `gcm/ghash/mod.rs`.

## STR-065 - Compare compact X.509 document views with the measured baseline

Measure actual compact layouts against `crates/straumr-pki/tests/document_storage.rs`.
On 64-bit Linux, requested heap bytes including one DER, with a projection for validated u32
ranges into shared DER and u32 CRL positions, were

| input | rows | retained | peak | projected retained |
|---|---:|---:|---:|---:|
| standard CRL | 262144 | 25133420 | 25133420 | 19890540 |
| large CRL | 4194304 | 402620783 | 402620783 | 318734703 |
| OCSP with SHA-1 sized hashes | 212368 | 70373990 | 70373990 | 44040214 |
| dense OCSP with empty hashes | 262144 | 55574694 | 55574694 | 37486758 |
| Name | 986894 | 82899138 | 150008002 | 44410267 |

Index alone projects 24084844 and 385843567 bytes for the CRLs. Try ranges with the index,
which together clear 20% savings, and measure peak during construction too. Cost the change
from public owned rows to borrowed views, including callers that need an owned copy. Keep
wide offsets for larger custom budgets, all validation at admission and infallible lookups.

## STR-079 - Work per handshake on platforms with many extra roots

Measure handshakes with up to 4096 extras on native Windows and macOS. Before sharing a
Windows extras store, demonstrate isolation from each call's peer chain, stapled responses
and mutable certificate properties under concurrent validation. Check collection order and
chain selection. On macOS establish a safe shared lifetime and thread contract for retained
SecCertificate objects before caching them. Re-read trust settings in every domain per check.
Compare expired pins, changed settings, errors and concurrent use on both native bindings.

## STR-331 - Bind the test harness filter and case in explicit child protocols

Multi-case reruns, changed environments and death tests still pass a harness
path and a case separately to `child::command`, `enter` and `complete` in
`crates/straumr-test-wait/src/child.rs`. The parent verifies both records
for a successful child. Carry the pair in one typed case through all three
calls and migrate the explicit callers together.

## STR-332 - Dates of test certificates

*Hunter `test-kit`; paths relative to `crates/`.*

`CHECK_AT` and `recent_check` hang on `UnixValidity` in `straumr-test-support/src/dates.rs` as associated items,
although they belong to `FIXTURE` and `recent_validity()` respectively. Methods on a value
(`FIXTURE.ordinary_instant()`, `recent.just_issued()`) would tie each instant to its interval.

## STR-334 - Give the test kit a directory

The test kit has a path glob in the lint rules now. Consider a single
testing directory for the family suite and test crates if that would also
let brokkr derive the package lists in the sweeps.

## STR-335 - Split the test kit by subject instead of by what Cargo allows

*Hunter `test-kit`; paths relative to `crates/`.*

Today's split is an effect of one constraint: a crate's unit tests must not link a second build of
that crate. So `test-wait` depends on nothing, `test-support` stands on `straumr-diagnostics`,
`test-host` on `straumr-host`, and `test-tls` on `straumr-tls`. The layering is right. Within it,
`test-support` has become the place for everything else, and its `lib.rs` holds host
programs, environment variables, the OpenSSL version rule, skipping, scratch directories, proxy
variables, FIFOs, process descriptors and one SFTP constant.

By level:

- **`test-base`** (now `test-wait`, no workspace dependency). Waiting, guards, threads, children,
  wakes and paused time. Also what is there by accident of history in `test-support` and needs no
  workspace crate: host programs, scratch, environment inputs, skipping, `limits`, `compiler`, hex,
  random streams, dates, allocation counting, `freed`, `Connection`. Then `straumr-base`,
  `straumr-diagnostics` and `straumr-host` get them too, which today they cannot use.
- **`test-support`** proper. Clocks and observed events. `Peer`, `Server` and thread roles are in
  `test-host`.
- **`test-tls`**. Certificates, and the machine's trust (see below). Also one pair of client and
  server configurations: `family.rs`, `interrupted.rs`, `stuck.rs`, `signals.rs` (three times) and
  `straumr-ws/tests/support/tls.rs` each build one.
- **`test-peers`**, new, above the finished crates. An HTTP origin, a CONNECT and SOCKS proxy (now
  in `straumr-proxy/tests/support`, and a second `tunnel` in the family tests), an SFTP server (now
  in sftp's `common/peer.rs`), and stream adapters.

One path for each item. At present `patience` is both `straumr_test_support::patience` and
`straumr_test_wait::patience`, by hand-kept re-exports that leave out `look_until` and `until`, for
which the kit itself then reaches around the facade.

## STR-336 - Things of the test kit owned by the wrong crate

*Hunter `test-kit`; paths relative to `crates/`.*

- `HEIR_PAUSE` is part of the contract between `sftp_peer` and `sftp_process.rs`, but lives in
  `test-support`, because a test in `straumr-sftp/src/limits.rs` holds it against
  `straumr_host::process::LIVE_POLL_MAX`. That bound is public, so the test and the constant can move to
  `straumr-family-tests`, beside the peer. Only `sftp_process.rs` needs it.
- `machine.rs` and `pem.rs` reach upwards by path into `straumr-tls/testdata` and
  `straumr-crypto/testdata`, which are crates that depend on them. The macro `test_trust!` names
  `::straumr_tls` in a crate that does not know it. Shared fixtures should sit in the kit, and
  `test_trust` in `test-tls` as a function. `on_test_machine(name, ..)` together with an
  `assert!(is_test_machine())` at the use is a capability: let it hand a `TestMachine` to the
  closure, and let `system_trust` need one.

`limbo_json`, `survey_hosts` and `survey_groups` serve `straumr-tls` alone. The WebSocket suite
keeps its variables in its own `test_env.rs`, with a better `Setting` type. Take that type into the
kit and leave each variable with its suite.

## STR-339 - Four guards with overlapping duty

*Hunter `test-kit`; paths relative to `crates/`.*

`Guard`/`guarded` (interrupt, then abort), `Progress` (abort on a stalled phase), `watched` (on
another thread, leaves it behind) and `eventually` all answer "this takes too long". They differ in
what may be borrowed and what is left behind, which is a legitimate choice, but the choice is spread
over five module comments. `Guard` and `Progress` have separate watchdog threads and separate ends:
`Guard` panics first and aborts later, `Progress` aborts at once.

One `Watchdog` with `on_late(Interrupt | Abort)` and optional phases would hold both.
`stuck.rs` defines local `guarded` and `arrived` that shadow the kit's names with other signatures.
Rename them.

## STR-341 - Every user of the test kit runs `rustc` for one test

*Hunter `test-kit`; paths relative to `crates/`.*

**`compiler::check_sandy_bridge`** and `build.rs` run `rustc` when *any* user of `test-support` is
built, for one test of `straumr-crypto`. They belong there, or in a crate of their own.

## STR-342 - `observer` as a default feature forces a second name on the test kit

*Hunter `test-kit`; paths relative to `crates/`.*

**`observer` as a default feature** forces the workspace alias
`straumr-test-support-unobserved` and an `extern crate .. as ..` in each root of the bench. With
the observing part in a crate or module of its own, off by default, the alias goes.

## STR-921 - Single tests stand between production items in most crates

A `#[test]` at the left margin of a file that is not named `tests.rs` or `*_tests.rs` is found in straumr-ws,
straumr-host and other crates. Some of those files are test modules under another name. In straumr-sftp there are
none, nor in straumr-pki, and the textlint `tests-in-modules` keeps it so. The same rule can take in the other crates one by one,
until its path is `crates/*/src/**/*.rs`.

## STR-922 - Tests find a phrase anywhere in a document outside their crate

Unit tests in several crates (crypto, http, proxy, ws, server, dial, tls) include a guide or a README and assert
that it contains a phrase. Another sentence with the same words keeps them green. `paragraph_with` in
`crates/straumr-host/src/tuning.rs` takes the one paragraph. It could go to straumr-test-support and serve all.

One of them reaches up the tree: `crates/straumr-dial/src/socket/tuning.rs` includes the README of straumr-http, a
consumer of dial, so the test needs that checkout even when dial is built alone. A family test can compare the
guide with the public defaults of dial.
