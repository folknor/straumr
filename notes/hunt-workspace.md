# Hygiene hunt: workspace scope

Scope: umbrella crate `crates/straumr/`, root `Cargo.toml`, `brokkr.toml`,
`deny.toml`, `docs/`, `AGENTS.md`, `.gitignore`, `.hrafnar.toml`, every
committed script (scripts/, autobahn/, fuzz/, the PSL generator, test peers),
and the manifests, features, NOTICE and LICENSES files taken together.
Read-only. The tree is mid-migration (server moving onto `straumr-http-core`,
which is untracked and being written now); findings that touch it say so.

Enforcement the build already has, and which the answers below lean on:
`[manifest] lints_workspace_required`, `[[textlint]]` regex rules over path
globs, `[[script_check]]` (Python run in the gate), and, per `brokkr check
--help`, `[[dependency_rule]]`, `member-check` and `--audit`. brokkr treats
every warning as an error, so `"warn"` in `[workspace.lints]` is a gate.

---

## A. The largest structural finding: one HTTP/1.1 engine, three copies

1. **`straumr-http/src/h1/` is a second, already-diverged copy of what
   `straumr-http-core` now owns.** `straumr-http/src/h1` holds body, buffer,
   chunked, date, error, forward, head, limits, message, method, preface, raw,
   redact, scan, server, status, write - the same module set as
   `straumr-http-core/src/`. They have diverged as fact, not prediction:
   `h1/server.rs` vs `http-core/src/server.rs` differ by 394 insertions / 67
   deletions; `h1/scan.rs` vs `http-core/src/scan.rs` by 230/57. The client
   crate also exports a **server** engine (`pub mod h1` is unconditional in
   `straumr-http/src/lib.rs`), with no feature gate, so `straumr-http` with
   `client` off is a crate that exports an HTTP/1.1 server engine and h2.
   `straumr-http/NOTICE` still says "The server crate also has a copy with its
   own local grammar", which is now false (the server's copy moved into
   http-core). The right move is to make `straumr-http` depend on
   `straumr-http-core` (with `client`) and delete `src/h1`. Enforceable: a
   brokkr `[[dependency_rule]]` requiring `straumr-http -> straumr-http-core`,
   plus a textlint or script check that refuses a `src/h1/` directory under
   `crates/straumr-http` (or refuses any file named `scan.rs`/`chunked.rs`
   outside http-core).

2. **The http-net test suite exists twice.** `straumr-http/tests/{adversarial,
   alloc, conformance, connection_control, forwarding, head_only, interim,
   linearity, pipelining_reuse, prop_httparse, prop_reference, prop_roundtrip,
   prop_stateless, prop_writer, redaction, rfc_cases, smuggling, trailers,
   wipe_growth}.rs` and `straumr-server/tests/upstream_*.rs` are the same
   upstream files, diverged: e.g. adversarial 6+/224-, conformance 3+/260-,
   smuggling 85+/88-, `tests/common/reference.rs` 107+/2-. Both copies carry
   their own `.proptest-regressions`, and both `wipe_growth` copies carry an
   `#[allow(unsafe_code)]`. With the engine in http-core, these tests belong to
   http-core once, and a smuggling fix tested in one copy is untested in the
   other today. Enforceable the same way as A1 (a script check that no two
   crates hold test files with the same upstream stem), or simply by deleting.

3. **parse-net is taken three ways at two versions.** `straumr-http` depends on
   the crate, pinned `parse-net = "=0.7.0"` (and the scan/date modules use it);
   `straumr-http-core` vendors the 0.10.0 form (its NOTICE: "the 0.10.0 form is
   the one taken", differing in the calendar clamp); `straumr-ws` vendors its
   own rewrite of the token/Host/Origin rules (`src/grammar.rs`). So the client
   and the server now disagree on date clamping for the same input, by
   construction. The `ccu` output the owner pasted (parse-net 0.7.0 -> 0.10.0)
   is this pin. The answer is not to bump the pin; it is to drop the dependency
   once A1 lands, so parse-net reaches the tree only through http-core (and
   ws's grammar either reads http-core's `grammar` or states why it cannot:
   ws has no dependency on http-core today). Enforceable: deny.toml
   `[bans] deny = [{ crate = "parse-net", reason = "vendored in straumr-http-core" }]`,
   which `check_deps.py` already enforces.

## B. Dependency versions spelled more than once

There is no `[workspace.dependencies]`. Every shared dependency is restated
per crate, and some have already drifted:

| dep | spellings |
|---|---|
| `mzstd` | `0.2.17` (straumr-http) vs `0.2.18` (straumr-server) - **diverged**; lock has 0.2.18 so http's floor is a lie |
| `straumr-*` path deps | `version = "0.1.0"` (umbrella, http, proxy, ws) vs `version = "0.1"` (server: http-core, tls, ws) vs no version (dev-deps in http, proxy, ws) |
| `windows-sys` | `0.101` in straumr-tls and straumr-proxy, different feature lists; lockfile also carries 0.61.2 transitively (the `ccu` line) |
| `tokio` | `"1"` in eight places, each with its own feature list and default-features choice |
| `base64 0.23`, `getrandom 0.4`, `socket2 0.6`, `serde`, `serde_json`, `serde_urlencoded 0.7`, `httpdate`, `async-io 2`, `async-lock 3`, `async-channel 2`, `blocking 1`, `futures-lite 2`, `url 2`, `http 1`, `tokio-util 0.7` | two to three crates each |
| `ureq 3.6` | umbrella dev, straumr-tls (normal and dev) |
| `proptest 1` (no-default + std) | five crates, identical spelling |
| `httparse 1.10` | http and server dev-deps |
| `rustix 1` | twice inside straumr-server alone (`[dependencies]` with event,net and `[target.'cfg(unix)']` with fs, both optional, both switched by the same `dep:rustix`) |

Answer: `[workspace.dependencies]` with versions (and the path+version of every
straumr member) defined once; crates write `foo.workspace = true` plus their
features. Enforceable: a `[[textlint]]` over `crates/*/Cargo.toml` (and not
the fuzz manifest) refusing `version\s*=` and `^[a-z0-9_-]+\s*=\s*"` inside
dependency tables, or a small script check reading each manifest with
`tomllib` and refusing any dependency entry without `workspace = true`. That
second form is more precise; `check_deps.py` is the natural home.

Smell: `straumr-server`'s `tokio` feature turns on `straumr-ws/tokio`, but
`straumr-ws` is only a **dev**-dependency of the server. That works for the
workspace's own tests and does nothing for a downstream user enabling
`straumr-server/tokio`; a production feature is carrying a test switch. The
test that needs it should get it from `[[test]] required-features` or a
dev-dependency feature list instead.

## C. Features that mean different things in different crates

- **`client`** means three things: in straumr-tls the TLS client role; in
  straumr-http-core the client half of the h1 engine; in straumr-http
  "everything" (default-on, and without it the crate still builds sockets,
  TLS, h1 server and h2 with all their non-optional deps: parse-net,
  async-io, async-net, blocking, socket2).
- **`tokio`**: a driver toggle everywhere except straumr-server, where it also
  implies `web` (and the dev-dep switch above).
- **`webpki-roots` / `native-roots` / `system-trust` on straumr-ws imply
  `dial`.** The umbrella's *default* features include `webpki-roots`, which
  forwards `straumr-ws?/webpki-roots`; so any umbrella user who enables `ws`
  gets `dial` (straumr-http, async-io, futures-lite) whether they asked for
  `ws-dial` or not. Under defaults the `ws` / `ws-dial` distinction is
  meaningless. The README documents this ("Selecting either trust source with
  `ws` also enables dialing") rather than fixing it. Answer: trust-root
  features in ws should forward weakly (`straumr-http?/webpki-roots`) without
  `dial`.
- **`native-roots`** in straumr-tls is an empty feature (`native-roots = []`),
  gating `any(native-roots, system-trust)`; in every other crate it forwards.
  Umbrella `system-trust` forces `tls` on, umbrella `native-roots` and
  `webpki-roots` do not: inconsistent shapes for three siblings.
- **`public-suffix`** in straumr-ws and straumr-server is pure forwarding to
  an optional dep; in ws it does nothing unless `dial` is on, yet it is ws's
  only default feature.
- **`http`** in straumr-proxy means "the straumr-http Connector", while
  straumr-http is a non-optional dependency of straumr-proxy anyway (proxy
  takes `socket` and `tls` from it unconditionally, `straumr-proxy/src/lib.rs`).
  The umbrella's `proxy` feature forces `straumr-proxy/http`, so the umbrella
  cannot give proxy discovery without the whole HTTP client.
- **Umbrella `http` enables `straumr-http-core?/client`** although straumr-http
  does not depend on http-core. The README line "With `http`, `http-core`
  also carries the client engine" describes a coupling that exists only in
  the umbrella. After A1 it becomes real and the umbrella line can go.
- **Umbrella `tls` forces both `client` and `server`** of straumr-tls; there is
  no umbrella spelling for a client-only TLS build.

Enforceable: partly. A script check can assert that every feature of the same
name across members has the same shape (forwarding-only, or listed
exceptions), and that no feature names a dev-only dependency. The semantic
naming (three `client`s) is review-only.

## D. The feature list in `brokkr.toml` is a hand-kept copy of every manifest

`[[check]] all` lists every feature of every crate, and `docs/check-time.md`
says "A feature added to a crate is added here too. Nothing checks this but
review." It is complete today (checked against every manifest), but it is
the textbook second copy. Two answers, either enforceable:
- a `[[script_check]]` that reads each member manifest's `[features]` and the
  `all` entry and fails on any difference (cheap, tomllib, like check_deps.py);
- or ask brokkr for an `all_features = true` key (docs/lints.md notes brokkr
  has none), which removes the copy entirely.
Note also `packages` restates the member list, which `members = ["crates/*"]`
already defines.

## E. Licence, NOTICE and attribution drift

1. **`straumr-server/LICENSES/parse-net-{APACHE,MIT}` remain while
   `straumr-server/NOTICE` no longer mentions parse-net** (it moved to
   http-core). Git shows them staged-deleted and re-added untracked, so
   someone reversed a deletion; the file state now disagrees with the NOTICE.
2. **Copyright lines for the same upstream at the same commit differ across
   crates.** parse-net 611f418: ws says `Apache-2.0: Copyright 2025 James
   Gober.`; http-core says `Apache-2.0: Copyright (C) 2025 James Gober.
   [https://jamesgober.com]`. One of them is not the upstream text.
3. **Three LICENSES naming conventions:** `h2-net-LICENSE-APACHE` (http,
   proxy, sftp), `http-net-APACHE` (server, http-core, ws), `purecrypto-MIT`
   (tls). And NOTICE entries vary on whether they carry a `License:` line
   (http's two entries have none; server's entries have none).
4. **`straumr-http-core/NOTICE` says "src/h1: ..."**; http-core has no
   `src/h1` (flat `src/`). Either the path is upstream's (then say so) or it
   is stale already. Being written now; flag for the http-core author.
5. **`straumr-http/NOTICE`** "The server crate also has a copy with its own
   local grammar": stale (A1).
6. **The project's own licence text is nowhere.** No `LICENSE-MIT` /
   `LICENSE-APACHE` at the root or in any crate, yet every crate publishes
   `MIT OR Apache-2.0`; the LICENSES/ directories hold only upstream texts.
7. **straumr-ws and straumr-http-core have no README.md**, although the brief
   and the umbrella README treat each crate's README as the record.
8. **Nothing says what a published package contains.** No manifest has
   `include`/`exclude`: straumr-ws would ship `fuzz/` sources and
   `autobahn/`; straumr-tls ships `testdata/` (all Wycheproof vectors) and the
   `.py` generator; tests with `proptest-regressions` ship everywhere. The
   MPL-2.0 note in straumr-tls's manifest is right precisely because of this.

Enforceable: E1, E3 and the existence half of E6/E7 by a script check
(every `LICENSES/` file is named by its crate's NOTICE and vice versa; one
name pattern; each NOTICE entry carries `License:`). E2 by a script check that
the same `URL + commit` pair has identical copyright lines everywhere. E8 by
`include` lists plus brokkr's publish-cycle phase.

## F. `scripts/check_deps.py`

- **It enforces less of deny.toml than its docstring and docs/lints.md say.**
  It ignores `wildcards = "deny"`, `multiple-versions`, `[sources]
  allow-registry` (it hard-codes `CRATES_IO` instead of reading it),
  `allow-org`, and `[graph]`. A `*` version would pass. Either read those keys
  or say in the docstring which keys it holds.
- **It never reads `crates/straumr-ws/fuzz/Cargo.lock`.** The fuzz workspace
  (with `tungstenite`) is outside the pure-Rust check, though AGENTS.md says
  the rule "includes dev-dependencies". Same for the lockfile any future
  nested workspace adds. Enforceable by globbing every `Cargo.lock` in the tree.
- **Windows- and macOS-only packages are "unread"** on this Linux host
  (windows-sys and friends), so their licences and `links` keys are never
  checked by the gate on any host the gate actually runs on. The note "cargo
  deny check covers them where it is installed" is a hope; nothing runs it.
- `CARGO_HOME` resolution restates cargo's rule (`CARGO_HOME` else
  `~/.cargo`) and treats an empty value as a relative path `""`; cargo
  treats it as unset. Minor.
- `glob(...)[0]` across multiple registry index directories picks an
  arbitrary copy.
- `PURE_RUST_SYS` lives in the script while deny.toml holds every other
  policy list; docs/lints.md has to describe both. Moving it into deny.toml
  (a comment-carried custom key, or `[bans] allow`-style table the script
  reads) gives the policy one owner.

## G. Fuzz runner and autobahn scripts

- **Fuzz target list exists twice**: `fuzz/run_all.py` `TARGETS` and
  `fuzz/src/main.rs` `TARGETS`. Identical today (12, same order). The binary
  already prints its list when run with no args; `run_all.py` should read it
  from there. Enforceable that way, structurally.
- **`MOST = 120` seconds** in run_all.py restates AGENTS.md's "a couple of
  minutes" rule; the binary accepts any duration, so the cap is only in the
  wrapper and `brokkr run straumr-ws-fuzz -- NAME 9999` bypasses it.
- Two spellings of the invocation: Cargo.toml comment `brokkr run TARGET
  SECONDS [SEED]`, run_all.py `brokkr run straumr-ws-fuzz -- NAME SECS SEED`.
- **Host assumption:** `fuzz/.cargo/config.toml` hard-codes `[build] target =
  "x86_64-unknown-linux-gnu"`; on an aarch64 host (or macOS) the fuzzer does
  not build, a refusal rather than a degradation, but nothing says so.
- **Writes relative to the current directory**: `engine.rs` uses
  `Path::new("corpus")` and `Path::new("artifacts")`. `run_all.py` sets
  `cwd=HERE`, but a direct `brokkr run` from elsewhere drops corpora in that
  directory. Should be anchored on `CARGO_MANIFEST_DIR` (or an argument).
  `fuzz/.gitignore` ignores `/corpus`, so corpora accumulated over many runs
  are invisible to review and lost on any clean; if corpora are meant to "add
  up" (run_all docstring), they are state worth keeping deliberately.
- `fuzz/.brokkr/` is a second brokkr state directory nested in a crate.
- **autobahn**: fixed ports in two ranges (`all.py` 19022-19025, `node.mjs`
  19011/19012), startup synchronised by `time.sleep(1)` / `setTimeout(300)`
  rather than a readiness line (the client role in all.py already reads
  "listening"; the server role could do the same from the example). Needs
  Python 3.12 or older because of `lib2to3`, spelled `python3.12` in two
  docstrings and enforced nowhere; on 3.13 it fails at import. Needs an
  external checkout of the suite (`CASES`) with no recorded location or
  commit. Nothing in brokkr.toml runs it, so it is a manual instrument with
  no entry point; worth a `brokkr` alias or at least a line in docs/ naming
  how and when it is run, or it will rot silently.
- `crates/straumr-http/tests/peer.js` and interop tests: skip silently when
  `node` is absent (`Command::new("node").arg("--version").output().is_err()`
  then return). The same pattern recurs for openssl/ssh/curl in tls, server,
  proxy and sftp tests (seven files). A gate that passes on a host without
  those binaries is not the gate that ran on bygg. Cross-crate policy with no
  owner: one helper (`require_peer("node")`) that either panics or is
  `#[ignore]`-driven, plus a documented list of required peer binaries in
  docs/. Enforceable by a textlint refusing the `--version").output().is_err()`
  idiom outside the helper.
- `straumr-tls/src/tls/pki/public_suffix_list.py`: nothing checks the
  generated `.rs` matches the generator, and the input `.dat` version/date is
  not recorded in NOTICE. A script check regenerating into memory and
  comparing would hold it (given a committed or recorded input).

## H. Environment variables: no registry

Test-only knobs, none in docs/: `STRAUMR_TEST_ROOT` (read at five sites in
straumr-tls, each restating "else `CARGO_MANIFEST_DIR`": `tests/openssl.rs`,
`wycheproof/common.rs`, three in `tls/keylog.rs`), `STRAUMR_TEST_CPU` (three
sites in `cpu.rs` plus `cipher/aes/wide_x86.rs`, each with its own match of
accepted values), `STRAUMR_EXPECT_XMM`, `STRAUMR_WS_MODEL_SEEDS`,
`STRAUMR_WS_SOAK_PAIRS`, `STRAUMR_WS_SOAK_SECS`. Only CPU.md and soak.rs
comments mention them. Answer: one `test_env` helper per crate (one
resolution rule each), and a table in docs/ of every `STRAUMR_*` variable.
Enforceable: textlint refusing `"STRAUMR_` outside the helper files.

## I. Umbrella crate specifics

- `tests/family.rs` gates itself with `#![cfg(all(feature = ...))]`, so under
  any other feature set it compiles to an empty, passing binary. The
  examples use `[[example]] required-features`, and straumr-ws uses
  `[[test]] required-features`; the umbrella should too, so a missing feature
  is "not built" rather than "0 tests passed".
- Example ports `8080`, `8081`, `8443` are each spelled in the example and in
  README; `8081` is spelled in both `async_server.rs` and `ws_client.rs`
  (the client must find the server). Fine as examples, but nothing keeps
  README and code in step; an arg with that default in both would.
- `examples/tls_server.rs` writes `localhost.pem` into the current directory
  (the repo root when run as the README says). Not in `.gitignore`, so it
  appears as an untracked file at the root. Write it under `target/` (owned
  by cargo, acceptable for an example artefact only if named as such) or
  print the PEM to stdout and let the user redirect.
- Timeouts: `LIMIT = 5s` in family.rs, `5s` three times in ws_client.rs,
  `10s` in `examples/support/ureq.rs` (shared by test and example).
- `examples/support/*.rs` are pulled into the test with `#[path = ...]`;
  test code living under `examples/` is easy to break from an example edit.
- README example `straumr::ws::blocking::connect(socket, "localhost", "/ws")`
  and family.rs pass `localhost:PORT`: README form may be wrong for a
  non-default port; verify with the ws owner.

## J. Docs and repo files

- `docs/lints.md` "unsafe" section lists the `forbid` crates as straumr,
  straumr-http, straumr-sftp, straumr-ws; straumr-http-core also forbids. It
  names "the kqueue calls in straumr-server" but not straumr-proxy, whose
  lib.rs is `deny` with exceptions in `sspi.rs`, `system/cfnetwork.rs`,
  `system/winhttp.rs` (it does say "the OS trust and proxy APIs", so only the
  list of `forbid` crates is wrong). Enforceable: a script check comparing
  each `lib.rs` attribute to the doc, or reword to "every crate without an
  exception forbids it".
- `docs/lints.md` says `unfulfilled_lint_expectations` "is denied"; the
  manifest says `warn`. True in effect (brokkr makes every warning an error),
  but the text should say so once rather than imply a level the file does
  not hold.
- `AGENTS.md` Layout table has no row for `crates/straumr-http-core` (new),
  and "Start with `research/STRAUMR-PROMPT.md`" points a durable doc at a
  gitignored path; the same reasoning as `durable-text-never-cites-notes`
  applies to `research/`, and a clone has no such file. The textlint could
  extend to `\bresearch/` in AGENTS.md and README files, or the pointer kept
  deliberately with a sentence saying it is local.
- `.gitignore` does not list `/notes`, though notes/ is transient by rule;
  it stays untracked by discipline only. Also no entry for example artefacts
  (`localhost.pem`).
- Empty `.agents/`, `.aws/`, `.codex/` directories at the root: owned by
  other tools, nothing in the repo uses them. Harmless to git (empty), but an
  `.aws/` in a project root is surprising; worth knowing who creates it.
- `CLAUDE.md` is an 11-byte file (presumably a pointer to AGENTS.md); fine.
- `.hrafnar.toml` holds only `[_audit] id`; everything else is comments.
  Not dead (the id is read by the tool), but it configures nothing.
- `brokkr.toml` `[test] default_package = "straumr-server"`: an arbitrary
  choice nothing documents; in a workspace where `brokkr test NAME` most often
  targets tls, the choice deserves a comment or removal.
- `[profile.dev.package."*"] opt-level = 2`: fine, undocumented.
- `deny.toml` `multiple-versions = "warn"`: the lock already holds two
  `windows-sys` and two `hashbrown`; since check_deps.py ignores the key,
  nothing surfaces it.

## K. Not load-bearing (with evidence)

- `straumr-http/src/h1` (A1): superseded by http-core; its only consumers are
  straumr-http itself and its duplicated tests. Confirm by grepping
  `straumr_http::h1` in proxy/ws before deletion.
- `straumr-server/LICENSES/parse-net-*` (E1): no NOTICE entry names them.
- `parse-net = "=0.7.0"` (A3): goes with A1.
- `straumr-http-core?/client` in umbrella `http` (C): a weak forward to a
  crate straumr-http does not use; does something only if the user also
  enabled `http-core`.
- `public-suffix` in straumr-ws without `dial`: a feature that compiles
  nothing.

## L. Not found in scope

No scope file writes to stdout/stderr outside examples and scripts (which
are operator tools; fine). No secrets in diagnostics in scope. No shared
mutable state or locking in scope. No unbounded growth in scope beyond the
ever-growing ignored fuzz corpus (G).
