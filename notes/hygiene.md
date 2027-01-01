# Hygiene: files read as text, values with two owners, and tests of the host

One document for the audit of `include_str!` and hacks like it, the hygiene hunt, and the programs of the
host that tests start. All of it was judged at 4ee1f08c by reading, nothing was run. Line numbers are those
of that commit: look for the code, not for the line. The findings in parts A and B are claims to verify.
What is decided below wins over what they propose.

Since 4ee1f08c, by the diff up to fb9572c0:
- 2519683f (straumr#220) changed the thread count in test-base and one SFTP test.
- 996bf622 (straumr#219) reordered the sweeps in `brokkr.toml`. Fourteen of them now overlap and share 32 slots,
  and all script checks but `deps` run in the background, during the builds.
- fb9572c0 contained application causes in dial, HTTP, proxy and TLS errors. cbfa2b91 completed straumr#222.

Tickets that touch a finding or a brief are named with it, and the table at
the start of part D has them all.

## Decided by the user, 2027-01-01

1. **Tests do not check the wording or the numbers of docs and comments.** Such a check is deleted, with
   the helpers that it uses. It is not replaced by another text check, in Rust or in Python. The few
   tables where a wrong number would hurt someone are generated from the constants.
2. **The include macros and `#[path]` are denied by default.** An exception states its reason at the site.
3. **Tests start no shell.**
4. **A test does not test this host.** What is installed here, and in which version, decides no result of the
   gate, which starts only programs that we build ourselves.

Decided later the same day: **that straumr-sftp runs the system's `ssh` is a fault.** straumr#251 replaces it with a
client of our own. So nothing is built here around that process. B1.1, B6.2, B9.1, B11.1
and BL.1 end with it.

Two questions on how to read 2 and 4, decided the same day:

- To 2: a crate's README and its own test data need no reason at each site. The rule itself says why these two are allowed.
  Everything else needs one.
- To 4: the compiler that built the tests is no program of the host in this sense. A test may ask `rustc` what it turns on for a CPU.

What follows from this for the two reports:

- A2.8 and A2.9 are deletions. The tables called UNSURE in A2.9 are generated if a wrong number would hurt
  someone, else the check goes.
- B2.1 and B2.2 propose tests that hold docs or spellings. That part of them falls under 1.
- A7: 79 of the 122 includes do not pass the proposed rule by their form.

## What goes wrong today

- B1.1: SFTP can take `ssh` from the working directory and give it the password.
- B6.1: a relative `SSL_CERT_FILE` is resolved when the roots load, not when the setting is taken.
- B3.2, B5.1: a server without free file handles logs no cause, and tries again 40 times a second.
- B11.1: SFTP prefers `/usr/bin/ssh` to the PATH that a caller has set, and passwords need a `printenv` in
  one of two fixed places.
- A2.8, A2.9: unit tests of published crates do not compile from the package.
- C: a test fails or passes by what is installed here.

## Part A. Files read as text, and ways round the module system

### Scope and method

Searches were `git grep` on 4ee1f08c; line numbers are from that commit. Paths below omit
`crates/straumr-` where it is clear (`tls/src/...` is `crates/straumr-tls/src/...`).
"Packaged" means the file is in the crate that would be published; manifests exclude `/tests`,
and crypto, pki and tls also exclude `testdata`. Symlinks in the tree were not searched for.

### A1. `include!`

No uses. The textlint `no-included-code` in brokkr.toml denies it in crates/ and devtools/.

### A2. `include_str!` and `include_bytes!` (122 uses)

(`http-core/src/out/response.rs:439` only names `include_bytes!` in a comment. Not counted.)

#### A2.1 README as crate documentation and doctests - 13, shipped, JUSTIFIED

`base/src/lib.rs:1`, `crypto/src/lib.rs:60`, `diagnostics/src/lib.rs:108`, `dial/src/lib.rs:3`,
`host/src/lib.rs:1`, `http-core/src/lib.rs:46`, `http/src/lib.rs:3`, `pki/src/lib.rs:215`,
`proxy/src/lib.rs:1`, `server/src/lib.rs:146`, `sftp/src/lib.rs:1`, `tls/src/lib.rs:52`,
`ws/src/lib.rs:143`.

Why: the README's examples are compiled, and in some crates it is the crate page.
`scripts/check_workspace.py` (`example_errors`) requires a Markdown page with Rust examples to be
included this way. Without it the examples rot unnoticed. The README is in every package.
There is no other way to doctest a file.

#### A2.2 Guide doctests - 2, tests (unpublished crate), JUSTIFIED

`family-tests/src/lib.rs:9,11` (`docs/timeouts-and-errors.md`, `docs/tls-trust.md`), under
`cfg(doctest)`. Same reason and same requirement as 2.1. Only an unpublished crate may leave its
directory like this.

#### A2.3 Embedded data that ships - 1, shipped, JUSTIFIED

`proxy/src/pac/script.rs:40` (`prelude.js`). JavaScript evaluated by the PAC engine. A Rust string
literal would only lose highlighting and tooling. Packaged.

#### A2.8 Source code read as text by tests - 22, tests, HACK

| Site | What is asserted | Replacement |
|---|---|---|
| `http/src/client/defaults_tests.rs:108,109,152` | `Default:` lines of rustdoc in `config.rs`, `limits.rs` | delete, or generate both the rustdoc figure and the guide table from the constants |
| same, `:112,130,258` | the same in `straumr-dial/src/socket/{options,dns}.rs` (another crate) | the assertion belongs in straumr-dial, then as above |
| `proxy/src/tuning.rs:265,360,383` | rustdoc and message texts of `connector/settings.rs`, `error/worker.rs`, `error/script.rs` | assert on the produced message; delete doc checks |
| `proxy/tests/suite/settings.rs:13,14` | rustdoc of `connector/settings.rs`, `resolver/builder.rs` | delete, or generate |
| `server/src/tls/aging.rs:111` | `../model.rs` contains a sentence | delete |
| `server/src/tuning/tests.rs:25,36` | texts of `blocking/listener.rs`, `blocking.rs` | delete, or test the behaviour they describe |
| `tls/src/tls/limits/tests.rs:53,54,72,83,86,92,98,99` | figures written in eight source files' docs | delete, or generate |

Why: to keep written figures equal to the constants ("The code is what counts, and the other two
are held to it here", header of `defaults_tests.rs`). The intent is sound; the mechanism is not:
it tests spelling, breaks on rewrapping, and reaches across crates. Without it nothing holds those
comments to the code. The proposed replacements are directions; each assertion needs its own
reading, which I did not do for all of them. Packaging: these are unit tests in `src/`
(except proxy `tests/`); the ones that reach a sibling crate cannot compile from the
package.

#### A2.9 Docs and README read as text by tests - 16

HACK (14), phrases of prose asserted:

- `test-support/src/guide.rs:4,5` (`GUIDE`, `SECURITY`: the hub, used from many crates)
- `http/src/client/defaults_tests.rs:155,163,212`, `http/src/decode.rs:526`
- `proxy/src/down/tests.rs:504`, `proxy/src/tuning.rs:264,380`, `proxy/tests/suite/settings.rs:15`
- `server/src/tuning/guide_tests.rs:297`
- `tls/src/stream/limits/tests.rs:7`, `tls/src/tls/limits/tests.rs:9,16`

UNSURE (2), tables compared with code: `crypto/src/keys/pbes2/tests.rs:113`,
`http/src/client/defaults_tests.rs:15`. Some sites in the HACK list also compare tables through
`guide::tables`; I did not split them one by one. What decides: whether docs are to be held to
code at all. If yes, the better shape is one owner that renders the tables from the constants
(a generator with a freshness check, as `devtools/bench` does), not string matching in each crate.

The helpers in `straumr-test-support` (`contains_in`, `contains_once`, `paragraph_with`, `tables`)
carry the same checks to files that include nothing themselves: for example
`http-core/tests/settings.rs:22`,
`server/src/tls/aging.rs:106-108`, `ws/tests/suite/settings.rs`.
They go or stay with this decision.

Packaging: a `docs/` path never ships, so each such unit test in a published `src/` fails to
compile from the package. README and NOTICE paths inside the own crate are fine.

#### A2.11 Other data files - 3

| Site | Verdict | Reason |
|---|---|---|
| `proxy/tests/pac.rs:45` (`support/representative.pac`) | JUSTIFIED | a real PAC script as input |
| `ws/tests/node.rs:19` (`node.mjs`, passed with `-e`) | JUSTIFIED | source of a foreign peer. `http/tests/interop.rs:26` passes a path instead; one way should win |
| `pki/tests/limbo/ledger.rs:28` (`limbo-policy.txt`) | UNSURE | a data ledger; decides: whether it is better as a typed Rust table |

### A3. `#[path]` (105 uses)

#### A3.1 One file compiled into several targets - 38, tests, HACK

- server `tests/` (28): `support/bind.rs` (conformance.rs:10, diagnostics.rs:2, keepalive.rs:6,
  last_answers.rs:2, no_descriptors.rs:5, peers.rs:1, projects.rs:3, runtime/main.rs:1,
  scale.rs:3, scale_blocking.rs:3, suite/main.rs:3, tls/main.rs:2, web_alloc.rs:8);
  `support/dial.rs` (keepalive.rs:9, projects.rs:6, runtime/main.rs:4, scale.rs:6,
  suite/main.rs:12, tls/main.rs:5, web_alloc.rs:11); `support/script.rs` (conformance.rs:12,
  suite/main.rs:31); `support/drivers.rs` (conformance.rs:57, suite/main.rs:14, tls/main.rs:40);
  `support/mod.rs` (runtime/main.rs:11, suite/main.rs:16, tls/main.rs:46)
- ws `tests/` (5): `support/soak.rs` (soak.rs:22, soak_parts.rs:5), `support/test_env.rs`
  (async_model.rs:418, soak.rs:24, soak_parts.rs:7)
- tls `tests/` (2): `support/party.rs` (probe.rs:11, wiped_handshake.rs:5)
- http-core `tests/` (2): `support/request_facts.rs` (head_only.rs:24, prop_stateless.rs:131)
- proxy (1): `tests/suite/main.rs:4` takes `../support/mod.rs`

The same sharing also happens without `#[path]`, through `mod support;` or `mod peer;` in several
test roots (not in the counts): `proxy/tests/diagnostics.rs:6`, `purpose.rs:8`;
`server/tests/established.rs:33`, `no_descriptors.rs:25`, `no_threads.rs:28`;
`http/tests/driver.rs:157`, `protocols.rs:38`, `replay.rs:401`.

Each copy is compiled and linted again, and unused items differ per target. Replacement: a kit
crate per subject, as `straumr-test-ws` and `straumr-test-tls` already are, or merging targets
into one suite. Whether any of this support code needs crate-private access or per-target
features that a kit crate cannot give was not checked. Not packaged (`/tests` is excluded).

#### A3.2 Layout only, one target - 60, HACK

- crypto (11): `memcheck_tests.rs` renamed to `mod memcheck` (`cipher/mod.rs:10`, `ct/mod.rs:63`,
  `ec/mod.rs:21`, `hash/mod.rs:14`, `mldsa/mod.rs:13`, `mlkem/mod.rs:19`, `rsa/mod.rs:12`);
  `ec/mod.rs:16`, `rsa/mod.rs:7`, `lib.rs:116`, `cpu/observed.rs:218`
- pki `src/ident/public_suffix.rs:20` (names the generated table `list`)
- http `src/client/defaults_tests.rs:23`
- test roots pulling in their own subdirectory:
  http-core `head.rs:2,4,6,8`, `http1.rs:45,48,51,54,57`; http
  `driver.rs:20,22,24,27,29,31,34,36,39,43,45,47,49,54,57,60`; pki `limbo.rs:4,6,8,10,93,96`,
  `pki.rs:1,33,35`; proxy `suite/shared.rs:5`; tls `drivers.rs:209,211,214,216`,
  `survey.rs:2,236`, `ureq_projects.rs:1,3,1196`; ws `dial.rs:3,5,7`

Replacement: name the module after its file or the file after its module, and move each test root
to `tests/NAME/main.rs` (same target name), where plain `mod x;` works. The attribute exists in
the roots because `mod x;` in `tests/foo.rs` looks for `tests/x.rs`, which Cargo would also build
as a target. Explicit `[[test]]` paths in manifests would need updating.

#### A3.3 cfg alternatives under one module name - 3, shipped, UNSURE

`crypto/src/cpu.rs:60,69`, `crypto/src/cpu/process.rs:20`. Decides: whether two differently named
modules with a `use ... as` or a `cfg_if`-like facade reads better. There is no boundary evasion.

### A4. Run-time reads of the repository from Rust

| Sites | What | Verdict |
|---|---|---|
| `crypto/src/tests/wycheproof/common.rs:162`, `mldsa/vectors_tests.rs:50` | large vectors, pinned; `STRAUMR_TEST_ROOT` overrides, so a packaged crate can be tested | JUSTIFIED |
| `pki/src/roots/tests.rs:283`, `test-base/src/pem.rs:10` (`TEST_ROOT`) | OS and OpenSSL need a file path | JUSTIFIED |
| `proxy/tests/kde.rs:8`, `http/tests/interop.rs:26` | a config directory, a peer script | JUSTIFIED |
| `devtools/bench/src/manifest.rs:181`, `plan.rs:174` | bench fixtures | JUSTIFIED |
| `test-base/src/scratch.rs:28`, `scratch/tests.rs:24` | refuses scratch inside the checkout; reads nothing | JUSTIFIED |

Nothing else of interest: `file!()` is used in `base/src/lock.rs:631` and
`family-tests/tests/log.rs:169` for locations, not reads; `env!` otherwise names a built binary or
the package; no `option_env!`. The only build script is `test-compiler/build.rs`.

### A6. Related, not counted

- `#[doc(hidden)]`: 124 matching lines in crates/. Public items that sibling crates use and users
  are not meant to see. It is the same family (getting round the crate boundary) but no include
  rule touches it. Not judged here.
- Custom cfgs (`straumr_probe`, bench) and `#[no_mangle]` in the fuzz engine's coverage hook:
  instrumentation, not reads of files.

### A7. Denying by default

#### Mechanism

brokkr textlint. It reads all text, so it also sees code under inactive cfgs, other platforms,
`cfg(doctest)` items, tests and macro bodies. The repository already uses it for `include!`.

Clippy is not recommended:

- `disallowed-macros` (a style lint, active only when configured) is not used here. Its upstream
  UI test covers `println`, `vec`, `cfg`, derives and own macros, none of the include family. By
  the rustc source of `include_str!`/`include_bytes!` an expression use probably is caught;
  `include!` of items and `#[doc = include_str!(..)]` are doubtful. None of this was tested.
- It sees only what is compiled, reads only the nearest clippy.toml
  (`crates/straumr-sftp/clippy.toml` would need a copy, and `check_workspace.py` compares only
  `disallowed-methods` between them).
- `disallowed-methods` on `std::fs` reads would hit legitimate run-time code and says nothing
  about which file is read.

#### Proposed rules

The first replaces `no-included-code`. Not run through brokkr; in particular check how
`multiline` combines with `except`, as assumed here (any line of the match may excuse it, which
is what `test_textlint_examples` models).

```toml
# A file is a module or the data of a test. Nothing else takes a file in.
[[textlint]]
name = "no-included-files"
pattern = '\binclude(?:_str|_bytes)?!\s*[(\[{][^)\]}]*[)\]}]|\buse\s+(?:::)?(?:std|core)::[^;]*\binclude(?:_str|_bytes)?\b'
multiline = true
require_live_paths = true
paths = ["crates/**/*.rs", "devtools/**/*.rs"]
except = [
    # The crate's README as its documentation and doctests.
    'doc\s*=\s*include_str!\("\.\./README\.md"\)',
    # Test data of the crate itself.
    '"(?:\.\./)+testdata/',
]
allow_marker = "// embedded:"
allow_marker_above = 1
message = "a test does not read source or docs, and a crate does not take another's files; share fixtures through straumr-test-base, or state after '// embedded:' why this file is data of the program"

[[textlint]]
name = "no-path-modules"
pattern = '#!?\[\s*(?:cfg_attr\s*\([^\]]*?)?\bpath\s*='
multiline = true
require_live_paths = true
paths = ["crates/**/*.rs", "devtools/**/*.rs"]
allow_marker = "// path:"
allow_marker_above = 1
message = "a module is where its name says; a test root with parts is tests/NAME/main.rs, and shared test code is a kit crate"
```

Add to the textlint cases in `scripts/tests/test_checks.py` (rejected unless noted):
`include_str!("../model.rs")`, `include!("x.rs")`,
`include_str!("../../straumr-pki/testdata/a.pem")`, `include_str!(\n    "../../../docs/a.md"\n)`,
`use core::include_str as text;`, `#[path = "support/bind.rs"]`,
`#[cfg_attr(unix, path = "a.rs")]`; accepted: the README attribute and
`include_str!("../testdata/a.pem")`.

#### Writing an exception

```rust
// embedded: the JavaScript that every PAC script runs after
const PRELUDE: &str = include_str!("prelude.js");
```

#### How many

- Passing by form: 43 (13 README, 23 own testdata, 6 `pem.rs`, 1 `SHA256SUMS`).
- Markers that are certain: 9 (`family-tests/src/lib.rs` 2, prelude 1, test-compiler 4,
  `representative.pac` 1, `node.mjs` 1).
- Up to 9 more if the UNSURE sites of 2.10 and 2.11 stay: 18 in all.
- `#[path]`: none needed if all are converted; up to 3 if 3.3 stays.

#### What the rules cannot see

- Macros from elsewhere or procedural macros that read files, and generated code outside the
  tree (`OUT_DIR`).
- A renamed macro reached other than by `use std::` or `use core::` as written above.
- Whether `testdata/` after `../` is really the crate's own: a path that climbed above the crate
  to a `testdata/` higher up would pass. There is none today. The stronger check is a script that
  resolves every include path and rejects one leaving the crate.
- Run-time reads (`fs::read_to_string` of a source file). A test could swap `include_str!` for
  that. Worth a second look after the clean-up; a textlint on `CARGO_MANIFEST_DIR` with the
  current owners would narrow it (18 sites).
- Sharing through `mod support;` from several test roots, `[[bin]]`/`[[test]]` `path` keys in
  manifests, symlinks.
- Doc checks in Python (section 5).

#### Size of the clean-up

- Includes: 58 HACK sites (32 source, 20 docs, 6 cross-crate). The 6 are a small move of three
  files' constants. The 52 others are mostly test assertions to delete or replace by generation;
  that is the part that needs the owner's decision on docs checking, and it takes the
  `straumr-test-support` guide helpers and their callers with it.
- `#[path]`: 104 HACK sites. The 65 layout ones are file moves and renames. The 39 shared ones
  need kit crates (server above all) or merged test targets, which is real work.
- The rules should land with the conversion, or with markers naming each remaining site, since
  the gate fails otherwise. Several agents were editing the affected crates during this audit.

### A8. Not established

- Whether clippy `disallowed-macros` catches each include macro, including in doc attributes.
- The proposed textlints were not run.
- Whether each source or doc assertion has a behavioural test that already covers it.
- Whether shared test support can move to kit crates as it is.
- Symlinks; `git log -S` history for each single site (reasons above come from comments, code and
  the repository's rules).

## Part B. Two owners, and assumptions about the host

### B1. One value, one owner

Searched: `env::var`/`var_os`/`split_paths`, `const`/`static` durations and sizes, ports, ALPN, marker and protocol strings, exit codes, redaction limits, over crates/, devtools/, scripts/, brokkr.toml.

#### B1.1 SFTP still searches the working directory
On Unix, `crates/straumr-sftp/src/ssh/resolution.rs` accepts empty and relative PATH entries.
Where the fixed executable is unavailable this can select an ssh in the child's working
directory and give it the askpass secret. Ends with straumr#251.

#### B1.6 Redaction of header names in `Debug` (diverged in form)
- `crates/straumr-http-core/src/redact.rs:20,31-54` (8 items, names up to 64 and tokens, shows the length otherwise).
- `crates/straumr-http/src/request.rs:66-68` (8, 64, shows `..`, hides names of sensitive values).
- `crates/straumr-ws/src/opening/client/request.rs:527-531` (8, 64, shows `..`, no sensitivity test). `h2/frame/settings.rs:281` has its own `take(8)`.
- Consequence: the same header set prints differently, and a rule tightened in one place misses the others. Shape: a public `redact::Headers` in http-core that all use. Enforce: textlint on `.take(8)` inside `fmt::Debug` is weak; better is that `Debug` of a header list is only possible through the type.

Not findings: wpad test literals pin `HostFile::path` on purpose; the proxy helper and SFTP environment allowlists serve different programs.

### B2. Values nobody can find, change or trust

What works: per-crate `tuning.rs`/`limits.rs` with textlint owners, and guide tests that hold docs tables to constants (server, proxy, http, host, family `settings.rs`).

#### B2.1 The process-wide child limit sits outside tuning
- `crates/straumr-host/src/process/supervision.rs:51` `static CHILDREN: Capacity = Capacity::new(256)`. `tuning.rs:121` has another 256 (`Policy::capacity`, the report queue), which is a different thing and is held to docs by `supervision.rs:970-983`.
- The child limit cannot be configured, and I found no docs row for it (grep of docs/ and reference/ for 256). An application with many SFTP sessions meets `ReaperRefused::Full` and can only read the source.
- Shape: `Policy::children` in `tuning.rs`, a row in docs/timeouts-and-errors.md held by a test; better, a `Reaper` capacity the application may set. Enforce: extend the host tuning textlint to `Capacity::new(`.

#### B2.2 No one place answers "what are the tunables of this process"
- Process-wide values: dial `socket/tuning.rs:7` (16 lookups; in the `DnsPool` doc and docs/proxy-discovery.md, not in docs/timeouts-and-errors.md), `:10` (1024 waiters), host children (2.1), pki `RootPool::PROCESS_LIMIT`, TLS signer threads. Documented piecemeal.
- Shape: one table of process-wide limits in docs/timeouts-and-errors.md with a family test that names each constant. A test can hold listed rows; it cannot prove none is missing, short of a textlint over `static .*(Capacity|Places)::new`.

#### B2.3 `bind` of a Unix socket has no injected patience
- `crates/straumr-server/src/local.rs:118-165` `take_with` takes elapsed and pause; the caller binds with real time and `tuning.rs:216,219` (1 s, 2 ms). Configurable by nobody. Small, and `take_with` is what tests use. No change needed unless a user needs the knob; not mechanically holdable.

#### B2.4 Environment read per call
- `crates/straumr-pki/src/system/mod.rs:133` `from_extras` calls `RootPlan::from_env()` each time, while `roots.rs:50-52` captures once. Two loads of the "same" trust can see different variables. Shape: the constructor takes a `RootPlan`; only the outermost convenience reads the environment. Enforce: textlint on `from_env()` outside named entry points.

### B3. One channel, one implementation

Searched: `print!`/`eprint!`/`dbg!`/`io::stderr`, `log::`/`tracing::`, every `telemetry.rs`.

Production output is clean. What matched is test, probe or generator code (`crypto/src/cpu.rs`, `probe.rs`, `point.rs` table generator, `memcheck.rs`, `proxy/src/pac/engine/cfnetwork.rs:705`) and the deliberate stderr of the lock order check (`base/src/lock/order.rs`). Levels are typed per event and consistent where read (peer-caused Debug, local shortage Warn, invariant Error), and events carry connection, server or binding numbers.

#### B3.1 Nothing holds "no direct output"
- `docs/lints.md:37` lists `print_stdout`/`print_stderr` as left out; only `crates/straumr-crypto/src/lib.rs:17` denies one, in tests. `diagnostic-facade-owner` covers `log`/`tracing` only.
- Shape: deny both (and `dbg_macro`) in `[workspace.lints]`, with `expect` at the probe and bench sites. Enforce: Cargo.toml lints.

#### B3.2 Failure events drop the OS code
- `kind: std::io::ErrorKind` without a code: `straumr-server/src/telemetry.rs:52,59` (accept failed, accept retry) and the other `kind` fields there, `straumr-host/src/telemetry.rs:51,63`, `straumr-dial/src/telemetry.rs:85`, `straumr-sftp/src/telemetry.rs:93`, `straumr-ws/src/telemetry.rs:70`. Only sftp (`:75`) and proxy (`:92`) have a `code` in places.
- Inferred from std: EMFILE and ENFILE have no stable kind, so the most common accept failure is logged as `Uncategorized`.
- Shape: one `straumr_base` value `IoCode { kind, raw: Option<i32> }`, made `From<&io::Error>`, used by every event. Enforce: textlint refusing `ErrorKind` fields in `telemetry.rs`.

I did not audit every failure path for a missing event.

### B4. Errors

Searched: `let _ =` (`let_underscore_must_use` is denied), `.ok()`, `map_err(|_|`, `assert!`/`panic!` reachable from public functions, `abort`.

Swallowed errors seen are reasoned (`sftp/src/driver/tokio.rs:283-308` expects, typed reasons behind `map_err(|_|`). Aborts are exhaustion or invariant only. `Router` mounting panics on developer input and has `try_mount`.

### B5. Policy invented per call site

Searched: retry constants and loops, `Interrupted`, backoff, each crate's configuration validation, zero semantics.

Shared and good: `straumr_base::time::Backoff`, `straumr_host` pacing and `Budget`, zero semantics documented per setting in docs/timeouts-and-errors.md.

#### B5.1 Retry pauses
- Host `tuning.rs:28` 100 ms (thread refused), server `tuning.rs:45` and `:155` 25 ms each (accept, poll). `AcceptBackoff` (`server/src/admission.rs:41-55`) does not back off: it is a constant pause. Under a lasting EMFILE that is 40 attempts a second for good (inferred).
- Shape: accept and poll use `Backoff` with a ceiling, or the type is renamed to what it does. Enforce: review; a textlint cannot tell a retry from a pause.

#### B5.2 Five validation shapes
- http `Config::validate -> Result`, server `InvalidSetting`, proxy `Vec<ConfigIssue>`, sftp `InvalidConfig`, tls `ConfigError`. Each is typed and refuses unknowns; the difference is when and how many problems are reported. Recorded as a finding, but I do not propose unifying them: the shapes follow what each can check. Not mechanically holdable.

### B6. Ambient dependencies

Searched: `SystemTime::now`, `Instant::now` (marked `// real-time:` and held by textlints), randomness (`_with_rng`, sources injectable), IDs (`base/src/ids.rs` owns), `env::`, `current_dir`.

#### B6.1 Root locations resolve against the cwd at load time
- `crates/straumr-pki/src/roots.rs:48-52`: "Capture the sources of `configured` now"; the returned loader runs later.
- `roots/installed/plan.rs:159-166` `pinned()` calls `std::env::current_dir()`, from `installed/load.rs:251`, at load.
- Consequence (read): with a relative `SSL_CERT_FILE`, a `chdir` between capture and a lazy load changes which roots are trusted. docs/tls-trust.md:89 offers `relative_to`, which a caller of `configured_loader` cannot reach.
- Shape: `from_env` and `with_overrides` return absolute paths (take the base there, fail there); delete `pinned`. Enforce: a type for the stored path (absolute by construction), plus the test that changes directory between capture and load.

#### B6.2 SFTP reads the process environment and cwd inside validation
- `crates/straumr-sftp/src/ssh.rs:825-828` (`vars_os` unless `.environment()` was given), `ssh/resolution.rs:16,130` and `local/path.rs:72` (cwd on demand).
- Documented and overridable. Only the usual caveat: two `connect` calls on one config can differ. `validate` is the capture point. No change proposed.

### B7. Shared state and locking

No finding. Searched: `static` items, `Mutex`/`RwLock` uses, `Atomic*` orderings that gate other data by name, file locks (`flock`, `try_lock`), files two programs write.
- Lock ranking is structural (`lock-owner`, `lock-rank` textlints, `base/src/lock`).
- `sftp/src/local/gate.rs` removes its entries on drop.
- `reference/fuzzes.md` is appended under `flock` (`fuzz_runner.py:313`); the notes tool's directory lock does not stop a hand edit, as its documentation says.
- Not checked: memory-ordering correctness atomic by atomic.

### B8. Unbounded growth

Searched: maps, queues and vectors keyed by peer or host input in proxy, http pool, server, sftp, diagnostics, PAC.

Bounded: proxy down list (1024), nonces (16), logins (`proxy/src/logins.rs:179-189`, hard cap with `LoginCapacity`), PAC name cache (256), http pool path memory, diagnostics queues, sftp gates (removed on drop). The http pool's route map of `Weak` entries is pruned; I did not verify its bound.

#### B8.1 PAC script memory
- `crates/straumr-proxy/src/pac/script/program.rs:104-117` limits loop iterations and recursion, not memory; documented in docs/proxy-discovery.md and docs/security.md; known as straumr#241, which has the engines that were looked at. A WPAD-served script can exhaust the application.
- Shape (rewrite, worth it): an engine of our own for the PAC subset with an allocation budget, or a child process with a memory limit. Enforce: a test script that allocates without end must be refused.

### B9. Secrets in diagnostics

Searched: hand-written and derived `Debug` on configuration, credential and request types; event fields; error `Display`.

Solid: http request and response `Debug` hide values and URL, proxy credentials print `***`, proxy addresses the scheme only, events carry no peer text, sftp `metadata()` omits ssh text.

#### B9.1 SFTP password in the child environment
- `crates/straumr-sftp` askpass (README "Credential handling"): readable by the same user and root, and inherited by `ssh` descendants. Documented. With 1.1 it reaches a program taken from the working directory. Shape: fix 1.1; longer term hand the answer over a descriptor or socket to an askpass of our own. Not mechanically holdable beyond tests.
- Header names printed by two of the three redactors ignore `is_sensitive` (see 1.6); I did not check what http-core's `list` is given.

### B10. Code no longer load-bearing

No finding. Searched: `#[expect(dead_code)]`/`allow(dead_code)` (each has a live reason), Cargo features and their users (`legacy-digests` by proxy, pki `test-support`), scripts against brokkr.toml, workflows and reference/releasing.md (each referenced; `notes_entries.py` is imported by `test_checks.py` and is the tool for notes with numbered entries, of which none is left since 2027-01-01), "deprecated", "compat", "legacy". I did not look for unused public items, which the compiler does not report.

### B11. Assumptions about the host

Searched: absolute path literals, `cfg!(unix|windows|target_os)` sites that pick paths, `/proc`, `/sys`, `/etc`, `temp_dir`, `available_parallelism`/`num_cpus` (none in production), locale, timezone, writes by scripts and fuzzers.

#### B11.1 SFTP assumes FHS paths
- `crates/straumr-sftp/src/ssh/resolution.rs:37-45`: `/usr/bin/ssh` first, even when `.environment()` replaced PATH; only `program()` overrides it.
- `:124`: `printenv` only at `/usr/bin/printenv` or `/bin/printenv`; on NixOS neither exists (inferred), and password auth is refused with `NoBuiltInAskpass`.
- `crates/straumr-sftp/tests/suite/openssh.rs:45` repeats `/usr/bin/ssh`.
- Shape: our own askpass answer mechanism (no external program), and let an explicit `environment` PATH beat the fixed path. Enforce: tests with a relocated layout; textlint on `"/usr/` in production with named owners.

#### B11.3 Helper locale `C.UTF-8`
- `crates/straumr-proxy/src/helpers/process.rs:78` `LC_ALL=C.UTF-8`. Where the libc has no such locale the helper falls back to C (inferred), and non-ASCII proxy settings can come out altered. Shape: state the requirement, or check the decoding failure names the locale. Not mechanically holdable.

#### B11.4 PAC time zone
- `crates/straumr-proxy/src/pac/script/program.rs:111-117` installs the crate's clock and offset only when `PacInputs::dates` was given; otherwise Boa's own default decides what `timeRange` and `weekdayRange` mean locally. docs/ says nothing of time zones (grep). Which zone Boa uses on each system I did not read.
- Shape: always install our clock and an offset from straumr-host; document it. Enforce: a test with an injected zone, and no `None` branch.

#### B11.5 Known root locations and other fixed Unix paths (deliberate)
- `crates/straumr-pki/src/roots/installed/plan.rs:12-60` (none on Windows, with the reason), `proxy/src/system/posix/desktop.rs:64` (`/etc/xdg`), `proxy/src/error/script.rs:323-325` (hostname and resolv.conf). Each follows a convention and fails visibly. `devtools/bench` is Linux only and fuzzing x86_64 Linux only, as are `fcntl` in `fuzz_runner.py:313` and `notes_entries.py:21` (module import there, so it does not load on Windows; inferred).

#### B11.6 Writes outside a build directory
- `crates/straumr-server/src/local.rs` leaves `.NAME.straumr-lock` beside a socket for good (documented; the owner is the application's directory).
- `scripts/check_release.py:34,270-272` writes to `ROOT/release` with its target dir inside (deliberate, gitignored).
- Fuzzers write `corpus/`, `artifacts/` and worker checkpoints under `devtools/fuzz*`; `ci_required_tests.py` under `target/`. Owned locations; no change proposed.

### Outside the questions

#### BL.1 The SFTP program search reports a cwd-relative hit like any other
`ResolvedProgram` from a relative PATH entry is indistinguishable from a system one, and no event says which `ssh` was chosen (no such variant seen in `sftp/src/telemetry.rs`; not read exhaustively). Useful even after 1.1.

#### BL.2 Bind without the path lock
`crates/straumr-server/src/local.rs` goes on to bind a free name when the lock cannot be had, and skips removal at cleanup (`ServerPathLockUnavailable`, telemetry.rs). It is documented and reported; noted only because the socket file then stays behind, so the next start finds the name taken (inferred).

### Not done

No builds, tests, brokkr or cargo. `include_str!`, `#[path]` and repository-reading tests are left to the other agent. research/ and target directories were not searched.

## Part C. Programs of the host that tests start

Added by the orchestrator, from `git grep` at 4ee1f08c. `HostTool` in `crates/straumr-test-base/src/tools.rs`
handles the lookups listed in C1. On Unix a missing program fails the test, on Windows the
test says that it skipped. Nine programs are required for the gate: openssl, curl, node, gzip, zstd, ssh, sshd,
sftp-server and ssh-keygen.

### C1. Every use of `HostTool`

| Program | Uses | Sites |
|---|---|---|
| Sh | 10 | `sftp/src/driver/blocking/tests.rs:218`, `sftp/src/driver/tokio.rs:926`, `sftp/src/driver/tokio/child.rs:169`, `sftp/src/process/collection_tests.rs:50,80`, `sftp/tests/suite/common/process.rs:30,103,133`, `sftp/tests/suite/common/shell.rs:11`, `sftp/tests/suite/interop.rs` |
| OpenSsl | 14 | `crypto/src/mldsa/tests/interop.rs:4`, `crypto/src/mlkem/tests/interop.rs:148`, `crypto/src/rsa/keygen.rs:194`, `pki/tests/pki.rs:301`, `server/tests/tls/interop.rs:44,145,228`, `tls/tests/openssl.rs:190,265,365,869,1065,1151,1193` |
| Ssh | 12 | `sftp/tests/suite/openssh.rs:38,71,402,602,697,808,887,918,1003,1022,1061`, `sftp/tests/suite/windows_openssh.rs:10` |
| Node | 11 | `http/tests/interop.rs:68,212,360,419`, `proxy/tests/suite/http.rs:584`, `server/tests/peers.rs:104`, `server/tests/suite/http2.rs:1384`, `server/tests/tls/interop.rs:99,195,209`, `ws/tests/node.rs:15` |
| Curl | 4 | `http/tests/interop.rs:363`, `proxy/tests/suite/http.rs:588`, `server/tests/peers.rs:76`, `server/tests/suite/callback_server.rs:102` |
| Mkfifo | 3 | `proxy/src/pac/script/load/tests.rs:66`, `proxy/src/system/posix/tests.rs:367`, `sftp/tests/suite/openssh.rs:1090` |
| Sleep | 2 | `sftp/src/driver/blocking/tests.rs:43`, `sftp/src/driver/tokio/child.rs:213` |
| Cat | 2 | `sftp/src/driver/blocking/tests.rs:124`, `sftp/src/driver/tokio/child.rs:278` |
| SshKeygen | 3 | `sftp/tests/suite/openssh.rs:359,727`, `sftp/tests/suite/windows_openssh.rs:27` |
| Sshd | 3 | `sftp/tests/suite/openssh.rs:339,393`, `sftp/tests/suite/windows_openssh.rs:38` |
| Gzip | 2 | `server/tests/suite/web/response_coding.rs:81`, `server/tests/suite/web_blocking.rs:904` |
| Icacls | 2 | `tls/src/tls/keylog/windows.rs:445,539` |
| Zstd | 2 | `server/tests/suite/web/response_coding.rs:82,522` |
| Id | 1 | `sftp/tests/suite/openssh.rs:303` |
| Nc | 1 | `sftp/tests/suite/openssh.rs:386` |
| True | 1 | `sftp/src/driver/tokio/child.rs:238` |
| Valgrind | 1 | `crypto/src/memcheck.rs:157` |
| Xcrun | 1 | `pki/src/system/macos/decision.rs:799` |

### C2. Shells and scripts

`HostTool::Sh` above, and scripts that are written to disk or run by name:
- proxy `tests/diagnostics.rs:794,1077`, `tests/suite/discovery.rs:330`
- sftp `tests/suite/on_tokio/process.rs:17`, `tests/suite/openssh.rs:373`

Use `straumr_test_base::program::install` with `Action` for product arguments and
`program::fifo` for named pipes. The libtest child filter is for re-running tests.

### C3. Real programs as the other side

06-12 and SSH still have to migrate the cases in `devtools/live/src/required.rs`.
Follow `devtools/live/README.md` for ownership, capture and commands. For each old test
list the observation retained in the gate and the real peer case. Keep fresh key acceptance
live. For gzip and zstd, 09 must check decoded prefixes and complete nonempty members
separately with the independent readers in test-wire. For SFTP preserve the protocol
outcomes over our own SSH client, including the OpenSSH 10.7 run of straumr#245.
24 adds the live run against named versions to `reference/releasing.md`.

### C4. Tools

- `crypto/src/memcheck.rs:157` starts Valgrind, by hand only. It is not in the gate and stays.
- `pki/src/system/macos/decision.rs:799` starts `xcrun`, `tls/src/tls/keylog/windows.rs:445,539` `icacls`. Not
  compiled here. The same rule holds for them.

## Part D. Per-agent tasks

Give one numbered brief to one agent. The decisions at the top govern every brief, including the
exceptions proposed in A7 and the peers called justified in A2.11. Start by finding the current
callers, including indirect ones. The counts at 4ee1f08c are search aids. For each B finding,
verify the behaviour before changing it. If it has gone away, report the evidence. Where a proposal
would change a public policy, identify the choice and its consequences before treating it as settled.

### Tickets

Each agent reads the tickets of its brief first (`bz show N`). A ticket is not part of a brief unless it
says so here.

| Ticket | Briefs | What it means for them |
|---|---|---|
| straumr#26 | all, 24 | All three CI workflows failed to build on 2026-12-31. Best fixed before the briefs move test targets, or old failures and new ones cannot be told apart. |
| straumr#4, straumr#242 | 08 | The survey in tls `tests/survey.rs` is due in mid-January and early March. Keep it runnable, and correct the command in #4 if a name or target changes. |
| straumr#24, straumr#224 | 06, 08, 09 | Lists of commands with test filters, for other machines. Correct them when a test moves. |
| straumr#33 | none | Threads that stay behind on Windows while a descendant holds the pipes. Ends with straumr#251. |
| straumr#95 | 09, 24 | What the next macOS run has to show of the server. It names tests and files. |
| straumr#221 | 11 | A forwarding test failed once. Its helper `own` loses the error, so let it print the error before the suite is moved. |
| straumr#227, straumr#228 | 17 | Extra roots on Windows and macOS. #228 changes the same constructor of `SystemTrust`. |
| straumr#239 | 23 | The script cache hashes an inline script whole for each lookup. Another engine would change it. |
| straumr#240 | none | Its second half, how the messages of `ssh` are collected, ends with straumr#251. |
| straumr#241 | 23 | The same work as B8.1. The brief closes it. |
| straumr#245 | 02, 10, 24 | The run against OpenSSH 10.7 belongs in the live run. |
| straumr#246 | 24 | What the changelog misses. Include the proxy event `ProxyHelperSelected` and `HelperDirectoryIndex`, and API changes by 17-23. |
| straumr#251 | 10, 22 | Our own SSH client in place of the system's `ssh`. Takes out most of 10 and all of 22. |

### One order for this plan and the SSH client

From the review of both plans on 2027-01-01 (Codex, write-l4), attached to straumr#251. "SSH" and a number is a step of
`ssh-design.md`. The phases show what waits for what. Nobody has to idle.

| Phase | Side by side | Before the next one |
|---|---|---|
| A. Baseline | 24 takes stock of targets, peers, gate and release rules, and makes a release without straumr-sftp possible. #26. 01-04 settle their interfaces. | One writer named for each shared manifest, script, gate file and guide |
| B. Contracts | SSH 1 with 10 and 21. 19 agrees with the owner of #222 how errors are kept. 02 designs the recorder with SSH. 03, 04. 13-15 begin | Write and read accounting, waits, signer wake, test entry, recording format |
| C. Parts | SSH 2. 06-12 as soon as their fixtures, CPU work and helpers are there. | SSH's work in crypto goes in turn with 06, in the fuzzers with 04. The new crate is in the gate from its first commit |
| D. Transport | SSH 3, then 4. 18. 19 after #222. 23 after 11, on its own. 13-15 end | The recording with RSA and GCM. The clock changes of 21 |
| E. Services | SSH 5. 17 after 18 and 07. 20 after 19 and 09. The rest of 21. 16 prepares | |
| F. Preparation | SSH 6. 10 ends. 13, 15 and 24 prepare what replaces the SFTP benches, family tests and CI rules | Both drivers and every behaviour that survives are shown to work |
| G. Switch | SSH 7, with one owner for everything that it touches | Old constructors, process code, fixtures and required tests go together |
| H. End | 16 ends against the final constants. 24 retires HostTool and ends. SSH 8 and 02 finish the live runs | |

The gate that 24 promises, without any program of the host, cannot be there before phase G.

### Corrections to the briefs

From the same review. **They win over the briefs below**, so read the row of your number with your brief.

| Brief | Correction |
|---|---|
| 11 | Use the built stand-in and FIFO helper in C2. |
| 02 | Three things are kept apart: replay of bytes, decoding by an independent reader, and the behaviour of a running peer. A recording cannot show that OpenSSL accepts a key that we made just now. Such cases stay live. List what each replaced test showed |
| 07 | If the suffix table moves, move its JSON origin record with it and update `check_vectors.py`, `check_release.py` and `reference/releasing.md` |
| 09 | The readers for gzip and zstd take empty input as whole, and have verdicts that decide nothing. Check the decoded beginning and the whole end separately, or a test of unfinished streams is lost |
| 12 | Three owners if it is split: http, http-core, ws. Headers with 19, clocks with 21 |
| 13, 14, 24 | One writer for each file, `test_checks.py` and `check_workspace.py` above all |
| 16 | 16 waits for the last SFTP constants |
| 17 | Keep `relative_to`, and ask for no working directory where all paths are absolute. Two separate calls that see two environments are no fault by themselves |
| 18-21 | 18 before 16, 17 and 21. 19 before 20. An error keeps its kind and the system's cause where host wraps it |
| 22 | Stays dropped. The choice of an askpass mechanism named under "Production behaviour" is gone too |
| 23 | A project of its own with its own acceptance. Nothing of SSH waits for it |
| 24 | The draft rule in A7 misses spaces before `!` and some aliases, and does not show that a path stays in its crate. Package checks are not in `brokkr check`: name the gate, the package checks and the release checks apart |

### Dispatch and ownership

- Sweeps overlap since 996bf622, so tests of several targets run at the same time. Keep ports ephemeral and
  scratch private to each test process. A background script check may neither read what a build writes nor
  change what it reads.
- Start 01-04 together. Once 01 gives the child program interface and 02 gives the replay
  interface, dispatch 06-12 by crate. They can prepare cases while the helpers are being built.
  Run 12-15 on separate paths alongside them. Finish 16 after 18 and the last guide caller.
- The scope of a crate includes its tests and manifest. Each owner updates the callers and
  documentation of their change. Schedule edits to the same file in sequence, including
  manifests, Cargo.lock, shared guides and scripts. Hand off the actual paths and test names
  after moves. In particular, finish 04 before 06 changes
  CPU modules. Run 18 before 17 and 21 where their files overlap. Give 17-23 the affected files as soon as
  their previous owners finish. They need not wait for unrelated crates.
- 24 owns the final gate configuration, CI, release instructions and common lint cases. Give
  that agent the rules, rejecting examples, changed target names and live commands as each
  brief finishes. Land enforcement with the conversions. Do not add temporary exemptions.
- Each agent returns the paths changed, old cases mapped to their replacements or a reason for
  deletion, decisions still open, and exact brokkr checks run and omitted. Preserve target
  isolation where a test owns process state, an allocator, a failure mode or a feature set.
  Follow the repository rules for builds and fuzzing. No timed fuzz run is part of this plan.

### Shared inputs and tools

**02. Finish live peers (C3, phase H).** After 06-12 and SSH register their cases,
reconcile their old-to-new test mappings with `devtools/live/src/required.rs`. Require
`brokkr run straumr-live -- audit` and then `brokkr run straumr-live -- all` on the release
host. Give 24 the peer versions and results, including OpenSSH 10.7 and both ciphers
against OpenSSH and Go. Keep straumr#245 open until its Linux run is on record.

### Crate conversions

For **each of 06-12**, remove the A2.8-9 prose and source assertions and guide helper calls in
scope. Keep executable examples, real behavioural assertions and independent data cases. Send
16 the constants behind any table where a wrong figure could hurt a user. Convert A3 layout
sites to ordinary modules. For shared support, including repeated plain modules, merge compatible
targets or move helpers to a test kit. Check target discovery and feature coverage before and
after. For **each C case**, use 01 for process behaviour, a deterministic peer or 02 for wire
behaviour, and retain the independent live case for release. Missing tools must never select
a pass, skip or failure. Include direct commands and on-disk scripts in the search.

| Agent | Scope | Particular work and proof |
|---|---|---|
| 06 | crypto | Register Wycheproof suites and files as data and demonstrate missing coverage is caught. Resolve CPU cfg modules, memcheck layout and PBES2 figures. Cover all OpenSSL cases in C1. Keep manual Valgrind outside the gate. |
| 07 | pki | Update the suffix generator and module together. Verify the pinned compare_limbo run's eight differences in 9810 cases (negative serial, forbidden P-192 and DSA roots now give more specific errors, affecting the census too) before updating expectations. Resolve the Limbo ledger as data, retain policy cases and replace OpenSSL and macOS xcrun dependencies. Demonstrate isolated trust decisions without consulting installed tools. |
| 08 | tls and test-tls | Share party support, preserve driver and survey targets, convert OpenSSL cases and replace Windows icacls with direct checks of the intended keylog permissions. Report platform checks actually run. |
| 09 | server | Consolidate bind, dial, script, driver and suite support while keeping resource-exhaustion tests isolated. Cover OpenSSL, Node and curl peers. Verify independent gzip and zstd decoding in test-wire, including invalid output. Preserve the server and WS session limit relationship as a code check. |
| 10 | sftp and the family SFTP peer, with SSH 6 | Exercise both drivers over the SSH adapter. Repeat the lost final write and early first byte cases of `suite/wire/queue.rs` at every tag split with control traffic, short writes, retries, cancellation and EOF. Preserve the blocking state tests. Use `--cfg straumr_sftp_peer` and `straumr_sftp::test_peer::{blocking,tokio}` for direct streams. Coordinate the caller and gate switch with SSH 7, which removes the public constructors, process code, process tests and family binary. Keep the ordinary build absence test. |
| 11 | proxy | Replace remaining helper scripts, FIFO commands, Node and curl. Exercise non-ASCII output and decoding failure with controlled locale inputs (B11.3). Keep PAC input data. Take over the proxy variable comparisons in `crates/straumr-family-tests/tests/proxy_variables/cases.rs`, run by `proxy_variable_readers` in the adjacent `main.rs` with one process per row. |
| 12 | http, http-core and ws | Consolidate peer, request and soak support. Preserve HTTP defaults and decoding behaviour. Convert Node and curl cases including the embedded WS script, and keep wire assertions independent of the implementation. |

The live cases of 10 wait for our SSH client. Run all 34 `sftp.*` IDs in `devtools/live/src/required.rs`
against OpenSSH through that client, including 10.7 (#245, procfs with `-O allow-procfs`, and test
the new trust policy for nonstandard ports). The gate counterparts have the ID suffix in
`suite/interop.rs`, `suite/upload_mode.rs` (module `filesystem_modes`), or `suite/on_tokio/{server,local_files}.rs`.
The exception is `transfers_resume_after_the_server_is_killed`, split into
`transfers_resume_after_the_peer_stops` (retain) and `a_killed_server_reports_its_signal` (process only).
Keep the short final download case in `hostile/downloads.rs` when the process version goes.

### Remaining repository checks and documentation

**13. Replace the SFTP benches (phase F, with SSH 6).** Prepare the workloads for the
SSH 7 switch with its owner. Move surviving stream measurements to the internal SFTP
entry and replace measurements of the old child process, stderr workers and reaping
with workloads for the new client. Update the catalog, scripts, fixtures and result
contracts together. Keep host measurements outside tests.

**15. Family tests at the SSH switch.** With SSH 6 prepare the cross-crate error,
log level and event subject checks for the new SSH client. At SSH 7 replace the cases
for `Error::Spawn`, `ProgramChoice`, pipes, child exit and `ProcessOwner::SftpSession`
in `crates/straumr-family-tests/tests/{family/errors,log,subjects}.rs` with the
surviving behaviours. Keep the stream checks in `entropy.rs`, `interrupted.rs` and
`settings.rs` working across the switch. Coordinate with 10 on the peer and its tests.

**16. Guide cleanup and generation - test-support, table generator and affected guides
(A2.9, B2.2).** Inventory indirect users before deletion and remove the entire unused guide
API and dependencies. Decide each candidate including PBES2, proxy variables and HTTP defaults.
Generate consequential tables directly from owning constants, including the process limits
from 18. Verify reproducible generation without parsing prose. Check published unit-test
sources no longer require checkout-only docs, tools or sibling data. Report any packaging
limitations separately.

### Production behaviour

These are proposed work packages. The decisions at the top do not settle the choice of an
askpass mechanism, a PAC engine or a new public API. Keep those choices separate from the
test conversions so they can be reviewed on their own merits.

**17. Trust capture - pki roots and system loaders (B2.4, B6.1).** Capture the environment
and the base for relative overrides at the outer boundary. Pass the resulting plan through
lazy and repeated loads. In an isolated child change cwd and environment after capture and
prove the original trust inputs win. Cover failure to resolve the base and explicit overrides.

**18. Process limits - host tuning and supervision, dial, pki and TLS limit owners
(B2.1-2).** Distinguish the child ceiling from report capacity. Establish where limits are
configured and which are fixed. Exercise exhaustion, refusal and recovery without exhausting
the machine. Give 16 the actual constants and scope of each limit, including DNS waiters,
root work and signing threads. Finish before 16 renders the table.

**19. Diagnostics - base, telemetry producers and observers, http-core, http and ws
(B1.6, B3.2, B9; not beside straumr#222).** Preserve error kind and optional OS code through event delivery. Test
both OS and synthetic errors. Share header formatting and exercise sensitive names, invalid
tokens, lengths and truncation across callers. Check whether H2 settings share any policy
before coupling them. Hand the event representation to 20.

**20. Server retries and local sockets - server admission, polling and local binding
(B2.3, B5.1, BL.2).** Reproduce persistent resource refusal with injected failures. Verify
bounded pacing, reset on recovery, shutdown responsiveness and reported cause. Exercise lock
unavailability, cleanup and the next bind in isolated scratch. Record whether the documented
fallback needs a policy decision. Keep existing patience injection where sufficient.

**22. Password delivery - dropped (B9.1, B11.1).** straumr#251 logs in by itself and needs no askpass.

**23. PAC execution - proxy PAC runtime and host time inputs (B8.1, B11.4, straumr#241).** Verify the
engine's allocation and date behaviour. Establish a hard memory bound for script execution
and a defined clock and zone for both default and supplied inputs. Demonstrate refusal under
a small controlled budget, recovery, existing PAC compatibility and local versus GMT boundary
cases. Keep resource tests bounded. Report any required change to supported script semantics.

### Integration and acceptance

**24. Gate and release - workspace lints, brokkr configuration, common script tests, CI,
remaining test-base lookup and release reference (A1-2, A7-8, B3.1, C1-5).** Start by
recording current targets, gate commands and foreign peers. Finish after the other owners
hand back their paths.
Restore linker-free cross linting with `RUSTFLAGS="--cfg straumr_probe" brokkr clippy --sweep riscv64`, which fails because straumr-test-base/build.rs links the TARGET peer even for Clippy on hosts with only the target standard library.
Use `python3 -IB scripts/test_scratch.py check` for per-run cleanup, with a short
`STRAUMR_TEST_SCRATCH` parent outside the build and checkout. Give CI the same run
directory lifetime. The scratch lint covers Cargo temporary paths but misses
`std::env::temp_dir()` outside the scratch owner. One SFTP test passes it twice
as a directory argument. Resolve those with the SSH switch before tightening the lint.

1. Reconcile every C1 and C2 entry and search for launches outside HostTool. Remove obsolete
   discovery, skip logic and gate installation steps. Keep build tools, script checks, manual
   instruments, benches and live peers distinct. Verify tests with peer tools absent and with
   controlled stand-ins that report any attempted launch. Check platform-specific paths too.
2. Exercise A7's examples against the actual lint engine, including multiline forms, aliases,
   cfg attributes and paths escaping the crate. Require a reason at each surviving exception.
   Check for runtime substitutes. Deny direct production output with narrow justified exceptions.
   Include rejecting cases for every new rule.
3. Run the full brokkr gate, including seed replay, doctests and package checks. Compare
   discovered cases with the initial inventory. Record platform or package checks that could
   not run locally. Document the separate pre-release live matrix with versions, commands,
   expected coverage and explicit recording refresh steps. A replay pass is no evidence of a
   live run.

B5.2, B7, B10 and B11.5-6 describe intentional differences or no finding. A6 and the unchecked
areas in A8 and B are limits on the audit. They do not authorize unrelated rewrites.
