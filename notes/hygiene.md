# Hygiene: files read as text, values with two owners, and tests of the host

One document for the audit of `include_str!` and hacks like it, the hygiene hunt, and the programs of the
host that tests start. All of it was judged at 4ee1f08c by reading, nothing was run. Line numbers are those
of that commit: look for the code, not for the line. The findings in parts A and B are claims to verify.
What is decided below wins over what they propose.

Since 4ee1f08c, by the diff up to fb9572c0:
- 2519683f (straumr#220) changed the thread count in test-base and one SFTP test.
- 996bf622 (straumr#219) reordered the sweeps in `brokkr.toml`. Fourteen of them now overlap and share 32 slots,
  and all script checks but `deps` run in the background, during the builds.
- fb9572c0 contained application causes in dial, HTTP, proxy and TLS errors. What is left of that is straumr#222.

None of them resolved a finding here. Tickets that touch a finding or a brief are named with it, and the table at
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
client of our own. So nothing is built here around that process. B1.1 (its SFTP half), B6.2, B9.1, B11.1
and BL.1 end with it.

Two questions on how to read 2 and 4, decided the same day:

- To 2: a crate's README and its own test data need no reason at each site. The rule itself says why these two are allowed.
  Everything else needs one.
- To 4: the compiler that built the tests is no program of the host in this sense. A test may ask `rustc` what it turns on for a CPU.

What follows from this for the two reports:

- A2.8 and A2.9 are deletions. The tables called UNSURE in A2.9 are generated if a wrong number would hurt
  someone, else the check goes.
- A5: what `check_tls_evidence.py` holds of sentences in docs and sources falls under 1.
- B1.2, B2.1 and B2.2 propose tests that hold docs or spellings. That part of them falls under 1.
- A7: 79 of the 122 includes do not pass the proposed rule by their form.

## What goes wrong today

- B1.1: SFTP can take `ssh` from the working directory and give it the password.
- B6.1: a relative `SSL_CERT_FILE` is resolved when the roots load, not when the setting is taken.
- B3.2, B5.1: a server without free file handles logs no cause, and tries again 40 times a second.
- B4.1: functions that return a `Result` panic on the clock or deadline of a caller.
- B11.1: SFTP prefers `/usr/bin/ssh` to the PATH that a caller has set, and passwords need a `printenv` in
  one of two fixed places.
- A2.7, A2.8, A2.9: unit tests of published crates do not compile from the package.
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

#### A2.4 Build-script output - 4, tooling for tests (unpublished), JUSTIFIED

`test-compiler/src/lib.rs:4,5,6,7` read files that `build.rs` writes to `OUT_DIR`. The usual
channel, `cargo::rustc-env`, is banned (textlint `build-scripts-set-no-rustc-env`: it recompiles
the whole graph), and the usual alternative, generated Rust, needs `include!`, also banned.
Reading at run time would not work for the `const` items. Without them the CPU tests cannot know
which compiler and target features built them.

#### A2.5 Test vectors and fixtures of the crate's own testdata - 23, tests, JUSTIFIED

- crypto: `ec/parameters.rs:175` (macro with 24 invocations), `ec/parameters.rs:240`,
  `mlkem/tests.rs:38` (macro with 10 invocations), `mlkem/tests/interop.rs:3`
- pki: `pki/verify/tests.rs:21`, `x509/cert/tests.rs:1590`, `x509/cert/tests/pss.rs:344,348`
- tls (`src/tls/`): `conn/sign/tests.rs:410,413,416`,
  `connection/tests/authentication.rs:906,907,910`, `connection/tests/client_hellos.rs:52,55`,
  `connection/tests/options.rs:32,33`, `crypto/aead.rs:239,242,253,256,269`

External or OpenSSL-made bytes. As literals they would lose their provenance and the SHA-256 pins
that `scripts/check_vectors.py` checks. The packaged crate's unit tests do not compile without the
files; `docs/lints.md` ("Package file inventory") accepts that. The alternative, run-time loading
as the ML-DSA vectors do, would change that and is a separate decision.

#### A2.6 Shared fixture constants - 6, test kit (unpublished), JUSTIFIED

`test-base/src/pem.rs:3,4,5,6,7,13`. The single home of shared keys, held by the textlint
`test-pem-owner`. `check_vectors.py` parses these declarations by regex (see 5).

#### A2.7 Another crate's testdata - 6, tests and tooling, HACK

| Site | Takes |
|---|---|
| `tls/src/tls/connection/tests/options.rs:323` | pki `rsa512_selfsigned_cert.pem` |
| `tls/src/tls/identity.rs:1055` | same |
| `tls/src/tls/identity/signing/tests.rs:249` | same |
| `devtools/fuzz/src/fixtures.rs:57` | same |
| `devtools/fuzz/src/fixtures.rs:54` | tls `rfc8448_client_hello.hex` |
| `devtools/fuzz/src/fixtures.rs:42` | crypto `ec-explicit/params-prime256v1.der` |

It gets round the crate boundary: moving a file in one crate breaks another. The tls unit tests
include files that no tls package can contain. Replacement: constants in `straumr-test-base`
(as `pem.rs` already does for keys), with the file moved to its testdata; the owner's tests use
the same constant. `a9297d29` ("Centralize sibling PEM fixture paths in test support") did this
for keys; these were left or came later. The script test
`test_what_fuzzers_take_by_path_is_among_their_sources` knows these fuzz sites and asserts at
least three outside paths, so it changes with them.

#### A2.8 Source code read as text by tests - 32, tests, HACK

| Site | What is asserted | Replacement |
|---|---|---|
| `crypto/src/tests/wycheproof/common.rs:414` | parses the `INCLUDE` list of `tools/wycheproof/convert.py` | one list of vector files in Rust; the fixtures script checks the converter against the files |
| same, `:438,439,440,441,442,443` | tokenizes six suite sources to see that each vector file is used | suites register their files through one macro or enum; the test iterates it |
| `family-tests/tests/log.rs:225` | nothing: the file is just a long string | `"y".repeat(N)` |
| `host/src/process/supervision.rs:972` | a doc comment in `../telemetry.rs` says certain words | assert on behaviour and constants; delete the comment check |
| `http/src/client/defaults_tests.rs:108,109,152` | `Default:` lines of rustdoc in `config.rs`, `limits.rs` | delete, or generate both the rustdoc figure and the guide table from the constants |
| same, `:112,130,258` | the same in `straumr-dial/src/socket/{options,dns}.rs` (another crate) | the assertion belongs in straumr-dial, then as above |
| `pki/src/ident/public_suffix.rs:120` | hash of the generated table equals its header | move to `check_vectors.py` (provenance of a generated file) |
| `proxy/src/tuning.rs:265,360,383` | rustdoc and message texts of `connector/settings.rs`, `error/worker.rs`, `error/script.rs` | assert on the produced message; delete doc checks |
| `proxy/tests/suite/settings.rs:13,14` | rustdoc of `connector/settings.rs`, `resolver/builder.rs` | delete, or generate |
| `server/src/tls/aging.rs:111` | `../model.rs` contains a sentence | delete |
| `server/src/tuning/tests.rs:25,36` | texts of `blocking/listener.rs`, `blocking.rs` | delete, or test the behaviour they describe |
| `tls/src/tls/limits/tests.rs:53,54,72,83,86,92,98,99` | figures written in eight source files' docs | delete, or generate; `scripts/check_tls_evidence.py` already has a wording table for the same kind of check |

Why: to keep written figures equal to the constants ("The code is what counts, and the other two
are held to it here", header of `defaults_tests.rs`). The intent is sound; the mechanism is not:
it tests spelling, breaks on rewrapping, and reaches across crates. Without it nothing holds those
comments to the code. The proposed replacements are directions; each assertion needs its own
reading, which I did not do for all of them. Packaging: these are unit tests in `src/`
(except proxy `tests/`); the ones that reach `tools/` or a sibling crate cannot compile from the
package.

#### A2.9 Docs, README and NOTICE read as text by tests - 23

HACK (20), phrases of prose asserted:

- `test-support/src/guide.rs:4,5` (`GUIDE`, `SECURITY`: the hub, used from many crates)
- `family-tests/tests/settings.rs:202` (straumr-http's README, another crate)
- `host/src/process/supervision.rs:976`, `host/src/tuning/tests.rs:7`
- `http/src/client/defaults_tests.rs:155,163,212`, `http/src/decode.rs:526`
- `proxy/src/down/tests.rs:504`, `proxy/src/tuning.rs:264,380`, `proxy/tests/suite/settings.rs:15`
- `server/src/tuning/guide_tests.rs:297`
- `tls/src/stream/limits/tests.rs:7`, `tls/src/tls/limits/tests.rs:9,16`
- `pki/tests/limbo/tests.rs:6` (`docs/test-environment.md`)
- `pki/tests/limbo/tests.rs:13`, `pki/src/ident/public_suffix.rs:148` (NOTICE revision): move both
  to `check_vectors.py`, which already reads NOTICE

UNSURE (3), tables compared with code: `crypto/src/keys/pbes2/tests.rs:113`,
`family-tests/tests/proxy_variables.rs:16` (runs each row as a test case),
`http/src/client/defaults_tests.rs:15`. Some sites in the HACK list also compare tables through
`guide::tables`; I did not split them one by one. What decides: whether docs are to be held to
code at all. If yes, the better shape is one owner that renders the tables from the constants
(a generator with a freshness check, as `devtools/bench` does), not string matching in each crate.

The helpers in `straumr-test-support` (`contains_in`, `contains_once`, `paragraph_with`, `tables`)
carry the same checks to files that include nothing themselves: for example
`family-tests/tests/settings.rs:122,201`, `http-core/tests/settings.rs:22`,
`server/src/tls/aging.rs:106-108`, `sftp/src/limits.rs:122`, `ws/tests/suite/settings.rs`.
They go or stay with this decision.

Packaging: a `docs/` path never ships, so each such unit test in a published `src/` fails to
compile from the package. README and NOTICE paths inside the own crate are fine.

#### A2.10 Devtools fuzz inventories and seeds - 7, tooling, UNSURE

- `devtools/fuzz/src/main.rs:136,137`, `devtools/fuzz-ws/src/main.rs:49,50`
  (`milestones.txt`, `regressions.txt`). Decides: whether the engine may load them at run time.
  The callers already pass it `CARGO_MANIFEST_DIR`.
- `devtools/fuzz-ws/src/losses.rs:1554`, `devtools/fuzz-ws/src/pump.rs:1847` (a saved regression
  input as a named seed). Decides: whether replaying the regressions directory already covers
  what the named seed is for. If so, delete.
- `devtools/fuzz-engine/tests/inventory/main.rs:33` (`readers.txt`). A hand-kept list that a check
  takes as input. Decides: whether it can be derived; if not, a Rust const is the same thing
  without the include.

#### A2.11 Other data files - 4

| Site | Verdict | Reason |
|---|---|---|
| `proxy/tests/pac.rs:45` (`support/representative.pac`) | JUSTIFIED | a real PAC script as input |
| `ws/tests/node.rs:19` (`node.mjs`, passed with `-e`) | JUSTIFIED | source of a foreign peer. `http/tests/interop.rs:26` passes a path instead; one way should win |
| `test-wait/src/patience/tests.rs:6` (`patience.txt`) | UNSURE | one table for the Rust test and `scripts/tests/test_checks.py`; decides: whether the two implementations can become one |
| `pki/tests/limbo/ledger.rs:28` (`limbo-policy.txt`) | UNSURE | a data ledger; decides: whether it is better as a typed Rust table |

#### A2.12 The remaining one - UNSURE

`crypto/src/ec/parameters.rs:216` includes `testdata/SHA256SUMS` to assert that the 24 invocations
of 2.5 equal the pinned files. Decides: whether `check_vectors.py` can make that comparison; it
requires files to be named in source, but these names are built with `concat!`.

### A3. `#[path]` (128 uses)

#### A3.1 One file compiled into several targets - 39, tests, HACK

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
- sftp (1): `tests/diagnostics.rs:2` takes `suite/common/shell.rs`, also part of the suite target
- proxy (1): `tests/suite/main.rs:4` takes `../support/mod.rs`

The same sharing also happens without `#[path]`, through `mod support;` or `mod peer;` in several
test roots (not in the counts): `proxy/tests/diagnostics.rs:6`, `purpose.rs:8`;
`server/tests/established.rs:33`, `no_descriptors.rs:25`, `no_threads.rs:28`;
`http/tests/driver.rs:157`, `protocols.rs:38`, `replay.rs:401`.

Each copy is compiled and linted again, and unused items differ per target. Replacement: a kit
crate per subject, as `straumr-test-ws` and `straumr-test-tls` already are, or merging targets
into one suite. Whether any of this support code needs crate-private access or per-target
features that a kit crate cannot give was not checked. Not packaged (`/tests` is excluded).

#### A3.2 Layout only, one target - 65, HACK

- crypto (11): `memcheck_tests.rs` renamed to `mod memcheck` (`cipher/mod.rs:10`, `ct/mod.rs:63`,
  `ec/mod.rs:21`, `hash/mod.rs:14`, `mldsa/mod.rs:13`, `mlkem/mod.rs:19`, `rsa/mod.rs:12`);
  `ec/mod.rs:16`, `rsa/mod.rs:7`, `lib.rs:116`, `cpu/observed.rs:218`
- pki `src/ident/public_suffix.rs:20` (names the generated table `list`)
- http `src/client/defaults_tests.rs:23`; family-tests `src/bin/sftp_peer.rs:176`
- test roots pulling in their own subdirectory: `family-tests/tests/family.rs:20,22,24,26`;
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

#### A3.4 Generated code - 21, tooling, UNSURE

`devtools/bench/src/`: `codec.rs:117`, `crypto.rs:55`, `crypto/signature.rs:13`,
`figure.rs:35,72`, `fixtures.rs:76`, `http.rs:32`, `http_client.rs:63`, `main.rs:16`,
`pki.rs:52`, `plan.rs:10`, `process.rs:15`, `proxy.rs:38`, `runtime.rs:58,148`, `server.rs:12`,
`server/idle.rs:161`, `server/load.rs:59`, `sftp.rs:30`, `tls_stream.rs:32`, `ws.rs:22`.

`scripts/bench_inventory.py` writes `generated/*.rs` from `devtools/bench/catalog`, and
`check_workspace.py` holds them fresh. The generation has a reason; the scattered attributes only
give each file a place in another module. Decides: whether the generator can emit the module tree
so that plain `mod` works where it is used.

### A4. Run-time reads of the repository from Rust

| Sites | What | Verdict |
|---|---|---|
| `crypto/src/tests/wycheproof/common.rs:162`, `mldsa/vectors_tests.rs:50` | large vectors, pinned; `STRAUMR_TEST_ROOT` overrides, so a packaged crate can be tested | JUSTIFIED |
| `pki/src/roots/tests.rs:283`, `test-base/src/pem.rs:10` (`TEST_ROOT`) | OS and OpenSSL need a file path | JUSTIFIED |
| `proxy/tests/kde.rs:8`, `http/tests/interop.rs:26` | a config directory, a peer script | JUSTIFIED |
| `devtools/bench/src/manifest.rs:181`, `plan.rs:174` | bench fixtures | JUSTIFIED |
| `devtools/fuzz/src/main.rs:127,135`, `fuzz-ws/src/main.rs:40,48`, `fuzz-engine/src/run.rs:396` | corpus and repository root for the fuzzer | JUSTIFIED |
| `test-base/src/scratch.rs:28`, `scratch/tests.rs:24` | refuses scratch inside the checkout; reads nothing | JUSTIFIED |
| `devtools/fuzz-engine/tests/inventory/main.rs:37,133` | reads every crate's manifest and parses all sources with `syn` (`source.rs:69-108`, `progress.rs:77`) | UNSURE: a lint written as a Rust test. It parses the AST, not text. Decides: whether such checks belong in script checks |
| `devtools/fuzz-engine/src/cli.rs:281` | a cargo test runs `../fuzz-runner/test_protocol.py` | UNSURE: decides: whether a script check can run it |

Nothing else of interest: `file!()` is used in `base/src/lock.rs:631` and
`family-tests/tests/log.rs:169` for locations, not reads; `env!` otherwise names a built binary or
the package; no `option_env!`. The only build script is `test-compiler/build.rs`.

### A5. Python that reads repository text (tooling)

Reading files is what a check script, a generator or the packaging tool does, so most is
JUSTIFIED (`check_package_files.py`, `check_release.py`, `check_deps.py`, `bench_inventory.py`,
`check_library_features.py`, the fuzz runner, the vector converters, manifest and workflow checks).
These go further and match Rust source or doc wording by regex, and are UNSURE; in each case it
decides whether the compiler or a generated file can state the fact instead:

- `check_vectors.py` parses `pem.rs` declarations (lines 31-43): a change of spelling breaks it
- `check_tls_evidence.py`: regex over limit sources of tls and pki, and a table of exact
  sentences in docs and sources (the script twin of 2.8)
- `ci_required_tests.py` (`check_sources`, `check_probe`): test names parsed from sources
- `check_features.py`: enum variants parsed from `src`
- `check_workspace.py`: Core Foundation, bench instrument, CPU profile and environment rules

The converters' outputs that are checked in (`pki/src/ident/public_suffix_list.rs`, bench
`generated/`, crypto testdata) are generated data, not a way round anything.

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
- `#[path]`: none needed if all are converted; up to 24 if 3.3 and 3.4 stay. For bench, prefer
  changing the generator to 21 markers.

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

#### B1.1 PATH search has three rules (diverged)
- `crates/straumr-proxy/src/helpers/environment.rs:166-187`: absolute entries only, "so that the working directory never supplies a program"; none left is an error.
- `crates/straumr-sftp/src/ssh/resolution.rs:3-6` (`search_dirs`), used at `:89-100`: on Unix empty and relative entries are searched, relative to the child's directory. Pinned by `ssh/tests.rs:799-815`.
- `crates/straumr-test-base/src/tools.rs:35`: absolute only, then hard-coded hints.
- Consequence (read): where `/usr/bin/ssh` is not executable and PATH has `.`, `::` or a trailing `:`, a file named `ssh` in the working directory runs, with the askpass secret in its environment. The README (`crates/straumr-sftp/README.md:67-72`) and builder docs (`ssh.rs:620-630`) say so: it is intended, and it is the opposite of the proxy's rule.
- Against ruling CON-175. The ruling keeps the search apart from `LocalPath`; I question the policy itself. Moot once straumr#251 is in.
- Shape: one search in straumr-host that yields candidates from absolute entries only, used by sftp and proxy. A caller who wants `./ssh` names a path with `program`.
- Enforce: textlint (or clippy `disallowed-methods` on `std::env::split_paths`) with that module as the only production owner; pki's `SSL_CERT_DIR` splitting (`roots/installed/plan.rs:172`) is a list, not a program search, and needs an exception or a shared list splitter.

#### B1.2 The longest SFTP timeout restates `MAX_WAIT` (not diverged)
- `crates/straumr-base/src/time/mod.rs:21` (`MAX_WAIT`), `crates/straumr-sftp/src/limits.rs:54` (`MAX_TIMEOUT = 86_400 s`), and the "1 day" special case `crates/straumr-server/src/tuning/guide_tests.rs:155`.
- Nothing holds sftp equal. Shape: `MAX_TIMEOUT = straumr_base::time::MAX_WAIT`. Enforce: textlint on `86_400` in production outside base (calendar has its own `SECONDS_PER_DAY`).

#### B1.3 The handle limit is spelled twice in one file (not diverged)
- `crates/straumr-sftp/src/limits.rs:45` `MAX_HANDLE = 256`; `:48` `WRITE_HEADER = 1 + 4 + (4 + 256) + 8 + 4`.
- Raising `MAX_HANDLE` would let `MAX_CHUNK` overflow the packet. Shape: `4 + MAX_HANDLE as u32`. Language holds it once written so.

#### B1.4 HTTPS default port (not diverged)
- `crates/straumr-tls/src/connector.rs:267` (also doc `:84`) and `crates/straumr-http-core/src/scheme.rs:8-13` (`Transport::default_port`). Duplicated because tls does not depend on http-core; the `tls-limits-owner` textlint excepts it. Nothing ties them; the value cannot drift in practice. Shape: move scheme defaults to straumr-base, or keep with a family test.
- Related, held and left: ALPN names in `straumr-tls/src/lib.rs` and `straumr-http-core/src/protocol.rs` (a dial test and textlints); session output 32 MiB in `server/src/tuning.rs:161` and `ws/src/tuning.rs:45` (held by `server/src/tuning/guide_tests.rs`).

#### B1.5 `STRAUMR_TEST_CPU` is read by more than one parser (diverged in meaning)
- Owner `crates/straumr-crypto/src/cpu/process.rs:23`: unknown or empty fails.
- `devtools/fuzz-engine/src/watchdog.rs:29,:137`: `env::var(CPU).unwrap_or_else(|_| "host")`, so a non-Unicode value is silently "host"; `:269` tests presence.
- `devtools/fuzz-runner/fuzz_runner.py:325` refuses presence, even empty. Level lists also in `watchdog.rs:32`, the `crypto-*-cpu` and `tls-probe*` sweeps of `brokkr.toml`, `scripts/ci_required_tests.py:154`, `scripts/check_workspace.py:531`, `devtools/bench/catalog/benches-crypto.toml:45`.
- Shape: one level list exported by straumr-crypto (the probe build), and the engine matching only `NotPresent` as "host". Script copies need a check that compares them with that list.

#### B1.6 Redaction of header names in `Debug` (diverged in form)
- `crates/straumr-http-core/src/redact.rs:20,31-54` (8 items, names up to 64 and tokens, shows the length otherwise).
- `crates/straumr-http/src/request.rs:66-68` (8, 64, shows `..`, hides names of sensitive values).
- `crates/straumr-ws/src/opening/client/request.rs:527-531` (8, 64, shows `..`, no sensitivity test). `h2/frame/settings.rs:281` has its own `take(8)`.
- Consequence: the same header set prints differently, and a rule tightened in one place misses the others. Shape: a public `redact::Headers` in http-core that all use. Enforce: textlint on `.take(8)` inside `fmt::Debug` is weak; better is that `Debug` of a header list is only possible through the type.

#### B1.7 Text protocols between our own programs (not diverged)
- `BROKKR_MARKER_FIFO`: `devtools/bench/src/process.rs:93`, `sftp/idle.rs:191`, `sftp/open.rs:82,280`, `window.rs:27` (external name, owned by brokkr; one const in `window.rs` and one `scrub(Command)` helper would do).
- `bench-bootstrap begin`/`end`: `devtools/bench/src/network.rs:37`, `main.rs:37`, `catalog/binding.lua:25-26`. A change in one side silently stops the Lua filter (inferred).
- `SKIPPED:`: `crates/straumr-test-base/src/lib.rs:26`, `scripts/ci_required_tests.py:28` (held by a script test).
- "Scratch outside checkout and build": `crates/straumr-test-base/src/scratch.rs:19-45` and `scripts/tests/test_checks.py:30-35` (two languages, see 11.2).
- Enforce: a script check comparing the two spellings; the Rust and Python/Lua copies must stay duplicated.

Not findings: wpad test literals pin `HostFile::path` on purpose; the proxy helper and SFTP environment allowlists serve different programs.

### B2. Values nobody can find, change or trust

What works: per-crate `tuning.rs`/`limits.rs` with textlint owners, and guide tests that hold docs tables to constants (server, proxy, sftp, http, host, family `settings.rs`).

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

#### B4.1 Caller-supplied clock or deadline panics
- `crates/straumr-ws/src/blocking/handshake.rs:17` (`accept_until`, `connect_until` return `Result`, and assert).
- `crates/straumr-ws/src/blocking/socket.rs:43-52` (`from_upgraded_with_clock` asserts).
- `crates/straumr-host/src/socket/timed.rs:342,356` (`read_until`, `write_until` panic if the deadline is not of the system clock).
- All documented. The validated type exists (`straumr_host::BlockingClock`, `timer.rs:13`), but APIs take `Shared<dyn Clock>` and check inside; server, sftp and proxy then call `BlockingClock::require` again far from the check, while `ws/src/dial/attempt.rs:64`, http and server TLS refuse with an error. Same condition, panic in one place and refusal in another.
- Shape: blocking APIs take `BlockingClock` (and a deadline made from one), so the check is at construction and `require` disappears. Enforce: types.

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

#### B8.2 Test scratch left by killed tests
- `crates/straumr-test-base/src/scratch.rs:88-108` removes on drop only; a killed or aborted test leaves `str-PID-N` directories in the temp directory, and nothing sweeps. After PID reuse, 64 names are tried (`:68-80`). Shape: see 11.2; with a root of our own the gate can empty it.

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

#### B11.2 Test scratch assumes the system temp directory and an env-named build directory
- `crates/straumr-test-base/src/scratch.rs:52` `std::env::temp_dir()`; `:28-41` refuses only the checkout and `CARGO_TARGET_DIR`, not `CARGO_BUILD_BUILD_DIR` or a `build.target-dir` from config (`devtools/fuzz*/.cargo/config.toml` set `../../target/fuzz*`; inside the checkout, so covered here, but a user's global config is not). `scripts/tests/test_checks.py:30-35` has the same gap. Its tests of `notes_entries.py` put their copies under `data/scratch` in the checkout.
- On a developer's machine this writes to `/tmp`, which the user's rules forbid to agents, and fails by design where TMPDIR is inside the checkout or too long for a socket name.
- Shape: one scratch root named by the gate (for example `STRAUMR_TEST_SCRATCH` under the user's cache or runtime directory), owned and emptied by it, with temp as the stated fallback. Enforce: the existing textlint on `temp_dir` with this as the sole owner.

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
looks up 95 of these uses; C1 lists them all. On Unix a missing program fails the test, on Windows the
test says that it skipped. Nine programs are required for the gate: openssl, curl, node, gzip, zstd, ssh, sshd,
sftp-server and ssh-keygen.

### C1. Every use of `HostTool`

| Program | Uses | Sites |
|---|---|---|
| Sh | 16 | `sftp/src/driver/blocking/tests.rs:218`, `sftp/src/driver/tokio.rs:926`, `sftp/src/driver/tokio/child.rs:169`, `sftp/src/process/collection_tests.rs:50,80`, `sftp/tests/suite/common/process.rs:30,103,133`, `sftp/tests/suite/common/shell.rs:11`, `sftp/tests/suite/interop.rs:471,652`, `devtools/bench/src/mount.rs:132`, `devtools/bench/src/network.rs:60`, `devtools/bench/src/process.rs:281`, `devtools/bench/src/sftp/idle.rs:184`, `devtools/bench/src/sftp/open.rs:273` |
| OpenSsl | 14 | `crypto/src/mldsa/tests/interop.rs:4`, `crypto/src/mlkem/tests/interop.rs:148`, `crypto/src/rsa/keygen.rs:194`, `pki/tests/pki.rs:301`, `server/tests/tls/interop.rs:44,145,228`, `tls/tests/openssl.rs:190,265,365,869,1065,1151,1193` |
| Ssh | 12 | `sftp/tests/suite/openssh.rs:38,71,402,602,697,808,887,918,1003,1022,1061`, `sftp/tests/suite/windows_openssh.rs:10` |
| Node | 11 | `http/tests/interop.rs:68,212,360,419`, `proxy/tests/suite/http.rs:584`, `server/tests/peers.rs:104`, `server/tests/suite/http2.rs:1384`, `server/tests/tls/interop.rs:99,195,209`, `ws/tests/node.rs:15` |
| Curl | 4 | `http/tests/interop.rs:363`, `proxy/tests/suite/http.rs:588`, `server/tests/peers.rs:76`, `server/tests/suite/callback_server.rs:102` |
| Mkfifo | 4 | `proxy/src/pac/script/load/tests.rs:66`, `proxy/src/system/posix/tests.rs:367`, `sftp/tests/suite/on_tokio/local_files.rs:287`, `sftp/tests/suite/openssh.rs:1090` |
| Sleep | 4 | `sftp/src/driver/blocking/tests.rs:43`, `sftp/src/driver/tokio/child.rs:213`, `sftp/tests/suite/on_tokio/server.rs:239`, `devtools/bench/src/mount.rs:135` |
| Cat | 3 | `proxy/src/helpers/process.rs:287`, `sftp/src/driver/blocking/tests.rs:124`, `sftp/src/driver/tokio/child.rs:278` |
| SshKeygen | 3 | `sftp/tests/suite/openssh.rs:359,727`, `sftp/tests/suite/windows_openssh.rs:27` |
| Sshd | 3 | `sftp/tests/suite/openssh.rs:339,393`, `sftp/tests/suite/windows_openssh.rs:38` |
| Gzip | 2 | `server/tests/suite/web/response_coding.rs:81`, `server/tests/suite/web_blocking.rs:904` |
| Icacls | 2 | `tls/src/tls/keylog/windows.rs:445,539` |
| Ip | 2 | `devtools/bench/src/mount.rs:172`, `devtools/bench/src/network.rs:63` |
| SftpServer | 2 | `sftp/tests/suite/common/process.rs:11`, `devtools/bench/src/sftp/open.rs:74` |
| Unshare | 2 | `devtools/bench/src/mount.rs:163`, `devtools/bench/src/network.rs:58` |
| Zstd | 2 | `server/tests/suite/web/response_coding.rs:82,522` |
| Cp | 1 | `devtools/bench/src/mount.rs:172` |
| Id | 1 | `sftp/tests/suite/openssh.rs:303` |
| Kill | 1 | `sftp/tests/suite/interop.rs:443` |
| Mkdir | 1 | `devtools/bench/src/mount.rs:172` |
| Mount | 1 | `devtools/bench/src/mount.rs:172` |
| Nc | 1 | `sftp/tests/suite/openssh.rs:386` |
| True | 1 | `sftp/src/driver/tokio/child.rs:238` |
| Valgrind | 1 | `crypto/src/memcheck.rs:157` |
| Xcrun | 1 | `pki/src/system/macos/decision.rs:799` |

### C2. Shells and scripts

`HostTool::Sh` above, and scripts that are written to disk or run by name:
- proxy `src/helpers/process.rs`: about a dozen `run("sh", ..)` between lines 263 and 454, a script at 354
- proxy `tests/diagnostics.rs:794,1077`, `tests/suite/discovery.rs:330`
- sftp `tests/suite/on_tokio/process.rs:17`, `tests/suite/openssh.rs:373`
- test-base `src/tools/tests.rs:43,92,95`

They play a program that hangs, closes its output, floods it, or dies. `straumr-test-wait/src/child.rs:66`
starts the test program itself again as a child, and that child can play all of these in Rust. Where the
product insists on a path to a program, the path is that of one that we build. `mkfifo`, `kill`, `id`,
`sleep`, `cat` and `true` go the same way, or are a system call.

### C3. Real programs as the other side

OpenSSL, Node, curl, gzip, zstd and OpenSSH. Their worth is that we did not write them. To keep that
without the host:
- **Recorded exchanges.** The bytes of a real exchange are saved with the program, its version and the
  command that made them, and the tests replay them. Entropy and clocks are fixed in tests, so that our
  side sends the same bytes each time. A recording is made again when we change what we send, by a tool in
  `devtools/` that the gate never runs. A replay that no longer fits must fail loudly.
- **The live run** is a step of its own before a release, in `reference/releasing.md`, against named
  versions. What today's tests cover goes there and is not lost.
- What only decodes our output (gzip, zstd) has independent decoders in `straumr-test-wire` already, by
  what AGENTS.md says of it. To be verified.
- The client of SFTP runs the system's `ssh`, so that its command line meets a real one is part of the
  product: that is the live run, which takes in straumr#245 (OpenSSH 10.7). With straumr#251 it becomes a
  run of our own client against a real sshd. The gate speaks with a peer of our own, such as `sftp_peer` of
  straumr-family-tests.

### C4. Tools

- `devtools/fuzz-engine/src/cli.rs:278`: a cargo test runs a Python script. It becomes a script check.
- `straumr-test-compiler` (`build.rs:9`, `src/lib.rs:18,28`) asks `rustc` what it turns on for a CPU. It is the
  compiler that built the test, and no other program of the host.
- `crypto/src/memcheck.rs:157` starts Valgrind, by hand only. It is not in the gate and stays.
- `pki/src/system/macos/decision.rs:799` starts `xcrun`, `tls/src/tls/keylog/windows.rs:445,539` `icacls`. Not
  compiled here. The same rule holds for them.

### C5. Benches

`devtools/bench` starts programs of the host for namespaces, mounts and peers, five times through a shell.
A bench measures a host on purpose, and no test runs one.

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
| straumr#24, straumr#224 | 04, 06, 08, 09 | Lists of commands with test filters, for other machines. Correct them when a test moves. |
| straumr#33 | none | Threads that stay behind on Windows while a descendant holds the pipes. Ends with straumr#251. |
| straumr#95 | 09, 24 | What the next macOS run has to show of the server. It names tests and files. |
| straumr#221 | 11 | A forwarding test failed once. Its helper `own` loses the error, so let it print the error before the suite is moved. |
| straumr#222 | 19, and 05, 20, 21 by file | I/O causes that can panic on their last drop, in the error types of most crates. Not at the same time as 19. |
| straumr#223 | 04, 08 | A TLS probe test fails where there are no accelerated kernels. Small enough to take along. |
| straumr#227, straumr#228 | 17 | Extra roots on Windows and macOS. #228 changes the same constructor of `SystemTrust`. |
| straumr#239 | 23 | The script cache hashes an inline script whole for each lookup. Another engine would change it. |
| straumr#240 | none | Its second half, how the messages of `ssh` are collected, ends with straumr#251. |
| straumr#241 | 23 | The same work as B8.1. The brief closes it. |
| straumr#245 | 02, 10, 24 | The run against OpenSSH 10.7 belongs in the live run. |
| straumr#246 | 24 | What the changelog misses. Changes of public API by 05 and 17-23 go in as well. |
| straumr#247 | 04 | Two fuzz targets without a passing run. Keep the targets and commands that it names. |
| straumr#251 | 05, 10, 22 | Our own SSH client in place of the system's `ssh`. Takes the SFTP half out of 05, most of 10, and all of 22. |

### One order for this plan and the SSH client

From the review of both plans on 2027-01-01 (Codex, write-l4), attached to straumr#251. "SSH" and a number is a step of
`ssh-design.md`. The phases show what waits for what. Nobody has to idle.

| Phase | Side by side | Before the next one |
|---|---|---|
| A. Baseline | 24 takes stock of targets, peers, gate and release rules, and makes a release without straumr-sftp possible. #26. 01-04 settle their interfaces. 05 | One writer named for each shared manifest, script, gate file and guide |
| B. Contracts | SSH 1 with 10 and 21. 19 agrees with the owner of #222 how errors are kept. 02 designs the recorder with SSH. 03, 04. 13-15 begin | Write and read accounting, waits, signer wake, test entry, recording format |
| C. Parts | SSH 2. 06-12 as soon as their fixtures, CPU work and helpers are there. 05 before 11 | SSH's work in crypto goes in turn with 06, in the fuzzers with 04. The new crate is in the gate from its first commit |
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
| 01, 05, 11 | The child harness starts the test program again with the harness's own arguments. It cannot stand in for a program that the product calls with its arguments. 01 builds a real helper program, and 05 waits for it. Making a FIFO belongs to the helpers |
| 02 | Three things are kept apart: replay of bytes, decoding by an independent reader, and the behaviour of a running peer. A recording cannot show that OpenSSL accepts a key that we made just now. Such cases stay live. List what each replaced test showed |
| 03, 04, 06-08 | 03 and 04 both touch `devtools/fuzz`, and 03 changes files in crypto, pki and tls. Name one owner for `fixtures.rs`, the vector lists and the script tests. If 07 moves the suffix table, `check_release.py` and `reference/releasing.md` change with it |
| 04 | A question to answer: do the CPU tests need to start `rustc` at all? What this build may use, `cfg!(target_feature = "...")` says at compile time. For another processor there may be no such way but `rustc --print cfg -C target-cpu=NAME`, or a build for that processor whose tests use `cfg!`. Look at what each test asks, use `cfg!` where it is about the build itself, and report what is left that needs `rustc` and why. Starting it is allowed |
| 09 | The readers for gzip and zstd take empty input as whole, and have verdicts that decide nothing. Check the decoded beginning and the whole end separately, or a test of unfinished streams is lost |
| 10 | Go by what a test shows and not by its name: `a_short_reply_is_delivered_before_the_last_words` holds a promise about downloads. 10 owns the peer and the tests of lost writes and early replies. The owner of SSH 7 removes the process code and its tests. Agree on the test entry first. The overflow in B1.3 is caught at compile time already, and that check stays. Do not tie the SFTP ceiling to `MAX_WAIT` (B1.2): they are equal by chance |
| 12 | Three owners if it is split: http, http-core, ws. Headers with 19, clocks with 21 |
| 13, 14, 24 | One writer for each file, `test_checks.py` and `check_workspace.py` above all |
| 15, 16 | 15 also removes guide checks that reach it through helpers. 16 waits for the last SFTP constants |
| 17 | Keep `relative_to`, and ask for no working directory where all paths are absolute. Two separate calls that see two environments are no fault by themselves |
| 18-21 | 18 before 16, 17 and 21. 19 before 20. An error keeps its kind and the system's cause where host wraps it |
| 22 | Stays dropped. The choice of an askpass mechanism named under "Production behaviour" is gone too |
| 23 | A project of its own with its own acceptance. Nothing of SSH waits for it |
| 24 | The draft rule in A7 misses spaces before `!` and some aliases, and does not show that a path stays in its crate. Package checks are not in `brokkr check`: name the gate, the package checks and the release checks apart |

### Dispatch and ownership

- Sweeps overlap since 996bf622, so tests of several targets run at the same time. Keep ports ephemeral and
  scratch private to each test process. A background script check may neither read what a build writes nor
  change what it reads.
- Start 01-05 together. Once 01 gives the child program interface and 02 gives the replay
  interface, dispatch 06-12 by crate. They can prepare cases while the helpers are being built.
  Run 12-15 on separate paths alongside them. Finish 16 after 18 and the last guide caller.
- The scope of a crate includes its tests and manifest. Each owner updates the callers and
  documentation of their change. Schedule edits to the same file in sequence, including
  manifests, Cargo.lock, shared guides and scripts. Hand off the actual paths and test names
  after moves. In particular, finish 03 before 06-08 change fixture users, 04 before 06 changes
  CPU modules, and 05 before 10 changes SFTP tests. Run 18 before 17 and 21 where their files overlap. Give 17-23 the affected files as soon as
  their previous owners finish. They need not wait for unrelated crates.
- 24 owns the final gate configuration, CI, release instructions and common lint cases. Give
  that agent the rules, rejecting examples, changed target names and live commands as each
  brief finishes. Land enforcement with the conversions. Do not add temporary exemptions.
- Each agent returns the paths changed, old cases mapped to their replacements or a reason for
  deletion, decisions still open, and exact brokkr checks run and omitted. Preserve target
  isolation where a test owns process state, an allocator, a failure mode or a feature set.
  Follow the repository rules for builds and fuzzing. No timed fuzz run is part of this plan.

### Shared inputs and tools

**01. Child programs and scratch - test-wait, test-base and the Python scratch helper
(C2, B1.7, B8.2, B11.2).** Extend the Rust child harness for exit status, blocking, early
close, flooding, echo and termination. Supply a built executable path where a test must pass
one to the product. Prove timeout, cleanup and reaping. Give Rust and Python one gate-owned
scratch convention. Check checkout and configured build roots, short socket paths, concurrent
runs and leftovers after a killed child. Clean only scratch owned by the run or proven stale.
Hand the gate setup to 24. Leave removal of HostTool to 24.

**02. Replay and live peers - devtools and shared test-wire support (C3).** Agree with 06-12
on a recording format, ownership of fixtures and a direct, shell-free way to run each live
case outside the gate. Supply the recorder and replay support. Record peer version, invocation
and deterministic inputs, using test credentials only. Prove a changed byte, truncation and
unexpected trailing data fail. Keep recording explicit. A test cannot refresh its own oracle.
Give 24 a live-run entry point and a way to identify missing cases.

**03. Shared data and provenance - test-base fixtures, check_vectors.py and A2.7 consumers
(A2.5-9, A2.12, A5).** Move the three shared inputs once, convert original owners and borrowers,
and replace the script assumption about three outside paths. Coordinate test-base exports with
01. Keep vector hashes, EC parameter coverage, suffix data and Limbo origins verifiable from
data and generator inputs. Remove dependencies on the spelling of pem.rs, comments and NOTICE.
Give 06 and 07 the resulting data interfaces.

**04. CPU and fuzz tooling - crypto probe, devtools/fuzz*, test-compiler and CPU check scripts
(A2.4, A2.10, A4, B1.5, C4).** Give supported levels one machine-readable owner. Exercise unset,
empty, unknown and non-Unicode values separately, preserving the runner's ban on overrides.
Check profile consumers including the bench catalog. Account for each named seed before
deduplicating it, resolve inventory ownership and retain structural reader coverage. Move the
Python protocol run out of the Rust test into script checks. Keep compiler queries tied to the
building compiler. Verify corpus replay and pass any changed runner commands to 24.

**05. Program selection - proxy helper lookup (B1.1).** The SFTP half is dropped for
straumr#251. Keep the rule of the proxy: absolute entries only. Cover empty, relative, absolute
and replaced PATHs with built peers. Keep certificate directory lists separate, and report
selection without disclosing secrets.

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
| 07 | pki | Update the suffix generator and module together. Resolve the Limbo ledger as data, retain policy cases and replace OpenSSL and macOS xcrun dependencies. Demonstrate isolated trust decisions without consulting installed tools. |
| 08 | tls and test-tls | Share party support, preserve driver and survey targets, convert OpenSSL cases and replace Windows icacls with direct checks of the intended keylog permissions. Report platform checks actually run. |
| 09 | server | Consolidate bind, dial, script, driver and suite support while keeping resource-exhaustion tests isolated. Cover OpenSSL, Node and curl peers. Verify independent gzip and zstd decoding in test-wire, including invalid output. Preserve the server and WS session limit relationship as a code check. |
| 10 | sftp and the family SFTP peer | Only what outlives straumr#251: the protocol, the transfers and the local files, with FIFO behaviour and cancellation, over a stream or a built peer and without shell or utilities. Do not convert tests of the `ssh` process, its arguments, environment, messages and reaping: they go with it, and need a shell or a host program until then. Derive the packet overhead from MAX_HANDLE and test the largest permitted write (B1.2-3). |
| 11 | proxy | Replace helper scripts, cat, FIFO commands, Node and curl. Exercise non-ASCII output and decoding failure with controlled locale inputs (B11.3). Keep PAC input data and move proxy variable cases out of the guide with 12. |
| 12 | http, http-core and ws | Consolidate peer, request and soak support. Preserve HTTP defaults and decoding behaviour. Convert Node and curl cases including the embedded WS script, and keep wire assertions independent of the implementation. |

### Remaining repository checks and documentation

**13. Bench generation and protocols - devtools/bench and bench_inventory.py (A3.4, B1.7,
C5).** Generate an ordinary module tree and verify regeneration is clean. Centralize marker
handling and prove the Lua filter sees bootstrap boundaries. Coordinate catalog changes with
04. Move any remaining host lookup needed by benches into bench tooling before 24 retires
the test API. Bench-only host measurements stay outside tests.

**14. Script checks - scripts/ excluding the owners above (A5, B1.7).** Delete sentence and
source-spelling checks in check_tls_evidence.py. Preserve independent evidence checks. Review
test discovery, feature variants and workspace rules for compiler, structured data or generator
ownership. Exercise each retained rule against a failing input. Coordinate CPU and bench sections
with 04 and 13, and the skip protocol with 24. Do not recreate deleted assertions in Python.

**15. Family and host tests - family-tests except the SFTP peer, host and test-wait patience
(A2.8-11, A3.2, B1.4).** Use synthetic log input, move proxy variable rows into executable
cases with 11, retain real settings and supervision checks, and resolve shared patience data
with 01. Keep guide doctests. Establish one HTTPS default or a family behaviour test across
TLS and HTTP. Check the family target still discovers every submodule.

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

**21. Blocking clocks - host timer and timed sockets, ws and all blocking callers
(B4.1).** Validate clocks and deadlines at construction or return a typed refusal at the
boundary. Remove downstream assertions and repeated require calls. Exercise incompatible
clocks, expired deadlines and normal reads, writes and handshakes. Update every driver and
example together.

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
