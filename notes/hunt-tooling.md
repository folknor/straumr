# Hygiene hunt: tooling

Scope: `brokkr.toml`, `brokkr.d/`, `benches/`, `devtools/`, `scripts/`,
`.github/workflows/`, `.config/nextest.toml`, the root configuration, the crates' own
`clippy.toml`, the converters and runners inside crates, and `docs/lints.md`,
`docs/check-time.md`, `docs/test-environment.md`, `reference/releasing.md`.

How it was checked: by reading, plus two read-only throwaway Python probes that compared
lists (sweeps with each other, licences with `deny.toml`, banned setters with the sources in the
cargo registry, vector files with their converter, feature names in prose with the manifests).
No build, test, benchmark, fuzz run or workflow was started. "Confirmed" means the
two places were compared; "predicted" means nothing has gone wrong yet.

Each finding ends with whether the fixed form can be held mechanically.

## What the whole of it says

The gate is strong where it compares two lists, and most findings below are lists that
nobody compares yet. `scripts/check_workspace.py` is the natural home for nearly all of them.
Findings that are wrong today, not only at risk:

- T1: the gate's doctest entry is outside the check that `brokkr.toml` says covers it.
- T12, T13: the bench instruments have second defaults, and three of them differ from the real ones.
- T14, T15: bench help that omits a build, and a contract test that passes for another reason.
- T21: every even fuzz seed is the same run as the odd one after it.
- T22: a fuzz run can say "passed" without having loaded its corpus.
- T27: the Autobahn runner throws away the reasons for a failure.
- T31: a warning policy whose warnings nobody can see.
- T32, T41, T42: comments or documents that state what is no longer so.
- T17, T37, T39: rules whose reach is narrower than what they say.

The numbers identify findings and do not rank them. They are not in order within the sections.

---

## 1. One value, one owner

### T1. The package and feature list is spelled four times, and one copy is not checked
**Confirmed.** `brokkr.toml` has the same 15 packages and the same features in the
`[[check]]` entries `all` and `doctests` and in the lint sweeps `windows-all` and `macos-all`.
The comment above `all` says "The workspace script verifies the inventory against Cargo manifests".
`FULL_SWEEPS` in `scripts/check_workspace.py` is `("all", "windows-all", "macos-all")`: the
`doctests` entry is not in it. The four copies are equal today. A new crate or feature
fails the gate for three of them, and its doctests silently do not run in the fourth. That is
what the comment on `doctests` promises to prevent ("fails the gate rather than CI").

Fix: add `doctests` to `FULL_SWEEPS`. Better, stop maintaining four literals. brokkr
has no `all_features` key together with `packages`, which is why the lists exist, so either
generate the four blocks from the manifests into a file under `brokkr.d/` (the `include` mechanism is
there already) with the script checking that the file is current, or ask for a named list in brokkr.

Enforceable: yes, one word in the existing script. More generally the script should demand that
every `[[check]]` or `[[lint_sweep]]` whose `packages` is the full set is in the checked group, so
that a fifth copy is not forgotten the same way.

### T2. Which crates are members, and which are published, is decided in four ways
- `check_package_files.workspace` and `published`: `cargo metadata`, published is `publish != []`.
- `check_workspace.main`: globs `workspace.members` itself, published is `publish is not False`.
- `check_deps.project_files`: walks the whole tree for any `Cargo.toml`, with a hard-coded list of
  directories to leave out.
- `brokkr.toml`, the `alone` sweep: a literal list, checked by the second of these.

The two rules for "published" already differ: `publish = []` is unpublished for the first and
published for the second, and the comment in the first script says it knows both spellings.
No manifest uses that spelling today, so no wrong answer yet.

Fix: one module (`scripts/workspace.py`, say) that gives root, members, published members and
dependency tables, imported by all of them the way `check_release.py` already imports from
`check_package_files.py`. Enforceable: by the import, and a textlint on `"publish"` in the
other scripts.

### T3. Small constants repeated between the scripts
- The repository root: `ROOT` by `os.path` in `check_deps.py`, by `pathlib` in
  `check_package_files.py` and `check_workspace.py`, and in `check_tls_features.py` a path relative to
  the **current directory** (`Path("crates/straumr-tls")`). Run from elsewhere, that one dies
  with a missing file while the others work.
- `DEPENDENCY_TABLES`: in `check_workspace.py`, in `check_release.py`, and as an inline tuple
  in `check_deps.wildcard_errors`.
- The two licence file names: `LICENSES` in `check_package_files.py`, a literal in
  `check_workspace.py`.
- The crates.io index URL: `CRATES_IO` in `check_release.py`, `allow-registry` in `deny.toml`.
- What does not belong in a package: `REPOSITORY_ONLY` in `check_package_files.py` and the
  `exclude` key of eight manifests. This one is a deliberate second opinion and fine as such.

Enforceable: by the shared module of T2.

### T4. The Rust version and the nextest version are each spelled many times, with no comparison
**Confirmed equal today.** Rust 1.95: `rust-version` in `Cargo.toml`, `RUSTUP_TOOLCHAIN` four times over
three workflows, the name and file name of `rust-1.95.yml`, `README.md`, and the command in
`reference/releasing.md`. Nextest 0.9.154: once in each workflow with a hash per
platform. The two pinned actions appear in all workflows with their commit.

Raising `rust-version` without the workflows would leave CI proving a version older or
newer than the one promised, and nothing says so. The workflow named after the version makes a
bump also a rename, with two documents to follow.

Fix: name the workflow `linux.yml` ("oldest Rust"). Compare `rust-version` with each
`RUSTUP_TOOLCHAIN` in `check_workspace.py`. The hash per platform has to stay in the workflow
that uses it; the version could be required to be the same in all three. A step shared by workflows (a
composite action) would remove most of the copied install steps, at least for the two bash ones.

Enforceable: yes, textual, no network.

### T5. The version of the family is spelled in thirteen snippets that no release step mentions
`[workspace.package] version` and the sibling requirements are compared by
`check_release.check_workspace`. The dependency lines that a user copies are not: nine in
`README.md`, one each in the READMEs of `straumr-diagnostics`, `straumr-tls` and `straumr-ws`,
and one in `docs/timeouts-and-errors.md`. Step 1 of `reference/releasing.md` lists only the version and the
requirements. While the version is 0.0.x a caret requirement takes that one version, so the
snippet in the `straumr-tls` README, which adds `straumr-time = "0.0.1"` beside the crate, breaks its reader's
build (two versions of one type) on the first release that forgets it. The READMEs are packed
into the crates, so it cannot be corrected afterwards.

Fix: `check_workspace.py` finds `straumr-[a-z-]+ = ("|\{ version = ")X` in every Markdown file
and compares X with the workspace version. Enforceable: yes. `docs/tls-trust.md` and
`docs/security.md` name 0.0.1 as history and need to be left out, which the pattern does.

The same script could hold the changelog: at a release, the top section must be that
version with a date and not "Unreleased". Today step 1 asks for it and nothing checks it.

### T6. The host programs the tests need are listed in six places
**Confirmed equal today.** `host_peers_are_installed` in `straumr-test-support`, the pattern of the
textlint `test-peer-resolution`, `docs/test-environment.md`, and the "Prepare interop peers" step of
each workflow (Windows has a subset on purpose). The directories to search for `sshd` and
`sftp-server` are in `find` of test-support and again, one candidate each, in the Linux and macOS
workflows.

A new peer must reach all six. The textlint is the one that fails silently: a program not in
its pattern can be started by name. Turn the pattern round: forbid every
`Command::new("...")` with a bare word in tests, rather than nine known names. That also
removes one of the lists. The rule also covers only `crates/*/tests/**`: `src/mldsa/memcheck.rs` in
straumr-tls starts `valgrind` by name, and `sftp/idle.rs` in `devtools/bench` starts `sh` and `kill`.

The workflows could run the `host_peers_are_installed` test first in place of their own `command -v`
lists. Enforceable: yes.

### T7. The CPU masks are spelled seven times, against a table that has more
**Confirmed.** `LEVELS` in `straumr-tls/src/cpu/levels.rs` has fourteen names on x86-64.
`params.mask` in `brokkr.d/benches-crypto.toml` repeats the same five plus `none` in six benches,
and `docs/test-environment.md` describes the same five in prose. `brokkr.toml` uses two. No level with
AVX-512 (`skylake-x`, `icelake`) can be given to a bench by name, only `none` on a host that has it, and
nothing says that this is on purpose. `none` is not a level but "unset", an idea that only
`benches/lib/result.lua` knows; the table has `host` for it.

Fix: one `[bench_params.mask]` used by the six benches (the mechanism is already in use for `build`).
A misspelt level is refused at run time by `levels::named`, which is good. The list itself can be held by a unit
test beside the table that reads `brokkr.d/benches-crypto.toml`, or by the workspace script.

### T8. The identity params, the build param and the bench preamble are copied six to fifteen times
In `brokkr.d/benches-crypto.toml` the `root`, `leaf`, `key` and `identity` params are copied over three benches and
the `build` override over six; every one of the fifteen benches repeats `target`, `profile`, `uses` and
`rustflags`. The first two groups belong into `[bench_params.tls_identity]` and
`[bench_params.crypto_build]`. The last cannot be shared, as brokkr has no defaults for benches: a
duplication forced by the tool. The copies have diverged, see T14. Enforceable: by the shared set, since brokkr
refuses two sets that declare one param.

### T9. The names of the client's and the SFTP driver's threads are copied into the instruments
`PUMP = "straumr-http"` in `devtools/bench/src/http/idle.rs` copies a literal of
`straumr-http/src/session/home.rs`; `WORKER = "sftp-process"` in `sftp/idle.rs` copies one of
`straumr-sftp/src/driver/blocking.rs`, which a unit test in that file repeats again. Both are how the
instruments count what is alive.

A rename of the first fails the bench loudly (`live_connections` is compared). A rename of the second does not:
- `--case stop-to-join` waits until no thread of that name is left. With another name there is none from
  the start, so the window closes at once and the record says `workers_gone_ms` near zero and
  `stderr_threads_left = 0`, which is the picture of a perfect result. The module comment says
  "a change that strands the worker cannot pass for one that saves wake-ups". It can.
- `--case idle` records `stderr_threads = 0` and passes.

The only sign is a `note:` on stderr from `open`, which the script does not look at. The note's comment
says that a revision without the worker is to be measured all the same, but the script cannot
tell the two apart.

Fix: `sftp-idle.lua` fails unless `stderr_threads` equals `sessions`, and the instrument reports the
workers it saw *before* the window in the stop case. Better, a public constant or a count from the
library behind `cfg(straumr_bench)`, as `straumr_tls::bench::kernels` does for kernels. Enforceable: by that item
(the bench stops compiling), or the check in the script plus a contract test.

### T10. One list of limits in the bench configuration, another in the instrument
`max = 4096` connections, `max = 64` headers, `max = 64` depth, and 64 to 1048576 for `feed` in the TOML;
`MAX_CONNECTIONS`, `MAX_HEADERS`, `MAX_DEPTH` and a literal range in Rust. Likewise every list of
choices (suites, algorithms, shares, reply kinds, operations) is in the TOML and in a Rust table, and the
suites a third time in `SUITE_NAMES` of `tls-bulk.lua`. Equal today.

Disagreement is refused by whichever is narrower, so it costs a run and not a wrong result. The third copy of the suites
is useful: it checks what the instrument claims. Keeping them in step: a `straumr-bench describe` that prints its
choices, compared with the TOML by a script check, or accept it. Not worth more than that.

### T11. Constants of the fuzz engine that its users restate
`MAX_LEN` (4096) in `devtools/fuzz/engine/src/lib.rs` is private. `capped` in `fuzz/src/http1.rs`
writes 4096 again, and the header of `pq.rs` states it in prose and depends on it. The bound of 120 seconds
is in `main_in`, and in the docstring of both `run_all.py`. The five seconds that an input may
take, the 60 seconds between reports and the default seed are unnamed literals in the middle of `fuzz` and
`main_in`, while `gzip.rs` sizes `MAX_PIECES` to stay "well inside the time that the engine allows".

Fix: `pub const MAX_INPUT`, `INPUT_LIMIT`, `MAX_SECONDS` at the top of the engine, used by the
targets. The runner need not know the maximum, as the binary refuses it. Enforceable: by the constant.

---

## 2. Values nobody can find, change or trust

### T12. Every bench has a second set of defaults in the instrument, never used and partly wrong
**Confirmed.** The scripts always pass every param, so the fallbacks in the Rust instruments
are read only by someone who starts the binary by hand, and then they measure something else:

| workload | default in `brokkr.d/` | default in the instrument |
|---|---|---|
| `http-send --requests` | 4000000 | `DEFAULT_REQUESTS` = 1000000 |
| `http-send --protocol` | `h2` | `h1` (`Wire::parse`) |
| `http-compress --requests` | 5000 | `DEFAULT_REQUESTS` = 2000 |

Others are equal copies: `http-reply` (20000, depth 1, blocking, buffered), `http-idle` (100, 60, no),
`sftp-idle` (16, 60, 20, in the TOML, in the Lua and in the Rust), `sftp-decode` (`feed` 65536).
The comment on the `http-send` one explains that it makes a minute at "tens of microseconds", the
TOML says 15 to 17 us. `Args` in `common.rs` promises that "a misspelt flag never runs a default workload";
a forgotten one does.

Fix: delete `Args::u64_or`, `Args::optional` for anything but `sftp-server`, and `choice_or`, and make
all of them required, as the crypto and PKI instruments already do. Enforceable: yes, once the
functions are gone there is no way to write a default.

### T13. A free-form packet size that no bench can ask for
`payloads` in `devtools/bench/src/sftp/decode.rs` takes any number besides the five names and has an
error message for it. The TOML restricts `packet` to the names. So does `param-set` of `mlkem`, in the other
direction: a switch with one value (`ml-kem-768`) in the TOML, the Lua, the Rust, the result block and a
contract test. ML-KEM-1024 has existed in the library since then; either measure it or remove
the switch. `--mask` of `ct-eq` is a third: `ct-eq.lua` says it changes nothing.

Enforceable: no. Reading only.

### T14. The help of `build` for the crypto benches leaves out a build
**Confirmed.** `[data.build]` has `native`, `sandybridge` and `x86-64`, and the shared
`[bench_params.build]` explains all three. The six crypto benches replace that param to change its default,
and their copied help names two: "native: compile for this CPU; sandybridge: compile for the Sandy
Bridge baseline". `benches/crypto/digest.lua` tells the reader to compare with `--build x86-64`, and
`benches.toml` explains at length that the default build misleads on AMD hosts. So the option
that matters is missing where one looks for it. The cause is that a bench's param replaces a shared one whole.
Fix with T8.

### T15. A contract test that passes for the wrong reason
**Confirmed by reading.** `benches/tests/pki.lua`, "rsa-public-key 4096 binds its key and checks the
bits": the fake child prints `count=600000` and `modulus_bits=2048`, and the test asserts only
that the run failed. The default count for 4096 bits is 1750000 (`DEFAULT_COUNT` in
`rsa-public-key.lua`), so the run fails on the count, before the bits are looked at. Remove the check
of the bits from the script and the test still passes.

Fix: the right count, and assert the reason. All other refusal tests in the four files were read with this in mind; the ones that
assert no reason (`digest`, `mlkem`, `tls-handshake`, `tls-key-exchange`, `http-send` short run, `http-reply`,
`http-compress`) do reach the check they mean, but only because their fixtures are right today.

Enforceable: partly. A helper `refuses(spec, "reason")` in place of a bare
`assert(r.outcome == "failed")`, and a textlint that forbids the bare form in `benches/tests/`. The test
files also each define their own `block`, `flag` or `flags`; test files have no `require`, which may force that.

### T16. Nothing lists the checks that run only by hand
What stands outside the gate, from reading everything: the sweeps `windows`, `windows-all`, `macos`,
`macos-all`, `aarch64` and `riscv64` (`when = "off"`); two fuzzers; `autobahn-suite`;
`autobahn/node.mjs`; `compare_limbo`; the Valgrind test of ML-DSA signing
(`mldsa::memcheck`, needs a release build); `mldsa/poly.rs` "exhaustive" and `mldsa/tests.rs` "decoder mutation sweep"; the RFC 7748
million; the soak of straumr-ws; `scale_*` of straumr-server; the public-host tests of straumr-http, straumr-proxy and straumr-tls; `--check` of the
public suffix generator; the native proxy settings test.

`reference/releasing.md` names exactly three things: `brokkr check`, the release script, the three workflows. AArch64 on
Linux and the targets without kernels are therefore not checked before a release by anything but
memory (macOS covers AArch64 code generation, not that target), and neither are the fuzzers or the
constant-time test. `docs/check-time.md` explains only that such tests are ignored.

Fix: a table in `reference/releasing.md`: what, command, when (each release, when that code changes,
never needed). Enforceable: partly. `check_workspace.py` can require that each `when = "off"` sweep,
each `[program]` and each `#[ignore]` reason of a kind ("run before release") is named there.

### T17. The set of environment variables is held by a prefix, and three variables lack it
**Confirmed.** The textlint `test-environment-owners` matches `"STRAUMR_[A-Z_]+"` and its message
says to document the variable in `docs/test-environment.md`. `LIMBO_JSON` (documented, but not in the table),
`SURVEY_HOSTS` and `SURVEY_GROUPS` in `straumr-tls/tests/pki.rs` (documented nowhere but in the test) do not match. The reads differ as well: `SURVEY_HOSTS`
fails with a bare `unwrap`, and `SURVEY_GROUPS` treats any error, including a value that is not
UTF-8, as "not set" and surveys the default offer.

Resolution rules differ between the variables that are held, too. `STRAUMR_NATIVE_BUILD` and `STRAUMR_EXPECT_XMM` are true
when they exist, so `=0` and the empty string mean yes; `STRAUMR_TEST_ROOT` refuses empty; `STRAUMR_TEST_CPU` treats empty as
an unknown level and panics. The first is written `"1"` three times in `brokkr.toml`, which invites `"0"`.
The document does say "any value".

The table's row for `STRAUMR_TEST_ROOT` says the directory holds `testdata/wycheproof`; `mldsa/vectors.rs`
reads `testdata/mldsa` through the same function.

Fix: rename the three to `STRAUMR_*`; one reader of flags in test-support that takes `1` and refuses all else;
compare the names in the document's table with those in the sources. Enforceable: yes: a textlint on
`env::var` in `crates/*/tests` and `src` outside the owner files is stronger than one on the
prefix, and the script can compare the table.

### T18. A variable that nothing sets
`STRAUMR_EXPECT_XMM` is read in one place and set by no sweep, workflow or script; `CPU.md` tells
that it was used once by hand on a Xeon. `docs/test-environment.md` lists it like the others. The
assertion it guards is that the XMM path is taken when it should be, which `Coverage::expect` in
`levels.rs` now shows for each kernel and level by itself. Looks superseded. If it is still wanted, the
lane `tls-sandybridge-cpu` in `brokkr.toml` is where to set it. That lane passes today on a host
without AES-NI without saying that it showed nothing.

### T19. The nested time limits in CI are tied only by comments
The step limit of 36 minutes stands above the `global-timeout` of 30 in `.config/nextest.toml` in three
workflows, tied by a comment. The comment at each job's `timeout-minutes` says that it is more than its steps
together; added up by hand that holds (109 of 120, 141 of 150, 118 of 120), with two minutes to spare on Linux. The next limit that is raised
breaks it, and the comment describes what then happens: the job is cancelled and the
steps that report are skipped. Enforceable: yes, with a few lines in a script that reads the workflows. YAML
without a parser in Python's standard library is a line-by-line match of `timeout-minutes`, which
the uniform layout allows.

The `check` job of `rust-1.95.yml` has no limits for its steps and none of the comments.

---

## 3. One channel, one implementation

### T20. Three spellings of "this test did not test"
- `SKIPPED: host program X is missing` (`has_peer` in test-support) and, copied in form,
  `SKIPPED: curl has no HTTP/2 support` (`straumr-http/tests/interop.rs`).
- `WHAT: SKIPPED KERNEL (not supported here)` (`report_kernel` in `straumr-tls/src/cpu.rs`).
- `cpu: no rustc here, implied features not compared` (same file).

`scripts/ci_required_tests.py` recognises lines that *start* with `SKIPPED:`, so only the first. Its docstring
says that it "lists the tests that said they skipped something". On a CI runner without a feature the
skipped kernels are in the JUnit file and not in that list, and a required test that skipped one would count as
passed. On a Mac that case is closed another way (`assert_granted_on_a_mac` fails); on the Linux and
Windows runners nothing reports which x86 kernels ran, which is also worth knowing.

Fix: one `skipped(what)` in test-support for all three, one constant prefix, and the script reading
that prefix anywhere in the line. Enforceable: a textlint like `tls-kernel-report-owner`, for all
crates and the word SKIPPED.

### T31. Warnings about duplicate versions go where nobody sees them
**Confirmed from `brokkr man conventions script_check`.** `deny.toml` sets
`multiple-versions = "warn"`, and `check_deps.py` prints `warning: ...` for each. A script check that
passes prints nothing of its own unless its entry has a `note` prefix, and `deps` has none. The
lockfile has four duplicates now (`hashbrown`, `syn`, `windows-link`, `windows-sys`), and a fifth would
appear without a word. `docs/lints.md` lists the duplicate policy among what the gate enforces.

Fix: `note = "warning:"` on the entry (brokkr shows five lines at most), or name the accepted
duplicates in `deny.toml` (`skip`, which is there and empty) and make the rest an error. The second is
enforcement; the first is only visibility.

The same limit of five lines applies to the `release` script: its notes are the order, the notice of a
dirty tree and the sizes, and then all warnings that Cargo gave. Output on stdout is shown first, so two or three
warnings remain and the rest become "and N more". For a check that is run once per release,
print the warnings to a file beside the archives and note the path.

### T33. Errors go to stdout in one script and stderr in the others
`check_deps.py` prints its errors to stdout; the other checks print them to stderr. brokkr shows both on a failure, so
the effect is small. One `report(errors, ok)` in the shared module of T2 settles it.

### T34. An instrument that shares its result channel with its child
The result block is `key=value` lines on stderr, and `Peer::start` gives the loopback peer the same
stderr. The accept loop of the HTTP/2 peer (`peer.rs`, `h2`) answers a failed `accept` with a `note:` and
tries again at once. Out of file descriptors, that is an endless loop at full speed, printing. The bench
`http-idle` allows 4096 connections, and the usual soft limit is 1024 descriptors: the client's openers then
wait up to `SETUP_TIMEOUT` (two minutes) for connections that are never served, while
the peer floods the spool. Predicted, not run.

Fix: the peer ends on an accept error, since the run is over anyway. `straumr-server` has a retry pause
(`ACCEPT_RETRY`) for the case where it is not. Also check `RLIMIT_NOFILE` or
say in the param's help what the number needs. Enforceable: no.

Two checks of that peer (`debug_assert_eq!` on the response plan in `serve` and `answer_h2`), and
the one on the shape of a report key in `Report::put`, are never compiled in: every bench
builds with `profile = "release"`. Make them real checks.

---

## 4. Errors

### T27. The Autobahn runner drops the reason of every failure
**Confirmed by reading.** `run.py` prints, for each case that is not OK, a line with its id and a JSON object that has
`why`, `whyClose` or `violation`. `all.py` captures that output and keeps only lines that
contain `cases run` or `NOT OK`. The JSON line contains `FAILED`, not `NOT OK`, so what an operator
sees is "NOT OK 7.1.3" and no reason. The informational ones disappear as well.

Beside it in `all.py`:
- In the client role the peer is started without looking at its exit. If it dies early, the suite waits
  for a `/done` that never comes, and after 120 seconds `communicate` raises `TimeoutExpired`: a
  traceback that names neither role nor driver, and the output so far is lost.
- The timeout in the server role has the same end.

Fix: print the captured output whole when a run fails; catch the timeout and say which run and what the peer returned.
Enforceable: no, short of a test of the harness against a fake peer.

### T21. Half of all fuzz seeds are the other half
**Confirmed.** `fuzz` in the engine makes its generator with `Rng(seed | 1)`. xorshift
needs a state that is not zero, and this gives one, but seeds 2n and 2n+1 are then the same run. A person
who tries seeds 1, 2, 3, 4 gets three runs and not four, 0 and 1 being equal as well.

Beside it: the default seed is always 1, and `run_all.py` passes it explicitly. As
long as the corpus has not changed, a second run with the defaults repeats the first one. "Corpora are kept ... so short
runs add up" holds only while each run finds something. The seed is not in the message of a
failure either, nor is the result of a seed reproducible: the corpus is read in the order of `read_dir`,
which is up to the file system.

Fix: mix the seed (splitmix64, then guard against zero), take a fresh one by default and print it, sort the
corpus by file name. Enforceable: a unit test that seeds 0 to 100 give 101 different first words. The engine has no
test at all today.

### T22. A fuzz run ends "passed" whether or not it has read its corpus
**Confirmed by reading.** The loop is `while start.elapsed() < time`, and the corpus is a queue
consumed inside it. With slow targets (`gzip` runs each body through two encoders and a decoder, ML-DSA
builds fixtures first) and ten seconds, a grown corpus may not be through when the time is over.
The last line says `passed, N runs, M inputs` and not that inputs were left, and no mutation was then tried
at all. The local corpus of `gzip` is already the largest of the six.

Fix: load the corpus before the clock starts, or report `K of N corpus inputs not reached`. Enforceable: a
test of the engine with a slow target.

### T28. Converters check their input with `assert`, or not at all
- `crates/straumr-tls/testdata/mldsa/convert.py` verifies the SHA-256 of each pinned input with
  `assert`. `python3 -O` or `PYTHONOPTIMIZE` removes it, and with it every other sanity check of
  the file, among them that prompts and answers belong together. No argument gives an `IndexError`.
- `crates/straumr-tls/tools/wycheproof/convert.py` converts whatever commit is checked out, and writes it
  into the headers. All files say `3fa63dd0...` today, as does `NOTICE` twice, but the script has no pin, so a
  rerun from a newer checkout silently mixes or moves them. It also does not remove a file whose name has left
  `INCLUDE`.
- Only `public_suffix_list.py` has both a pin and `--check`.

These vectors decide whether the crypto is right, so a wrong one is worth an explicit refusal. Fix: the
same shape for all three: pinned input, `--check` that compares with the tree, `sys.exit` with a
message. Enforceable: a unit test can compare the commit in each vector file's header with
`NOTICE`, as the one for the suffix list does; the comparison with upstream needs the upstream files.

The input of the ML-DSA converter is the `testdata` directory of a third project (rscrypto), and the test
`mldsa/tests.rs` for RFC 9881 looks for that project under `research/`, which is ignored by git and does not
have it here. So the vectors cannot be rebuilt or that test run from what is documented. `NOTICE` names the primary sources with
commits; the converter should take those.

### T35. A gate message that points at the wrong cause
`check_deps.py` fails with "manifest missing from the Cargo registry source cache" for any locked package
that has not been unpacked. That happens on a fresh machine and after a change of a dependency only other
targets use. The message does not say what to do (`cargo fetch`, which itself is blocked for agents
here). One more sentence.

---

## 5. Policy invented per call site

### T23. Two copies of the fuzz runner, its cargo configuration and its brokkr configuration
**Confirmed.** `devtools/fuzz/run_all.py` and `devtools/fuzz-ws/run_all.py` differ in the name of the
binary and a sentence of the docstring. The two `.cargo/config.toml` have the same flags, target and
comment, apart from the directory name and where the engine is. The two `brokkr.toml` differ in `project`.

If the coverage flags change in one, the other keeps running without the new kind of coverage and says so
nowhere: the engine only checks that there are *some* counters.

Fix: one fuzz package. The reason given for two is where the code came from ("straumr-ws, which has its own package").
`straumr-ws-fuzz` brings tokio and tungstenite, which cost a compile and nothing else. If two must
stay, one `run_all.py` beside `engine/` that takes the package. Note that the `.cargo/config.toml` has to be where
cargo is started, so that copy is forced as long as there are two directories; a script can compare them.
Enforceable: by there being one.

### T24. The fuzz targets are never run by the gate, not even on their own seeds
The gate lints and builds them, and `devtools/` has no `#[test]`. Each target comes with a seed that is
meant to reach the interesting path, and nothing shows that it still does or that the target
does not fail on it. The corpora and the failing inputs are ignored by git and described as
"local generated data", so an input that once found a bug protects nothing after its fix, unless someone
writes a test by hand.

Fix: the engine gets `pub fn smoke(targets)`, which runs every seed and every file of a committed
`regressions/TARGET/` once; each package calls it from one `#[test]`. It costs milliseconds, and needs no
coverage. Enforceable: this is the enforcement.

Parsers of remote bytes that have no target: the SFTP `proto::Decoder` (it has property tests), multipart, forms and
cookies in `straumr-server`, and all TLS handshake messages except the ClientHello and the hybrid shares.

### T25. The lint for injected clocks holds in one crate
`crates/straumr-proxy/clippy.toml` bans `Instant::now` and `SystemTime::now` ("use the injected clock"). It is the only reason why that
file exists, and why the root's 60 entries have to be repeated in it. Other crates inject clocks too (`Clock` in
`straumr-http`, `with_clock` functions in `straumr-server` and `straumr-ws`), and nothing keeps production code from
going round them. Whether the direct calls that exist there are right is for the hunters of those crates.

Fix: put the two bans in the root file, with an `expect` at each owner of a clock, and delete the proxy's file. With it go
the duplicated list, the comparison in `check_workspace.py`, the paragraph in `docs/lints.md` and the entry
`"/clippy.toml"` in the crate's `exclude`. The tests call `Instant::now` a few hundred times: brokkr's textlint can skip test
code by `test_code = "skip"`, which clippy cannot, so a textlint on `crates/*/src/**` is the cheaper form. Enforceable: yes.

`#![deny(clippy::disallowed_methods)]` in the crate's `lib.rs` repeats the workspace's lint table.

### T26. The list of socket options is written by hand, and a name that goes away is ignored
Every entry of `clippy.toml` has `allow-invalid = true`, needed because features and platforms differ. It
also means that a setter renamed by socket2, rustix or Tokio drops out of the ban without a word,
and one that is added is not in it. The comment says "Every option of a socket that can have a peer".

Compared with the locked sources: no entry is dead today. Setters that act on a connected
socket and are not in the list include `set_recv_tos_v4`, `set_recv_tclass_v6`, `set_min_ttl_v4`,
`set_min_hopcount_v6`, `set_freebind_v4`, `set_passcred` and `set_only_v6` in socket2, and `set_ip_recvtos`, `set_ipv6_recvtclass`,
`set_ip_mtu_discover` and `set_socket_passcred` in rustix. Some may be left out for a reason (used before connecting, or not on macOS). The
reason is not written anywhere.

Fix: `check_deps.py` already reads the registry cache. A check that takes every `pub fn set_*` of
those files, and demands each to be banned or in a list of exceptions with a reason, holds both
directions. The one reason that 60 entries repeat could then be generated. Enforceable: yes.

### T36. A rule of the project that nothing checks: Tokio only behind a feature that is off
AGENTS.md: "tokio is allowed only behind an off-by-default feature". `deny.toml` bans rustls, ring, aws-lc and hyper by
name. For Tokio there is no check. All manifests obey today. `check_workspace.py` reads them all, and could
demand for each published crate that `tokio` is optional outside `dev-dependencies` and is not reached from
`default`. Enforceable: yes, about ten lines.

### T37. The feature check runs for one crate of nine
`scripts/check_tls_features.py` refuses names of features that the crate does not have, in the prose and cfgs of
`straumr-tls` alone, for the reason that that crate was cut from a larger one. The probe ran the same
patterns over all other crates, the root README, the changelog, `docs/`, `reference/` and `devtools/`: no wrong name anywhere (the three
hits were placeholders and `straumr-ws/tokio`, whose slash the pattern does not know). So it can cover everything
at no cost. Enforceable: this is it.

---

## 6 and 7. Ambient dependencies, shared state

`check_release.py` sets `CARGO_TARGET_DIR`, `TMPDIR` and more in `os.environ` of its own process and relies
on every later child to inherit them, with `CARGO_ENCODED_RUSTDOCFLAGS` set in the middle of `check`, after the
last `cargo package`. Moving that line up changes what the packages are built with. `run` should take an
environment. Small, one file.

The coverage counters of the fuzz engine are read through references made from raw addresses, on the promise in
a comment that only one thread runs instrumented code. The `gzip` target runs its work on another thread and says that the
caller waits. True, but by care: nothing stops a target from leaving a thread behind. The counters could be
read as `AtomicU8`, which costs nothing here.

---

## 8. Unbounded growth

### T29. Release and publish directories pile up under `target/`, with nothing to tell them apart
**Confirmed.** `target/` has `publish-1` to `publish-7` (about 1.5 GB) and five
`release-check/package-RANDOM`. `reference/releasing.md` asks for a fresh directory for every attempt, for a
good reason that it explains, and says nothing about removing them. `check_release.py` has the rule "Never clean or reuse a previous
run". The names are random, so after two runs nobody can say which directory belongs to which commit or
whether the tree was dirty, except by unpacking a crate.

Fix: name the directory by commit and time (`package-91a6f8c-20261225T0215`, with `-dirty`), write what the
script printed into it, and let the procedure end with removing `target/publish-*`. Enforceable: the name, yes.

### T30. The fuzz corpora only grow
Every input that reaches something new is kept, for ever. An input whose coverage a later one includes is not
dropped, not even one that reaches nothing new when it is read back. With T22 that slowly eats the ten
seconds. A `minimise TARGET` command in the engine that keeps the smallest set for the same coverage.

---

## 9. Secrets

None found. The keys under `devtools/bench/fixtures` and in the test data are made for that, and say so.
`check_deps.py` and the release script print no environment. The workflows use no secrets, check out without
credentials and have `contents: read`.

---

## 10. No longer load-bearing

### T32. `deny.toml`: allowed licences nobody needs, and tables nobody reads
**Confirmed.** The comment says the list has "every licence the locked closure uses", and that LGPL and BSL are left out
because they "appear only inside OR expressions that resolve to MIT or Apache-2.0". The same is true of
three that are in it: `Apache-2.0 WITH LLVM-exception`, `Unlicense` and `0BSD`. All locked packages pass without the
three. So the list allows more than is used, against its own rule, and a crate under the Unlicense alone would get in without
anyone deciding it.

`check_deps.py` fails on a stale *exception* and not on a stale *allowance*. A few lines more: an allowed
licence whose removal changes no verdict is an error. Enforceable: yes.

`[graph]`, `[output]`, `[licenses.private]`, `confidence-threshold`, `highlight`, `workspace-default-features`, `external-default-features`,
`unknown-registry`, `unknown-git`, `skip-tree`, `[sources.allow-org]` are read by cargo-deny alone, and no workflow, script or document
runs it. `docs/lints.md` says so for some. Either a workflow runs `cargo deny check` or the file keeps what the script
reads. As it is, a reader takes `unknown-git = "deny"` for the rule, while the rule is in the script. The script should
refuse a key it does not know.

`PURE_RUST_SYS`, the one part of the policy that names crates, is in the script, and is repeated in
`docs/lints.md`. It belongs in the policy file, or at least should fail when a name in it is not locked. Both are, today.

### T38. Entries, functions and switches without a reader
- `[data.fixtures.tls.*]` in `brokkr.d/benches-pki.toml`, six entries. The crypto benches use
  `[data.tls_identity]`, the comment above them says so, and no param has a `from` that reaches them.
- `main` in the fuzz engine. Both packages call `main_in`. The header of the engine still says that
  `main` "is the command line each package's binary hands its targets to". Rename `main_in` to `main`.
- `/target` and `/.brokkr` in the `.gitignore` of both fuzz packages: the root ignores both names at
  any depth, and the target directory is `../../target/fuzz` by configuration.
- `"/proptest-regressions"` in `exclude` of `straumr-ws` and in `REPOSITORY_ONLY`: there is no
  such directory; the files are `tests/*.proptest-regressions`.
- In the manifests of the CRL fixtures: `fixture`, `leaf_serial`, `leaf_revoked_serial`, `revoked_entry_position`,
  `expect_absent`, `expect_revoked`, and `crl_entries_each` in `chain-crl-covered`. `crl-verify` reads
  only `crl_entries`, the time and the host name; what it expects is in the Rust and in the Lua. Either read them, as
  `chain-verify` reads `expect`, or drop them when the fixtures are next made.
- `knob_tick_fallback_ms` in `http-idle`: the instrument computes `total_timeout.max(1s)`, a formula that
  the client no longer has, reports it as if it were a setting, and the script requires it.
  `knob_ping_interval` and `knob_tcp_keepalive` are the word `off`, printed whatever the configuration
  is. Report what the `Config` holds, or nothing.
- `autobahn/node.mjs` has no caller, no command in a document and no test. `docs/test-environment.md` has one
  sentence that it exists. AGENTS.md demands that such things run under `brokkr`. Make it a
  `[program]` beside `autobahn-suite`, or an interop test (Node is a required peer already, and `straumr-http` has
  `tests/peer.js`), or delete it.
- The timing tests inside `straumr-tls` marked "manual microbenchmark" or "release CPU
  measurement" (`ec/p256.rs`, `ec/p256_field.rs`, `cipher/mod.rs`, `tests/drivers.rs`): written before the script benches, outside
  brokkr's store, comparable with nothing. The one in `cipher/mod.rs` looks covered by `tls-bulk`; for the field arithmetic
  there is no bench.

`http-idle` deserves a second look as a whole. It watches for a bug that is fixed, by a person comparing `timers_armed`
with zero. The contract test's sample even has the old bad value. A test in the gate with a counting `Clock` would hold
that; the clock is there (`clock.rs`).

What tells that these are dead: a search of the whole tree, for all but the last two, which are judgements.

---

## 11. Where the tools run, and what they touch

### T40. `data/` appears in the tree and is not ignored
**Confirmed.** brokkr puts the working directories of a bench under `data/scratch` by default. `.gitignore` does not name it. An empty directory
does not show in `git status`, but an iteration that is running or has crashed does, and releasing starts from
"`git status` has to be empty". Set `scratch = ".brokkr"` for the host, or ignore `/data`.

`sftp-idle` writes `sftp-idle-holders.pid` into the current directory and does not remove it. Under brokkr that is the
iteration's own. Started by hand it is the checkout. It should be a param, or go by a pipe. It then runs
`kill` on the numbers it reads back.

### The rest of 11
- `threads_named` reads `/proc/self/task`, and `running` reads `/proc/PID/stat`: the benches `http-idle` and `sftp-idle`
  are for Linux. They fail elsewhere with a plain "No such file or directory" and no reason. `straumr-bench` is a member, so it compiles
  and lints for Windows and macOS on every CI run, and the crypto and PKI parts do work there. One
  sentence in the error.
- The fuzzers are for x86-64 Linux with glibc by configuration. The configuration says so. The message of the engine when there are no
  counters blames the directory only.
- `.gitignore` has `target`, `research` and `briefs` without a leading slash, so they match at any depth. A module directory `src/target/`
  would never show as untracked. `check_package_files.sources` takes its list from
  `git ls-files --exclude-standard`, so it would not miss the files either. Write `/target`, `/research`, `/briefs`.
- `check_deps.project_files` skips directories called `target`, `reference`, `research`, `briefs` and `notes` at any depth, for the same reason and with the same
  risk: a lockfile or manifest below one is not checked. With T2 the question goes away.
- `target/release-check` and `target/publish-N` are written into cargo's directory by things that are not cargo. `cargo clean` removes verified
  archives, and `brokkr clean` may. brokkr's man page warns about names under `target/`. Verified archives
  that are meant to be kept belong in an ignored directory of the project's own, such as `/release/`.

---

## Lints: what the text rules do not cover

### T39. The rule against citing `notes/` leaves out most of the tooling, where one is
**Confirmed.** `durable-text-never-cites-notes` covers `crates`, `docs`, `reference`, `scripts/*.py` and a few root files.
It does not look at `brokkr.toml`, `brokkr.d/`, `benches/`, `devtools/`, `.github/`, `clippy.toml`, or Python in
crates. The head of `brokkr.d/benches.toml` says: "Each measures one finding of the design hunt's
performance notes". That is a citation of a transient note without its path, so no pattern on `notes/` would find it, and it
leaves the reader looking for "the finding" that `devtools/bench/src/http.rs` and others also speak of. Say what a bench is for in its
own words, and widen the rule's paths.

There is no such rule for `research/`, and `straumr-tls/src/mldsa/tests.rs` reads from there (T28).

### T41. `docs/lints.md` describes 8 of the 20 text rules
**Confirmed.** `brokkr.toml` says "docs/lints.md says what each holds and why". The document names 8 of the 20 text
rules. Missing are `no-constant-cfg-predicates`, `tls-kernel-report-owner`, `ct-barrier-owner`,
`tls-limits-owner`, `tls-record-size-owner`, `tls-codepoint-owner`, `tls-engine-no-expect-set`,
`test-scratch-outside-build-dir`, `test-peer-resolution`, `test-environment-owners`, `diagnostic-facade-owner`,
`sftp-temporary-name-entropy`. Their reasons are good and are in comments in `brokkr.toml`.

One place for the reason: the comment and the `message` in `brokkr.toml`. The document should say that and describe only what is
common (how to write an exception, what is left out on purpose). Enforceable if both are kept: the script compares the names.

### T42. Comments and documents that have gone stale
**Confirmed**, each against the thing it describes:
- `Cargo.toml`, above `[workspace.lints]`: "A crate opts in once it is clean; docs/lints.md lists which have." The document has no
  such list, and `lints_workspace_required` forces all of them.
- `docs/check-time.md`, Measurements: names `dispatched_pow_matches_portable` as one of the two slowest tests that "set the
  floor of the whole test phase". It has since been split into five, as the rules above it ask. The date, host, count
  of tests and seconds are of one afternoon. Point at `brokkr check-history` and drop the table.
- The same file: "none had formed when the sweep was added" about the baseline of the wall time, and a
  list of clippy sweeps that leaves out `http-tokio` and `bench-timing`.
- `benches/pki/crl-verify.lua`, the help of `case` in `benches-pki.toml` and a sample in `benches/tests/pki.lua` name
  `Error::CertificateRevoked`. The error is a certificate refusal with `CertificateReason::Revoked` now, as `pki.rs` has it. The name exists only as a
  TLS alert.
- Both `run_all.py`: "corpus/ under this workspace". The packages are members of the one workspace.
- `reference/releasing.md`: steps and paragraphs for the first release, which was on 2026-12-23. "Plan for the
  first release to stop partway" and step 5 apply only to a new crate now.
- `docs/lints.md` compares with the policies of five other repositories by lint name. Nobody here can check those claims, and they will not
  be updated when those change.

Enforceable: almost none of it, except by not writing such facts down.

### T43. The names of CI's required tests are checked only by CI
`scripts/ci_required_tests.py` has 27 different names by binary and path. All were found in the sources
(two come from a macro or a nested module). A rename fails nothing here; it is noticed on the workflow run
before a release, after a push, on three systems. A local check can look for the last part of each name as
`fn NAME` or a macro argument in the right crate. Enforceable: yes, textual, with the platform tests included, which
the local gate cannot run.

### T44. The scripts themselves are not tested
`check_deps.py` tests its licence parser on every run. The others have nothing that shows they can fail:
`check_workspace.py`, `check_package_files.py`, `check_release.py`, `ci_required_tests.py` (which decides whether a platform counts as tested) and
`ci_doctest_runner.py` (which decides whether a hang is noticed). T1 is what that costs. A `scripts/tests/` with a small broken
workspace and a few JUnit files, run by a script check. 
---

## Suggested order

1. T1, T15, T21, T22, T27, T31: small, and wrong or blind today.
2. One module for the scripts (T2, T3, T33) and into it T4, T5, T6, T17, T19, T36, T37, T43, with tests (T44). That turns most of this report into
   checks.
3. The bench configuration: T7, T8, T12, T14 together, then T9 and the dead entries of T38.
4. One fuzz package with a smoke test in the gate (T11, T23, T24, T30).
5. T25 and T26: one clippy list, derived from the sources of the dependencies.
6. The documents: T16, T41, T42.

## Noticed outside the scope

- `straumr-tls/src/wycheproof/common.rs`, `Fields::parse` percent-decodes the comment, which `convert.py` does not encode. A
  comment with `%41` in it would be shown wrongly. Only in messages.
- `straumr-http/tests/interop.rs` writes its own `SKIPPED:` line, see T20.
