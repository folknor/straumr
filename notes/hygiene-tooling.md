# Hygiene findings: checks, benches, fuzzers and releases

Everything whose fix lands in what builds, checks, measures, fuzzes and
releases the crates.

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

## TOOL-006 - The host programs of the tests are listed in six places, and the lint has gaps

*From `tooling`; paths relative to the repository.*
*The host programs the tests need are listed in six places.*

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

*From `foundations`; paths relative to `crates/`.*
*The lint for this has gaps.*

`test-peer-resolution` in `brokkr.toml` covers `crates/*/tests/**` and nine
names. Unit tests in `src/` are outside, and so are `sh`, `sleep`, `mkfifo`,
`kill`, `cat`, `id`, which the tests do take from test support. It would hold more as "any
`Command::new("` with a literal in test code". What it would find:
`Command::new("valgrind")` in `straumr-tls/src/mldsa/memcheck.rs`, and in
`devtools/bench/src/sftp/idle.rs` `"sh"` and `"kill"`.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

- `mldsa/memcheck.rs` runs `Command::new("valgrind")` directly. The rule
  `test-peer-resolution` looks only at `crates/*/tests/**`, and its pattern has no
  `valgrind`, so unit tests in `src/` are outside it. `mldsa/tests.rs` and
  `mlkem/tests.rs` do use `straumr_test_support`. `docs/test-environment.md` does
  not mention Valgrind. Widen the paths to `crates/*/src/**` and add the name.

## TOOL-021 - Vectors and fixtures follow different rules of provenance

*From `tooling`; paths relative to the repository.*
*Converters check their input with `assert`, or not at all.*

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

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*Three provenance rules for four sets of vectors.*

| Set | Converter | Input pinned | Output pinned |
|---|---|---|---|
| ML-DSA | `testdata/mldsa/convert.py` | `sources.sha256`, checked | SHA-256 in `mldsa/vectors.rs` |
| Wycheproof | `tools/wycheproof/convert.py` | no; writes the commit into the header | count of cases only |
| ML-KEM ACVP | none, copied (NOTICE) | commits in NOTICE | count of lines |
| `ec-explicit`, PEM fixtures | none | a comment | no |

An edit to an expected value in a Wycheproof file changes no count. A test would
most likely fail, but the edit could as well be made to let one pass, and nothing
marks it. All files name the same upstream commit; nothing checks that either.

Do for all what ML-DSA does: one `testdata/SHA256SUMS`, checked by a script in
`brokkr check`, and the Wycheproof commit pinned in the converter and compared with
the checkout, where it now records whatever `HEAD` is. The converters should live in
one place; one is in `tools/`, one inside the data it writes. `convert.py` for
Wycheproof also does not notice a dirty checkout.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

- `rfc9881_local` (`mldsa/tests.rs`) reads
  `../../research/rscrypto/testdata/mldsa/rfc9881`, a gitignored checkout that is
  not in this tree. `rfc9881_encodings` already pins the same encodings by digest.
  Its three "inconsistent" key files are the only thing it adds, and those are
  covered by constructed cases. Delete it.

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*Where a fixture came from is told for some.*

The PSS certificates have their `openssl` commands in a comment, `testdata/mldsa` and `wycheproof` have converters and hashes. `ec-explicit/`, the
512-bit pair and `p256_pkcs8_openssl_default.pem` have the version or the kind of command only, at the test that reads them. A list
in `testdata/` with the command for each would let somebody make them again. I found every file for this scope in use. Enforce: a script check that each file in
`testdata/` is named in that list and in some source.

## TOOL-023 - Two copies of the fuzz runner, its cargo configuration and its brokkr configuration

*From `tooling`; paths relative to the repository.*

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

## TOOL-028 - The release script sets the environment of its own process, and the fuzz engine trusts one thread

*From `tooling`; paths relative to the repository.*

`check_release.py` sets `CARGO_TARGET_DIR`, `TMPDIR` and more in `os.environ` of its own process and relies
on every later child to inherit them, with `CARGO_ENCODED_RUSTDOCFLAGS` set in the middle of `check`, after the
last `cargo package`. Moving that line up changes what the packages are built with. `run` should take an
environment. Small, one file.

The coverage counters of the fuzz engine are read through references made from raw addresses, on the promise in
a comment that only one thread runs instrumented code. The `gzip` target runs its work on another thread and says that the
caller waits. True, but by care: nothing stops a target from leaving a thread behind. The counters could be
read as `AtomicU8`, which costs nothing here.

## TOOL-030 - The fuzz corpora only grow

*From `tooling`; paths relative to the repository.*

Every input that reaches something new is kept, for ever. An input whose coverage a later one includes is not
dropped, not even one that reaches nothing new when it is read back. With BUG-063 that slowly eats the ten
seconds. A `minimise TARGET` command in the engine that keeps the smallest set for the same coverage.

## TOOL-033 - Benchmarks live in the test suite, superseded by `brokkr bench`

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*
*A measurement and a switch that were replaced.*

`cipher::cpu_seals` is an ignored test that measures sealing for two seconds with
`Instant`, "release CPU measurement". `brokkr bench tls-bulk` replaced it, with a
fixed amount of work and a ranking. Its figures in `CPU.md` "include the unit-test
dispatch instrumentation". It stands at the end of `cipher/mod.rs`, outside a `tests`
module. `STRAUMR_EXPECT_XMM` (finding TOOL-016) belongs to the same run.

Enforceable: a textlint on `Instant::now` in `crates/straumr-tls/src/{cipher,hash}`.

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*
*`cpu_handshakes` is a benchmark in the test suite, superseded by `brokkr bench`.*

`tests/drivers.rs` has an ignored test that runs handshakes for two seconds and prints a rate. `docs/check-time.md`
allows ignored instruments. But `tls-handshake` and `tls-key-exchange` measure whole handshakes with fixed work, params and a
recorded history, under the lock, while this one reports numbers that nobody can compare.
Its one extra is TLS 1.3 with ECDSA P-256 and X25519 alone. Move: a param of `tls-key-exchange` if that is missed, and delete it. `cipher/mod.rs`, `ec/p256.rs` and
`ec/p256_field.rs` have more of the kind, outside of this scope. Enforced by: a textlint for `ignore = "release CPU measurement"`.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*

- `microbench_field_ops` (`ec/p256_field.rs`) and `microbench_group_ops`
  (`ec/p256.rs`), both ignored. `devtools/bench` and `brokkr bench` are the
  instruments now, and AGENTS.md sends benchmarks there. Their instructions use
  raw `cargo`, which is blocked here. The bench suite has no ECDSA, ECDH or RSA
  signing, so the right end is a bench for those and then deletion.

*From `tooling`; paths relative to the repository.*

- The timing tests inside `straumr-tls` marked "manual microbenchmark" or "release CPU
  measurement" (`ec/p256.rs`, `ec/p256_field.rs`, `cipher/mod.rs`, `tests/drivers.rs`): written before the script benches, outside
  brokkr's store, comparable with nothing. The one in `cipher/mod.rs` looks covered by `tls-bulk`; for the field arithmetic
  there is no bench.

## TOOL-035 - What else the tools assume about where they run

*From `tooling`; paths relative to the repository.*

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
  risk: a lockfile or manifest below one is not checked. With TOOL-002 the question goes away.
- `target/release-check` and `target/publish-N` are written into cargo's directory by things that are not cargo. `cargo clean` removes verified
  archives, and `brokkr clean` may. brokkr's man page warns about names under `target/`. Verified archives
  that are meant to be kept belong in an ignored directory of the project's own, such as `/release/`.

## TOOL-040 - The scripts themselves are not tested

*From `tooling`; paths relative to the repository.*

`check_deps.py` tests its licence parser on every run. The others have nothing that shows they can fail:
`check_workspace.py`, `check_package_files.py`, `check_release.py`, `ci_required_tests.py` (which decides whether a platform counts as tested) and
`ci_doctest_runner.py` (which decides whether a hang is noticed). TOOL-001 is what that costs. A `scripts/tests/` with a small broken
workspace and a few JUnit files, run by a script check.
