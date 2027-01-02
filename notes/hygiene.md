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

## What goes wrong today

- B1.1: SFTP can take `ssh` from the working directory and give it the password.
- B11.1: SFTP prefers `/usr/bin/ssh` to the PATH that a caller has set, and passwords need a `printenv` in
  one of two fixed places.
- C: a test fails or passes by what is installed here.

## Part A. Files read as text, and ways round the module system

### Scope and method

Searches were `git grep` on 4ee1f08c; line numbers are from that commit. Paths below omit
`crates/straumr-` where it is clear (`tls/src/...` is `crates/straumr-tls/src/...`).
"Packaged" means the file is in the crate that would be published; manifests exclude `/tests`,
and crypto, pki and tls also exclude `testdata`. Symlinks in the tree were not searched for.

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

### A4. Run-time reads of the repository from Rust

| Sites | What | Verdict |
|---|---|---|
| `crypto/src/tests/wycheproof/common.rs:162`, `mldsa/vectors_tests.rs:50` | large vectors, pinned; `STRAUMR_TEST_ROOT` overrides, so a packaged crate can be tested | JUSTIFIED |
| `pki/src/roots/tests.rs:283`, `test-base/src/pem.rs:10` (`TEST_ROOT`) | OS and OpenSSL need a file path | JUSTIFIED |
| `proxy/tests/kde.rs:8` | a config directory | JUSTIFIED |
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

### A8. Not established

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

Not findings: wpad test literals pin `HostFile::path` on purpose; the proxy helper and SFTP environment allowlists serve different programs.

### B3. One channel, one implementation

Searched: `print!`/`eprint!`/`dbg!`/`io::stderr`, `log::`/`tracing::`, every `telemetry.rs`.

Production output is clean. What matched is test, probe or generator code (`crypto/src/cpu.rs`, `probe.rs`, `point.rs` table generator, `memcheck.rs`, `proxy/src/pac/engine/cfnetwork.rs:705`) and the deliberate stderr of the lock order check (`base/src/lock/order.rs`). Levels are typed per event and consistent where read (peer-caused Debug, local shortage Warn, invariant Error), and events carry connection, server or binding numbers.

### B4. Errors

Searched: `let _ =` (`let_underscore_must_use` is denied), `.ok()`, `map_err(|_|`, `assert!`/`panic!` reachable from public functions, `abort`.

Swallowed errors seen are reasoned (`sftp/src/driver/tokio.rs:283-308` expects, typed reasons behind `map_err(|_|`). Aborts are exhaustion or invariant only. `Router` mounting panics on developer input and has `try_mount`.

### B5. Policy invented per call site

Searched: retry constants and loops, `Interrupted`, backoff, each crate's configuration validation, zero semantics.

Shared and good: `straumr_base::time::Backoff`, `straumr_host` pacing and `Budget`, zero semantics documented per setting in docs/timeouts-and-errors.md.

#### B5.2 Five validation shapes
- http `Config::validate -> Result`, server `InvalidSetting`, proxy `Vec<ConfigIssue>`, sftp `InvalidConfig`, tls `ConfigError`. Each is typed and refuses unknowns; the difference is when and how many problems are reported. Recorded as a finding, but I do not propose unifying them: the shapes follow what each can check. Not mechanically holdable.

### B6. Ambient dependencies

Searched: `SystemTime::now`, `Instant::now` (marked `// real-time:` and held by textlints), randomness (`_with_rng`, sources injectable), IDs (`base/src/ids.rs` owns), `env::`, `current_dir`.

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

### B9. Secrets in diagnostics

Searched: hand-written and derived `Debug` on configuration, credential and request types; event fields; error `Display`.

Solid: http request and response `Debug` hide values and URL, proxy credentials print `***`, proxy addresses the scheme only, events carry no peer text, sftp `metadata()` omits ssh text.

#### B9.1 SFTP password in the child environment
- `crates/straumr-sftp` askpass (README "Credential handling"): readable by the same user and root, and inherited by `ssh` descendants. Documented. With 1.1 it reaches a program taken from the working directory. Shape: fix 1.1; longer term hand the answer over a descriptor or socket to an askpass of our own. Not mechanically holdable beyond tests.

### B10. Code no longer load-bearing

No finding. Searched: `#[expect(dead_code)]`/`allow(dead_code)` (each has a live reason), Cargo features and their users (`legacy-digests` by proxy, pki `test-support`), scripts against brokkr.toml, workflows and reference/releasing.md (each referenced; `notes_entries.py` is imported by `test_checks.py` and is the tool for notes with numbered entries, of which none is left since 2027-01-01), "deprecated", "compat", "legacy". I did not look for unused public items, which the compiler does not report.

### B11. Assumptions about the host

Searched: absolute path literals, `cfg!(unix|windows|target_os)` sites that pick paths, `/proc`, `/sys`, `/etc`, `temp_dir`, `available_parallelism`/`num_cpus` (none in production), locale, timezone, writes by scripts and fuzzers.

#### B11.1 SFTP assumes FHS paths
- `crates/straumr-sftp/src/ssh/resolution.rs:37-45`: `/usr/bin/ssh` first, even when `.environment()` replaced PATH; only `program()` overrides it.
- `:124`: `printenv` only at `/usr/bin/printenv` or `/bin/printenv`; on NixOS neither exists (inferred), and password auth is refused with `NoBuiltInAskpass`.
- `crates/straumr-sftp/tests/suite/openssh.rs:45` repeats `/usr/bin/ssh`.
- Shape: our own askpass answer mechanism (no external program), and let an explicit `environment` PATH beat the fixed path. Enforce: tests with a relocated layout; textlint on `"/usr/` in production with named owners.

#### B11.5 Known root locations and other fixed Unix paths (deliberate)
- `crates/straumr-pki/src/roots/installed/plan.rs:12-60` (none on Windows, with the reason), `proxy/src/system/posix/desktop.rs:64` (`/etc/xdg`), `proxy/src/error/script.rs:323-325` (hostname and resolv.conf). Each follows a convention and fails visibly. `devtools/bench` is Linux only and fuzzing x86_64 Linux only, as are `fcntl` in `fuzz_runner.py:313` and `notes_entries.py:21` (module import there, so it does not load on Windows; inferred).

#### B11.6 Writes outside a build directory
- `crates/straumr-server/src/local.rs` leaves `.NAME.straumr-lock` beside a socket for good (documented; the owner is the application's directory).
- `scripts/check_release.py:34,270-272` writes to `ROOT/release` with its target dir inside (deliberate, gitignored).
- Fuzzers write `corpus/`, `artifacts/` and worker checkpoints under `devtools/fuzz*`; `ci_required_tests.py` under `target/`. Owned locations; no change proposed.

### Outside the questions

#### BL.1 The SFTP program search reports a cwd-relative hit like any other
`ResolvedProgram` from a relative PATH entry is indistinguishable from a system one, and no event says which `ssh` was chosen (no such variant seen in `sftp/src/telemetry.rs`; not read exhaustively). Useful even after 1.1.

### Not done

No builds, tests, brokkr or cargo. `include_str!`, `#[path]` and repository-reading tests are left to the other agent. research/ and target directories were not searched.

## Part C. Programs of the host that tests start

Added by the orchestrator, from `git grep` at 4ee1f08c. `HostTool` in `crates/straumr-test-base/src/tools.rs`
handles the lookups listed in C1. On Unix a missing program fails the test, on Windows the
test says that it skipped. The remaining peer cases use ssh, sshd,
sftp-server and ssh-keygen.

### C1. Every use of `HostTool`

| Program | Uses | Sites |
|---|---|---|
| Sh | 10 | `sftp/src/driver/blocking/tests.rs:218`, `sftp/src/driver/tokio.rs:926`, `sftp/src/driver/tokio/child.rs:169`, `sftp/src/process/collection_tests.rs:50,80`, `sftp/tests/suite/common/process.rs:30,103,133`, `sftp/tests/suite/common/shell.rs:11`, `sftp/tests/suite/interop.rs` |
| Ssh | 12 | `sftp/tests/suite/openssh.rs:38,71,402,602,697,808,887,918,1003,1022,1061`, `sftp/tests/suite/windows_openssh.rs:10` |
| Mkfifo | 1 | `sftp/tests/suite/openssh.rs:1090` |
| Sleep | 2 | `sftp/src/driver/blocking/tests.rs:43`, `sftp/src/driver/tokio/child.rs:213` |
| Cat | 2 | `sftp/src/driver/blocking/tests.rs:124`, `sftp/src/driver/tokio/child.rs:278` |
| SshKeygen | 3 | `sftp/tests/suite/openssh.rs:359,727`, `sftp/tests/suite/windows_openssh.rs:27` |
| Sshd | 3 | `sftp/tests/suite/openssh.rs:339,393`, `sftp/tests/suite/windows_openssh.rs:38` |
| Id | 1 | `sftp/tests/suite/openssh.rs:303` |
| Nc | 1 | `sftp/tests/suite/openssh.rs:386` |
| True | 1 | `sftp/src/driver/tokio/child.rs:238` |
| Valgrind | 1 | `crypto/src/memcheck.rs:157` |

### C2. Shells and scripts

`HostTool::Sh` above, and scripts that are written to disk or run by name:
- sftp `tests/suite/on_tokio/process.rs:17`, `tests/suite/openssh.rs:373`

Use `straumr_test_base::program::install` with `Action` for product arguments and
`program::fifo` for named pipes. The libtest child filter is for re-running tests.

### C3. Real programs as the other side

Migrate the remaining unregistered cases in `devtools/live/src/required.rs`.
Follow `devtools/live/README.md` for ownership, capture and commands. For each old test
list the observation retained in the gate and the real peer case. Keep fresh key acceptance
live. For SFTP preserve the protocol
outcomes over our own SSH client, including the OpenSSH 10.7 run of straumr#245.
24 adds the live run against named versions to `reference/releasing.md`.

### C4. Tools

- `crypto/src/memcheck.rs:157` starts Valgrind, by hand only. It is not in the gate and stays.

## Part D. Per-agent tasks

Give one numbered brief to one agent. The decisions at the top govern every brief.
Start by finding the current callers, including indirect ones. The counts at 4ee1f08c are search aids. For each B finding,
verify the behaviour before changing it. If it has gone away, report the evidence. Where a proposal
would change a public policy, identify the choice and its consequences before treating it as settled.

### Tickets

Each agent reads the tickets of its brief first (`bz show N`). A ticket is not part of a brief unless it
says so here.

| Ticket | Briefs | What it means for them |
|---|---|---|
| straumr#26 | all, 24 | All three CI workflows failed to build on 2026-12-31. Best fixed before the briefs move test targets, or old failures and new ones cannot be told apart. |
| straumr#33 | none | Threads that stay behind on Windows while a descendant holds the pipes. Ends with straumr#251. |
| straumr#95 | 24 | What the next macOS run has to show of the server. It names tests and files. |
| straumr#240 | none | Its second half, how the messages of `ssh` are collected, ends with straumr#251. |
| straumr#245 | 02, 10, 24 | The run against OpenSSH 10.7 belongs in the live run. |
| straumr#246 | 24 | What the changelog misses. Include the proxy event `ProxyHelperSelected` and `HelperDirectoryIndex`, and API changes by 17-23. |
| straumr#251 | 10, 22 | Our own SSH client in place of the system's `ssh`. Takes out most of 10 and all of 22. |

### One order for this plan and the SSH client

From the review of both plans on 2027-01-01 (Codex, write-l4), attached to straumr#251. "SSH" and a number is a step of
`ssh-design.md`. The phases show what waits for what. Nobody has to idle.

| Phase | Side by side | Before the next one |
|---|---|---|
| A. Baseline | 24 takes stock of targets, peers, gate and release rules, and makes a release without straumr-sftp possible. #26. 01-04 settle their interfaces. | One writer named for each shared manifest, script, gate file and guide |
| B. Contracts | SSH 1 with 10 and 21. 02 designs the recorder with SSH. 03, 04. 13-15 begin | Write and read accounting, waits, signer wake, test entry, recording format |
| C. Parts | SSH 2. 06-12 as soon as their fixtures, CPU work and helpers are there. | SSH's work in crypto goes in turn with 06, in the fuzzers with 04. The new crate is in the gate from its first commit |
| D. Transport | SSH 3, then 4. 18. 23 after 11, on its own. 13-15 end | The recording with RSA and GCM. The clock changes of 21 |
| E. Services | SSH 5. 17 after 18 and 07. The rest of 21. | |
| F. Preparation | SSH 6. 10 ends. 13, 15 and 24 prepare what replaces the SFTP benches, family tests and CI rules | Both drivers and every behaviour that survives are shown to work |
| G. Switch | SSH 7, with one owner for everything that it touches | Old constructors, process code, fixtures and required tests go together |
| H. End | 16 ends against the final constants. 24 retires HostTool and ends. SSH 8 and 02 finish the live runs | |

The gate that 24 promises, without any program of the host, cannot be there before phase G.

### Corrections to the briefs

From the same review. **They win over the briefs below**, so read the row of your number with your brief.

| Brief | Correction |
|---|---|
| 02 | Three things are kept apart: replay of bytes, decoding by an independent reader, and the behaviour of a running peer. A recording cannot show that OpenSSL accepts a key that we made just now. Such cases stay live. List what each replaced test showed |
| 13, 14, 24 | One writer for each file, `test_checks.py` and `check_workspace.py` above all |
| 16 | 16 waits for the last SFTP constants |
| 18-21 | 18 before 16, 17 and 21. An error keeps its kind and the system's cause where host wraps it |
| 22 | Stays dropped. The choice of an askpass mechanism named under "Production behaviour" is gone too |
| 24 | Package checks are not in `brokkr check`: name the gate, the package checks and the release checks apart |

### Dispatch and ownership

- Sweeps overlap since 996bf622, so tests of several targets run at the same time. Keep ports ephemeral and
  scratch private to each test process. A background script check may neither read what a build writes nor
  change what it reads.
- Start 01-04 together. Once 01 gives the child program interface and 02 gives the replay
  interface, dispatch 06-12 by crate. They can prepare cases while the helpers are being built.
  Run 12-15 on separate paths alongside them. Finish 16 after the SSH switch.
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
| 10 | sftp and the family SFTP peer, with SSH 6 | Exercise both drivers over the SSH adapter. Repeat the lost final write and early first byte cases of `suite/wire/queue.rs` at every tag split with control traffic, short writes, retries, cancellation and EOF. Preserve the blocking state tests. Use `--cfg straumr_sftp_peer` and `straumr_sftp::test_peer::{blocking,tokio}` for direct streams. Coordinate the caller and gate switch with SSH 7, which removes the public constructors, process code, process tests and family binary. Keep the ordinary build absence test. |

The live cases of 10 wait for our SSH client. Run all 34 `sftp.*` IDs in `devtools/live/src/required.rs`
against OpenSSH through that client, including 10.7 (#245, procfs with `-O allow-procfs`, and test
the new trust policy for nonstandard ports). The gate counterparts have the ID suffix in
`suite/interop.rs`, `suite/upload_mode.rs` (module `filesystem_modes`), or `suite/on_tokio/{server,local_files}.rs`.
The exception is `transfers_resume_after_the_server_is_killed`, split into
`transfers_resume_after_the_peer_stops` (retain) and `a_killed_server_reports_its_signal` (process only).
Keep the short final download case in `hostile/downloads.rs` when the process version goes.

### Remaining repository checks and documentation

**13. SFTP over the SSH client (SSH 7).** Add workloads for SSH setup and
subsystem acceptance, encrypted transfers, idle connections and channel shutdown
with outstanding traffic or a peer that does not finish. Cover both drivers and
concurrent sessions. Keep the direct stream workloads separate. Their pending
file CLOSE replies cannot show SSH shutdown deadlines or transport cleanup.
Update the catalog, scripts and result contracts together. Keep measurements
outside tests.

**15. Family tests at the SSH switch.** With SSH 6 prepare the cross-crate error,
log level and event subject checks for the new SSH client. At SSH 7 replace the cases
for `Error::Spawn`, `ProgramChoice`, pipes, child exit and `ProcessOwner::SftpSession`
in `crates/straumr-family-tests/tests/{family/errors,log,subjects}.rs` with the
surviving behaviours. Keep the stream checks in `entropy.rs`, `interrupted.rs` and
`settings.rs` working across the switch. Coordinate with 10 on the peer and its tests.

**16. SFTP guide tables after the SSH switch.** Once the client has its final
constants, add its tables in `docs/timeouts-and-errors.md` to the family example
`guide_tables`. Supply the named tables from the SFTP defaults and mark their regions
like those of the other crates. Keep the SFTP timeout ceiling separate from
`MAX_WAIT`. Run `brokkr run --debug guide_tables` and verify a repeat with
`brokkr run --debug guide_tables -- --check`.

### Production behaviour

These are proposed work packages. The decisions at the top do not settle the choice of an
askpass mechanism, a PAC engine or a new public API. Keep those choices separate from the
test conversions so they can be reviewed on their own merits.

**22. Password delivery - dropped (B9.1, B11.1).** straumr#251 logs in by itself and needs no askpass.

### Integration and acceptance

**24. Gate and release - brokkr configuration, common script tests, CI,
remaining test-base lookup and release reference (A2, A8, C1-5).** Start by
recording current targets, gate commands and foreign peers. Finish after the other owners
hand back their paths.
Use `python3 -IB scripts/test_scratch.py check` for per-run cleanup, with a short
`STRAUMR_TEST_SCRATCH` parent outside the build and checkout. Give CI the same run
directory lifetime. The scratch lint covers Cargo temporary paths but misses
`std::env::temp_dir()` outside the scratch owner. One SFTP test passes it twice
as a directory argument. Resolve those with the SSH switch before tightening the lint.

1. Reconcile every C1 and C2 entry and search for launches outside HostTool. Remove obsolete
   discovery, skip logic and gate installation steps. Keep build tools, script checks, manual
   instruments, benches and live peers distinct. Verify tests with peer tools absent and with
   controlled stand-ins that report any attempted launch. Check platform-specific paths too.
3. Run the full brokkr gate, including seed replay, doctests and package checks. Compare
   discovered cases with the initial inventory. Record platform or package checks that could
   not run locally. Document the separate pre-release live matrix with versions, commands,
   expected coverage and explicit recording refresh steps. A replay pass is no evidence of a
   live run.

B5.2, B7, B10 and B11.5-6 describe intentional differences or no finding. A6 and the unchecked
areas in A8 and B are limits on the audit. They do not authorize unrelated rewrites.
