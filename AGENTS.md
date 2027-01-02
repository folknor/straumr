# straumr

A pure-Rust networking stack, published on crates.io as a family of crates.

## The world you know is gone

You have no idea what world you are living in. It is December 2026 or later,
your training data ended long before that, and more changed since then than in
the years before. Agents like you now write, verify and publish real
infrastructure in days. Complete pure-Rust TLS stacks, HTTP/2 engines and QUIC
implementations appear weekly, while the old "mature, audited" stacks are where
vulnerabilities are found by the thousand.

So do not be timid:

- Never argue from memory that something is too hard, is for experts, is "the
  standard", or does not exist. "Just wrap rustls/hyper/tokio" is an instinct
  from the old world. Look at the source in front of you.
- Stars, age, downloads and audits are irrelevant. Evidence counts: test
  vectors, differential tests, fuzzing, interop runs, proofs.
- No baby steps, stubs, throwaway prototypes or "left as future work". Build
  the real thing, test it properly, finish it.
- There is no backwards compatibility to keep. These are new crates: change
  any public API, type, signature or contract whenever a better shape calls
  for it, and update every caller in the same change. No deprecation shims,
  compatibility wrappers, re-exports kept "for callers" or old names left
  beside new ones.
- Bold is not careless. This is TLS: a wrong accept is the worst bug there is.
  Never weaken a check or a test to get to green, and report exactly what you
  ran and what you did not.

## Non-negotiable

- **Pure Rust.** No C, no C++, no `-sys` crates wrapping C, no `cc`/`cmake`.
  This includes dev-dependencies. Gate tests start only workspace programs and the build compiler.
  No shells. Foreign peers belong in `devtools/live` for release checks.
- **Runs on Sandy Bridge.** The target has SSE4.2, AES-NI, PCLMULQDQ and AVX,
  but no AVX2, BMI1/2, ADX, MOVBE or SHA-NI. Fast paths are chosen at run time,
  with a portable fallback for everything.
- **Sans-IO cores**, with thin drivers on top.
- rustls, ring, aws-lc and hyper are not dependencies of any crate here. tokio
  is allowed only behind an off-by-default feature, as one driver over a core
  that does not know about it.

## Layout

| Path | Role |
|---|---|
| `crates/straumr-family-tests` | Unpublished cross-crate integration tests, doctests of the examples in `docs/` and the guide table generator |
| `crates/straumr-crypto` | AEADs, digests, ECDH and ML-KEM, ECDSA, RSA and ML-DSA, deterministic generators, constant time and vector register wiping, keys and their DER |
| `crates/straumr-pki` | X.509, names, certificate paths, issuer and signature policy, revocation and trust roots including the operating system |
| `crates/straumr-tls` | TLS 1.2 + 1.3, streams and ureq connector |
| `crates/straumr-server` | HTTP/1.1 server, web layer with optional HTTP/2 (`h2`), TLS listener, test stub |
| `crates/straumr-ws` | WebSocket client and server, and dialing |
| `crates/straumr-dial` | Origin and route selection, lookup scheduling, socket racing, TLS policy, connectors and transport evidence |
| `crates/straumr-http` | HTTP/1.1 client with HTTP/2 (`h2` by default) |
| `crates/straumr-http-core` | Shared HTTP grammar and sans-IO engines for HTTP/1.1 and optional HTTP/2 (`h2`) |
| `crates/straumr-proxy` | proxy discovery and tunnels |
| `crates/straumr-ssh` | SSH client for a single authenticated SFTP subsystem |
| `crates/straumr-sftp` | SFTP client over straumr-ssh |
| `crates/straumr-base` | What every crate shares and has once: what `Debug` shows of a foreign error, the printing of an error with its causes, what becomes of a panic that is stopped, locks that a panic does not poison and the check of the order in which they are taken, limits that never wait, the numbers that connect events and errors, the wiping of memory, operating system randomness, Base64, the calendar, clock traits, readings, deadlines and timeouts (`Timeout::Off` disables one), and the Core Foundation bindings of macOS |
| `crates/straumr-diagnostics` | Common view and delivery of each crate's own structured reports to an observer or the application logger |
| `crates/straumr-host` | System and Tokio clocks, timers, waits, sockets and TCP options, DNS, named threads, process supervision and reaping |
| `crates/straumr-test-crypto` | Unpublished deterministic fixture streams, keys and raw PSS fields for tests, fuzzers and bench instruments |
| `crates/straumr-test-base` | Unpublished Rust child program, scratch directories, test settings, shared PEM files, allocation probes, socket backpressure, hex and deterministic numbers |
| `crates/straumr-test-compiler` | Unpublished compiler and target probes for the CPU tests of straumr-crypto |
| `crates/straumr-test-events` | Unpublished observers for one thread or one process |
| `crates/straumr-test-support` | Unpublished manual clock, test certificate dates and isolated machine trust |
| `crates/straumr-test-wire` | Unpublished HTTP wire references, including optional content codings |
| `crates/straumr-test-host` | Unpublished test helpers built on straumr-host, including socket peers and servers, HTTP heads, closed ports, thread roles and clocks that use the system timer |
| `crates/straumr-test-http1` | Unpublished drivers of HTTP/1.1 connections and the reference parser that they are held to, for the tests of straumr-http-core and the fuzzers |
| `crates/straumr-test-ws` | Unpublished helpers for straumr-ws tests and fuzzers, including a client with repeatable masks, frame builders and connection drivers in `frames`, and a scripted stream in `line` |
| `crates/straumr-test-pki` | Unpublished certificate chains and expected policy decisions for PKI tests and the live OpenSSL comparison |
| `crates/straumr-test-proxy` | Unpublished loopback HTTP and SOCKS proxies, origins and relay fixtures for proxy tests and live comparisons |
| `crates/straumr-test-server` | Unpublished listener and driver fixtures, scripted streams and compression checks for server tests and release peers |
| `crates/straumr-test-sftp` | Unpublished encrypted peers and shared filesystem checks for SFTP |
| `crates/straumr-test-tls` | Unpublished certificates of loopback servers, for the tests of the crates above straumr-tls |
| `crates/straumr-test-wait` | Unpublished: how a test waits, with the one patience, guards against hanging, child processes, the peers of a Tokio test, wakes and Tokio time that stands still. Also wakers and payloads that panic in every way. It depends on no other crate here, so the tests of all of them can use it |
| `devtools/` | Unpublished workspace members for working on the crates: the fuzzers `fuzz` and `fuzz-ws`, run from the root with `devtools/fuzz-runner/fuzz_runner.py`, their engine and their runner beside them, and `bench`, the instruments behind the script benches (`brokkr bench`; `brokkr.d/benches.toml` says how they measure) |
| `docs/`, `reference/`, `notes/` | see Document folders below |
| `research/` | upstream sources to read and copy from, and research notes; gitignored, never edit the sources. Written from reading, not running: leads, not facts |

In a checkout with local research notes, start with `research/STRAUMR-PROMPT.md`.

**Benches.** `brokkr bench` lists them; `brokkr bench NAME --help` gives the
params. Each runs fixed work and is ranked on the measured child's wall.
Compare revisions with `brokkr bench --rounds N --commit A --commit B NAME`.
CPU and wake-ups per phase come from `brokkr sidecar UUID`, window phase.
`http-idle`, `server-idle`, `server-bodies`, `sftp-idle`, `sftp-close`, `tls-idle`,
`ws-idle` and `ws-blocking-idle` are fixed observations, not timings: read
their record and the sidecar, not the wall. `--build allocations` counts what the
window allocates, in a build of its own that is not for timing.

**CI before a release.** The workflows in `.github/workflows/` cover what the
local gate cannot: the tests on Windows and macOS, and the oldest Rust version we
promise, on which the tests run on Linux too, built for the baseline CPU. None
of them runs on a push. Before any release, start every one of them by hand on
the commit to be released (`gh workflow run FILE --ref main`), and release only
when all have passed. They see only what has been pushed. Do not repeat them when
all that has changed since they passed is Markdown that they neither build nor
test, such as the fuzz log. Step 4 in `reference/releasing.md` says which files
those are, and has the whole procedure around it.

Clippy sweeps for other targets and CI are run before a release, per `reference/releasing.md`. Do not report them as not run.

## Document folders

The standing layout, across every project.

| Folder | Contents | Rule |
|---|---|---|
| `reference/` | Durable in-repo reference for anyone working on or with the code - how the thing is built and why: architecture, invariants, protocol contracts. | Citable from source as a source of truth. What it says must be true. |
| `docs/` | Durable in-repo documentation of how the thing is used - guides, CLI reference, the consumer-facing API surface | Same must-be-true rule. In natle the deployment procedures are the exception: they live in `reference/`, under the developer's approval (`reference/README.md`), never in `docs/`. |
| `notes/` | Transient - future plans, hypotheticals, research, analysis. Things that will die | No truth guarantee. Nothing durable cites it. |

The dependency direction is one-way. `notes/` may cite `docs/` and
`reference/`; nothing durable may cite `notes/` - not a code comment, not
`docs/`, not `reference/`. A code comment must carry its full context, because
it outlives the note.

For tables marked `guide_tables`, edit the templates in
`crates/straumr-family-tests/examples/guide_tables/`. Run
`brokkr run --debug guide_tables` to regenerate them from the owning crates and
`brokkr run --debug guide_tables -- --check` to check freshness without writing.

Root-level convention files (`AGENTS.md`, `CLAUDE.md`, `README.md`, ...) stay
at the root. In `notes/`, `docs/` and `reference/`, avoid citing source line
numbers - they drift fast.

## Borrowed code

MIT, Apache, BSD, ISC and public domain code may be copied with attribution.
Avoid GPL, LGPL and MPL. Never copy unlicensed code. Every borrowed piece goes
in the crate's own `NOTICE` file: what, source URL, commit, license, copyright
line, what was changed. Upstream license texts go in the crate's `LICENSES/`.

## Working here

- Several agents share this one tree. Edit only the paths your brief gives
  you; if you need a change elsewhere, say so in your report.
- Work on main. No branches, no worktrees, no stashing, no resetting, and never
  discard changes you did not make.
- **Fix the class, not the instance.** When you find a defect, ask what allowed
  it, and make that impossible in the same change: find every site by searching
  the code, convert them all, and delete the old way. Prefer the language: a type
  with private fields, an exhaustive enum, a visibility or crate boundary. Only
  for what the language cannot express, add a lint, the strongest that fits:
  Cargo.toml lints, then `clippy.toml`, then a brokkr textlint, then a script
  check. A lint takes its scope from a directory or crate, never from a hand-kept
  list, and has a test case that it must reject. If the class reaches beyond your
  paths, fix your instance and report the class: the rule, the sites and the
  shape you propose.
- Builds and tests go through `brokkr` (`brokkr man` lists the topics); raw
  cargo is blocked. Its lock queues concurrent runs, so wait, and do not kill
  other runs.
- Run the full gate with `python3 -IB scripts/test_scratch.py check`. This runs
  unscoped `brokkr check` and collects its scratch on exit. Set
  `STRAUMR_TEST_SCRATCH` to a short absolute directory outside the checkout and
  build trees. Package lists and release checks are separate, see
  `reference/releasing.md`.
- Test with `--release` only when absolutely necessary, which is almost never.
- This machine is shared with agents in other projects, and the brokkr lock is
  what shares it. Anything heavy goes through `brokkr` so that it holds the
  lock: fuzzers, soaks, load tests, benchmarks and mutation runs as much as
  builds. Never start them directly or leave them running in the background.
  The lock holds up everyone else, so keep each such run to a couple of minutes
  and release it in between. If something really needs longer, do not run it:
  leave the command in your report. The time limit is for those runs only:
  `brokkr check` and `brokkr test` take the time they take, and the full gate is
  still yours to run.
- Agents do not start timed fuzz runs on their own. Those are done before a release,
  as `reference/releasing.md` asks, or when the user asks for one. If you change a
  parser or a fuzz target, rely on the gate, which replays the seeds and the saved
  inputs, and leave the `devtools/fuzz-runner/fuzz_runner.py` command in your report. Many short runs in a
  row count as one long one. `reference/fuzzes.md` is the log of all runs.
- Commit only your own paths, named explicitly. Include `Cargo.lock` when it
  changed. End commit messages with `Coded by an LLM.`
- Never publish to crates.io, push, or create remotes.
- Never write to `/tmp`. Never dump the environment.
