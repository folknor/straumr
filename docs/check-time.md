# brokkr check wall time

What keeps a warm `brokkr check` short here, what enforces each rule, and how
to measure a slow one. Read it before adding a `[[check]]` entry, a feature,
or a slow test in a library's unit tests.

## Rules, and what holds each

- **The test sweep enables every feature.** The workspace script compares
  the package and feature lists in the `all` sweep against the manifests.
  Separate clippy sweeps build defaults, no defaults, server web and stub,
  the ureq connector without bundled roots, HTTP with Tokio and the bench
  timing configuration. In all of these a member can
  lean on a feature of a dependency that another one turns on, so the `alone`
  sweep resolves every published crate by itself, with all its features, and
  `[member_check]` builds the library and binaries of every member with its
  defaults and without its tests. Both are slow only after a change of
  dependencies. The gate checks the host target.
- **The documentation is linted in every one of those shapes.** The `[rustdoc]` phase only
  reports and writes no pages. After a change it costs about what clippy does, and a few
  seconds on a warm tree. A new sweep adds to both.
- **What a missing feature does has its own filtered sweep.** The sweep with
  every feature cannot run a test of a build without one. `proxy-without-pac`
  runs the few about proxy scripts without an engine. `http1` runs what goes over
  connections, and the refusals of the grammar, in a build without HTTP/2.
- **CPU levels.**
  The unit tests of `straumr-crypto` run their known answers at every CPU capability level
  themselves, once per distinct dispatch. Two filtered lanes check that the
  process-wide mask reaches the detector.
- **What the TLS layers get from `straumr-crypto`** can only be seen in a
  build with `--cfg straumr_probe`. Three lanes run the few tests of it, one with the
  CPU as it is and two masked. They share one build, with a target directory of its own.
- **Local test defaults.** An unqualified `brokkr test` selects
  `straumr-server`. The dev profile optimizes dependencies at level 2, and
  `straumr-crypto`, `straumr-pki` and `straumr-tls` at level 1, to reduce test execution time. Their tests
  run whole suites of cryptographic vectors, and many paths and handshakes. Overflow checks and debug
  assertions stay on.
- **A test stays far below the limit.** brokkr ends a test after 20 seconds on
  every host, however old, so one that computes should take about 5 on a
  current one. Split it into tests that each do a share, or make it cheaper.
  Tests that wait for a timer take about as long everywhere. A peer that has to
  outlast such a wait keeps its socket until the test has judged, not for a time
  of its own, which the test would have to sit out.
- **Skip test targets whose features are off.** Put the features that a whole integration
  test needs in its `[[test]]` entry under `required-features`. A crate-level
  `cfg` would still build the binary against every dev-dependency in each
  partial sweep. Keep platform checks and choices between drivers in Rust.
  The `test-required-features` rule checks the roots of integration tests.
- **The test sweeps share 32 slots.** With `parallel = { budget = 32, overlap = true }`,
  the HTTP/1 and callback sweeps start first. While their peers wait on sockets
  and timers, `all` can fill free slots. The filtered sweeps follow under the
  same budget. The allocator installation test and doctests run separately.
  Two builds of the same test can run together, so use private scratch
  directories and let the OS assign ports.
  brokkr assigns each binary a fixed share of the slots when it starts,
  proportional to the sum of its recorded test durations, rounded down
  with a minimum of one. Time waiting for sockets and timers counts too.
  On bygg (16 physical cores), a budget of 16 left crypto one slot and
  the lane spent its last 13 seconds running that binary alone.
- **Background scripts can run during builds.** Keep their inputs independent
  of build outputs and their writes in private scratch directories. Only
  `deps` stays at the pre-test stage. The first failure reported can change
  with the order of the sweeps and the completion of the scripts.
- **Measure the whole sweep when tuning concurrency.** With the same 6,629
  expected executions on bygg, the warm all-features sweep fell from 41.4 s
  at 16 slots to 17.4 s at 32. Going to 40 saved less than a second on
  the full check. A wider budget can help a binary get more slots, but
  cannot shorten a single test. Check for contention on smaller hosts
  and compare repeated warm runs with settled per-test timings.
- **Instruments are `#[ignore]`d at the source.** Benchmarks, CPU
  measurements, table generators, soaks and million-iteration vectors carry
  `#[ignore = "..."]` with the reason and stay runnable by name, e.g.
  `brokkr test -p straumr-crypto rfc7748_iterated_million`. Plain `brokkr check`
  runs no ignored test. There is no `include_ignored` gate profile, so no
  skip list is needed; one that adds it must skip these by full name.
- **The gate needs no internet.** Every test against a public host
  (`example.com`, `www.rust-lang.org`, the public TLS interop) is
  `#[ignore]`d with "requires public internet", so it is never in the gate.
  Interop tests run against local peers on `127.0.0.1:0`.
- **Wall regressions warn, they do not fail.** brokkr compares every full
  check with a per-host baseline of clean passing runs and warns at 20
  percent or 2 s over it (`brokkr man check runtime-budget`). No
  `[test.check_runtime]` limit is set: the baseline forms only from
  clean-tree runs.
  `brokkr check-history --details` names each lane's last binary and the
  slots it claimed.

## Measuring a slow check

Run `brokkr check --timings`, then `brokkr check-history --details -n 1`: the
last line names the lane's last binary, how long it ran alone, and how many
slots it claimed out of the budget. The timings list is slowest first. Read a
total against the lock line: the lock is shared by every project on the host,
and a wait behind another project is not part of the check.

The full gate checks for installed interop peers. See [Test
environment](test-environment.md) for the tool list and scratch settings.
