# brokkr check wall time

What keeps a warm `brokkr check` short here, what enforces each rule, and how
to measure a slow one. Read it before adding a `[[check]]` entry, a feature,
or a slow test in a library's unit tests.

## Rules, and what holds each

- **The test sweep enables every feature.** The workspace script compares
  the package and feature lists in the `all` sweep against the manifests.
  Separate clippy sweeps build defaults, no defaults, server web and stub,
  and the ureq connector without bundled roots. In all of these a member can
  lean on a feature of a dependency that another one turns on, so the `alone`
  sweep resolves every published crate by itself, with all its features, and
  `[member_check]` builds the library and binaries of every member with its
  defaults and without its tests. Both are slow only after a change of
  dependencies. The gate checks the host target.
- **What a missing feature does has its own filtered sweep.** The sweep with
  every feature cannot run a test of a build without one. `proxy-without-pac`
  runs the few about proxy scripts without an engine.
- **CPU levels.**
  The TLS unit tests run their known answers at every CPU capability level
  themselves, once per distinct dispatch. Two filtered lanes check that the
  process-wide mask reaches the detector.
- **Local test defaults.** An unqualified `brokkr test` selects
  `straumr-server`. The dev profile optimizes dependencies at level 2, and
  `straumr-tls` at level 1, to reduce test execution time. Its tests run
  whole suites of cryptographic vectors. Overflow checks and debug
  assertions stay on.
- **A test stays far below the limit.** brokkr ends a test after 20 seconds on
  every host, however old, so one that computes should take about 5 on a
  current one. Split it into tests that each do a share, or make it cheaper.
  Tests that wait for a timer take about as long everywhere.
- **The test binaries run concurrently.** `parallel = { budget = "cores" }`
  on the sweep. Without it cargo runs the binaries one after another, and the
  test phase is the sum of every binary's slowest tail. The budget follows the
  host's physical cores rather than naming one machine's number.
- **A lane ends on its pole.** brokkr fixes each binary's slot claim when it
  starts, in proportion to its recorded serial cost (`brokkr man sweeps`, the
  parallel section). A library's unit tests cannot be split into targets: the
  lever is making a slow test cheaper, or moving one that needs only the
  public API into an integration target. Raising the budget past the cores
  does not move a pole.
- **Instruments are `#[ignore]`d at the source.** Benchmarks, CPU
  measurements, table generators, soaks and million-iteration vectors carry
  `#[ignore = "..."]` with the reason and stay runnable by name, e.g.
  `brokkr test -p straumr-tls rfc7748_iterated_million`. Plain `brokkr check`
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
  clean-tree runs, and none had formed when the sweep was added.
  `brokkr check-history --details` names each lane's last binary and the
  slots it claimed.

## Measuring a slow check

Run `brokkr check --timings`, then `brokkr check-history --details -n 1`: the
last line names the lane's last binary, how long it ran alone, and how many
slots it claimed out of the budget. The timings list is slowest first. Read a
total against the lock line: the lock is shared by every project on the host,
and a wait behind another project is not part of the check.

## Measurements

Host `bygg` (16 cores, 32 threads), 2026-12-20, dirty tree.

| shape | test phase | check | tests |
|---|---|---|---|
| fallback, one `--all-features` sweep, serial binaries | 4m13s | about 4m20s | 2801 passed |
| `all` sweep, `parallel = { budget = "cores" }` | 27.2s | 34.6s | 2801 passed |

After the change the lane's last binary was the `straumr-tls` library, 27.1 s,
alone for 5.8 s on 7 of 16 slots. Its slowest unit tests were
`bignum::safegcd::tests::matches_fermat_on_edges_and_random` (13.9 s) and
`bignum::boxed_montgomery::tests::dispatched_pow_matches_portable` (6.9 s);
those two set the floor of the whole test phase.

The full gate checks for installed interop peers. See [Test
environment](test-environment.md) for the tool list and scratch settings.
