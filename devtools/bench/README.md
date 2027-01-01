# Adding or changing a bench

Edit the family table in [catalog](catalog). Each public name has one entry.
Its runner settings, fixtures, parameters, bounds and choices are ordinary
brokkr TOML. The `instrument` keys identify the Rust handler, setup needs,
runtime policy and required report columns. `instrument.when` adds columns
for a particular resolved plan. Bump the version when results stop comparing.

Run `python3 -IB scripts/bench_inventory.py` from the workspace root. This
uses rustfmt and writes the runner tables, Rust child modules under their
owning modules in `src/`, the shared Lua bindings and the default invocation tests.
The workspace check compares those files with a fresh projection. Run
`brokkr bench --test` and `brokkr test -p straumr-bench` for the contracts.
No test runs a bench, so check a bench by running it with `brokkr bench NAME`.

## Inputs and peers

Put combination checks in [rules.py](catalog/rules.py). A rejection expression
uses the flag name with hyphens replaced by underscores. The compiler checks
operand types and emits both Lua and Rust. Use unsigned arithmetic with
positive divisors. The script can calibrate a work amount and must pass it to
`contract.check` and `contract.run`. Omission checks run while the original
parameters are still available. The executable checks the encoded arguments
before setup and identifies TLS keys from their contents.

[peers.py](catalog/peers.py) owns the private roles. Forwarded flags inherit
the public domains and applicable predicates. Declare extra fields there,
referring to the public domain where possible. OS paths stay OS strings.
The parent checks a direct peer command before spawning it. The child checks
again on entry through `--peer`. Keep timeouts on control steps and gaps in
progress. A measured window can run longer than a step.

## Results

Choose a typed handle in [fields.toml](catalog/fields.toml) for a fixed
column. Declare indexed columns in [columns.py](catalog/columns.py) and
script metrics in [metrics.toml](catalog/metrics.toml). Numeric handles
accept numbers. A label stays text even when its value looks numeric.

The final frame is counted and versioned. A v2 column carries a unit and
one of three origins. Asked values describe the plan. Observations come
from counters, clocks or state. Derived values come from arithmetic or
statistics. Comparing an asked value verifies that the child received the
intended plan. Check observed work independently wherever it is available.

The script stores values in `record.child` and metadata by column name in
`record.figures`. Indexed metrics use `record.kv` and `record.kv_figures`.
Historical unframed and v1 children lack the new metadata. A changed
argument spelling can still require separate runs across revisions.

## What a run measures

The catalog declares isolation on each workload. A public run checks the
invocation, prepares its namespace and then starts setup. A network run
re-executes the same process before setup. Its peers inherit the namespace.
The report gives `isolation` as `none`, `linux_net` or `linux_net_mount`.
A missing column in an older record gives no evidence of isolation.

Setup includes local option handling, reading workload inputs, allocating
sample storage, starting peers and warming up. Preflight may already have
read a key to check an identity. Compare setup times only across versions
with the same boundary. A handler consumes `Setup`, opens the window at
the workload's release point and closes it after the last measured action.
Use the duration on `Closed` for rates. Finishing teardown returns the
token required by dispatch. A failed run can abandon an open window.
Never synthesize an end marker for work that did not finish.

Latency ranks use thousandths and round up. Exact samples use a vector or
one atomic slot per claim when callers share a budget. Load generators
merge fixed histograms with 64 subdivisions per power of two. The
`latency_resolution` field distinguishes `exact` from `histogram_64`.
Conditional series can be absent when nothing took that path. Zero is a
real duration.

## Fixtures and comparisons

The HTTP/2 client and server load peers append the nine-byte header from
`straumr-test-wire` in one operation. Earlier versions appended three parts.
The workload, legal frame bytes, validation and measurement window are unchanged,
so the runs remain comparable. The cost of the append itself may differ.

[layout.py](catalog/layout.py) expands the repeated TLS and PKI bindings
and supplies the required staged files to the fixture author. Directory
and seed tokens are stable inputs. A key's reported identity comes from
the actual key. The web-v2 manifest binds the web selector, both key
types and both name counts. Run web-verify separately across the change
to web-v2 because the child now takes `--kind` and `--names`.

For server load and HTTP client workloads with `--tls no`, the default
identity is the sole binding. `--identity all` resolves to one cleartext
arm. Select other identities only with `--tls yes`.

Keep PAC scripts and the compressed road bodies under `fixtures` alongside
the authored inputs. The fixture author does not rewrite those files.
Before changing any road digest in the layout, decode each compressed
file and compare all bytes to the plain fixture. Inventory generation
checks the four digests. The fixture author checks the plain digest
before publishing a new set.

## Failures

The parent emits one escaped diagnostic beginning with `error[class]`.
Lua checks that the class agrees with the exit status. A peer's own
diagnostic begins with `peer-error`. If namespace setup exits unsuccessfully
before re-entry, the script can identify that from the unmatched bootstrap
marker. Signals and older unclassified failures retain the runner's
diagnostics.

| Exit | Class | Where the failure was detected |
| --- | --- | --- |
| 2 | usage | Invalid arguments or plan |
| 3 | unavailable | Platform, build, isolation or host facility |
| 4 | fixture | Fixture read, manifest or identity check |
| 5 | peer | Peer control or unsuccessful peer exit |
| 6 | void | Observation invalidated during the run |
| 7 | workload | Workload execution or evidence check |
| 8 | defect | Instrument invariant or report contract |

The class identifies the detecting boundary. A workload failure needs
investigation before attributing it to a library. In particular a failed
data exchange can race a peer exit.
