# Adding or changing a bench

Edit the family table in [catalog](catalog). Each public name has one entry.
Its runner settings, fixtures, parameters, bounds and choices are ordinary
brokkr TOML. The `instrument` keys identify the Rust handler, setup needs,
runtime policy and required report columns. `instrument.when` adds columns
for a particular resolved plan. Bump the version when results stop comparing.

Run `python3 -IB scripts/bench_inventory.py` from the workspace root. This
uses rustfmt and writes the runner tables, the Rust modules in
`src/generated`, the shared Lua bindings and the default invocation tests.
The workspace check compares those files with a fresh projection. Run
`brokkr bench --test` and `brokkr test -p straumr-bench` for the contracts.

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
