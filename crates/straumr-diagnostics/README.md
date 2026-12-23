# straumr-diagnostics

What the straumr crates report about themselves: typed events with connection IDs,
stages, counts and kinds of errors, and nothing a peer or a setting has put in words.

The networking crates depend on this crate and leave reporting off. Enable it
with a feature on the application's own dependency. Without one, dispatch
compiles away.

- `observer` hands every event to one function, set once for the process. It runs on
  the thread that reports, perhaps on several at once. It must be quick and must
  never panic or call into straumr.
- `log` sends the same events to the application's logger, with the target `straumr`.
  It includes `observer`.

```rust
use std::io::Write;

let _ = straumr_diagnostics::set_observer(|event| {
    let _ = writeln!(std::io::stderr(), "{event:?}");
});
```
