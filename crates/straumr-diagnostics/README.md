# straumr-diagnostics

What the straumr crates report about themselves: typed events with connection IDs,
stages, counts and kinds of errors, and nothing a peer or a setting has put in words.

All of them depend on this crate, and none turns it on. An application does, with a
feature of its own dependency on it. Without one, reporting compiles to nothing.

- `observer` hands every event to one function, set once for the process. It runs on
  the thread that reports, perhaps on several at once, so it must be quick and must not
  call into straumr.
- `log` sends the same events to the application's logger, with the target `straumr`.
  It includes `observer`.

```rust
let _ = straumr_diagnostics::set_observer(|event| eprintln!("{event:?}"));
```
