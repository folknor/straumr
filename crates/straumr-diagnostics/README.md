# straumr-diagnostics

Structured diagnostics for the straumr networking stack.

The straumr crates emit typed `Event` values carrying the IDs of connections and sessions, stages,
counts, numeric protocol codes, and I/O error kinds. Events carry no
peer-provided text, credentials, URLs, paths, message bodies, or raw errors. The
one file they name is a source file of straumr's own, in `Event::HttpInvariant`,
which reports a bug in the HTTP client.

## Features

The default build provides event types, subjects, levels and bounded formatting.
It compiles out dispatch and excludes the thread launcher and process supervisor.

- `threads` enables the shared thread launcher. Thread roles and startup
  failure events remain available in the model for all builds.
- `process` enables shared child supervision for SFTP and proxy discovery, including
  Unix error handling and Linux process descriptors through `rustix`.
  Reserve a reaper before spawning. The returned `Supervised` owns cleanup
  even on setup failure. It remembers an exit, lost ownership or a wait
  error, and never signals a child known to have exited or been reaped.
  The two crates share the child limit and the reaper thread.
- `tokio` adds asynchronous output draining and exit notification. Linux
  uses a process descriptor when available. The Unix fallback listens for
  child signals alongside a timer. Other platforms use the timer alone.
- `observer` -- enables `set_observer`, which hands every event to one
  process-wide function or closure.
- `log` -- forwards every event to the `log` crate with target `straumr`, using
  `Event::level` (`Debug`, `Warn`, or `Error`). Enables `observer`.

## Usage

Enable a feature on `straumr-diagnostics` in your application's `Cargo.toml`:

```toml
[dependencies]
straumr-diagnostics = { version = "0.0.2", features = ["observer"] }
```

Register an observer once before starting drivers. It runs synchronously on the
emitting thread, may be called concurrently, and must be quick, never panic, and never have straumr do
any work, such as a request: hand that to a thread or task of your own. The same goes for a logger with
the `log` feature. The one exception is a synchronous proxy lookup, and
[the guide](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md#process-wide-diagnostics-straumr-diagnostics)
has the whole rule:

```rust
use std::{sync::mpsc, thread};
use straumr_diagnostics::Level;

let (sender, events) = mpsc::sync_channel(1024);
straumr_diagnostics::set_observer(move |event| {
    if event.level() != Level::Debug {
        // Without waiting: one that finds no room is lost.
        let _ = sender.try_send(event);
    }
})
.expect("the only observer");
thread::spawn(move || {
    for event in events {
        eprintln!("{event:?}");
    }
});
```

[Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md)
says how these events relate to those of `straumr-server`.

## License

Dual-licensed under MIT or Apache-2.0, at your option.
