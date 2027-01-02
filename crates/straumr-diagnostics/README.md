# straumr-diagnostics

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. Our rudimentary fuzzing, with fuzzers in
this repository, is of other crates: no fuzzer targets this one.

Structured diagnostics for the straumr networking stack.

The straumr crates emit typed `Event` values carrying the IDs of connections and sessions, stages,
counts, numeric protocol codes, and I/O error kinds. Events carry no
peer-provided text, credentials, URLs, paths, message bodies, or raw errors. The
one file they name is a source file of straumr's own, in `HttpInvariant` of `straumr-http`,
which reports a bug in the HTTP client.

## Features

The default build provides event types, subjects, levels and bounded formatting.
Dispatch compiles away by default. Each producer defines its reports in
its own `telemetry::Event`. Timer, thread and process reports belong to `straumr-host`.

- `observer` -- enables `set_observer`, which hands every event to one
  process-wide function or closure.
- `log` -- forwards every event to the `log` crate with target `straumr`, using
  `Event::level` (`Debug`, `Warn`, or `Error`). Enables `observer`.

## Reading a report

The observer receives a borrowed `EventRef`. Call `event.retain()` to own an `Event` whose clones share its payload. Use
`event.downcast_ref::<straumr_tls::telemetry::Event>()` to borrow a TLS
report or `event.get::<straumr_http::telemetry::Event>()` to copy an HTTP
report. Both return `None` for other producers. The common view exposes
severity, subject, client connection and judgement without a downcast.
`event.fact::<straumr_tls::tls::Negotiated>()` finds the handshake agreement
in client, proxy and server reports.

Reports that wait in a bounded queue stay in order. When it is full, a warning or an
error takes the place of the latest among the least severe reports, unless all are more severe,
and a debug report is dropped. `ReportsOmitted` says how many of each level a queue
has dropped since it last said so. The `source` identifies the queue.

## Usage

Enable a feature on `straumr-diagnostics` in your application's `Cargo.toml`:

```toml
[dependencies]
straumr-diagnostics = { version = "0.0.3", features = ["observer"] }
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
        let _ = sender.try_send(event.retain());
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
