# straumr-diagnostics

Structured diagnostics for the straumr networking stack.

The straumr crates emit typed `Event` values carrying connection IDs, stages,
counts, numeric protocol codes, and I/O error kinds. Events carry no
peer-provided text, credentials, URLs, paths, message bodies, or raw errors. The
one file they name is a source file of straumr's own, in `Event::HttpInvariant`,
which reports a bug in the HTTP client.

## Features

All networking crates depend on `straumr-diagnostics` with no features enabled.
Without a feature enabled in your application, this crate has no dependencies
and event dispatch compiles away.

- `observer` -- enables `set_observer`, which hands every event to one
  process-wide function.
- `log` -- forwards every event to the `log` crate with target `straumr`, using
  `Event::level` (`Debug`, `Warn`, or `Error`). Enables `observer`.

## Usage

Enable a feature on `straumr-diagnostics` in your application's `Cargo.toml`:

```toml
[dependencies]
straumr-diagnostics = { version = "0.0.1", features = ["observer"] }
```

Register an observer once before starting drivers. It runs synchronously on the
emitting thread, may be called concurrently, and must be quick and never panic
or call back into straumr:

```rust
use std::io::Write;

let _ = straumr_diagnostics::set_observer(|event| {
    let _ = writeln!(std::io::stderr(), "{event:?}");
});
```

[Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md)
says how these events relate to those of `straumr-server`.

## Printing an error with its causes

An error of straumr describes one layer and has its cause in `source()`. `WithCauses` prints
the whole chain, separated by `: `, for any error, with no feature enabled:

```rust
fn report(error: &dyn std::error::Error) {
    eprintln!("{}", straumr_diagnostics::WithCauses(error));
}
```

The straumr crates export it at their root, except `straumr-http-core` and `straumr-time`.
Unlike an event, a chain can hold text of others: any error in it that is not straumr's prints
whatever its author wrote.

## An error that the peer explains

`SaidByPeer` is no event. An error type returns it from `source()` to say that the other end of
the connection gave the reason, as `straumr_tls::tls::Error` does for an alert. Then a driver over
any stream, such as `straumr-ws`, can prefer that to a broken pipe without knowing the type. Give it
to the errors of a TLS of your own to have the same.

## License

Dual-licensed under MIT or Apache-2.0, at your option.
