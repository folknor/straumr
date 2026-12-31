# straumr-base

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. Our rudimentary fuzzing, with fuzzers in
this repository, is of other crates: no fuzzer targets this one, and of what it reads
only Base64 is reached from one of them.

What every crate of the straumr networking stack does with errors, panics and locks, how it
wipes memory, its Base64 and calendar, and the numbers that connect events and errors, with no
dependencies by default. `unsafe` code is in the wiping and in the Core Foundation bindings for macOS.
The crate reports nothing and starts no threads.

Use this crate directly for randomness and wiping, to mark errors from your own TLS implementation
as described below, or to name the types of the numbers in diagnostic events, which are in `ids`.
The crypto, TLS, HTTP core, HTTP client, server, WebSocket, proxy and SFTP crates also
re-export `WithCauses` at their roots.

## Try-only limits

`Capacity::take` returns a borrowed permit or `Full { limit }` immediately.
Use `take_owned` on an `Arc<Capacity>` for an independent worker. For a static
pool, `reserve` gives a shared lease, charged until its last holder drops it.
Lowering the limit leaves existing permits intact.

## Wiping memory

`wipe::Zeroize` overwrites memory with zeros by stores that the compiler cannot leave out, and
`wipe::Zeroizing` does so to what it holds on drop. Reserve space before filling a buffer with
secrets because growing it can leave a copy in the old allocation.

## Randomness

The optional feature `entropy` has `entropy::OsRng`, which asks the operating system through
[`getrandom`](https://docs.rs/getrandom). On `wasm32-unknown-unknown` the application has to choose a
backend of that crate, or nothing compiles. Use `entropy::EntropySource` to supply a source of your
own, or `entropy::entropy_source` to wrap a function. On `EntropyError`, discard the entire output buffer.

## Printing an error with its causes

An error of straumr describes one layer and has its cause in `source()`. `WithCauses` prints
the whole chain, separated by `: `, for any error:

```rust
fn report(error: &dyn std::error::Error) {
    eprintln!("{}", straumr_base::WithCauses(error));
}
```

Any error in a chain that is not straumr's prints whatever its author wrote.

## An error that the peer explains

An error type returns `SaidByPeer` from `source()` to say that the other end of the connection
gave the reason, as `straumr_tls::tls::Error` does for an alert. Then a driver over any stream,
such as `straumr-ws`, can prefer that to a broken pipe without knowing the type. Give it to the
errors of a TLS of your own to have the same.

## For the straumr crates

The rest is shared between the crates and hidden from the documentation. It can change in any
release:

- `Shown` is the `Debug` of an error that may be anybody's. It shows system I/O errors and
  errors a crate recognizes. An unknown error appears as `(not shown)`. Inside a custom
  I/O error it appears as `..`, preserving the kind, as in `Custom { kind: TimedOut, .. }`.
- `panics` runs what may panic where nobody waits for the panic, and sees to it that of several
  things none is left out because another one panicked. `wakers` wraps the waker of a task for code
  that would not outlive its panic, and `ambient` keeps code of others apart from what a stream
  tells its caller on the same thread.
- `Lock` and `Signal` are a mutex and a condition variable that a panic elsewhere does not turn
  into a panic here. `Ranked` is a mutex with a place in the order in which locks are taken, which each
  crate declares for its own locks with `lock_classes!`. In a build with debug assertions, a lock
  that is taken out of order, or with one of another crate held, ends the process with a message on
  standard error, and so does code of others that would run with one held.
- `base64` writes Base64 into whatever the caller has for it, and reads the canonical form alone.
- `calendar` turns a date into days since 1970 and back, and knows which dates exist.

## License

Dual-licensed under MIT or Apache-2.0, at your option.
