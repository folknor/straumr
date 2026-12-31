# straumr-host

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. Our rudimentary fuzzing, with fuzzers in
this repository, is of other crates: no fuzzer targets this one.

Named threads and bounded child process supervision for the straumr crates.
`NamedThread` assigns the role and reports startup failure. Observers can
read the typed payload with `event.get::<straumr_host::telemetry::Event>()`.

## Features

- `process` enables shared child supervision for SFTP and proxy discovery, including
  Unix error handling and Linux process descriptors through `rustix`.
  Reserve a reaper before spawning. The returned `Supervised` owns cleanup
  even on setup failure. It remembers an exit, lost ownership or a wait
  error, and never signals a child known to have exited or been reaped.
  The two crates share the child limit and the reaper thread.
- `tokio` adds asynchronous output draining and exit notification. Linux
  uses a process descriptor when available. The Unix fallback listens for
  child signals alongside a timer. Other platforms use the timer alone.
- `observer` enables the shared straumr observer and the supervision tests
  that require event delivery.

## License

Dual-licensed under MIT or Apache-2.0, at your option.
