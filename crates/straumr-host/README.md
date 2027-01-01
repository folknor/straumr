# straumr-host

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. Our rudimentary fuzzing, with fuzzers in
this repository, is of other crates: no fuzzer targets this one.

Timers, waits, sockets, named threads and bounded child process supervision for the straumr crates.
`NamedThread` assigns the role and reports startup failure. Observers can
read the typed payload with `event.get::<straumr_host::telemetry::Event>()`.

Clocks, timers and threads are at the root. Each other role is a module: `stream`, with `stream::transport` for whoever
makes a blocking transport, `socket`, with one Unix stream each for Tokio and async-io, `dns`, `process`, `failure` and `telemetry`.

## Clocks and timers

The time types and clock traits live in `straumr_base::time`. Applications can
implement `Clock` for custom or virtual time and `WallClock` for calendar time.
`SystemClock` implements both. Its first sleep starts one thread to keep
timers for the process.

Use `Sleeper` to wait for a condition, a wake or a deadline. Use `Timer` to
bound an operating system poll. Both use the operating system timeout on the
system timeline and arm a sleep on other clocks. Both take a `BlockingClock`,
which rejects clocks that need their executor to advance. Use `BlockingClock::system()`
or validate a supplied clock with `BlockingClock::new`. A finite deadline must
share the clock's timeline. Check with `BlockingClock::accepts` before handing
it to an engine. A mismatch returns `TimerWait::WrongClock` or
`SleepOutcome::WrongClock` without waiting. The absolute deadlines of
`TimedSocket::read_until` and `write_until` use the system timeline and return
`InvalidInput` for another source. `Deadline::Never` works on every timeline.

Each current-thread Tokio runtime keeps one timeline through pauses and
changes of reader. A dormant task holds its registration until shutdown.
Multi-thread Tokio runtimes read system time.

## Stream timeouts

The `stream` feature adds the shared stream protocol. Every adapter uses the same
thread-local poll observations and blocking bounds, including across forwarding layers. They hold for the call they were
made for, and for nothing that is done `apart` from it in the same thread, such as a logger with a socket of its own.

What an error of a blocking stream lets its caller do is decided by `after_read` for a read, and by
`after_write` for a write, a flush or the end of the output. Match their answers, `AfterRead` and
`AfterWrite`, without a wildcard: neither the kind of the error nor a single mark says it all. If a
whole turn of attempts was interrupted or put off (`deferred`), give control back and retry on a
later turn. A read that was `recalled` goes to the caller at once, and is no silence of the peer.
A stream that a timeout has ended must not signal a retry: `over` wraps `TimedOut` and
`WouldBlock` as `ConnectionAborted` with the original error as its source, and
`ended_by` recovers that original timeout. `conclude` does this for every error that could be taken
for leave to go on, a deferral included. Use it where the final failure of one interface becomes the
result of another.

A polled stream waits with `Poll::Pending` alone, so any timeout it returns is
terminal, and so is a deferral: `poll_stream` applies `conclude` and retries `Interrupted` on the next
poll. `poll_again` does only the latter, for whoever deals with the timeouts itself.

`Poll::Pending` can also mean that nobody has looked to the end, such as after an interruption.
A stream says that with `come_again`, as those two do, and `ask` tells whoever polls it whether
there was nothing or the call was only put off.

A stream that has lost its output, as TLS can, soon ends its reads as well, since the peer may wait
for what it will never get. `read_past_loss` is for a caller that has a limit of its own: the read
goes on to wait, and the caller is told of the loss beside it. `ask_past_loss` is that for whoever
polls, and `LAST_ANSWER_TIME` how long the clients here wait then. A stream takes part with
`waits_past_loss` and `say_loss`, and a blocking one with `news_of_loss`, by which it returns to
a caller that does not know yet and reads with `read_until_loss`. What a stream polls or wakes on the side it does `apart`, and it must not use the transport of the call around it in there.

`without_waiting` lets a layered blocking stream (such as TLS) look for input
without blocking when its output has no room, and `TransportWaits` lets custom blocking
transports participate in that mechanism. When a write finds no room,
`exchange` drives both directions under the earliest read deadline. Its
`Watch` measures waits and spaces out repeated wakeups without progress.

`Operation` lets a driver with timers of its own have a blocking read or write return by a
`Bound`, through the same layers, and tells that from a timeout of the transport, which is
kept for the next call. A transport takes part by making its calls through `TransportWaits::read` and
`write`, which attempt, wait, pace and give up for it. It only has the steps, as an `Attempts`. One that
cannot be written so asks `TransportWaits::until` before it waits, and begins no write after `Until::bar`. If driver and transport go by the `same_time`, a wait ends exactly
with the bound, and otherwise it can end a little late. A stream that promises all of this, for
whatever it does within a call, is a `BoundedIo`.

`Blocking` is one over a stream that is polled, for any blocking protocol. That stream has to go on by itself while the
thread is parked, and says so as a `SelfDriven`.

## Features

- `stream` adds stream coordination, timeout errors and loss observation.
- `tokio` adds `TokioClock`. It requires a running runtime with timers enabled.
  `try_current` checks this at construction. Keep the runtime alive through all sleeps.
- `blocking` enables `stream` and adds `stream::Blocking`, a blocking stream over one with the traits of `futures-io`.
- `failure` adds to the module of that name what tells a shortage of this host, and a missing address family, from other errors of the system.
- `dns` enables `failure` and the blocking system resolver used by HTTP and PAC.
  Its Unix adapter calls `getaddrinfo` to
  preserve the distinction between a negative answer and a resolver failure.
- `tcp` enables `socket` and adds the TCP keepalive that diallers and listeners share.
- `socket` enables `stream` and `failure`, and adds `TimedSocket`, a `TcpStream` (or the standard library's `UnixStream` on
  Unix) for blocking code whose timeouts hold across signals and leave the socket usable
  after a timeout. Keep `SO_RCVLOWAT` at one and leave nonblocking mode alone on all
  duplicates until handoff. The safe socket APIs here cannot inspect that threshold or
  prevent another owner from changing these options.
- `tokio-socket` enables `tokio`, `socket` and Tokio networking. On Unix it adds `socket::tokio::UnixStream` around Tokio's. A
  write that waits for room finds out that there will never be any, also without a timeout,
  which Linux tells nobody.
- `async-io-socket` enables `socket` and adds the same for the reactor of async-io, `socket::async_io::UnixStream`.
- `process` enables `failure` and shared child supervision for SFTP and proxy discovery, including
  Unix error handling and Linux process descriptors through `rustix`.
  Reserve a reaper before spawning. The returned `Supervised` owns cleanup
  even on setup failure. It remembers an exit, lost ownership or a wait
  error, and never signals a child known to have exited or been reaped.
  The two crates share the child limit and the reaper thread.
- `tokio-process` enables `process` and `tokio` and adds asynchronous output draining and exit notification. Linux
  uses a process descriptor when available. The Unix fallback listens for
  child signals alongside a timer. Other platforms use the timer alone.
- `observer` enables the shared straumr observer and the supervision tests
  that require event delivery.

[Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md)
lists the timeouts of all the straumr crates.

## License

Dual-licensed under MIT or Apache-2.0, at your option.
