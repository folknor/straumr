# straumr-time

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. Our rudimentary fuzzing, with fuzzers in
this repository, is of other crates: no fuzzer targets this one.

Timeout and deadline rules shared by the straumr networking stack.

- Use `Timeout::Off` to disable a limit. `Timeout::After(span)` sets a finite
  budget. For a timer that must be positive use `Timeout<NonZeroDuration>`.
- Every span is finite, including `Duration::MAX`. A deadline past the end of the
  clock clamps to the last instant the clock can represent.
- No driver is asked for a longer wait than it can arm. Timers wait for a
  distant deadline at most `MAX_WAIT` (one day) at a time. An operating system
  call that cannot be continued after it timed out gets the longest timeout it
  takes instead.

## Deadlines and clocks

`Deadline` holds the first two rules and `Deadline::wake` the third.
`NonZeroDuration` represents a non-zero interval for periodic work.

```rust
use std::time::Duration;
use straumr_time::{Deadline, Reading, Remaining, Timeout};

let now = Reading::system();
let off = Deadline::after(now, Timeout::Off);
assert_eq!(off, Deadline::Never);

let soon = Deadline::after(now, Duration::from_secs(5));
assert_eq!(soon.left(now), Some(Remaining::For(Duration::from_secs(5))));
assert_eq!(soon.earlier(off), Some(soon));
```

`now(clock)` produces a `Reading` with a time base. Two readings can be
ordered or subtracted only when their sources agree. Otherwise `partial_cmp`,
subtraction and deadline calculations return `None`. An unbounded deadline
works on any timeline. Arming a deadline on the wrong clock is a programming
error. Use `Cutoff::project` to transfer the remaining budget.

Wrap independently moving state in a `TimeSource` and share it between readers.
A wrapper that reads another clock unchanged forwards its `base()`.
Use `TimeSource::runtime` for a source that needs its executor to advance.
`BlockingClock::new` rejects such clocks. Each current-thread Tokio runtime
keeps one timeline through pauses and changes of reader. A dormant task
holds its registration until shutdown. Multi-thread Tokio runtimes read
system time.

`Cutoff` pairs a `Deadline` with its `Clock` and is what crosses between crates or tasks;
`Alarm` drives waits for a `Cutoff`. A bare `Deadline` is for state machines
that are fed timestamps from a single known clock.

`SystemClock` is the time of the operating system. One thread of the process keeps the
time for all its sleeps, and starts with the first. `Clock` is also implemented by drivers
and by applications that want custom or virtual time. A thread that sleeps until something
changes, it is woken or a time comes has a `Sleeper`. One that waits in a poll of the system's bounds that with
a `Timer`. Both arm a sleep only on another clock than the system's. `Cutoff::cap` returns the earlier cutoff and a `CutoffSource` telling
which of the two it is. A tie goes to `CutoffSource::Added`.

`WallClock` tells the time by the calendar, for certificates and dates. `SystemClock` is
one too.

## Stream timeouts

The `stream` feature adds the shared stream protocol. Every adapter uses the same
thread-local poll observations and blocking bounds, including across forwarding layers.

A blocking stream signals "try again" with `WouldBlock`, or `TimedOut` from a
read. If a whole turn of attempts was interrupted or put off, `is_deferred` recognizes the
`Other` error from `deferred()`. Give control back and retry on a later turn.
A stream that a timeout has ended must not signal a retry: `over` wraps `TimedOut` and
`WouldBlock` as `ConnectionAborted` with the original error as its source, and
`ended_by` recovers that original timeout.

A polled stream waits with `Poll::Pending` alone, so any timeout it returns is
terminal: `poll_stream` applies `over` and retries `Interrupted` on the next
poll. `poll_again` does only the latter, for whoever deals with the timeouts itself.

`Poll::Pending` can also mean that nobody has looked to the end, such as after an interruption.
A stream says that with `come_again`, as those two do, and `ask` tells whoever polls it whether
there was nothing or the call was only put off.

A stream that has lost its output, as TLS can, soon ends its reads as well, since the peer may wait
for what it will never get. `read_past_loss` is for a caller that has a limit of its own: the read
goes on to wait, and the caller is told of the loss beside it. `ask_past_loss` is that for whoever
polls, and `LAST_ANSWER_TIME` how long the clients here wait then. A stream takes part with
`waits_past_loss` and `say_loss`, and a blocking one with `news_of_loss`, by which it returns to
a caller that does not know yet and reads with `read_until_loss`. What a stream polls or wakes on the side it does `apart`.

`without_waiting` lets a layered blocking stream (such as TLS) look for input
without blocking when its output has no room, and `TransportWaits` lets custom blocking
transports participate in that mechanism. When a write finds no room,
`exchange` drives both directions under the earliest read deadline. Its
`Watch` measures waits and spaces out repeated wakeups without progress.

`Operation` lets a driver with timers of its own have a blocking read or write return by a
`Bound`, through the same layers, and tells that from a timeout of the transport, which is
kept for the next call. A transport takes part by asking `TransportWaits::until` before it waits, and
begins no write after `Until::bar`. If driver and transport go by the `same_time`, a wait ends exactly
with the bound, and otherwise it can end a little late. A stream that promises all of this, for
whatever it does within a call, is a `BoundedIo`.

## Features

With no features enabled, `straumr-time` depends on `straumr-base`, `straumr-host` and
`straumr-diagnostics` directly.

- `stream` adds stream coordination, timeout errors and loss observation.
- `tokio` adds `TokioClock`. It requires a running runtime with timers enabled.
  `try_current` checks this at construction. Keep the runtime alive through all sleeps.
- `dns` enables `tcp` and the blocking system resolver used by HTTP and PAC.
  Its Unix adapter calls `getaddrinfo` in the crate's only unsafe module to
  preserve the distinction between a negative answer and a resolver failure.
- `tcp` -- enables the internal TCP keepalive and socket error helpers shared by
  diallers and listeners.
- `socket` -- enables `stream` and adds `TimedSocket`, a `TcpStream` (or the standard library's `UnixStream` on
  Unix) for blocking code whose timeouts hold across signals and leave the socket usable
  after a timeout. Keep `SO_RCVLOWAT` at one and leave nonblocking mode alone on all
  duplicates until handoff. The safe socket APIs here cannot inspect that threshold or
  prevent another owner from changing these options.
- `tokio-socket` enables `tokio`, `socket` and Tokio networking. On Unix it adds `straumr_time::UnixStream` around Tokio's. A
  write that waits for room finds out that there will never be any, also without a timeout,
  which Linux tells nobody.

[Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md)
lists the timeouts of all the straumr crates.

## License

Dual-licensed under MIT or Apache-2.0, at your option.
