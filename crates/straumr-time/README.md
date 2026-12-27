# straumr-time

Timeout and deadline rules shared by the straumr networking stack, with no
`unsafe` code.

- `Duration::MAX` turns a timeout off, and is the only way to; nothing is armed for it.
- Any other duration is finite, however large. A deadline past the end of the
  clock clamps to the last instant the clock can represent.
- No driver is asked for a longer wait than it can arm. Timers wait for a
  distant deadline at most `MAX_WAIT` (one day) at a time. An operating system
  call that cannot be continued after it timed out gets the longest timeout it
  takes instead.

## Deadlines and clocks

`Deadline` holds the first two rules and `Deadline::wake` the third.
`NonZeroDuration` represents a non-zero interval for periodic work.

```rust
use std::time::{Duration, Instant};
use straumr_time::Deadline;

let now = Instant::now();
let off = Deadline::after(now, Duration::MAX);
assert_eq!(off, Deadline::NEVER);

let soon = Deadline::after(now, Duration::from_secs(5));
assert_eq!(soon.left(now), Duration::from_secs(5));
assert_eq!(soon.min(off), soon);
```

A deadline means something only on the clock that created it. `Cutoff` pairs a
`Deadline` with its `Clock` and is what crosses between crates or tasks;
`Alarm` drives waits for a `Cutoff`. A bare `Deadline` is for state machines
that are fed timestamps from a single known clock.

`SystemClock` is the time of the operating system. One thread of the process keeps the
time for all its sleeps, and starts with the first. `Clock` is also implemented by drivers
and by applications that want custom or virtual time. A thread that waits on something of
its own bounds that with a `Timer`, which arms a sleep only on another clock than the
system's. `Cutoff::cap` returns the earlier cutoff and a `CutoffSource` telling
which of the two it is. A tie goes to `CutoffSource::Added`.

`WallClock` tells the time by the calendar, for certificates and dates. `SystemClock` is
one too.

## Stream timeouts

A blocking stream signals "try again" with `WouldBlock`, or `TimedOut` from a
read. A stream that a timeout has ended must not: `over` wraps `TimedOut` and
`WouldBlock` as `ConnectionAborted` with the original error as its source, and
`ended_by` recovers that original timeout.

A polled stream waits with `Poll::Pending` alone, so any timeout it returns is
terminal: `poll_stream` applies `over` and retries `Interrupted` on the next
poll. `poll_again` does only the latter, for whoever deals with the timeouts itself.

`Poll::Pending` can also mean that nobody has looked to the end, such as after an interruption.
A stream says that with `come_again`, as those two do, and `ask` tells whoever polls it whether
there was nothing or the call was only put off.

`without_waiting` lets a layered blocking stream (such as TLS) look for input
without blocking when its output has no room, and `TransportWaits` lets custom blocking
transports participate in that mechanism. When a write finds no room,
`exchange` drives both directions under the earliest read deadline. Its
`Watch` measures waits and spaces out repeated wakeups without progress.

`Operation` lets a driver with timers of its own have a blocking read or write return by a
`Bound`, through the same layers, and tells that from a timeout of the transport, which is
kept for the next call. A transport takes part by asking `TransportWaits::until` before it waits, and
begins no write after `Until::bar`. If driver and transport go by the `same_time`, a wait ends exactly
with the bound, and otherwise it can end a little late.

## Features

With no features enabled, `straumr-time` depends on `straumr-base` and
`straumr-diagnostics` alone, which have no dependencies.

- `tokio` -- adds `TokioClock`, a `Clock` backed by a Tokio runtime.
- `socket` -- adds `TimedSocket`, a `TcpStream` (or the standard library's `UnixStream` on
  Unix) for blocking code whose timeouts hold across signals and leave the socket usable
  after a timeout.
- `tokio` and `socket` together, on Unix -- add `straumr_time::UnixStream` around Tokio's. A
  write that waits for room finds out that there will never be any, also without a timeout,
  which Linux tells nobody.

[Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md)
lists the timeouts of all the straumr crates.

## License

Dual-licensed under MIT or Apache-2.0, at your option.
