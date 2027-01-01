# straumr-base

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. Our rudimentary fuzzing, with fuzzers in
this repository, is of other crates: no fuzzer targets this one, and of what it reads
only Base64 is reached from one of them.

What every crate of the straumr networking stack does with errors, panics and locks, how it
wipes memory, its Base64, calendar and time types, and the numbers that connect events and errors, with no
dependencies by default. `unsafe` code is in the wiping and in the Core Foundation bindings for macOS.
The crate reports nothing and starts no threads.

Use this crate directly for deadlines, randomness and wiping, to mark errors from your own TLS implementation
as described below, to let your own errors be shown within those of straumr, or to name the types of the numbers in diagnostic events, which are in `ids`.
Every crate of the family with errors exports `OperatorError` and `WithCauses` at its root.

The optional `shortage` feature lets the host and installed root loader recognise the same
system errors for exhausted descriptors, buffers and memory. It uses `rustix` on Unix.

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

## Time

Timeout and deadline rules shared by the straumr networking stack.

- Use `Timeout::Off` to disable a limit. `Timeout::After(span)` sets a finite
  budget. For a timer that must be positive use `Timeout<NonZeroDuration>`.
- Every span is finite, including `Duration::MAX`. A deadline past the end of the
  clock clamps to the last instant the clock can represent.
- No driver is asked for a longer wait than it can arm. Timers wait for a
  distant deadline at most `MAX_WAIT` (one day) at a time. An operating system
  call that cannot be continued after it timed out gets the longest timeout it
  takes instead.

### Deadlines and clocks

`Deadline` holds the first two rules and `Deadline::wake` the third.
`NonZeroDuration` represents a non-zero interval for periodic work.

```rust
use std::time::Duration;
use straumr_base::time::{Deadline, Reading, Remaining, Timeout};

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
`Cutoff` pairs a `Deadline` with its `Clock` and is what crosses between crates or tasks;
`Alarm` drives waits for a `Cutoff`. A bare `Deadline` is for state machines
that are fed timestamps from a single known clock. `Cutoff::cap` returns the
earlier cutoff and a `CutoffSource` identifying it. A tie goes to `CutoffSource::Added`.

The clock supplies the sleep future. The system and Tokio implementations live in `straumr-host`.

## Printing an error with its causes

An error of straumr describes one layer and has its cause in `source()`. Two types print the whole
chain of any error, separated by `: `. Who reads it decides which:

```rust
fn report(error: &(dyn std::error::Error + 'static)) {
    // A log: one escaped line of bounded length, which quotes nobody.
    eprintln!("{}", straumr_base::OperatorError::new(error));
    // Whoever may read all that is in it.
    eprintln!("{}", straumr_base::WithCauses(error));
}
```

In the second, any error that is not straumr's prints whatever its author wrote.

## An error that the peer explains

An error type returns `SaidByPeer` from `source()` to say that the other end of the connection
gave the reason, as `straumr_tls::tls::Error` does for an alert. Then a driver over any stream,
such as `straumr-ws`, can prefer that to a broken pipe without knowing the type. Give it to the
errors of a TLS of your own to have the same.

## An error whose `Debug` quotes nobody

`Debug` ends up in panic messages, and an error can quote a URL or a credential. So the errors of straumr
print an error that they hold only if its type promises to quote nobody, by `QuotesNobody`:

```rust
use std::{error::Error, fmt, io};
use straumr_base::{OperatorError, QuotesNobody, quotes_nobody};

#[derive(Debug)]
struct PoolEmpty { waiting: usize }

impl fmt::Display for PoolEmpty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the pool is empty")
    }
}
impl QuotesNobody for PoolEmpty {}
impl Error for PoolEmpty {
    quotes_nobody!();
}

let error = io::Error::other(PoolEmpty { waiting: 2 });
assert!(OperatorError::new(&error).to_string().contains("PoolEmpty { waiting: 2 }"));
```

`Shown` is that rule for the `Debug` of your own types that hold an error of anybody's. It shows I/O errors of the system
and errors that have made the promise. Any other is `(not shown)`, and inside a custom I/O error it is `..`, with
the kind, as in `Custom { kind: TimedOut, .. }`. `OperatorError` prints a whole chain by it, on one escaped line.

## For the straumr crates

The rest is shared between the crates and hidden from the documentation. It can change in any
release:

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
- `calendar` has types for a date, a time of day and a day counted from 1970, and knows which dates exist.
  `time::UnixSecond` is a second of that count, and `time::UnixTime` a point within one, as a
  `time::WallClock` tells it.

## License

Dual-licensed under MIT or Apache-2.0, at your option.
