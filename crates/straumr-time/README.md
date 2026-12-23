# straumr-time

What a timeout means in the straumr crates that use it:

- `Duration::MAX` turns a timeout off. Nothing is armed for it.
- Any other duration is finite, however large. A deadline past the end of the
  clock is the last instant the clock can represent.
- No driver is asked for a longer wait than it can arm. Timers wait for a
  distant deadline a day at a time. An operating system call that cannot be
  continued after it timed out gets the longest timeout it takes instead.

`Deadline` holds the first two rules and `Deadline::wake` the third.
`NonZeroDuration` is for an interval that would spin if it were zero.

A stream says "go on" with `WouldBlock`, or `TimedOut` from a read. One that a
timeout has ended must not, and `over` makes the error it gives instead.
`ended_by` finds the timeout in that again. A stream that is polled waits with
`Pending` alone, so whatever timeout it returns has ended it: `poll_stream`
says so, and has an interrupted call polled again.

A deadline means something only on the clock it was made with. `Cutoff` is a
deadline with its `Clock`, and what crosses from one crate or task to another
is a `Cutoff`. A bare `Deadline` is for a state machine that is given the time,
always from the same clock, and between parts that are known to share one.

`Clock` is implemented by the drivers, and by applications that want a time of
their own. The one clock here is `TokioClock`, with the feature `tokio`.
With the feature `socket` there is `TimedSocket`, a `TcpStream` or `UnixStream` for
blocking code. Its timeouts hold whatever signals come, and it is still good after one.
`without_waiting` lets a stream above it, such as a TLS one, look for input although its
output has no room. `Waits` is for a transport of your own that is to allow that.
Without these two features the crate has no dependencies.
