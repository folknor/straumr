# straumr-time

What a timeout means in the straumr crates that use it:

- `Duration::MAX` turns a timeout off. Nothing is armed for it.
- Any other duration is finite, however large. A deadline past the end of the
  clock is the last instant the clock can represent.
- No driver is asked for a longer wait than it can arm. Timers wait for a
  distant deadline a day at a time. An operating system call that cannot be
  continued after it timed out gets the longest timeout it takes instead.

`Deadline` holds the first two rules and `Deadline::wake` the third.
`NonZeroDuration` is for an interval that would spin if it were zero. The crate
has no clock, no timer and no dependencies.
