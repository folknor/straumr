# Design: one WebSocket ending, one driver core

Resolves CON-060 (four owners of when a ws connection ends) and STR-059 (one
driver core, two thin pumps) in `notes/consolidations.md` and
`notes/structural.md`. Sparred to consensus with codex (session
01a297ca-a682-76e3-a542-69c3b0278b35). Links that find a ruling wrong hand it
back rather than overturn it.

## The problem before the chain

- Both drivers call `Connection::take_close_timeout`, so the engine's close
  timer in `on_time`/`next_deadline` runs only for sans-IO users, and each
  driver runs its own `ending::Ending`. The engine starts its close clock at
  the first `on_time` after the event; the drivers at the event.
- `blocking::WebSocket::receive` and `tokio::Core::poll_receive`/`poll_end`
  each re-implement the end game: deadline from the first Close, failure or
  write failure; nothing written past it; `poll_close_search` past it, reads
  capped by the search allowance; allowance exhausted gives `CloseTimeout`;
  the peer's Close is held until its echo is written and an echo failure is
  reported once on the following call; an engine failure reports the first
  write failure instead; an overdue message behind a delivered one fails the
  next call; `on_time` only after a read brought bytes and then found nothing,
  never past the deadline.
- Divergences: after a write failure blocking stops reading at once while
  tokio reads until the stream has nothing; tokio servers shut down in
  `poll_end`, tokio clients only in `poll_linger` after EOF, a failed tokio
  client never; `should_close_transport` cannot see a transport flush or
  abandoned output, and a driver-side search exhaustion leaves the engine
  `Closing`; tokio has no injectable clock.

## Rulings

1. **Shape C.** The engine owns the protocol lifecycle and the one deadline; a
   crate-private std driver core owns transport completion and outcome
   ordering; the two drivers pump it. The entry's engine-level `Action`
   machine (shape A) was refused: it would put driver delivery semantics
   inside `Connection`. Engine-only consolidation (shape B) was refused: it
   leaves the error ordering duplicated.
2. **One deadline, in the engine.** `take_close_timeout` goes. The engine
   starts the deadline at the transition when a driver passes the time
   (crate-private `start_ending(now)`: send-side Close, parser or timer
   failure, first fatal transport error), and at the first `on_time`
   otherwise (sans-IO users, and a Close queued through blocking's
   `connection_mut`).
3. **Sans-IO keeps today's expiry contract.** `on_time` at or past the
   deadline gives `CloseTimeout` and `Closed`. Drivers never tick at or past
   the deadline, so expiry never terminalizes the parser before the driver's
   search. The post-deadline search and its allowance are driver policy, not
   a public sans-IO contract.
4. **The search is charged per transport attempt**, at least 1024 bytes each
   (today's `SEARCH_READ`), in the driver core, never per `commit`. A Close
   found on the last allowed byte wins: `CloseTimeout` only when the parser
   next needs input with the allowance gone, including a zero allowance with a
   Close already buffered.
5. **Expiry ends writing, explicitly.** Output past the deadline is abandoned
   with its reason kept, and is never mistaken for a sent echo. A clean
   client that was only waiting for the server's EOF goes to teardown at
   expiry with no `CloseTimeout`.
6. **Giving up is an engine transition.** The core tells the engine when it
   gives up (search exhausted, fatal transport failure), separate from
   deadline expiry, so the engine's terminal reason is the real one and no
   driver outcome is terminal while the engine says `Open` or `Closing`.
7. **One shutdown rule.** `transport_end(drain: Drain) -> bool` in the engine,
   `Drain` one of `Pending`, `Drained`, `Abandoned`. Servers close first; a
   client also needs EOF unless it failed or expired. The driver core supplies
   the drain from its own state: a dirty bit set by every successful write and
   cleared only by a flush that follows it, and abandonment. Public
   `should_close_transport` is the same rule with the drain taken from the
   engine's output alone, documented as attesting only to bytes handed over.
8. **Teardown due is not graceful shutdown safe.** When output was abandoned
   after the transport accepted bytes, a graceful shutdown may still flush
   them; the pump picks forced teardown (drop) over `poll_shutdown` then.
9. **Operation-specific core entries**, not one `next()`: receive (with the
   caller's poll function), drain (a sender flushing without consuming the
   receiver's next event), close (queue if sendable, then drain), finish
   (receive and discard until the peer's Close, then teardown). Each returns a
   request (`Write`, `Flush`, `Read { max, discard }`, `Shutdown`,
   `Wait(at)`) or its completion. Read feedback is typed: bytes, EOF,
   pending, yielded (the stream asked for another poll), skipped (budget),
   blocking timeout. Only genuine quiescence drives the idle tick or ends
   reading after a write failure; a skip does neither. A message the caller's
   poll produced is returned in the same call; an overdue failure behind it
   is latched for the next.
10. **After a write failure**, generic blocking drains parseable buffered input
    and reports the latched write error when more input is needed (a blocking
    read has no time bound); tokio reads only immediately available input.
    Either way the first write failure is what is reported.
11. **The pumps keep** budget, wakers, the actual timer and attempt
    bookkeeping. Tokio takes an injected clock, the same time base for its
    timer and its due checks.

## L2 decisions

- Drivers pass elapsed `Duration` to `start_ending`, `tick` and
  `check_progress`. The engine rounds a start up to the next millisecond
  and observations down, preserving the full wait even for a failure
  between ticks. Use the same sample for `ending_expired` and `tick` so
  the deadline cannot pass between the check and the tick.
- The running deadline replaces the delay and stays fixed across keepalive
  changes. `next_deadline` includes it even during input delivery after a
  write failure. Once the protocol has no work, the driver still uses
  `close_deadline` to bound flush and shutdown. Before the first sans-IO
  tick after a Close, `next_deadline` only projects from the last tick.
  Blocking observes a Close queued via `connection_mut` at the next driver
  call, even a refused send. This starts the timer without judging idle time.
- A write failure starts time immediately. Keep parsing until the driver
  gives up, then use `give_up(GiveUp::Transport)` for a broken stream,
  including a latched write failure, or `GiveUp::CloseTimeout` for an
  unsuccessful late search. Both leave output counters intact and close
  the engine. `expire_transport` alone affects only an already closed
  parser, so a late Close can still win and an EOF wait can end silently.
  Sans-IO expiry while awaiting Close still returns `CloseTimeout` once.
- `Drain::Pending` blocks teardown. `Drained` applies the server, client
  EOF, failure and expiry rules. `Abandoned` allows teardown only once
  the parser is closed. A dirty transport may flush on shutdown, so Tokio
  skips that call after abandonment. Blocking has only `Read + Write`
  and leaves teardown to the caller.

## Link plan

- **L1 (landed with this document):** CON-067. `keepalive::ProgressTimer`
  owns the message and partial-frame "since" logic; `progress_overdue` and
  `next_deadline` both use it.
- **L2 (built):** The engine owns the close deadline, the give-up transition
  and the shutdown rule. Both drivers start and query that deadline.
  `ending::Ending` now holds only the late search allowance.
- **L3:** the driver core (grow `src/ending.rs`) with rulings 4, 5, 8, 9, 10;
  blocking pumps it.
- **L4:** tokio pumps it, split halves sharing the core under the lock;
  injected clock (ruling 11).
- **L5:** lifecycle tests run once against the core; `blocking_driver.rs`,
  `async_driver.rs` and `closing.rs` keep only pump checks (pending
  write/read interleaving, split wakeups, blocking timeouts, Sink close versus
  finish).

## Built so far

- L1: `crates/straumr-ws/src/keepalive.rs` (`ProgressTimer` and its unit
  test), `crates/straumr-ws/src/conn.rs` (`next_deadline`, `progress_overdue`).
- L2 changed `src/{keepalive,conn,ending,blocking,tokio}.rs` under
  `crates/straumr-ws`. Engine tests cover rounding, saturation, disabled
  timers, transport drain and the write failure window. Tests in
  `tests/{blocking_driver,async_driver}.rs` cover terminal engine state,
  the observable deadline, client shutdown and abandoned flush. The
  fragmentation unit test in `conn.rs` now sets the independent send limit.
- Remaining for L3 and L4 are the shared search, output abandonment and
  outcome ordering, including the pump's forced drop when shutdown is
  unsafe. The two pumps still track their own dirty bit and errors. L4
  also owns Tokio clock injection. L5 consolidates the lifecycle tests.
  No L2 decision is open.
