# Waiting: time, wake-ups, workers, locks and queues

Work on how the crates wait and what waits with them: clocks and deadlines, what a socket says about its peer, wakers and foreign code, locks, threads and processes, and everything that can pile up while something else hangs. It lands in `straumr-time`, in the process and gathering code of `straumr-diagnostics`, in the locks and panics of `straumr-base`, and in the queues of the crates above them. Older entries are in `hygiene-shared.md` and `structural.md`.

These are the readings of hunters from the hygiene hunt and the design hunt of
2026-12-29. Nobody has verified them, and they may be wrong. They come from reading
the source, not from builds or runs. Where several hunters reported one mechanism,
the entry holds every account, also where they disagree. Each account says which
hunt and scope it is from and what its paths are relative to. "This scope" in an
account is what that hunter was given to read. How the build could hold a change in
place is said in the hygiene accounts.

1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, verified incorrect, or whose outcome is that no
   action is taken owes comments at the code sites it names - and, where the
   claim touches a documented contract, the relevant `reference/` or `docs/`
   page - before the entry is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents. They are
   stable only until this document is drained; the next hunt writes new ones,
   and they are never deduplicated through git history. Carry the context
   inline instead.

---

# Clocks, deadlines and sleeps

# What a wait proves

## WAIT-022 - Timekeeping and the protocol of streams are one crate

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

1. **Separate timekeeping from stream coordination.** Keep duration arithmetic, Deadline, Cutoff, clocks, alarms, the system timer queue, Timer and Sleeper together. Move the contents of ask, loss, over and waits concerning stream observations, operation bounds, exchange and error transport into a shared I/O layer depending on time. Put TimedSocket, socket policy, TCP option handling and the Tokio Unix adapter above that layer. Today even the default time API exports the meaning of lost output and a client's last-answer allowance. The socket feature implies tcp, and tokio pulls in net even for a clock-only user. Split feature edges along the same seams. Keep a single shared instance of the thread-local protocol across TLS, HTTP, WS, proxy and server. Parallel private copies would silently stop communicating.
2. **Give the blocking protocol explicit internal modules.** Separate the pure reduction of configured, given and nested limits from thread-local scope entry and retention, and separate both from the exchange loop. Keep strict tie rules in that reducer. The outer finite bound wins a tie between bounds, a configured timeout wins a tie with a bound unless suppressed, and the given deadline wins equality. `Cutoff::cap` favors Added on equality for a different question. A generic minimum that forgets provenance would erase that distinction. Keep the unusual thread-local machinery at the std::io boundary where arbitrary forwarding layers make it useful. Internally pass the typed results directly.
3. **Own poll context restoration in one place.** `ask::unmarked` and `loss::Restore` are composed by `loss::apart`, which is called back from ask and over. Loss constructs and recognizes News in waits, which calls loss to decide whether to send it. Move scope isolation into a small context module with separate operations for nested polls, loss observation and unrelated work. `apart` currently preserves operation bounds and suspensions. Keep that distinction explicit. Preserve panic restoration, late thread teardown behavior, and foreign drops outside borrows. Keep `system::Timers` and the ranked locks separate from this work. The existing Keeper enum, startup claim and out-of-lock waker handling are good ownership boundaries.
4. **Organize tests by contract.** Keep the queue startup, refusal, reentrancy and waker tests near system.rs. Keep platform socket pairs and shutdown tests with the adapters. Move the scripted Steps tests out of the large socket file and use a common trace suite for the shared planner, including nested suppression, tie ownership, clock translation, last look, interruption exhaustion, and early readiness. Run the same observation scenarios at the server and WS boundaries with their local policies. The local Asked, Manual, Leaping and Hand clocks have distinct behaviors. Share small fixtures inside this crate where useful, keeping the existing test-support dependency direction.

# Sockets

# Wake-ups and foreign code

# Locks

# Threads and processes

## WAIT-049 - Packaging the process and thread services

Lifecycle tests now run without observer support and the disabled sink avoids collecting events. The remaining decision is whether to publish another crate for thread and process supervision or keep one diagnostics package with an optional process feature. The family currently publishes diagnostics as the owner of both.

## WAIT-051 - Every limit with a queue has a thread and a clock of its own

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**One keeper thread per active timed limit and a hidden clock.** `Concurrency::with_queue` picks `Threads::shared`. Each distinct limit with a timed queue can reserve a keeper, outside the app worker limit. `Line::expire`, `Turn::poll` and `Shared::watch` use system time and a condition variable. The reason for independence from any one server clock is sound. It does not require a private timer thread and an unselectable clock per limit. Give the limit its own timer service, shared by default, with an explicit clock and scheduler for tests. Keep time ordering under the line lock without invoking application clocks there, for example by having the timer owner serialize joins and expiry. Check thread count across many active limits, FIFO ties, failed timer admission and expiry with no repoll. Today unit tests edit waiter deadlines under the lock or wait out SHORT, and `tests/concurrency.rs::a_wait_that_takes_too_long_is_a_503` waits 150 ms. The existing real-clock lint permits these annotated reads.

# Queues without a bound

