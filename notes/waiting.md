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

## WAIT-001 - Any deadline can be paired with any clock

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

The rustdoc on `Cutoff` says the sole exception to constructing from a timeout is `Alarm::set`. Public `Cutoff::until` pairs any bare deadline with any clock. `Bound` has independently writable fields as well. Even the exact Arc check in HTTP `send_within` cannot tell that a timestamp came from another epoch once it has been paired with the expected Arc. This is distinct from `same_time`, which deliberately accepts two system-time clocks for transport waits.

Have driver APIs carry a cutoff, derive new ends from a clock-bound handle, and confine raw pairing to named adapters for timestamp-fed engines. Check the adapters with offset clocks and add a lint restricting raw construction. With public arbitrary `Instant` inputs, provenance cannot be proved by a runtime identity test. Correct the rustdoc even if that escape remains.

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`Cutoff` already binds a deadline to a clock. `Bound` reopens that pair as two independently writable fields beside `last_look` and `alone`. Use a Cutoff and two independent policies, e.g. `WritePolicy::{FinalAttempt,HardStop}` and `TransportTimeout::{Keep,Ignore}`. All four combinations have meaning. A never-ending bound can still suppress configured timeouts. Move the same-clock shortcut and ordered source-then-target sampling from `until_by` to a Cutoff projection method. Preserve `after_finite` for a measured full span. The projection assumes comparable rates and can finish late between samples. `straumr-ws/src/blocking.rs::too_early` even handles a faster transport clock. A converted instant cannot guarantee simultaneous expiry on independently moving clocks.

## WAIT-002 - A time on a clock and a time of the system have one type

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`Timer::wait` takes a deadline on its clock. `TimerWait::Until`, `TimerWait::left`'s cap and `Sleeper::sleep`'s cap use system instants. All accept the same underlying Instant. Introduce a system wake/cap type with explicit constructors. Keep logical expiry distinct from a system cap that has elapsed. The latter yields Some(zero), as `a_cap_that_has_passed_is_no_end` requires. `Sleeper::sleep`'s bool distinguishes expiry from rechecking, even when no physical sleep occurred. Name those outcomes. A turn guard returned by `begin` could also enforce clearing the mark before observing work and sleeping, preserving wakes in between.

## WAIT-003 - A clock may need the thread that waits for it

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`Clock` requires sleeps that progress while a caller blocks. `TokioClock` explicitly warns that a current-thread runtime cannot provide that while its thread is blocked. `Timer` and `Sleeper` accept either through the same trait object. Separate the blocking wake capability from observing time and scheduling an async sleep. Require an explicit guarantee of independent progress when constructing a blocking timer on a non-system clock. Runtime flavor alone cannot prove that a runtime stays alive.

## WAIT-004 - Off, unlimited and inherited are special durations

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`Deadline` already has the right ordered representation. It loses information on returning a timeout from `left`, rounding a measured MAX down one nanosecond. `Deadline::after` interprets MAX as off, while `after_finite` accepts the entire measured range. `NonZeroDuration::MAX` excludes zero yet still admits off. Keep an explicit `Timeout::{Off,After(Duration)}` through arithmetic and share, and encode the sentinel only at requested boundaries. Use a separate positive interval where an actual recurrence is required. `tcp::Keepalive` has a third meaning for MAX, leave the OS setting alone. Express that as `Inherit | Set(...)` with the rounded and capped idle value made by the existing constructor. Keep zero's different socket and keepalive meanings.

## WAIT-005 - None and Duration::MAX both mean off

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

The README says only `Duration::MAX` turns a timeout off. `docs/lints.md` describes `None` exceptions as having a different meaning. The guide explicitly allows stream setters to take `None` for off too. Both `TimedSocket` and `straumr-ws/src/dial/blocking.rs::Stream` store either spelling. The former's getters and both debug views can distinguish equivalent settings. `socket.rs::end` reads the clock for `Some(MAX)` but skips it for `None`. The WebSocket normalizes through `Cutoff::after` and skips both. Server stream setters take a duration.

Use duration-only setters and one representation internally. Convert the standard library's optional values at socket takeover. If the stream exception is retained, normalize both inputs at entry, explicitly document the exception in all three places and test getters and clock reads. Tighten `one-way-off` so an exception comment cannot silently authorize a second off spelling.

## WAIT-006 - A deadline divided by zero gives all of it

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`Deadline::share` substitutes one for zero. `Cutoff::share` inherits it. The test explicitly expects the full live budget for zero, but neither public description explains it. An empty candidate count can thus grant the entire remainder. An expired end also moves forward to the supplied now while staying expired. Use `NonZeroU32` as `Backoff` does, handle empty candidate sets at the caller and keep tests for expired, unlimited and full-range deadlines. If zero is intentional, specify its meaning in both APIs.

## WAIT-007 - Sleeps are checked when they are made, not when they are used, and three loops judge a ready one

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`checked-clock` routes calls through functions checking `nothing_locked`. The public `Sleep` is a boxed foreign future. The free `sleep_until` checks construction alone and accepts arbitrary instants despite the trait's one-day precondition. `Alarm` checks through its clock read and `Armed::drop`. The WebSocket's `poll_sleep` and the server's `web/runtime.rs::within` implement their own arming, polling and cancellation. A pending future can be dropped from outside its polling closure. The server accepts work ready in a poll that crossed the end, while `Cutoff::race` rejects a late success. The WebSocket needs intermediate wakes and keeps earlier timers for both halves.

Return a checked sleep wrapper that checks poll and drop, and make the bounded arm operation take a deadline and a reading. Share that operation even where race semantics differ. Make the late-result rule explicit per driver. Add checked-lock tests for cancellation, and use the existing leaping and slow clocks to test late success, late failure and intermediate wakes. Restrict raw sleep calls to the clock adapter.

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`clock::Alarm::poll` treats a ready final sleep as proof, rechecks time for intermediate sleeps and checks the logical end even for Pending. Server `web/runtime.rs::within` treats any ready sleep as a request to poll again and compares the clock before the next task poll. WS `tokio.rs::Core::poll_sleep` compares time after polling, retires both due halves and rearms within a turn budget. These agree on a conforming final sleep, but handle early readiness differently. They also differ on a lagging intermediate sleep. Alarm can retain a pending intermediate arm past its target until the logical end or a wake, whereas WS retires it on observing its target. These are differences in scheduling, with no demonstrated early expiry from a conforming clock.

Extract the one-arm state from Alarm with a bounded target, sleep, and a typed observation of pending, step reached or end reached. Make one owner decide what constitutes proof. Leave server work-first polling, WS sharing and turn accounting, and Cutoff's treatment of late success versus error above it. The server's post-work deadline check and the blocking Timer's use of a system timeout are legitimate separate responsibilities. `Deadline::wake` already owns the maximum horizon.

## WAIT-008 - That a Tokio runtime has no timers or is not there is found by a panic

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`TokioClock::current` requires a runtime and `From<Handle>` records its flavor. Neither establishes that the runtime has a time driver. In locked Tokio 1.55.1, `runtime/driver.rs` expects the time handle and panics when timers are disabled. A runtime with I/O alone can therefore supply a clock, support reads of now and pass through unlimited work, then panic on the first finite sleep. The current rustdoc mentions missing or stopped runtimes but omits this case. This is a panic, with process termination dependent on panic policy.

Require a timer-capable runtime at driver construction, validate there where possible, and document the precondition for external handles. Where Tokio exposes no fallible check, use a controlled initialization probe under the project's panic handling rules or require a supplied clock. Test a runtime built without time, outside-runtime construction and shutdown separately. An initial probe cannot ensure the runtime outlives every future.

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

Tokio registration in `on_tokio!` calls TCP or Unix `from_std`. The locked Tokio 1.55.1 source documents a panic outside an I/O-enabled runtime. A Driver enum alone proves no runtime capability. The high-level client documents this and checks for a current runtime, but standalone DialContext with an independently supplied clock can reach registration directly. Bind the driver to a checked runtime where possible and return a local error for absent context. Explicitly document the remaining I/O-driver precondition where no capability check exists. Test outside Tokio and on a runtime without I/O. The client convenience constructors also use expect on invalid Config despite fallible variants. Prefer fallible construction for application settings, tested with an invalid limit.

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Host requirements occur at different times.** `own_clock` reaches TokioClock::current, which uses Handle::current and panics outside a runtime. A runtime without timers can fail only when sleep is needed. Dial documents IO and time, standalone opening docs emphasize runtime presence. The explicit Cutoff and clock paths already supply an alternative. Make the default runtime acquisition fallible where the API returns Result and document timer support at construction. Check absent runtime, a runtime without time and explicit clock cases. A handle alone cannot prove all driver facilities are enabled. Similarly `Dialer::check` validates only the connector and deliberately cannot run a target-specific TLS factory. Keep cleartext usable and offer a checked route configuration for applications that require TLS at startup. Test a bad static policy before the first request and distinguish a deferred factory. I found no production environment-resolution copies, filesystem writes, working-directory or CPU layout assumptions in scope.

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Runtime availability is a panic contract.** Tokio's begin uses TokioClock::current by default. Child::spawn calls Handle::current even with a supplied clock. Missing runtime or drivers are documented prerequisites, and registration can happen after launch. Use try_current for a typed refusal where available, make runtime ownership explicit and keep the post-spawn guard. Test no runtime, stopped runtime and missing facilities separately. The existing dead-runtime registration test covers only one case. I found no explicit production process abort on malformed SSH settings.

## WAIT-009 - One interval for looking also limits unrelated setup

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`SAMPLE` drives Windows socket checks, Unix writer probes, the server's default read slice, TLS signer polling and proxy CFNetwork polling. In the Windows wake socket setup in `straumr-server/src/blocking/endpoint.rs` it also limits both loopback connect and the poll for acceptance. Shortening the interval to notice shutdown sooner shortens the time a busy machine has to create its wake channel. The two setup calls each get the full interval.

Separate the setup budget from periodic sampling and decide whether setup has one end or two independent limits. Give each policy an owner and check with a fake setup that consumes part of the budget before the second call. A dependency or text rule can confine the sampling name to periodic waits. Review is needed to decide which waits should track each other.

## WAIT-010 - The day, the date and the time of day are split in several places

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

ServerIdentityAges needs an ordered validity interval with signed epoch seconds. See the disagreement below. A bare u64 also fails to say whether the value is seconds or a count. In base/src/calendar.rs give date and days a checked CivilDate and an EpochDay. Have the date constructor distinguish invalid month, invalid day and arithmetic range, so X.509 can retain its detailed reasons. Keep const conversion and the full i64 day range tested there.

tls/src/x509/time.rs Time::from_calendar, calendar, encode and Display and http-core/src/date.rs parsing and from_unix_seconds each split or assemble Unix days and clock fields. Their ordinary units agree. Move signed Euclidean split and checked ordinary time-of-day composition into base/calendar with the date types. Keep HTTP's special 23:59:60 mapping, weekday, century and clamp rules and X.509's rejection of leap seconds and wire year limits in their respective codecs.

# What a wait proves

## WAIT-011 - An exchange can go on for ever after its end

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

In `waits.rs::exchange`, `Step::Again` resets `Vain` and immediately loops. Before any `no_input` there is no watch to check, even inside a finite `Operation`. After a watch has reported expiry, `last` stays true but another `Again` is still unlimited. A bounded amount of work per step, as required by the docs, gives no bound on this loop. The existing test `a_step_that_was_cut_short_is_held_to_the_end` supplies a watch first and cooperates on the final step. The WebSocket's `both_ways` has its own decision on an interrupted read. The generic API cannot count on that.

Give the driver an explicit way to regain control on deferral, including on the last look. Separate progress from interruption and carry an outer cutoff independently of the first empty read. Test repeated deferrals before a watch and after expiry with a finite scripted call counter. No helper can constrain a callback that never returns.

## WAIT-012 - Two transports under one operation share the memory of a cut

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`Operation::within` applies a bound to every participating transport on the thread. `Active.kept` has one slot per direction. Both `TransportWaits::keep` and `news_of_loss` replace that slot. If A and then B report a cut read under the same operation and the wrapper returns A's error, `cut` accepts the shared mark. On resumption A cannot take its saved timeout because the slot now names B. It starts over. A nested call on the same thread can cause the second report too. The ordinary single-socket tests do not cover this composition.

Make continuation state travel with the error that actually escaped, including its transport identity and original ends, or make the single-transport restriction structural. Test two transports in both return orders and a reentrant call. Avoid a process-wide identity counter by using a live operation token as the mark. That also removes the wraparound assumption of `LAST_MARK`.

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

There is also a cardinality assumption. `Active` and `Operation` keep one optional pair per direction. Two transports A and B under the same operation can both produce marked read errors. B's `keep` replaces A's entry. Returning A's error still makes `cut` true, yet resuming A gets a new own timeout. `within` explicitly covers every participating transport and the public API permits this sequence. The usual single bottom socket avoids it. Store continuations by transport identity and direction, or constrain the operation to one transport and enforce that binding. A per-error continuation must also retain the opposite direction when a read depends on a blocked write. The existing inheritance test is important here.

## WAIT-013 - The result of a wait does not say which transport it is of

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`TransportWaits::until` accepts Way, Deadline and a separate clock. Its result is Copy, has no transport identity, and can be submitted to any transport's `nothing_by`, `no_room_by`, `news_of_loss` or `no_input`. A read plan from A passed to B's `no_room_by` emits a write error suspending B, attributed to A's bound, and stores A's deadlines against B in the **read** slot. This is possible using only public methods. I found no such swap in the built-in drivers.

Have the transport issue a borrowed read or write plan with methods on the plan itself. Split borrowing of the socket and waits where needed. Give the read plan one operation for reporting absence with an optional lazy watch. It should handle loss, retention and recording the watch together. Give the write plan the room error and its write barrier. Internally model attribution as `Own | Bound(Mark) | Inherited(Option<Mark>)` in place of mark plus inherited. Keep the two components of Own, since a later bound can suppress only the configured timeout. Represent the choice at `TimedSocket::write_by` as `Configured(Deadline) | Given(Deadline)` instead of end plus given. Pass the plan into the retry logic so end and bar cannot be reversed.

## WAIT-014 - What cut a wait is asked by a call that changes the answer

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`Operation::cut` mutates goes_on and returns bool. Calling it twice can revoke a previous decision. The old/new error test in `waits/tests.rs` actually exercises multiple classifications. A true result can mean either a bound or news of lost output, even in `within(None, ...)`. See the extra predicate in `straumr-ws/src/blocking/handshake.rs::By::call` and the separate branches in `blocking.rs::unless_due`. Skipping the question discards retained time on the next entry.

Return an attempt result that owns its saved state. Give it a pure classification against the exact error and a consuming resume operation for `BoundElapsed` and `OutputLost`. Completing it releases the state. Provide a direct form for io::Result and an explicit form for drivers which turn the error into feedback first. A single private payload enum with variants for no room, nothing, news and recall can supply exhaustive projections for mark, transport, kind, safe formatting and public classification. Today adding a marked outcome requires remembering `waits::marked`, `transport`, `over::known`, and sometimes a predicate in another module. Preserve the exact outer payload rule tested by `only_the_error_itself_counts`. Looking down the source chain would transfer another call's authority.

## WAIT-015 - When a last attempt is allowed is decided in three drivers

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`socket.rs::complete`, `straumr-server/src/blocking/taken.rs::Taken::complete` and `straumr-ws/src/dial/blocking.rs::{wait,attempt}` each implement the ordering of a hard write barrier, an ordinary wait end, and a final attempt. Their callers independently give reads NEVER for the barrier and writes the calculated bar. Their suspended write paths are `TimedSocket::write_by`, `Taken::write` and `Stream::output`. They agree about bypassing driver bounds during suspension. The socket also honors a deadline explicitly given to write_until. That extra check is required. They agree that a ready result must survive crossing the end during the attempt. They differ in how unresolved attempts are counted and represented, as above.

Put the decision on the directional plan as a transition from a sample to `Barred | AttemptOnly | AttemptAndWait`, then from an observation to complete, retry, wait or yield. Keep the pre-attempt sample. Sampling only after WouldBlock misses input that arrived while the process was stopped. Keep server cancellation, socket polling, async waker management and TLS byte ownership in their adapters. In particular, replacing all three loops with `Cutoff::race` could discard a completed write and cause bytes to be sent twice.

## WAIT-016 - Which end wins an exchange is reduced twice

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`TransportWaits::no_input` reduces multiple silent reads in one step. `waits::exchange` independently reduces silence across steps. Both keep the earliest end with its mark, retain the earlier mark on a tie, and replace the watch with the newest one. One spells the tie as before <= new and the other as new < accumulated. They agree for constructible infinite ends, which have no winning bound. The outer loop then splits the three fields into locals and uses a separate found bool because a previous watch alone cannot authorize waiting on this step.

Give Silence one merge method and store an optional aggregate in the exchange. Represent a blocked step with its own optional observation. Keep the existing distinction between no watch on this step and a final look which did not reach the transport. The latter still owes the winning mark. Similarly, `suspended`, `until_by` and `no_input`'s local `left` each search SUSPENDED. The first asks membership, the latter two separately select the outermost matching entry. One scoped lookup should project membership, inherited mark and eligibility to register a watch. Keep watch construction and disposal outside RefCell borrows.

## WAIT-017 - An error of poll is readiness in one loop and a failure in another

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`socket.rs::complete` and `BothWays::wait`, and the server's `blocking/taken.rs::Taken::complete` and `BothWays::wait`, each translate poll's `WouldBlock` to readiness for a retry. The server's `blocking/endpoint.rs::once_ready` propagates it. This is a local resource failure according to the comments. It can appear as socket backpressure, with no original cause, and persist indefinitely when time is off. Unix `OnSocket::pause` also discards **every** error from polling the empty descriptor set. A permanent failure of that pause removes the protection against spinning.

Give `sockets` one poll result that distinguishes readiness, elapsed time, interruption, resource pressure and permanent failure. Keep the driver's stop and clock checks outside. Require an explicit decision on sustained pressure, preserve the OS error and report a transition if recovery is silent. Make pause fallible. Script repeated pressure, interruption and a permanent pause error in both drivers. Check that pausing still respects the remaining budget.

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`socket::complete`, `socket::BothWays::wait`, server `blocking/taken.rs::Taken::complete` and its `BothWays::wait` all translate WouldBlock from poll into apparent readiness. The direct loops handle Interrupted locally and the two watches leave that to `exchange`. All four agree. Server `web/outbox.rs::room` treats **every** other poll error as readiness so a write can diagnose it. Server `blocking/endpoint.rs`'s single wait and `tls/stream.rs`'s wait also have callers that need raw errors. Preserve a raw wait and add one exhaustive adapter for retrying callers with an explicit option to defer other failures to the write. Use named outcomes for readiness, elapsed slice and interruption. A bool currently crosses `sockets::wait`, `Steps`, `Watch` and `Vain::waited`.

`Vain` owns the two-fast-wakes threshold. The action after that threshold is scattered. `socket::complete` pauses then polls again if time remains, as scripted in `readiness_that_leads_nowhere_does_not_spin`. `waits::exchange`, server `Taken::complete` and `web/outbox.rs::room` pause then retry the operation immediately. They already differ. A new poll can delay observing a change which does not generate readiness, precisely the reason for periodic writes on Unix sockets. The server's direct Taken loop measures real elapsed time and uses its 1 ms PAUSE. Its exchange measures on Watch::now, uses time's 10 ms PACE threshold and caps a real pause at PAUSE. WS `dial/blocking.rs::Woken` uses its clock for both. Make the elapsed clock and pause cap explicit adapter policy and let one pacing state machine choose wait versus pause-then-attempt. Keep driver-specific checks after each action.

## WAIT-018 - Which failure wins if a read also finds lost output is decided in several places

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`loss::ask_past_loss` suppresses a simultaneous loss for a final read error and keeps it for Interrupted. WS `blocking.rs::take_in` repeats this over ReadFeedback. WS `opening.rs::receive` repeats it over Asked, with special handling for news and EOF. HTTP `session.rs` and WS `tokio.rs` already consume the shared poll helper. The rules agree on ordinary terminal errors and interruptions. A blocking retryable timeout is classified before this decision, while an async stream-returned timeout counts as final. Opening additionally prefers the loss over unexplained EOF. Keep that protocol choice local.

The disposal paths already differ. `ask_past_loss` drops displaced loss inside `apart`, with a destructor test in loss.rs. `take_in` uses Option::filter after the outer listener has been restored. `receive` also drops unused losses after restoration, including the ignored second element in PastLoss. An arbitrary error destructor that calls say_loss or put_off can affect an enclosing listener or poll in those cases. Centralize precedence and isolated disposal in a read observation with a classified input and optional output failure. Make the listening policy explicit using the three modes already visible in WS opening. Keep first-loss selection inside the listener. A bare tuple leaves every adapter responsible for this discipline.

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

blocking::take_in filters a simultaneous loss when ReadFeedback is Failed other than Interrupted. Turn::watch_read relies on straumr_time::ask_past_loss, which independently filters a ready permanent read error. opening::receive matches terminal errors, news, EOF and interrupted reads itself. They agree on ordinary terminal read errors. The time helper additionally drops the superseded loss inside apart. The blocking filter drops it directly. A foreign payload destructor can run other I/O. Put the simultaneous-result rule and isolated disposal in straumr-time, after each adapter has classified temporary outcomes. Keep the distinction between a blocking timeout and a final poll error.

For a *previously known* loss, opening::drive_client plus refusal and Driver::{hold,give_up} independently prefer a peer explanation to the failed write. They share said_by_peer's immediate-payload test. A refusal explains an opening failure, a valid Close remains deliverable on an open connection, and ordinary malformed input does not replace the write error. Keep those protocol outcomes separate. Give the common choice between a previous write failure and a later I/O explanation one owner in the WS driver. Preserve tests/failed_writes.rs, tests/last_answers.rs and ending/tests::an_alert_explains_a_failed_write.

## WAIT-019 - That a timeout becomes final is decided twice

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`src/stream/failure.rs::Failure::output` and `straumr-time/src/over.rs::over` both translate `TimedOut` and `WouldBlock` into `ConnectionAborted`. They agree. The payloads have to differ under `reference/error-model.md`. TLS retains a repeatable cause and distinguishes an error of a lower TLS layer, while time owns `ended_by`. `TransportError::fmt` repeats the pair for wording. `drive::not_heard` calls a method named for output because it needs the same terminal rule.

Put the classification in time as a pure function used by both wrappers and by the wording decision. Name the TLS constructor for terminal transport failure. Test a table including OS errors, custom errors, nested TLS and both retryable blocking reads. Check the direct payload and source as well as the kind.

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`stream/failure.rs::Failure::output` and `straumr-time/src/over.rs::over` independently turn TimedOut and WouldBlock into ConnectionAborted. They agree. `TransportError::fmt` separately recognizes the same pair for timeout wording. Keep the shared decision in straumr-time as a classification with a reported kind. TLS needs its own repeatable Arc-backed payload and constructor recovery, so blindly wrapping in `over` would change the source chain. `lasting` has different semantics. Preserve the earlier driver decision about resumability in `Blocking::read`, `Blocking::output` and `Polled`. In particular a blocking read timeout is resumable. Rename the permanent-failure constructor to describe that property, since `drive::not_heard` also uses `Failure::output` on input.

## WAIT-020 - Without its thread-local state a call loses its limits

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`Operation::within` runs the work unbounded if `BOUNDS.try_with` fails during thread teardown. `suspended` defaults to false, `scoped` declines the work, and `loss.rs::listen` runs without a listener when its slot is gone. The latter two behaviours have documentation or tests. The first can turn a finite call into an indefinite one while a thread is exiting. Also, `apart` isolates the poll and loss flags only. Unrelated synchronous work inside it still inherits bounds and transport suspensions.

Use an explicit call context for participating transports. Where transparent forwarding requires thread-local state, provide one scoped entry operation with a fallible result before running work that requires a bound. Specify which state unrelated calls inherit. Enforce with teardown tests like `a_read_as_the_thread_ends_has_a_result`, an unavailable-slot test double, nested callbacks and panic unwinding. A text check cannot establish dynamic scope.

## WAIT-021 - Taking a timed socket back destroys it if another thread uses it

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`TimedSocket::into_inner` maps failed Arc unwrapping to Other with only the string "another thread waits for the socket". The failed conversion consumes the wrapper. Give callers a busy variant carrying the still usable wrapper, separate from failure to restore blocking mode. This is a rare ownership collision, since `BothWays` normally holds only a Weak. The raw `get_ref` also allows setting blocking mode through a shared reference while `bounded()` continues to promise true. The source warns about this and about existing clones. Prefer narrow address, option and shutdown accessors and an explicit raw escape. A wrapper cannot enforce exclusivity over clones made before adoption.

## WAIT-022 - Timekeeping and the protocol of streams are one crate

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

1. **Separate timekeeping from stream coordination.** Keep duration arithmetic, Deadline, Cutoff, clocks, alarms, the system timer queue, Timer and Sleeper together. Move the contents of ask, loss, over and waits concerning stream observations, operation bounds, exchange and error transport into a shared I/O layer depending on time. Put TimedSocket, socket policy, TCP option handling and the Tokio Unix adapter above that layer. Today even the default time API exports the meaning of lost output and a client's last-answer allowance. The socket feature implies tcp, and tokio pulls in net even for a clock-only user. Split feature edges along the same seams. Keep a single shared instance of the thread-local protocol across TLS, HTTP, WS, proxy and server. Parallel private copies would silently stop communicating.
2. **Give the blocking protocol explicit internal modules.** Separate the pure reduction of configured, given and nested limits from thread-local scope entry and retention, and separate both from the exchange loop. Keep strict tie rules in that reducer. The outer finite bound wins a tie between bounds, a configured timeout wins a tie with a bound unless suppressed, and the given deadline wins equality. `Cutoff::cap` favors Added on equality for a different question. A generic minimum that forgets provenance would erase that distinction. Keep the unusual thread-local machinery at the std::io boundary where arbitrary forwarding layers make it useful. Internally pass the typed results directly.
3. **Own poll context restoration in one place.** `ask::unmarked` and `loss::Restore` are composed by `loss::apart`, which is called back from ask and over. Loss constructs and recognizes News in waits, which calls loss to decide whether to send it. Move scope isolation into a small context module with separate operations for nested polls, loss observation and unrelated work. `apart` currently preserves operation bounds and suspensions. Keep that distinction explicit. Preserve panic restoration, late thread teardown behavior, and foreign drops outside borrows. Keep `system::Timers` and the ranked locks separate from this work. The existing Keeper enum, startup claim and out-of-lock waker handling are good ownership boundaries.
4. **Organize tests by contract.** Keep the queue startup, refusal, reentrancy and waker tests near system.rs. Keep platform socket pairs and shutdown tests with the adapters. Move the scripted Steps tests out of the large socket file and use a common trace suite for the shared planner, including nested suppression, tie ownership, clock translation, last look, interruption exhaustion, and early readiness. Run the same observation scenarios at the server and WS boundaries with their local policies. The local Asked, Manual, Leaping and Hand clocks have distinct behaviors. Share small fixtures inside this crate where useful, keeping the existing test-support dependency direction.

# Sockets

## WAIT-023 - A count beyond the buffer is trusted, clamped or refused, by crate

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`Guarded` and `Apart` independently refuse a count beyond the supplied buffer. Both checks are needed across the blocking pipe boundary. In `session.rs`, the pump offers `buf[..room]` to a public `Transport::io` and then uses `buf[..n]`. A faulty implementation returning more than room but within the allocation passes along bytes outside the offered slice. Beyond the allocation the task panics. On write, `Session::written` advances dispatch and upload completion before the engine consumes the count. HTTP/1's `Output::consume` subtracts the cursor from the length and HTTP/2's core clamps the count. The two paths disagree on a broken connector. Farewell also trusts the counts. This concerns custom Rust implementations violating the I/O contract.

Introduce checked read and write operations at the transport boundary, including shutdown. Reject a bad count as a local contract error before using the bytes or advancing any span. Keep dispatch conservative after an attempted write. Share the count check with both upload guards. Test a scripted connector returning one beyond a small offered slice, one beyond the allocation and an oversized write for both protocols.

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`buffer.rs::commit` takes the minimum of the reported count and available space. Both connections document this and the unit test fixes the behavior. Drivers get no signal when the count is inconsistent. Return a local usage error without advancing on an excessive count, or issue a borrowed writable region with a consuming checked commit. Require handling the result and test that the prior buffered input survives a rejected count. Retain the bound in all cases.

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`blocking::await_signer` checks the reported count against the offered slice and returns an ad hoc `InvalidInput` message. It silently filters out any input report when room is zero. `drive::receive` slices directly with the result, `exchange` and `await_signer_async` truncate a vector, and `WireQueue::advance` adds the write count unchecked. An over-report from a faulty transport can therefore panic, be silently clamped, or leave an invalid cursor. This concerns the caller's I/O implementation. A conforming transport never reports such a count.

Validate counts at the adapter boundary with a common checked operation that names read, write or signer input, the offered length and the count. Define the empty-buffer callback contract explicitly. Pass checked progress to the queue and test all adapters with an over-report. Preserve the primary failure when a best-effort alert cannot be delivered.

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Byte count contracts differ after upgrade.** Dial's `checked_count` rejects impossible counts with InvalidData on both adapters. Shared opening send and receive also check bounds. Generic blocking `take_in` passes the reported count to `commit`, which clamps to the remaining allocation, potentially larger than the limited slice offered. Both generic pumps pass write counts to `Driver::wrote`, where queue advancement silently clamps them. This concerns a misbehaving stream implementation. Centralize checked progress at the offered slice boundary, including `both_ways`, before updating counters or buffers. Extend `tests/dial_goodbye.rs::a_dialled_stream_rejects_impossible_byte_counts` to generic adapters and a limited read.

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

dial::checked_count protects DialIo, dial/blocking::Stream and dial/tokio::Stream. opening::receive uses get(..n) and opening::send uses get(n..) to reject impossible counts even on supplied streams. Those opening checks defend the same invariant at separate boundaries. After upgrade, blocking::take_in commits n directly and Driver::wrote advances n directly for blocking and Tokio writes. Connection::commit and Queue::advance clamp to available storage. The read feedback can thus report more bytes than were offered, especially when the search slice is shorter than the spare buffer. An overreported write can look like successful progress. Tokio ReadBuf already bounds initialized reads.

This concerns a misbehaving local I/O implementation. Make the adapter produce a count checked against the actual offered slice before changing engine state, with a separate EOF or WriteZero result. Reuse that contract in opening and dial. tests/dial_goodbye.rs covers the dialled case. Include supplied streams and a shortened late read in the same contract tests.

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Separate calls maintain transport accounting.** read_buf and commit, and output and advance_output, communicate by convention. Both counts clamp to available space. advance_output clears the stall clock on a positive argument before determining how many bytes actually moved. `tests/backpressure.rs` pins saturation of huge counts. Use borrowed read/write windows with checked completion and update the clock from the actual delta. Keep a separate successful flush signal. Test overcounts, empty output and zero progress. This is an invariant across calls on one mutable connection. I saw no shared protocol mutex held across a suspension. The lock classes in locks.rs belong to dial and split drivers.

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Local count and interruption rules have diverged.** `transport::checked_write` distinguishes over-reporting from WriteZero. `Client::deliver_to` labels both WriteZero and converts an unexpected watch stop to zero. `upload::fill` checks the read count again with different error text from `checked_read`. Blocking local `retry` loops indefinitely on Interrupted inside a single poll. Blocking pipe `attempt` checks stop between attempts and Tokio `poll_again` returns control to the poller. An always-interrupted local adapter can keep the deadline from being checked even though every call returns. Reuse the count checks and distinguish watch cancellation in the type. Make retry return to the deadline owner between interrupted attempts. Test zero, over-reporting and repeated interruptions with a hand clock on both drivers.

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`transport::checked_read/checked_write` serve the blocking pipes and the latter also serves Tokio output. `Client::fill` in transfer/upload.rs separately rejects an excessive source count. `Client::deliver_to` folds an excessive sink count and zero into WriteZero, while checked_write distinguishes Other from WriteZero. `Session::consume_output` silently clamps excess. These are observably different accounts of an impossible count. Use checked counts at the adapter boundary, preserving zero as EOF for reads. Make the core accept a validated advance or return an explicit error. Keep blocking retry and asynchronous wake behavior separate.

## WAIT-024 - A prepared socket relies on options that nobody looks at

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`TimedSocket::new` snapshots both timeouts, disables positive TCP linger and changes shared nonblocking mode. The server's `blocking/endpoint.rs::Socket` repeats the preparation and reversal. The time crate documents that `SO_RCVLOWAT` must be one. Neither constructor verifies it. A higher threshold can leave a small readable request waiting until another event or deadline. Another clone can change the mode, including through a second wrapper's `into_inner`, allowing a blocking call past its budget. The server also defines a second sealed family just for write shutdown, already present as `Family::shutdown` here.

Share a prepared socket type with explicit blocking handoff and write shutdown, and validate or normalize the low-water setting where the platform exposes it. Document residual assumptions on the server wrapper too. Test a raised threshold and handoff on supported hosts. A Rust type cannot exclude descriptors duplicated before takeover or changes through external handles.

## WAIT-025 - A refused option on Apple systems does not say which

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`sockets::unless_over` treats raw `EINVAL` and `ECONNRESET` on every Apple target as success. Its comment explicitly assumes no filter returns either for a valid setting. The server wraps its entire sequence of nodelay and keepalive settings in this classification. A different source of the same errno can silently leave linger enabled or skip later options. Existing tests check the errno table, not the reason for a refusal. `TimedSocket::new` also returns bare I/O errors from two getters, linger inspection, linger clearing and the mode change.

Carry the option and stage through setup, apply the exception only at the eligible operation, and preserve a distinct already-over outcome for callers that need to know. Exercise the code table, a closed peer and injected per-stage failures. An errno alone cannot prove the connection ended. Keep that residual assumption explicit and avoid diagnostics containing addresses.

# Wake-ups and foreign code

## WAIT-026 - Callers' code runs with different protection by path

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`ask.rs` runs direct wakes inside `apart`, without the explicit lock check described in `docs/lints.md`. The intermediate wake in `Alarm::poll` and fallback wake in `SystemSleep::poll` call the waker directly without `apart`. A waker can run other work inline, as the timer tests demonstrate. If that work calls `put_off` or `say_loss` while a listener is active, the surrounding poll can hear it. The synchronous waker clone and replacement drop in `SystemSleep` likewise check locks but do not isolate poll state. `loss.rs::ask_past_loss` and `over.rs::poll_again` isolate discarded foreign errors with `apart` but use plain drop, so a destructor panic can replace the result.

Centralize synchronous foreign callback entry with both checks, and explicitly distinguish panics that must propagate from discarded cleanup. The text rule `waker-owner` finds `.wake()` and not `wake_by_ref`. Test a reentrant wake, clone or drop that announces a loss or deferral. Include a panicking discarded payload. Preserve the existing rule that no timer lock is held during these calls.

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`Turn::step` and the interrupted read in `await_signer_async` of `src/stream/asynchronous.rs` wake the running task directly, outside `apart`, the lock check and any containment. The stored wakers of the other side are isolated, so what differs is the task's own wakes. The same distinction applies to discarded transport errors: `straumr_time::poll_again` drops an interrupted error inside `apart`, while `Blocking::uninterrupted`, `Polled::read` and `Polled::output` let the payload drop in the enclosing operation. A foreign destructor can participate in a loss listener that belongs to that operation.

Give discarded foreign errors a shared operation that isolates ambient state. Extend the existing `Looking` test in `tests/sides/loss.rs` to handshake self-wakes and an interrupted error's destructor. The splitter's external lock remains outside the reach of the crate's ranked locks.

*Accounting of 2026-12-29, `ws-drivers`; read, not run.*

The split WebSocket in `crates/straumr-ws/src/tokio/split.rs` wakes the other half with `wake_all`, which contains panics but does not run inside `straumr_time::apart`, so a waker that polls inline does so within the ambient state of the poll that wakes it.

## WAIT-062 - An observer that panics can leave a closing SFTP session waiting

*Found while the wakers of callers were isolated, 2026-12-29; read, not run.*

`Child::watch` in `crates/straumr-sftp/src/driver/tokio/child.rs` runs a task that calls `process::observe` until the process is settled and then `process::wake`. `observe` records a failed wait, releases the lock and reports `SftpPipeFailed`. If the observer panics there, the task ends before `process::wake`, and `self.watch` stays set, so no other task is started. The waker stays in `ProcessFailure`, though what it waits for has happened. It takes a wait for the process that fails, an observer that panics, which its contract forbids, and a session without a limit for its close or for the last words. `process::record` wakes whatever the observer does; the watch needs the same order.

## WAIT-063 - A waker whose drop looks up a proxy can wait for itself

*Found while lookups got threads of their own, 2026-12-29; read, not run.*

`Watch::look` in `crates/straumr-proxy/src/board.rs` drops the waker of the last poll and the clone of the present one after `look` has taken the place and the turn, and before the work has a thread. An executor whose waker makes a synchronous lookup of the same script or settings when a clone of it is dropped then waits for the turn that only this thread can pass on. An ordinary `Arc<impl Wake>` runs code there only where the last reference to a former task goes. Dropping such wakers after the thread has started would end it.

## WAIT-027 - To wake a sleeper takes the lock that its caller may hold

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`Wakes::wake_by_ref` swaps the mark and acquires the watched lock before notifying. This closes the check-to-sleep race. It also means calling the waker from `stays`, or from a writer still holding the watched lock, reacquires that lock. With ranked checks this can end the process, otherwise it can deadlock. The public `waker` docs do not state this restriction. `Watched` separately returns the lock and signal, and callers must remember to call `begin` before observing state. Clearing the mark after the observation can lose the only wake.

Bundle state and signal in a waitable object with a mutation API that releases the guard before notifying. Make beginning a check return a token consumed by sleep. Document the synchronous wake restriction and keep arbitrary callbacks outside the guard. Test wake before and during the transition, two sleepers and a clock waking under its own lock. Ranked checks can catch some violations. No lint can prove a foreign callback never waits for this lock.

## WAIT-028 - Chains of wake-ups use the stack in some queues

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`offload::Together` drains a thread-local queue iteratively. `session/slots.rs` drops a slot by directly waking its successor, and `session/waiting.rs` drops `Calls` by directly waking offered callers. `straumr_base::panics::wake_all` contains a panic but invokes each waker synchronously. An executor that polls inline can give up a just-granted slot inside that wake, granting the next one recursively. An offered waiter that leaves can likewise pass its offer on through `Waiter::leave`, `withdraw` and another `Calls::drop`. The slot queue is bounded by departing connections, the route waiter population has no such structural bound. Stack use follows the chain. The offload test already models this executor.

Move deferred wake draining to the shared waker owner, preserving the offload barrier until settlement, result and permit are visible. Require that path for handoffs. Test long chains on both session queues with an inline executor and a depth counter, including cancellation and a panicking waker.

## WAIT-029 - Wakers and the handling of panics are one module

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

**Put callback discipline beside the callback.** base/src/panics.rs contains general panic disposal, multi-action cleanup, task wakers and a future adapter. Separate wakers from panic disposition. CallerWaker::wake and Quiet::wake_by_ref independently choose a checked, contained wake_by_ref with separate contained disposal. They agree. Have Quiet own CallerWaker and delegate to a borrowed wake method. Keep clone panics distinct from wake and drop panics. The tests exercising both wake and drop panics are important here. Keep run_both and to_each distinct where the latter suppresses propagation during an existing unwind. In base/src/lock.rs isolate the debug order tracker from the monitor API. Preserve the subprocess tests for fatal violations.

## WAIT-030 - Foreign code can run under an unranked lock and in a clone

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**The no-foreign-code rule has generic holes.** B/lock.rs `Lock<T>::fmt` calls arbitrary Debug and the formatter while the unranked mutex is held. Try-lock only avoids waiting on entry. B/panics.rs `Contained<T>::clone` calls arbitrary Clone without the lock check used on drop, although the module explains the safe case of cloning an Arc. Show only lock state or format a safe snapshot after release. Restrict cloning to known inert handles or call `nothing_locked` before a generic clone. Test with callbacks that check lock availability. These are API permissions, not observed deadlocks.

## WAIT-031 - The payload of a second panic is kept for ever

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Containment deliberately retains a second panic payload.** B/panics.rs `contain` forgets the second payload if destroying the first panics. Each recurrence can retain an arbitrary allocation. The tests exercise this path. There is no general safe guarantee that dropping successive payloads terminates. Keep this exception in one owner and count occurrences without invoking another callback on the unwind path. Test the count and enforce the sole forget site for panic payloads. Document that panic hooks run before containment and can independently print application data.

## WAIT-032 - A panic of an observer has another effect by the way it was called

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Callback panic policy changes with delivery route.** Direct `emit` calls the observer before the logger. A panic skips the logger and escapes. D/process.rs `tell` contains the combined call and moves on, while synchronous `Desk::stop` can lose subsequent failures and its return value. The handover test deliberately exercises a panicking observer. The documented callback contract forbids this, but the two delivery paths still have different effects on cleanup. Choose one containment policy per sink, including logger probes, and test a throwing first sink, a recording second sink and multiple stop failures. Avoid recursively logging a sink failure to itself.

# Locks

## WAIT-033 - A signal is tied to its lock in debug builds only

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Signal ownership disappears in release.** B/lock.rs accepts any `RankedGuard<T>` and binds a Signal to a lock identity only in debug builds. The guard has erased the rank. The same-class different-instance abort test shows why a rank parameter alone cannot enforce ownership. Group a mutex and its signals in one monitor and make waits operate on its own guard, or keep the identity check in every build. Check same-rank instances and moved monitors. Retain timed waits as an explicitly real-time primitive. `wait_timeout_while` reads Instant directly and callers such as time/sleeper.rs must convert their injected clock to an OS wait before entering it.

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

base/src/lock.rs creates rank types, then erases R from RankedGuard. Signal::wait accepts any ranked guard, even one from a different crate. Only a debug build remembers the identity of the first lock used, so even that check cannot reject a wrong first pairing. Desk.arrivals and arrival, server/src/web/park.rs Rung and time/src/system.rs are natural owners of a combined monitor. Put the mutex and condition variable together, have the guard borrow the monitor and expose wait on the guard. For multiple conditions, select a condition belonging to that monitor. A rank parameter alone still permits two instances to be confused. Keep the debug check that this is the only held lock. Return a named predicate outcome from wait_timeout_while instead of the bool beside the guard. Preserve its final predicate check, which has different semantics from a single timed wait.

## WAIT-034 - A violated lock order writes to stderr with locks held

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**The lock checker has an exceptional output channel.** B/lock.rs `order::violated` allocates, writes stderr three times and forces a backtrace before aborting with locks held. A blocked stderr can delay the promised abort and concurrent reports can interleave. Base cannot call diagnostics because diagnostics depends on base and callbacks require no locks. Keep a single minimal emergency writer, bound its work where the host permits, and make backtraces optional. Explicitly allow only this production stderr site in a text rule. Retain the child-process checks and add an unavailable-output case. Portable synchronous stderr cannot guarantee a deadline.

# Threads and processes

## WAIT-035 - The keeper of timers is taken to live for ever

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`system.rs::TIMERS` drops the thread handle. `Timers::start` sets `Running` after successful spawn and nothing clears it on thread exit. `NamedThread` catches an escaping panic and the detached result has no joiner. Ordinary waker panics are already contained by `wake_all`. If the loop itself exits unexpectedly, existing sleepers can remain parked and new polls trust a stale state. A blocking waker also delays every later timer. The keeper flag prevents waiting on itself by making nested polls sleep in 1 ms steps, which still occupies the only keeper. The test `the_thread_does_not_wait_for_itself` explicitly exercises this despite the type documentation warning against it.

Give each keeper generation an exit guard that invalidates only its own claim, handles exit before spawn returns, and arranges for registered tasks to retry outside the lock. Report unexpected exit and recovery through diagnostics. Test an injected early exit, a later exit with sleepers and a delayed callback. A nonblocking waker contract still needs documentation unless wake execution is isolated.

## WAIT-036 - The queue of timers keeps entries while no keeper can start

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`Timers::enter` registers before knowing whether a keeper exists. If spawning is refused, polling sleeps and self-wakes, yet keeps the registration. A later ready poll returns without removing its key. If a caller retains completed futures while refusal continues, their wakers stay in the static map until drop or a later keeper drains it. This is conditional growth, one entry per retained registered sleep. Repeated polling of one sleep replaces its entry. Normal cancellation removes it. An arbitrarily large due batch also moves into a second, unbounded vector under the lock before the first wake.

Deregister on ready, avoid retaining a registration when the fallback owns the next wake, and drain due entries in bounded batches. Use the existing injected spawn function to test permanent refusal, retained completed futures, replacement, cancellation and recovery. Assert queue size and waker release. The family should control live timer admission at the workload owner. An arbitrary global cap that silently drops wakes would break the contract.

## WAIT-037 - A slow refusal of a thread uses up the pause that follows it

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`Timers::start` computes retry from the poll's earlier `now`, before spawning and reporting. A slow refusal or logger can spend all 100 ms before `Refused` is published. The next poll can retry immediately. `NamedThread` already emits `ThreadStartFailed` with name and error kind. There is no corresponding indication of how long the fallback blocked polling threads or when normal service resumed.

Measure the cooldown from completion of the failed attempt, retain the unwind guard and report fallback transitions through the existing channel without logging every poll. Inject the reading and pause alongside spawn. Test a slow refusal, reentrant logger and one recovery event. Keep this backend on system time in production.

## WAIT-038 - The crew of TLS has no limit on its threads

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`src/stream/crew.rs::Crew::reserve` starts a thread whenever the idle list is empty. `Checks` caps concurrent verifier work and limits further admission after abandoned work. It does not cap the crew. Descriptor waits in `in_slices` have no place at all. The 100 ms `straumr_time::SAMPLE` bounds a cancellation check interval, not the number of simultaneous waits. Idle hands stay for five seconds and the static vector retains its peak capacity after retirement.

There is another gap even for verifier jobs. `reactorless::Promise::keep` releases the place before calling the executor's waker. `Crew::serve` gets the hand back only after that returns. The test `an_executor_that_polls_inside_wake_gets_its_outcomes` deliberately obtains two different threads with one place. A long-running wake is outside both counters. The 1,024 and 64 figures in the docs describe checks. They cannot be used to provision a process thread quota. A host that refuses more threads produces a `NamedThread` refusal event and a signer or verifier error at that point.

Give the crew its own process-wide admission and idle retention limits, with a permit owned until thread exit, and multiplex descriptor readiness where available. Preserve release of the check place before a reentrant wake. Refuse excess work explicitly without waiting behind work that may itself need a worker. Test small capacities with a held wake, simultaneous descriptor waits, cancellation and retirement. Include the live worker count in those tests independently of check counts. A bounded collection also bounds retained idle storage.

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`VerifierLimit` counts admitted checks. `Crew::serve` keeps a worker busy through wake delivery after a result can release its place, and `in_slices` reserves signer workers with no check permit. Describing the limits as a cap on all live TLS worker threads would be incorrect. Keep the resource named in diagnostics and any future metrics precise.

## WAIT-039 - A promise is only kept if every job comes to its end

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`reactorless.rs` documents that dropping a promise by itself leaves its waiter pending forever. The work closure's panic is delivered correctly. The guarantee outside that closure rests on `Reserved::run`, the diagnostics carrier and `Crew::serve` continuing to call it. The latter contains a panic around the entire job. A future early return before fulfilment would have no completion path. `Hand::give` similarly asserts that send cannot fail on a reserved thread. I found no normal caller input that trips this assertion.

Use a one-shot result channel with an explicit sender-gone result or a completion guard that publishes worker loss and wakes outside the lock. Return dispatch failure through the same path. Test dropping an unfulfilled sender, cancellation before dispatch, and a panicking job wrapper. Keep the existing distinction between a panic from the work and failure to start it.

## WAIT-040 - Which limit of the verifiers was hit is said by two enums

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`Checks::take` selects both `VerifierLimit` and `straumr_diagnostics::TlsVerifierLimit` in each branch. They agree today. Diagnostics cannot depend back on TLS, and the TLS type implements the error contract. One exhaustive conversion from the TLS type would make the correspondence explicit. The existing `the_first_refusal_for_a_limit_is_a_warning` checks both events. Extend it to compare the returned reason with the event for each refusal.

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`stream/crew.rs::Checks::take` chooses the reason, the matching `straumr_diagnostics::TlsVerifierLimit` and the refusal counter together by hand in two branches. The public `VerifierLimit` and the diagnostics enum in `straumr-diagnostics/src/tls_events.rs` describe the same axis. The tests compare examples of both. There is one admission decision here, with a manually paired representation that can disagree. Keep abandoned-first priority in Checks. Select one reason and derive the counter and diagnostic by exhaustive methods on it, or use one shared enum if its owner can supply the error and display implementations. Keep the process-wide counters distinct from the worker pool size.

## WAIT-041 - The crew's threads, limits and waits are one piece

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`crew.rs` owns reusable threads, verifier limits, warning aggregation and sliced signer waits. `reactorless.rs` looks like a generic one-shot result but knows the crew's concrete Place. The crew in turn builds that promise. Split thread reservation and execution from admission and put the cancellation lifecycle with the job. A check job owns a permit. A signer job owns a cancellation watch. Make the constructors enforce this distinction instead of using `Option<Place>` in both Reserved and Held.

Represent waiting with optional waker, completed with outcome, and abandoned with cleanup still due as states of the result slot. Preserve the subtle ownership rule in `Promise::let_go` that abandoned work or its result is disposed of before returning its place. Keep arbitrary drops and wake calls outside the lock. Keep a cancelled wait distinguishable from a cancelled check whose blocking work still runs. The latter still counts.

## WAIT-042 - Processes that will not end pile up in the reaper

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Reaping has no corresponding admission bound.** D/process.rs `Arrivals.new` and `attend`'s waiting vector can retain processes indefinitely. Proxy keeps a reader permit until disposal. SFTP process.rs passes `None` and a later session can add another child. Each turn scans all entries, reads time even for those not due, counts survivors and scans for the next wake. A burst also leaves vector capacity behind. Reserve a permit before spawning, transfer it with the child, and refuse new admissions with a typed reason when full. Never evict a child owed a wait. Use a due-time queue and a maintained overdue count if the bound is large. Exercise admission, eventual release and work per turn with the existing `Stuck` fake.

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Outstanding lifetimes have no shared bound.** Blocking from_io permits a missing or ineffective interrupt. Windows child stdin/stdout workers can stay blocked on descendants. Killing a direct child does not stop its descendants. The shared reaper bounds event mail, while its arrivals and waiting vectors retain every outstanding child. SFTP passes None for the reaper's Kept slot. Repeated stalled sessions can accumulate threads, handles or pending children beyond the number of live clients. Introduce admission permits held through actual worker exit and reaping, use the existing Kept facility, and report exhaustion with counts. Exercise a small injected limit with held workers and a fake reaper. The library cannot guarantee termination of arbitrary user code or independently surviving descendants.

## WAIT-043 - The reaper runs any destructor

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**The reaper accepts arbitrary cleanup.** D/process.rs `Kept = Box<dyn Send>` permits a blocking destructor on the sole reaper when `retain_mut` removes a child. `Contained` can catch a panic but cannot bound a wait. Immediate return paths drop the original unwrapped value. The current proxy caller documents why its permit wakes nobody. Encode that fact in a concrete shared permit or completion token and use the same release path for immediate and deferred completion. A signature can exclude arbitrary destructors. Test exactly one release for all scripted exits.

## WAIT-044 - The reaper's threads are started with a lock held

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Thread creation runs under two independent ranked locks.** `Desk::start` holds arrivals across spawn, delaying concurrent handovers. `post` holds mail across spawn on the reaper thread. The lock checker permits these calls because they bypass reporting. Use an explicit starting state, release before spawn and publish success or retry under the lock. Preserve the guarantee that callers have a reaper before launching children. Test with a gated spawn callback that checks lock availability, including refusal and a worker that finishes before spawn returns.

## WAIT-045 - A worker of the reaper that has ended counts as running

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Started is treated as alive forever.** `attended` is set once, and `telling` is cleared only on normal empty-queue exit. Both handles are detached. D/thread.rs catches unwinds into a result that nobody joins. An unexpected worker exit can leave future arrivals or mail unserved. The module separately documents fork without exec as unsupported. Keep pending work recoverable by a supervisor and make exit clear a generation-specific registration or signal permanent failure. Test injected worker exits and restart with pending work. A panic hook alone does not repair state.

## WAIT-046 - What an error of a wait means depends on when it comes

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**The wait error policy depends on when the error arrives.** `look` retries Interrupted immediately without limit on the stopping thread. `look_at_all` backs it off. A non-CHILD error after kill queues another look, but the same error on the worker ends all tracking and releases the permit. Those cases are pinned by separate Script tests. Define a transition table for interrupted, gone, retryable and terminal outcomes, with a bounded synchronous effort and deferred retries. Test the same sequence on both sides of transfer. Preserve the special Unix CHILD handling and document the consequence of assuming exclusive child ownership. An external reaper can take the exit status and defeat PID ownership between the check and kill. No local lint can ensure host-wide cooperation.

## WAIT-047 - The result of stopping a process says that it was killed when that was only tried

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**A request and a successful kill share a name.** `Stopped.killed` is true even on refusal and `mark` is set from before the kill call. SFTP correctly says `SftpProcessStopRequested`. A later `ProcessOutlivesKill` cannot say if the request failed, especially if the first failure was lost. Rename the flag to describe the attempt and carry the outcome into the delayed event. Test refused kill followed by a still-running process. Keep the first error for the caller but retain a structured summary of the other operations when reporting is disabled.

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

In diagnostics/src/process.rs Desk::stop sets Stopped.killed even when kill returned an error. It means an attempt. A false value means either an observed exit or a failed wait that established loss of ownership. A true value hides whether the child is now reaped, gone or queued. The first failure tuple cannot recover this, particularly when a failed initial probe precedes a failed kill. sftp/src/process.rs stop correctly uses the flag for SftpProcessStopRequested. proxy/src/system/process.rs gives the reaper a slot to hold.

Return AlreadyExited, OwnershipLost(error) or Attempted { before, kill, disposition }, with the latter distinguishing Reaped, Gone and HandedOff including any probe error. Derive the first failure and the ordered failure events from these fields. Preserve the handoff before calling observers. Give the asynchronous side a separate terminal outcome for a wait that failed and was abandoned. ProcessStopFailed { op: Reap, kind } currently looks the same for an initial error followed by success and a final error after which nobody waits again.

## WAIT-048 - Threads are named by any text

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Thread refusal discards available identity.** D/thread.rs appends the ID for the OS builder but `refusal` passes only the short name and kind. HTTP session/home.rs supplies the ID. Make thread roles a closed set with typed optional subject and use the same descriptor for the OS name and failure. Test a numbered refusal, including `subject()`. A bare ID should not imply a connection for every role.

**Thread names are conventions.** D/thread.rs checks the seven-byte role budget only with debug assertions and accepts arbitrary static strings, including interior NUL, which can panic at spawn. Linux visibility is the chosen budget and numbered suffixes may be truncated. The thread-start-owner lint controls the builder, not uniqueness of role names. Use a closed role registry with compile-time checks for distinct visible names, prefix length and NUL. Keep full IDs in events. Test refusal through an injected builder as well as the existing Linux 64-bit oversized-stack test, which assumes the host refuses that size.

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

NamedThread accepts any static string, checks its length only in debug, and drops its optional ID from ThreadStartFailed. Use a closed ThreadRole with a const-checked short spelling, unique within the family, and a typed instance when relevant. http/src/session/home.rs already supplies the connection number. Carry the role in a start error with its io::Error so the caller and event can use the same identity. Keep reporting deferred for starts under the process locks.

## WAIT-049 - Supervision of processes, reporting and events are one crate

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

**Separate supervision from delivery.** Move NamedThread and the process service into a runtime support crate above diagnostics. Only process users should need the Unix errno dependency. Split process.rs into child observation and disposition, timed waiting, and reporter mailbox. Keep one reaper shared by SFTP and proxy. The synchronous look loops on Interrupted, the background turn reschedules it, and an ordinary wait error after a kill queues the child while an ordinary error on a background probe ends observation. These are phase-specific policies. Represent a probe once as Running, Exited, Interrupted, Gone or Failed and match it exhaustively in each phase. Keep is_gone as the sole platform rule. Reaper is already a useful proof of startup. Kept = Box<dyn Send> gives no indication that its destructor runs on the shared reaper. Prefer a concrete capacity lease with a bounded release operation. Contained handles a panic but cannot make a blocking destructor return.

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Default-feature process behavior has no local suite.** D/process.rs gates the entire test module on observer, including polling, timing and startup tests. With neither feature, `look_at_all` still builds late and error events before `post` discards them. Split lifecycle tests from delivery tests and use a disabled sink that avoids collection. Require both feature combinations to run the lifecycle cases. The disabled macro payload test alone cannot cover this eager work.

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

**Split feature-independent tests from adapter tests.** diagnostics/src/process.rs gates its entire test module on observer, including fake process scheduling and ownership behaviour that runs without reporting. Exercise the state machine against returned outcomes and event batches in the default build. Reserve observer tests for callback ordering, lock release and slow observers. Keep the process-wide logger in its own integration binary. Add tests of real producer-to-projection paths for search identity, inherited WebSocket IDs and nested failures. The current hand-built subject examples remain useful for the public API. Compile-time completeness should do the work of ensuring every new case has a classification.

Desk::post checks the compile-time REPORTING flag after look_at_all has collected late processes and constructed events. A build with no observer still expresses that work. Separate scheduling from optional event collection so it can skip the late list and count when unused. I did not measure generated code or runtime cost.

## WAIT-050 - Unused workers of the server queue messages without a limit

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Unused reservations can queue redundant messages without a bound.** In `src/threads.rs` a worker has an unbounded MPSC channel. A real job carries off the sole worker handle, which limits outstanding jobs. Returning an unused `Reserved` instead sends `Message::Idle(until)` and immediately makes the same worker reservable again. Repeated reserve/drop while the receiver is unscheduled can enqueue arbitrarily many obsolete deadlines. `web/concurrency.rs` deliberately reserves outside the lock and can give back an unnecessary reservation after rechecking. This is a queue of timer changes, not evidence of unlimited concurrent admitted jobs. Store the latest idle deadline in the pool and coalesce notifications, with a distinct guaranteed path for a reserved job. A test can hold the receiver at a barrier, repeatedly return reservations, then verify bounded pending state, latest deadline and eventual job delivery.

## WAIT-051 - Every limit with a queue has a thread and a clock of its own

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**One keeper thread per active timed limit and a hidden clock.** `Concurrency::with_queue` picks `Threads::shared`. Each distinct limit with a timed queue can reserve a keeper, outside the app worker limit. `Line::expire`, `Turn::poll` and `Shared::watch` use system time and a condition variable. The reason for independence from any one server clock is sound. It does not require a private timer thread and an unselectable clock per limit. Give the limit its own timer service, shared by default, with an explicit clock and scheduler for tests. Keep time ordering under the line lock without invoking application clocks there, for example by having the timer owner serialize joins and expiry. Check thread count across many active limits, FIFO ties, failed timer admission and expiry with no repoll. Today unit tests edit waiter deadlines under the lock or wait out SHORT, and `tests/concurrency.rs::a_wait_that_takes_too_long_is_a_503` waits 150 ms. The existing real-clock lint permits these annotated reads.

## WAIT-052 - The worker for a lookup starts it also after the request has gone

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`DnsPool::lookup` takes a place and starts offload. The worker calls the observer then unconditionally calls `ask_system`. Once spawned, a worker scheduled only after cancellation still starts an OS lookup. `offload::run` explicitly promises completion after spawn. This differs from an already running OS call that cannot be interrupted. A custom resolver executes its synchronous prefix directly on the executor, with no warning like the one on `TlsPolicy::custom`.

Pass a cancellation or expiry token to the DNS job and check it immediately before starting the OS call. Keep the permit until return for a call already started. Document the nonblocking requirement for resolver construction and polling. Test with an injected worker start barrier and counting lookup. A type cannot ensure that arbitrary callback code returns promptly.

# Queues without a bound

## WAIT-053 - A race of addresses can open a connection to every one of them

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`ask_system` collects every result. Resolver and public dial also accept arbitrary vectors. `interleave` partitions them into two vectors and creates a third output, preserving duplicates. `race` retains one future and potentially one descriptor per pending address. Every stagger can add another without a concurrency ceiling. A zero delay allows the whole list to start in one poll. A succession of immediate failures also loops in one poll irrespective of delay. Every subsequent start can emit an event. Each wake scans the running set. `ClientLimits::connections` counts a logical connection from its dial, and DnsPool limits system lookups. Neither bounds this fan-out. This is growth with input size, bounded only by the supplied list, time and host resources.

Give dial policy explicit limits for answers, outstanding attempts and starts per poll. Bound collection at the first boundary that owns it, reject excess explicitly, deduplicate exact endpoints stably and preserve family order. An external resolver can still allocate before returning. Offer it a bounded sink if that needs controlling too. Define how a saturated race rotates stalled attempts so a viable later address gets a chance. Enforce with the existing injected connect function, a hand clock, counters for live and dropped attempts, many duplicate and distinct addresses, zero delay, immediate failures, cancellation and a later success. Check that untried addresses never count as tried.

## WAIT-054 - Any number of callers can wait for a lookup or a load

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`offload::Places::take` scans all prior weak entries on every enqueue under `PlacesLock`. Cancelled entries remain until another enqueue or handoff. If all calls hang, the final cancelled batch can remain indefinitely, including weak allocation headers and queue capacity. A live burst costs quadratic scans. The long-row test explicitly inserts directly into the queue to avoid that cost. `Later::wait` also searches a vector by ID on repoll and removal. One unresolved `tls/roots.rs` attempt can have arbitrarily many joiners. DNS concurrency and the process limit of 16 root loads constrain workers only. A deadline limits waiting time when enabled and polled, never the instantaneous count.

Use cancellable registrations with indexed removal and FIFO order, a ceiling on waiters per service and an explicit local overload result. Keep root sharing and permit transfer on cancellation. Test through the actual enqueue API with workers held, dropping the whole batch before any worker returns, and check retained counts and ordering. Instrument visits instead of asserting wall time. Put the root load limit beside the other offload admission defaults or list its owner in the same checked table as DNS. The two values of 16 govern independent resources.

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`src/offload.rs::Places::take` retains weak queue entries and scans them on enqueue. `Later` holds a vector of waiting wakers and searches by id. A stalled resolver or root source admits any number of live waiters from standalone calls or independent clients. A large queue also makes repeated admission or cancellation expensive under the lock. Cancellation does remove wakers and dead queue entries are pruned on further operations. This is not a claim of one leaked worker per cancellation.

Budget queued work separately from running jobs, including joiners of one root load. Return a typed local capacity error on overflow. An indexed queue with cancellation handles can bound work under the lock. Test saturation across independent clients, FIFO handoff, dropped waits, a hung job and recovery. Keep the existing reentrant-waker and cancellation tests.

## WAIT-055 - Any number of callers can wait for a place on a route

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`client/pool.rs::enter` joins `Waiting` when callers share a dial and find no place. Each caller adds a seat and can retain a waker. Lapse marks it absent, leaving it registered until drop. The connection and stream caps bound offers, not seats. `Table::align` can scan all seats and search the offers vector for each while the connection capacity and waiting locks are held. A slow dial with many live callers increases both storage and time inside the locks. This queue is distinct from the bounded slot queue.

Give the pool an explicit waiting budget with a typed pool refusal and index offers by waiter. Test a held dial with more callers than the budget, lapse, cancellation and FIFO reassignment using the supplied clock. Count registrations and visits under load in a deterministic test.

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Waiters have no client-side count bound.** A pending shared dial can have one gate queue entry and one waiting registration per live waiting request. Connection, origin and stream ceilings count other things. A caller can keep adding requests during a slow dial, and the time limits can be off. Cancellation releases spots, so this is live demand, not evidence of a permanent leak. Offer bounded pending admission with a distinct PoolLimit and a permit owned by the waiting future. Test saturation and reclamation on drop, timeout and shared failure. The current Config advice to use an application semaphore describes an external bound only.

## WAIT-056 - Reads of bodies queue without a limit in an executor of the process

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`BLOCKING_READER_BUFFER` limits one pipe. The dependency's runnable queue is an uncapped `VecDeque`. A blocked read can outlive its request. Saturated workers leave subsequent work queued, including work for other clients. In particular, many simultaneous zero length probes in `Client::follow` have no pool slot limit at all. The README describes sharing the workers. It gives no bound for the queue. This depends on application concurrency and readers, not just response traffic.

The executor resolves `BLOCKING_MAX_THREADS` lazily, on first growth unless already set. Missing, non-Unicode, empty, malformed and overflowing values fall back to 500. Parsed values clamp to 1 through 10,000. The programmatic setter can preempt or replace this decision and does not apply the same clamp. The README's range describes the variable only. The child test in `body.rs` needs a separate process to set one worker. Avoid a second environment parser. Hand in the reader service with explicit nonzero running and waiting limits, charge before allocating a pipe, release running capacity on actual return, and refuse excess work locally. Test saturation, queued cancellation and recovery with one held reader and a second client. Check the documented limits against the settings as in commit `75be4664`.

## WAIT-057 - Callers of a proxy lookup queue without a limit

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Admission bounds workers but leaves waiters open.** `board.rs` retains a waker per pending Watch and linearly searches it on re-poll. Global ADMISSION wakes all waiters on unrelated changes. `Allowance` excludes admission and script turns, while standalone `find_proxy` races the turn against its cutoff. A stalled reader can leave arbitrary callers queued, even after a resolver's nominal lookup interval. Connector deadlines and Drop cleanup help but standalone lookup has no equivalent queue deadline. Add bounded admission per owner, a separate caller wait cutoff and a typed overload outcome. Test saturation, cancellation and an unpolled woken waiter using the existing board tests. Keep work allowance distinct from queue time.

## WAIT-064 - Settings readers can take every place for lookups and wait for themselves

*Found while lookups got threads of their own, 2026-12-29; read, not run.*

A place for blocking work of a lookup in `crates/straumr-proxy/src/work.rs` is one of `LOOKUP_CAPACITY` per process and is held for as long as the work runs. A `SettingsSource::reader` may use an HTTP client, and if that has a `ProxyConnector`, its lookup is an asynchronous one and needs a place too. When as many resolvers as there are places run such readers at once, and each nested lookup has something to read or a script to ask and no time limit, every place belongs to a reader that waits for a place. With a limit they fail when it ends. A direct `lookup` of another resolver inside a reader needs no place. A reserve of places only moves this to deeper nesting. Possible answers are an error at once for work that is nested in admitted work, or a place that is inherited. Whichever it is, the guide in `docs/proxy-discovery.md` does not warn of this today.

## WAIT-058 - Reports of the settings queue behind a slow observer

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Settings reports can grow behind an observer.** `resolver/news.rs::News::read` appends gathered events even on unchanged results. While an observer stalls, other reads publish and leave entries in an uncapped VecDeque. A skipped notice clones the entire Bypass. With zero refresh a logger doing a lookup on each helper event can keep delivery going indefinitely, as the guide warns. The failures vector also remembers every distinct raw system or exit code until success. Store compact skipped indices, bound the queue and distinct causes, coalesce repeated observations and count omissions. Test with the reporting gate held, many reads, then release and verify order, recovery and bounded storage. Preserve the try-only gate and publication-before-delivery rule. A blocking producer here could wait on its own observer.

## WAIT-059 - A gathered batch of events has no limit

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Gathering has no budget.** D/gather.rs `Scope` holds a growing vector and `hold` pushes every event, even with the observer feature compiled in and no callback installed. `carry` can keep a chain of closed outer scopes alive. Proxy resolver.rs gathers around a supplied reader and HTTP session/home.rs carries the scope through a connection task. Neither the callback contract nor the vector imposes a count. Add a bounded batch with explicit omitted counts and reserved room for terminal failures. Make nested forwarding preserve the bound and skip closed ancestors where possible. Test sustained reporting, nested batches, late workers and unwind. Do not flush to external callbacks inside the protected work.

## WAIT-060 - Gathered events are a plain list, and three owners replay them

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

**Make pending reports explicit.** diagnostics/src/gather.rs returns Vec<Event> and pass_on returns another indistinguishable vector. proxy/src/work.rs tell and http/src/offload.rs tell consume them manually. The equivalent loops are harmless. The important distinction is that offload must forward into an outer gather before publishing its outcome and deliver leftovers after giving back capacity. Give gather a must-use PendingEvents with consuming forward and deliver operations. Keep carry's exact scope capture and fallback to an open ancestor. held::hold and held::is_open walk the same chain under separate locks. Share the traversal, but keep insertion atomic with the open check. An earlier enabled query cannot establish that a scope remains open. The current tests for late workers, nested unwinding and thread-local destruction belong with this mechanism.

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`offload::tell` and `straumr-proxy/src/work.rs::tell` are the same loop over gathered events. Both depend on diagnostics already. Move replay into `straumr-diagnostics` alongside `gather` and `pass_on`. Keep the decision when to replay with each resource owner. A dedicated gathered batch type can enforce this and a nested-gather test can check order and single delivery. Also reconcile `home::spawn` carrying a blocking pump's whole lifetime with `gather::carry` explicitly excluding threads serving other work. The pump comments acknowledge other requests' events can wait for the opener. Test attribution with overlapping requests and a still-open collecting scope.

## WAIT-061 - Waiters whose time is over stay in the line until they are polled

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**The concurrency queue bounds live waits but retains expired outcomes separately.** `concurrency.rs` moves expired IDs into `Line::settled`. `Shared::has_room` counts taken, waiting and arriving. Only a subsequent poll or Drop of that particular Turn removes its late outcome. A caller retaining timed-out `acquire()` futures without polling again can accumulate arbitrarily many late entries in a shared limit even with one waiting place. Grants still count as taken, and body seats have separate accounting. This finding concerns the public unseated wait and does not assume an unbounded number of network connections. Move completed outcomes into waiter-owned cells and unlink them from the shared line on settlement. Keep grant return on cancellation. Test many expiry cycles with old futures retained, verify bounded shared entries, then poll and drop the old futures in different orders.
