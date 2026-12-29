# Hygiene hunt - time

Static reading of the working tree, including the tests, sibling drivers and the locked dependency sources. Paths without a crate name are under `crates/straumr-time/src`. I used the ownership, checked locks and settings tests in 75be4664 as the comparison. No build or test was run. The cases below are deductions from code. Suggested checks are prospective.

## What a wait can tell its caller

### An interrupted read can certify silence

`socket.rs::complete` counts interrupted attempts once the deadline has passed or waiting is suspended. On the 64th it returns exactly what an actual empty read returns. `read_by` then records no input for an exchange and can attach the driver's timeout mark. `sockets.rs::at_once` independently makes the same conversion for the server, where `blocking/endpoint.rs` treats it as lack of readiness. The shared number is good. The information lost is the problem.

`interruptions_do_not_start_the_time_over`, `suspended_attempts_end_even_if_every_one_is_interrupted` and the test of `at_once` deliberately bound work this way. But `reference/error-model.md` says an interruption tells nothing about input, and the guide and socket rustdoc promise a look that establishes whether input is available. All attempts can have been inconclusive. The polled equivalent already distinguishes `Asked::PutOff` from `Nothing`. A driver such as the blocking WebSocket can receive a timeout as evidence about its peer here.

Keep the finite retry budget. Give an inconclusive end a distinct payload and outcome through the blocking helpers, exchange and drivers, as is already done for `recalled`. Specify how a caller yields or returns on that outcome so a blanket retry cannot defeat the bound. Enforce with a common attempt result and scripts for all interruptions, success on the last attempt, actual empty input and a hard write bar. Check the classification at the driver as well as the number of calls.

### An exchange can run forever after its end

In `waits.rs::exchange`, `Step::Again` resets `Vain` and immediately loops. Before any `no_input` there is no watch to check, even inside a finite `Operation`. After a watch has reported expiry, `last` stays true but another `Again` is still unlimited. A bounded amount of work per step, as required by the docs, gives no bound on this loop. The existing test `a_step_that_was_cut_short_is_held_to_the_end` supplies a watch first and cooperates on the final step. The WebSocket's `both_ways` has its own decision on an interrupted read. The generic API cannot count on that.

Give the driver an explicit way to regain control on deferral, including on the last look. Separate progress from interruption and carry an outer cutoff independently of the first empty read. Test repeated deferrals before a watch and after expiry with a finite scripted call counter. No helper can constrain a callback that never returns.

### One continuation slot serves any number of transports

`Operation::within` applies a bound to every participating transport on the thread. `Active.kept` has one slot per direction. Both `TransportWaits::keep` and `news_of_loss` replace that slot. If A and then B report a cut read under the same operation and the wrapper returns A's error, `cut` accepts the shared mark. On resumption A cannot take its saved timeout because the slot now names B. It starts over. A nested call on the same thread can cause the second report too. The ordinary single-socket tests do not cover this composition.

Make continuation state travel with the error that actually escaped, including its transport identity and original ends, or make the single-transport restriction structural. Test two transports in both return orders and a reentrant call. Avoid a process-wide identity counter by using a live operation token as the mark. That also removes the wraparound assumption of `LAST_MARK`.

### Missing thread-local state changes the contract

`Operation::within` runs the work unbounded if `BOUNDS.try_with` fails during thread teardown. `suspended` defaults to false, `scoped` declines the work, and `loss.rs::listen` runs without a listener when its slot is gone. The latter two behaviours have documentation or tests. The first can turn a finite call into an indefinite one while a thread is exiting. Also, `apart` isolates the poll and loss flags only. Unrelated synchronous work inside it still inherits bounds and transport suspensions.

Use an explicit call context for participating transports. Where transparent forwarding requires thread-local state, provide one scoped entry operation with a fallible result before running work that requires a bound. Specify which state unrelated calls inherit. Enforce with teardown tests like `a_read_as_the_thread_ends_has_a_result`, an unavailable-slot test double, nested callbacks and panic unwinding. A text check cannot establish dynamic scope.

### The same poll error gets different treatment depending on the loop

`socket.rs::complete` and `BothWays::wait`, and the server's `blocking/taken.rs::Taken::complete` and `BothWays::wait`, each translate poll's `WouldBlock` to readiness for a retry. The server's `blocking/endpoint.rs::once_ready` propagates it. This is a local resource failure according to the comments. It can appear as socket backpressure, with no original cause, and persist indefinitely when time is off. Unix `OnSocket::pause` also discards **every** error from polling the empty descriptor set. A permanent failure of that pause removes the protection against spinning.

Give `sockets` one poll result that distinguishes readiness, elapsed time, interruption, resource pressure and permanent failure. Keep the driver's stop and clock checks outside. Require an explicit decision on sustained pressure, preserve the OS error and report a transition if recovery is silent. Make pause fallible. Script repeated pressure, interruption and a permanent pause error in both drivers. Check that pausing still respects the remaining budget.

## Ownership of values and clocks

### The tuning inventory is distributed

| Owner today | Choice |
|---|---|
| `lib.rs` | One day per arm, 100 ms sampling |
| `loss.rs` | One second for a last answer |
| `system.rs` | 100 ms between thread attempts, 1 ms blocking fallback per poll |
| `waits.rs` | 10 ms readiness threshold and pause, pause on the second consecutive miss |
| `sockets.rs` | 64 interrupted calls, Windows send slice of 65,536 bytes, platform wait step |
| `tcp.rs` | 60 s idle default, 32,767 s ceiling, Windows probe interval of one second |

Some of these already have one well-used definition. The missing piece is an inventory and a rule that keeps additions in it. The send cap, miss threshold, keepalive cap and probe interval are embedded in functions. `socket.rs::readiness_that_leads_nowhere_does_not_spin` restates the 10 ms pause in the script and its arithmetic. The Unix stream docs here, in HTTP and in the guide restate the tenth of a second. The family settings tests pin the day and check several consumers' defaults, but do not cover the whole inventory.

Use a time tuning module with named choices, separate OS constraints and derived platform steps. Keep independent policy decisions independent. For instance thread retry and socket sampling happen to agree, and the server's 1 ms `PAUSE` deliberately differs from `PACE` for partial records. Use the existing HTTP named-time and limits-owner lint pattern, with exceptions for unit conversions and arithmetic identities. Extend the family settings checks to generated or checked prose and test independent OS boundary expectations. Give the scripted tests a supplied pace or express the trace in units of it.

### Sampling also sets unrelated deadlines

`SAMPLE` drives Windows socket checks, Unix writer probes, the server's default read slice, TLS signer polling and proxy CFNetwork polling. In the Windows wake socket setup in `straumr-server/src/blocking/endpoint.rs` it also limits both loopback connect and the poll for acceptance. Shortening the interval to notice shutdown sooner shortens the time a busy machine has to create its wake channel. The two setup calls each get the full interval.

Separate the setup budget from periodic sampling and decide whether setup has one end or two independent limits. Give each policy an owner and check with a fake setup that consumes part of the budget before the second call. A dependency or text rule can confine the sampling name to periodic waits. Review is needed to decide which waits should track each other.

### Two stream settings mean off

The README says only `Duration::MAX` turns a timeout off. `docs/lints.md` describes `None` exceptions as having a different meaning. The guide explicitly allows stream setters to take `None` for off too. Both `TimedSocket` and `straumr-ws/src/dial/blocking.rs::Stream` store either spelling. The former's getters and both debug views can distinguish equivalent settings. `socket.rs::end` reads the clock for `Some(MAX)` but skips it for `None`. The WebSocket normalizes through `Cutoff::after` and skips both. Server stream setters take a duration.

Use duration-only setters and one representation internally. Convert the standard library's optional values at socket takeover. If the stream exception is retained, normalize both inputs at entry, explicitly document the exception in all three places and test getters and clock reads. Tighten `one-way-off` so an exception comment cannot silently authorize a second off spelling.

### Clock identity can be asserted by anyone

The rustdoc on `Cutoff` says the sole exception to constructing from a timeout is `Alarm::set`. Public `Cutoff::until` pairs any bare deadline with any clock. `Bound` has independently writable fields as well. Even the exact Arc check in HTTP `send_within` cannot tell that a timestamp came from another epoch once it has been paired with the expected Arc. This is distinct from `same_time`, which deliberately accepts two system-time clocks for transport waits.

Have driver APIs carry a cutoff, derive new ends from a clock-bound handle, and confine raw pairing to named adapters for timestamp-fed engines. Check the adapters with offset clocks and add a lint restricting raw construction. With public arbitrary `Instant` inputs, provenance cannot be proved by a runtime identity test. Correct the rustdoc even if that escape remains.

### Dividing a deadline silently accepts zero

`Deadline::share` substitutes one for zero. `Cutoff::share` inherits it. The test explicitly expects the full live budget for zero, but neither public description explains it. An empty candidate count can thus grant the entire remainder. An expired end also moves forward to the supplied now while staying expired. Use `NonZeroU32` as `Backoff` does, handle empty candidate sets at the caller and keep tests for expired, unlimited and full-range deadlines. If zero is intentional, specify its meaning in both APIs.

### Sleep creation is checked more consistently than sleep use

`checked-clock` routes calls through functions checking `nothing_locked`. The public `Sleep` is a boxed foreign future. The free `sleep_until` checks construction alone and accepts arbitrary instants despite the trait's one-day precondition. `Alarm` checks through its clock read and `Armed::drop`. The WebSocket's `poll_sleep` and the server's `web/runtime.rs::within` implement their own arming, polling and cancellation. A pending future can be dropped from outside its polling closure. The server accepts work ready in a poll that crossed the end, while `Cutoff::race` rejects a late success. The WebSocket needs intermediate wakes and keeps earlier timers for both halves.

Return a checked sleep wrapper that checks poll and drop, and make the bounded arm operation take a deadline and a reading. Share that operation even where race semantics differ. Make the late-result rule explicit per driver. Add checked-lock tests for cancellation, and use the existing leaping and slow clocks to test late success, late failure and intermediate wakes. Restrict raw sleep calls to the clock adapter.

### Tokio timer availability is discovered on first use

`TokioClock::current` requires a runtime and `From<Handle>` records its flavor. Neither establishes that the runtime has a time driver. In locked Tokio 1.55.1, `runtime/driver.rs` expects the time handle and panics when timers are disabled. A runtime with I/O alone can therefore supply a clock, support reads of now and pass through unlimited work, then panic on the first finite sleep. The current rustdoc mentions missing or stopped runtimes but omits this case. This is a panic, with process termination dependent on panic policy.

Require a timer-capable runtime at driver construction, validate there where possible, and document the precondition for external handles. Where Tokio exposes no fallible check, use a controlled initialization probe under the project's panic handling rules or require a supplied clock. Test a runtime built without time, outside-runtime construction and shutdown separately. An initial probe cannot ensure the runtime outlives every future.

## Shared state, callbacks and resources

### A sleeper wake takes a lock synchronously

`Wakes::wake_by_ref` swaps the mark and acquires the watched lock before notifying. This closes the check-to-sleep race. It also means calling the waker from `stays`, or from a writer still holding the watched lock, reacquires that lock. With ranked checks this can end the process, otherwise it can deadlock. The public `waker` docs do not state this restriction. `Watched` separately returns the lock and signal, and callers must remember to call `begin` before observing state. Clearing the mark after the observation can lose the only wake.

Bundle state and signal in a waitable object with a mutation API that releases the guard before notifying. Make beginning a check return a token consumed by sleep. Document the synchronous wake restriction and keep arbitrary callbacks outside the guard. Test wake before and during the transition, two sleepers and a clock waking under its own lock. Ranked checks can catch some violations. No lint can prove a foreign callback never waits for this lock.

### Callback isolation is inconsistent

`ask.rs` runs direct wakes inside `apart`, without the explicit lock check described in `docs/lints.md`. The intermediate wake in `Alarm::poll` and fallback wake in `SystemSleep::poll` call the waker directly without `apart`. A waker can run other work inline, as the timer tests demonstrate. If that work calls `put_off` or `say_loss` while a listener is active, the surrounding poll can hear it. The synchronous waker clone and replacement drop in `SystemSleep` likewise check locks but do not isolate poll state. `loss.rs::ask_past_loss` and `over.rs::poll_again` isolate discarded foreign errors with `apart` but use plain drop, so a destructor panic can replace the result. Unwinding cleanup in `loss::Restore` uses `discard`.

Centralize synchronous foreign callback entry with both checks, and explicitly distinguish panics that must propagate from discarded cleanup. Lint direct waker calls and test a reentrant wake, clone or drop that announces a loss or deferral. Include a panicking discarded payload. Preserve the existing rule that no timer lock is held during these calls.

### A single keeper must remain alive and responsive

`system.rs::TIMERS` drops the thread handle. `Timers::start` sets `Running` after successful spawn and nothing clears it on thread exit. `NamedThread` catches an escaping panic and the detached result has no joiner. Ordinary waker panics are already contained by `wake_all`. If the loop itself exits unexpectedly, existing sleepers can remain parked and new polls trust a stale state. A blocking waker also delays every later timer. The keeper flag prevents waiting on itself by making nested polls sleep in 1 ms steps, which still occupies the only keeper. The test `the_thread_does_not_wait_for_itself` explicitly exercises this despite the type documentation warning against it.

Give each keeper generation an exit guard that invalidates only its own claim, handles exit before spawn returns, and arranges for registered tasks to retry outside the lock. Report unexpected exit and recovery through diagnostics. Test an injected early exit, a later exit with sleepers and a delayed callback. A nonblocking waker contract still needs documentation unless wake execution is isolated.

### The timer queue retains work during refusal

`Timers::enter` registers before knowing whether a keeper exists. If spawning is refused, polling sleeps and self-wakes, yet keeps the registration. A later ready poll returns without removing its key. If a caller retains completed futures while refusal continues, their wakers stay in the static map until drop or a later keeper drains it. This is conditional growth, one entry per retained registered sleep. Repeated polling of one sleep replaces its entry. Normal cancellation removes it. An arbitrarily large due batch also moves into a second, unbounded vector under the lock before the first wake.

Deregister on ready, avoid retaining a registration when the fallback owns the next wake, and drain due entries in bounded batches. Use the existing injected spawn function to test permanent refusal, retained completed futures, replacement, cancellation and recovery. Assert queue size and waker release. The family should control live timer admission at the workload owner. An arbitrary global cap that silently drops wakes would break the contract.

### Refusal timing and visibility

`Timers::start` computes retry from the poll's earlier `now`, before spawning and reporting. A slow refusal or logger can spend all 100 ms before `Refused` is published. The next poll can retry immediately. `NamedThread` already emits `ThreadStartFailed` with name and error kind. There is no corresponding indication of how long the fallback blocked polling threads or when normal service resumed.

Measure the cooldown from completion of the failed attempt, retain the unwind guard and report fallback transitions through the existing channel without logging every poll. Inject the reading and pause alongside spawn. Test a slow refusal, reentrant logger and one recovery event. Keep this backend on system time in production.

## Sockets and host assumptions

### A keepalive request can succeed without setting the idle time

`tcp.rs::Keepalive::apply` uses socket2 0.6.7. Its `Socket::set_tcp_keepalive` enables keepalive first. The Unix implementation compiles out the idle-setting call on OpenBSD, Haiku and Vita and can return success. There a finite request can leave the host's idle value in effect. On a supported system a failure of the second call can also leave keepalive enabled. The guide and HTTP and server field docs describe rounding and the Linux ceiling without this capability distinction.

Declare supported capabilities in one adapter. Return a distinct unsupported outcome or explicitly document and signal that only enabling succeeded. Give partial failure the option name and original cause. Check the platform matrix against socket2 on updates, test an injected enable-success/set-failure sequence and read back the value where available. Preserve independent boundary tests in HTTP and server for the copied 32,767 s OS constraint. The Windows interval and idle tick also belong in that matrix.

### Socket preparation relies on ambient options and exclusive control

`TimedSocket::new` snapshots both timeouts, disables positive TCP linger and changes shared nonblocking mode. The server's `blocking/endpoint.rs::Socket` repeats the preparation and reversal. The time crate documents that `SO_RCVLOWAT` must be one. Neither constructor verifies it. A higher threshold can leave a small readable request waiting until another event or deadline. Another clone can change the mode, including through a second wrapper's `into_inner`, allowing a blocking call past its budget. The server also defines a second sealed family just for write shutdown, already present as `Family::shutdown` here.

Share a prepared socket type with explicit blocking handoff and write shutdown, and validate or normalize the low-water setting where the platform exposes it. Document residual assumptions on the server wrapper too. Test a raised threshold and handoff on supported hosts. A Rust type cannot exclude descriptors duplicated before takeover or changes through external handles.

### Apple refusal classification loses the operation

`sockets::unless_over` treats raw `EINVAL` and `ECONNRESET` on every Apple target as success. Its comment explicitly assumes no filter returns either for a valid setting. The server wraps its entire sequence of nodelay and keepalive settings in this classification. A different source of the same errno can silently leave linger enabled or skip later options. Existing tests check the errno table, not the reason for a refusal. `TimedSocket::new` also returns bare I/O errors from two getters, linger inspection, linger clearing and the mode change.

Carry the option and stage through setup, apply the exception only at the eligible operation, and preserve a distinct already-over outcome for callers that need to know. Exercise the code table, a closed peer and injected per-stage failures. An errno alone cannot prove the connection ended. Keep that residual assumption explicit and avoid diagnostics containing addresses.

### Unix stream debug delegates to the socket

`unix.rs::UnixStream::fmt` prints the Tokio socket. Tokio 1.55.1 forwards to Mio 1.2.6, whose Unix stream and `IoSource` forward to the inner socket. The HTTP async-io wrapper also prints its socket. This makes diagnostic detail depend on foreign formatting, potentially including local or peer pathnames containing account names. `TimedSocket` deliberately omits the socket. I found no direct emission of a pathname by the time crate's logger.

Use a bounded structural debug view for both wrappers. Test connected named sockets with a distinctive path component and assert it is absent in both debug formats. Keep explicit address or peer credential access separate.

## Tests and enforcement boundaries

### Patience and guards split at the dependency boundary

`lib.rs::tests::PATIENCE` is ten seconds, as in diagnostics and the default of `straumr-test-support/src/wait.rs`. Only the latter resolves `STRAUMR_TEST_PATIENCE`, validates a positive u32 and caches it on first use. Raising it does nothing here. `docs/lints.md` acknowledges the dependency boundary and `test-patience-owner` allows the marked definition. There is no check that the defaults agree. `sleeper.rs::ends` repeats the watched worker, and the socket test writes its own shutdown guard. The socket test explains the risk of linking a second time crate with distinct types and thread-local state.

Factor clock-independent patience, worker and wake guards into a small unpublished leaf with no dependency on the family. Have support and these tests use it. Validate the environment in the test launcher before selecting work. Enforce the dependency direction and remove the local exception, or check the copied defaults and explicitly list the unaffected crates in the environment guide.

### Several timing tests can miss the event they claim to observe

- `system.rs` uses a 5 ms gap between constructing a sleep and asserting its first poll is pending in the panic and nested-wake tests. Descheduling can make that first poll ready. The refusal tests also assume a first poll before half the cooldown elapses. The startup race sleeps for four short intervals and may never exercise the intended ordering. The helper leaks a separate timer service and detached waiting thread for each successful test instance until process exit.
- `socket.rs::meanwhile` sleeps 50 ms without proving the waiter entered poll. The shutdown and exchange tests can pass when shutdown or data came first. Several joins and unlimited waits have no local hang guard. The two Unix shutdown checks use literal 20 s limits. The takeover test compares requested 40/80 ms kernel options to readback, so a host rounding to coarser ticks can fail a correct snapshot.
- `unix.rs::full` treats the first pending write as a full socket and asserts a look was armed, although `written` deliberately skips that when Tokio's cooperative budget is exhausted. `a_wait_looks_now_and_then` counts polls under a real timeout, whose final poll can supply the second observation even if no look woke the task. Other tests correctly place the write in a separate task. The HTTP async-io tests repeat much of the fill, shutdown and byte-accounting fixture.
- `system.rs::the_system_clock_knows_the_date` requires the machine to be past 2020. That neither verifies the conversion near the epoch nor covers the documented unavailable result.

Use registration barriers, a controllable keeper and sample timer, and wake-counting guards independent of the future under test. Give private test keepers a stop and join path. Compare takeover against actual pre-wrap readback. Share the socket scenario table across reactor adapters while keeping Tokio budget cases specific. Test epoch conversion as a pure function and keep a host smoke check relative to bracketing system readings. Enforce with the existing sleep and timeout lints plus explicit checks on the number of observed wakes. No lint can establish that the kernel had actually parked a thread.

## Coverage limits

I found no production environment or working-directory lookup, filesystem write, direct stdout or stderr output, or confirmed unused module in this scope. The operating system clock reads in the system backend and socket probes are intentional. The tests already inject scripted socket steps and specialized clocks, including one that wakes under its own lock. Those test doubles exercise different contracts. Hidden socket helpers have sibling callers, and `tcp::EXHAUSTED` is also read by HTTP tests. A lack of callers in this crate alone would be insufficient evidence for deletion.
