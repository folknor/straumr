# The HTTP server and its web layer

Work whose fix lands in `straumr-server`: the callback server, admission and shutdown, the drivers of the web layer, routes, bodies, files, and the test stub that it ships. Rules of HTTP that the client has too are in `http-protocol.md`, queues without a bound in `waiting.md`. Older entries are in `hygiene-http.md` and `performance.md`.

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

# Admission and shutdown

## SRV-001 - A listener is prepared twice, with two kinds of error

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**The same listener is prepared twice with different errors.** `blocking::Server::open` sets nonblocking mode, then `Listen::ready` calls `Source::prepare` on that listener again. The first error is a bare IO error, the second a numbered `ListenerError` for "get ready". The second check can still matter when a caller retains a cloned listener and changes its mode. Make the transition to ready the single owner, or explicitly distinguish early configuration from reassertion and use the same operation error for both. Test the from-listener path with a clone and check the source chain. A prepared-listener type can constrain the accept loop.

## SRV-002 - A wake mechanism that cannot be opened fails differently by system

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Failure to open the wake mechanism has different context by host.** `Bell::new` requires eventfd on Linux/Android, a Unix stream pair on other Unix targets and a private TCP pair on Windows. A host without that facility, permission or descriptors refuses startup in `Listen::ready`, even for an otherwise usable listener. Only Windows wraps this as `WakeError`. The first IPv4 bind error there is also discarded if IPv6 fails. Give every backend an operation and preserve the underlying errors, including which families were tried. Test injected failures through `ready` and `Stub::start_on`, extending the present kind-only stub test. The Windows connect and poll each get a fresh `SAMPLE`, a socket sampling interval standing in for a setup budget. Give setup a named budget in tuning and test both phases against a single deadline if the intent is a bound on the pair.

## SRV-003 - A handler falls back to sampling without a word

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**The handler quietly changes how it waits.** In `src/blocking/rest.rs`, `Borrowed::from` discards the bell creation error with `.ok()?`. A failed poll other than interruption, a bad descriptor or a broken drain also loses its reason. `Context::rounds` falls back to sleeping and sampling the client every `disconnect_poll_interval` for the rest of the wait. This fallback is useful and documented. A server short of descriptors or unable to use the host facility can incur recurring wakeups and later disconnect detection with no counter or event. Pass a typed reason to the fallback, count it and report the first occurrence and recovery per server outside locks. Test a failed allocation and a broken existing bell separately, checking continued delivery and cancellation. Compare the explicit reporting of poll registration failures for parked connections.

## SRV-004 - One delay serves three purposes

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**The accept delay does three jobs.** `Admission::accept_retry` and the interval table in `docs/timeouts-and-errors.md` describe failed accepts. `blocking/listener.rs::Starter` also pauses the entire loop after failure to poll listeners and after failure to reserve a worker. Changing a per-listener retry therefore changes two server-wide waits. `AcceptBackoff::fail` and `Starter::retry_at` independently add `wait_step(delay)` to system time. They agree today. The web blocking server's separate `poll_retry` is easy to mistake for the listener poll setting. Give the three operations explicit policy names, deriving any shared delay in one method. Use the existing nonzero duration type for positive pauses, as for `disconnect_poll_interval`. Check which listeners can progress for each failure with deliberately different delay values and check the maximum pause cap. Include all three effects in the guide.

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`admission.rs::AcceptBackoff::fail` and `blocking/listener.rs::Starter::retry_at` both make accept_retry a system-time pause capped by `straumr_time::wait_step`. The latter is used for poll and worker failures. They agree even for MAX, which here means one MAX_WAIT pause, unlike an unlimited admission deadline. Give the interval a nonzero type and a single method for the real retry instant. Keep per-listener failure streaks independent. `admission.rs::a_wait_without_a_limit_is_not_timed_but_a_pause_ends` fixes this distinction.

## SRV-005 - What is checked first depends on the entry point

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Validation depends on the entry point.** `blocking::Config::validate` checks admission first and then cancellation with keep-alive. `Server::serve` checks cancellation without context after binding. `Stub::start_with_retention` checks the latter before binding, so a configuration with cancellation and keep-alive gets a different first reason there. `blocking::serve_connection` checks only `validate_simple` and still samples the supplied clock and constructs the driver before returning that error. Ignoring listener-only settings on a caller-owned stream is reasonable. Make the mode an input to one validation operation, return a checked configuration before consulting a clock or opening resources, and explicitly define precedence. A table crossing mode, cancellation, persistence and zero retry can enforce this. The existing tests of cancellation alone do not settle combinations.

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

Split standalone connection settings from listener admission. `serve_connection` receives the entire Config and checks only `validate_simple`. `Server::bind/from_listener` check `validate`, `serve` adds the simple check later, and Stub checks simple first. A zero accept retry is irrelevant standalone. Combined invalid cancellation and persistence can report different settings first. A validated listener configuration should contain a positive retry interval (`NonZeroDuration` already exists), and a context-enabled single-exchange mode should be the only place to request disconnect monitoring. Make the poll interval part of that option. Keep the wire body limit and collection limit independent.

## SRV-006 - The state for a stop is kept twice and changed in order

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Shutdown state has two representations with a call-order contract.** `admission.rs::Place::stage` governs eviction. `blocking/listener.rs::Entry::reading_head` governs socket wake and attribution of a stop. `Slot::transition` updates both through an arbitrary closure passed to `Seat::turn`, `closing` updates both separately, `idle` and `resume` change only stage, and `never_waits` changes the blocking flags alone. The poller really does need a different wake strategy. The registry lock makes changes atomic but does not express which combinations are allowed. Represent the wake strategy separately and derive the ordinary head-wait decision from stage, with typed transitions for parking and closing. Test every transition followed by graceful stop, eviction and force, including an idle connection resuming. I found no demonstrated lost wake from this split.

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`Stage` and `Entry.reading_head` overlap but are not equivalent. Idle still counts as reading. `Slot::never_waits` sets reading_head false and polite true on entering HTTP/2 without changing the eviction stage. `Slot::closing` sets Busy and clears reading_head. `Blocking::wake`, `Slot::called_back`, `ShutdownHandle::woken`, `Conn::read`, and TLS `Wire::given_up` need different projections of these facts. Use a named transition for beginning a head, idling, resuming, claiming a request, entering multiplexed service and closing. Store the eviction stage and interrupt policy under one transition owner in Seat/Registry. Return the wake action from the transition. Keep actual successful shutdown as a separate observation. Do not derive eviction eligibility from the diagnostic Phase.

## SRV-007 - A failed wake-up under the registry lock cannot be reported

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Wake failures under the registry lock have no reporting path.** `Hall::tell` and `Hall::evict` call `Blocking::wake` under the registry lock. `Endpoint::wake` drops the read-side shutdown result, and `Endpoint::end` reduces both-direction shutdown and its write fallback to a boolean. An unexpected system failure is indistinguishable to the caller from still owing a goodbye. The lock currently orders shutdown against `Slot::called_back`, so simply moving shutdown after unlock would change attribution. Preserve that ordering and return a deferred report via the existing driver call list. Test expected disconnects separately from unexpected syscall failures, and assert reporting occurs unlocked. The bell write under `accept_wake` is explicitly nonblocking, though `send_wakeup` retries interruptions without a bound. Clone the bell under the lock and ring outside it if preserving the late-ring semantics. No suspension under a lock was evident.

## SRV-008 - Connections, listeners, tickets and workers are all plain numbers

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`Arrival.id`, `Seat.id`, `Whose.id`, server numbers, worker numbers, stop waiter numbers and queue ordinals are all u64. `Place.evicted: Option<u64>` is particularly opaque. The payload is the last queue ticket this eviction can cover, **not** a connection identifier. Give Demand a range of QueueTicket and the mark a named covered-through ticket. Give the shared diagnostic identity ConnectionId, ServerId and ListenerNumber, with a separate caller-supplied or unassigned origin for standalone connections. `events.rs` already constructs `straumr_diagnostics::ServerConnection`. Reuse a single identity from acceptance through reporting instead of rebuilding triples. Keep Peer out of the process-wide projection.

## SRV-009 - The order of eviction and the answer to a change are tuples of flags

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`Places::evict` sorts `(false, idle_since, id)` before `(true, grace_end, id)`. Model the order explicitly as Idle then LateHead, with the relevant time in each and the ID as tie breaker. `Entered { kept, wake }` admits rejecting a change while waking the listener for that change. Return Rejected or Kept with an optional notification. The queue coverage algorithm and tests for stale marks are worth keeping.

## SRV-010 - Forced, expired and clean ends of a server look alike

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`Stop::Over { reason, cut }` can express Forced without a cut. Expiry can be noticed by a worker before the listener performs a cut. Name that intermediate state explicitly. `Hall::drain` calls cut with Expired even on a clean empty drain, and `Completion` retains only survivors. `ListenerEvent::Stopping { forced: true }` covers both explicit abort and the expiry cut with survivors. A consumer cannot distinguish those from the bit, and a clean drain should not need a fictional expiry. Return a completion with reason and count, project it to Drained and the serve result, and keep first-reason semantics. Keep pending graceful and forced notifications in order. `blocking/listener/tests.rs` covers first reason, clean drain, sampling races and late departures.

## SRV-011 - The states of a stop are bytes

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`stop.rs` has a separate one-way publication mechanism. Hide its AtomicU8 and LIVE, STOPPED, ABANDONED behind a closed state and transition API. Today any unrecognised non-live byte in Stopped::poll behaves like abandonment. Preserve the split between mark and notify, the second observation after installing the waker, and the last-source cleanup. This token cannot replace the hall's drain state.

## SRV-012 - The number of a listener is computed in several places

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`admission.rs::validate_listeners` proves that a nonempty range fits, then discards the proof. `admission/door.rs::accepted` and `retire`, `blocking/listener.rs::Listen::ready` and `Ready::serve`, and `web/runtime.rs` when building the listening events all add a base to an array index. They agree. Door correctly retains the holes of retired listeners. Number the sources once in a checked listener set. Use that number for setup errors, startup events, acceptance, retirement and connection identity. Only a private position returned by `Door::open` should be passed to `accepted`.

## SRV-013 - Registry and places can be changed from outside admission

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

**Keep Door, Hall and Term as the spine of admission.** The two runtimes already share queueing, retirement, eviction coverage, drain and reporting order. Finish the separation by making Registry and Places private to admission. Today `blocking/listener.rs` reaches through the registry for closing, wakers, head state, wait predicates and counts. Supply seat operations and a read-only wait snapshot. Make Hall own the shared counts handle so Events, Blocking and Places cannot accidentally publish to different counters. Preserve release of holders outside the registry lock and deferred driver calls. Keep the fresh peer guard through clock and observer calls. A type for an accepted but untimed peer could own its rejection-on-drop responsibility instead of `Door.fresh` and a separate optional start travelling together.

## SRV-014 - Worker lifetime and recovery read the time themselves

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Worker lifetime and recovery use ambient time even in policy decisions.** The separation in `src/clock.rs` is intentional. A frozen application clock must not strand host recovery. But `Idle::take`, `Threads::rest/work`, `events.rs::Failing`, `Door::accepted/next` and `Starter::retry_at` sample system time directly. The callback server and stub always use `DEFAULT_WORKER_IDLE_TIMEOUT` through `Server::into_listener`, while the web drivers expose it. `threads/tests.rs` sleeps for 20 ms to check a refreshed deadline and spins with `yield_now` without a deadline awaiting an idle thread. Supply a separate host-time source or pass samples into the pure state transitions, retain real system waits at the edge, and expose worker idle lifetime consistently. Test expiry and recovery with controlled samples, bound the idle observation with the shared patience helper and keep a real wait integration test. The existing real-time comment rule documents the calls but does not make them controllable.

# Exchanges and failures

## SRV-015 - What happens after a head is decided by both drivers

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

Compare `blocking.rs` (`Driver::drive`, `waits`, `head_error`) with `web/drive.rs` (`http1`). `exchange.rs` already supplies `Exchange::poll`, `HeadFailure::failed` and `HeadErrors::response`. Those answer what the parser saw, how to name it and which response to make. The two loops independently decide whether any of these answers should be used.

* Both turn a cut-short read into a close, the driver's expiry into a head timeout, and other read errors into terminal failures.
* Both try to leave the head stage before answering. On losing the place they report a parse error but suppress a timeout. With the place kept they check the connection budget before reporting a timeout, report a parse error even if the budget is gone, and check the budget before sending either answer. They independently mark unread input for the goodbye according to whether there was an answer.
* Both record idle time on a reused connection, then resume the grace period only when a successful read has moved the parser out of idle. The web driver additionally has buffered input outside the parser and can transfer the HTTP/2 preface. Those are real driver differences.
* The ordering already differs. For a successful head the callback loop samples the budget in `waits` before `transition(false)`, then calls the handler before `ctx.check()`. Web claims the turn, sets the phase and calls `alive` before dispatch. For a failed head web changes phase to Response as soon as it wins the turn, even for silence. The callback remains in Head until it has an answer to send. The explicit head failure is still labelled Head on both. A panic during reporting or a concurrent end can see different current phases. This is an ordering difference, not evidence of an incorrect wire response.

Make the outcome of a head read a shared input to the exchange. Give the exchange a synchronous operation that claims the turn and orders the budget checks and reporting through a small driver interface. Return an exhaustive action such as Dispatch, RefuseAndClose, Close or TransferPreface, with terminal failure in the result. Preserve borrowed heads for callbacks. Split the head policy from the parser borrow if necessary. Let the driver perform the read, decorate a reply, or move the extra bytes. Retain tests for malformed input winning over a late clock, a recalled head, and a silent timeout. Run the same decision cases through both adapters.

## SRV-016 - One error of the peer can be reported under two causes

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

**Limits versus malformed input.** `failure.rs` implements `From<PeerError>` independently for `BodyError` and `FailureCause`. Both single out OverLimit and use a catch-all for Malformed. `HeadFailure::failed` uses one path, `UploadPump::poll` the other, then `BodyError::cause` repeats the categories. Normal conversions agree. The public variants also admit `BodyError::Malformed(PeerError::OverLimit(over))`. Its status comes from the limit, while its cause becomes Malformed and the diagnostic says Malformed. The normal conversion of the very same peer error reports Limit. This discrepancy follows directly from the constructors.

Keep one peer error payload in the body and connection failures and derive the category once from it. Alternatively split the HTTP core error into a disjoint grammar error and limit error. Keep the independent collection cap distinct from a wire limit. A closed classification in HTTP core can handle a new peer error explicitly even if downstream consumers must allow future variants.

## SRV-017 - EOF and a real transport error can become the same reason

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`drive::gone` gives EOF the synthetic reason `PeerDisconnected(ConnectionAborted)`. `../failure::departed` also turns an actual transport error of kind ConnectionAborted into that exact reason. `../failure::Kept::is_departure` reconstructs the synthetic value to tell whether the client ended input. `../exchange::UploadState::untold` uses that answer to suppress a short-upload report. After conversion there is no way to distinguish these origins. A reset is separately encoded as ConnectionReset in `h2::Conn::reset_by_peer` and `h2/job::gone`, the latter for a mailbox that is over for any reason.

Carry the observation as EOF, peer reset with its code, transport loss with its kind, or local cancellation. Give a closed mailbox its own result, as `mail::Over` already begins to do. Derive the public I/O kind at the boundary. Suppression should ask whether the same EOF was already reported. I can establish the collision from the code. I have not established a sequence that loses a distinct operator event. Test the suppression rule directly with a malformed short body and each origin.

## SRV-018 - When a write half counts as closed differs by adapter

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

There are several answers even below the shared `goodbye::close`.

| Site | Result of socket shutdown |
|---|---|
| `blocking/endpoint.rs` Family implementations via Socket, and Stream for &Endpoint | Return the raw result |
| `blocking/transport.rs::Socket::finish_at_once`, plain | NotConnected succeeds |
| `tls/stream.rs::Wire::shut`, direct socket | Retry Interrupted and count NotConnected as success |
| `web/outbox.rs`, both direct shutdown sites | Propagate the shutdown error with `?` |
| `tls/stream.rs::Wire::shut` with an outbox and queued transport finish | Delegate to the outbox |

This matters because `goodbye::close` deliberately excuses a departure after a complete response and propagates failure when EOF itself completes the response. An early conversion to Ok removes that choice. A TLS close also has a separate earlier result for the alert. I have not established that every platform produces the same socket errors after a successful alert. The disagreement is in what the adapters do given that result. `Endpoint::end` asks a separate question about a forced shutdown of both directions and should stay separate.

Have one socket operation return a typed disposition (ended here, already disconnected, error), with one Interrupted policy. Carry it through queued completion. Decide in `goodbye` or the explicit application close contract which dispositions suffice. Keep the TLS alert result separate. `blocking/tests/goodbye.rs::an_end_that_a_reply_needs_fails_as_the_reply_does` covers the distinction with a supplied stream. `tls/stream/tests.rs` covers repeated close and the already gone socket. Exercise the same disposition table below those adapters too.

## SRV-019 - What ends the budget of a connection, and in which phase, is decided in several places

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`blocking/transport.rs::Life::budget`, `web/outbox.rs::Outbox::cutoff` and the `in_time` closure in `web/blocking.rs` all check drain before total expiry. The first two also compute the earlier end. The closure samples time again. `web/runtime.rs::connected` checks total inside operations while the surrounding task and hall supply the other end. `Ends::known` prefers an already recorded outer expiry over a hall reason. These models are not interchangeable in a race. Keep a recorded winner separate from choosing between two newly observed deadlines.

The phase rule appears in `Conn::budget` by mutating current phase, `failure.rs::Failed::during` by overriding a failure, and `web/runtime.rs` in the match returning Unfinished and in `Unfinished::failure`. All choose Connection for the server's own total expiry. They do not cover identical paths. `From<Cancelled> for Failed` leaves the phase unset. A callback returning `Err(Cancelled::ConnectionDeadline)` directly from completion exits through `complete(...)?` and skips the following check. It can be reported as Completion. A deadline detected by `ctx.check()` sets Connection. The callback can construct that reason without observing any deadline.

Extract a connection lifetime value with a clock, total end and a drain source, usable without retaining a Slot in the outbox. Have it produce the sampled time and effective end together or a typed end reason. Keep `Hall::check` as owner of drain expiry and notification, including the recheck after sampling a caller clock. Resolve the phase of a proven end once when materialising a failure for either `Whose::failure` or `Failed::ended`. Preserve a separate application error path. A caller may want to abandon work but should not have to impersonate a server timer. The checks before and after I/O themselves are necessary.

## SRV-020 - Failures and connection errors are built and read apart from their origin

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`Failed` has independently writable phase, cause and I/O error. Restrict construction to the origin-specific operations. `failure/tests.rs::who_said_it_decides_whose_it_was` demonstrates why downcasting any arbitrary error at the end cannot recover this information. Keep the original payload available alongside the typed category. `ConnectionError` converted into io::Error currently drops both phase and cause. Make discarding context an explicit extraction. Keep the safe rendering rules of `ours!` and the tests for shared and foreign errors.

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`h2::Conn::reset_by_peer` and `../failure::FailureCause::wire` both classify a peer ResetCause as a cancelled peer with ConnectionReset. They agree. Build the typed error once and use the existing classifier through `Failed::wire`. Keep local resets under Http2Error. `h2/job::learned` deals with a different question, whether a handler merely repeated the upload loss. Preserve its identity comparison.

`blocking::waits` is already shared with `runtime::Unfinished::failure` and connection cleanup. Move it onto Phase or the shared lifecycle policy, and match every phase explicitly. A new phase silently becomes active work with the present positive list. Likewise, the distinction between an HTTP/2 result still in progress, a provisionally excused close and a settled result is currently spread across `Conn::{finish,tell,broken,excused}`, `serve`, and Tokio `Line::{report,excuse,release}`. The latter stores both revocable and final success as Some(Ok(())). Make the connection return a named disposition, with the driver deciding only where to deliver it. Preserve a first reported failure across a later close error and an expired outer timer.

## SRV-021 - A driver is made without its transport

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`Driver::new` accepts both optional Slot and Whose, then `Conn::new` ignores the supplied Whose for a slot. The driver is born without its transport, installed later by Server, and `Context::probe` has to expect it. `drive` is separately passed the stream. Construct an attached connection with its own transport and observer, or a standalone/fixture driver borrowing a stream. Pass an optional monitoring capability to the successful completion context only. This removes the dummy identities and the possibility of probing one stream while driving another.

## SRV-022 - Upload and close state are booleans side by side

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`Decision` is a useful sum. Its continuation currently returns `(R, bool)`, where the bool means collection failed. The Respond branch supplies a bool meaning a framed body was skipped. `Exchange::before_reply` combines it with parser progress, and `finish` takes adjacent unread and begun booleans. Name the upload disposition and next-input state. Replace `Goodbye.ends_reply` with a close purpose that distinguishes completing a close-delimited response from cleanup, putting the excuse option only where it applies.

## SRV-023 - A callback can return a body that it cannot send

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

A callback can return a streaming Response although it cannot supply the producer. `Driver::send` only discovers this at send time and substitutes a 500 with BufferedFinalRequired. Use a buffered final type backed by HTTP core's outgoing body model, and exhaustively consume the committed BodyPlan. Keep method-dependent handoff validation at the point the request is known. The callback, web and stub all ask `ServerConn::would_hand_off` already. Their capabilities genuinely differ.

## SRV-024 - Two durations and two clocks travel as the same type

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`Stream::read_within(wait, left)` has two Durations. `end_at` installs another deadline on the side, and `steps` changes what left means on writes. `Conn::attempt` ferries the absolute end through a Cell. `Queued` and TLS Channel save it for later consumption. Pass a per-operation budget containing a clock-bound end, remaining operation time and maximum wait for this attempt. Represent interruption-safe writes explicitly. `Door::Wait` similarly mixes a server Deadline with a system Instant and retry Instant. Make the two clock domains visible in their types. Keep real-time caps for sleeping alongside manual clocks.

## SRV-025 - The state of a TLS wire is a set of flags

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`tls/stream.rs::Wire` combines a slice, optional probe counter, restless and closing flags. A probe can deliberately coexist with nonblocking output. Model read mode and output policy independently, with scoped restoration around calls. `Channel::at_once` and the blocking Socket methods pass `(Option<usize>, bool)` for progress and output debt. Use a named result that distinguishes pending, EOF and bytes and preserves debt even on a successful read. `blocking/taken.rs::Attempt` already names Done and Later with readiness flags. Keep its guarantee that a write which took bytes reports them before any subsequent failure.

## SRV-026 - Several failures of the drivers cannot be told apart

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

- `quiet::Silent` becomes another private `../failure::Silent`, exposed as Application and TimedOut. A source can return its own TimedOut. Export one typed source-silence reason or a public classifier that survives sharing through `Kept`. Keep the distinction between an application timeout and a wire timeout.
- `drive::disagree`, the missing home in `stage::admit`, both parser-full cases, the missing lease in `Direct::exchange` and the missing prepared body use prose under Internal. Eliminate impossible states as above and use a closed driver fault for the remaining invariant failures. Preserve the existing typed `UsageError`, `BodyError`, `NoPlace` and `NoWorker` causes.
- `sync::launch` maps a closed result channel to `NoWorker::NoThread` with invented prose about a thread ending before work began. `Checked::poll_read` maps a missing worker result to UnexpectedEof. Both have evidence only that no result arrived. Model worker disappearance separately from reservation failure and source EOF, then project it into a handler refusal or a failed source as appropriate.

## SRV-027 - The blocking server, the exchange and the web transport are not split by lifetime

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

**Split the blocking implementation by lifetime.** Keep the public callback API and collect-then-call adapter in blocking. Move listener preparation and the poll loop together, registry wake integration and Slot together, Bell and its platform-specific wake pair into a wake module used by both accept and handler waits. The pool of spare handler bells lives on the shutdown handle while checkout and return live in rest. Co-locate the pool and loan while keeping the serving lifetime guard. Replace `Listen.behind: Box<dyn Any + Send>` with an explicit cleanup owner or typed deferred cleanup. The Unix paths must be released after the sources and before draining. Keep the worker pool's Reserved and Owed guards and its real-time idle clock. The returned closure in `Ready::serve` runs after the worker and Slot references are dropped. Name this post-release action so that moving it ahead of those drops is visibly a contract change.

**Separate HTTP exchange policy from application streaming.** `exchange.rs` contains HTTP/1 head parsing, reply preparation, upload pacing, TLS ALPN and a large web-only concurrent upload and writer lifecycle. Put the shared HTTP/1 policy with Exchange, the budget and pump in an upload module, and UploadState, Reading, Writing and their waker machinery with the web body implementation shared by HTTP/1 and HTTP/2. Preserve first body failure, subsequent connection loss and which reader was present at loss as distinct facts. `UploadState::record` can set lost even after close, while leaving the body failure unchanged. The comment that state no longer changes after close is too broad. Keep the lock ordering in `locks.rs` and wake after releasing guards.

**Move web composition above the blocking transport.** The web-only Socket in `blocking/transport.rs` owns web Patience, OnDisconnect and Ahead. Transport and TLS Wire both name the web Outbox directly. Move Socket to the web blocking adapter and give the shared transport a narrow output interface for push, check, finish and failure. Keep a single queue below TLS for ciphertext. `tls/stream.rs` can then separate the listener's timed socket and signer waits from Channel and the public taken-over Stream. The HTTP listener owns protocol selection and rotation. TLS owns identity construction. Preserve the existing snapshot pointer comparison and publication outside expensive configuration work.

## SRV-028 - An observer of events also holds duties of the web layer

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

**Keep events about reporting.** `events.rs::Whose` is both a connection observer and a holder of an optional web exchange and worker count. Its methods can claim a refusal, break off writers and keep the channel open. Split a connection observer from a web request observer that owns these obligations. Keep an explicit channel loan for late worker panics. Preserve the distinction between a full channel and a disconnected receiver. `failure.rs` likewise houses JSON and form parsing, failure classification, shared I/O replay and safe formatting. Put deserialization with the decoders, retain the public content error data, and isolate replay and safe rendering together so adding a recognised payload still requires a deliberate disclosure decision.

## SRV-029 - What follows a failed read of an upload is decided in several places

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`drive::receive`, `Upload::run`'s Received arm and `Upload::gather` decide how to feed the parser, recognize an internal fault, charge a phase timeout or lose the wire. The lent path uses `blocking::Upload::{arrived,wait,receive,received,full}`. They agree for ordinary waited reads. The opportunistic channel gather has no progress deadline and a real error there ends the connection. The lent read can already be operating under a deadline. The callback server's `../blocking::cut_off` additionally allows some non-departure I/O errors to reach the application as `BodyError::Io`. That is a real policy difference. `../failure::BodyError::read` and `../exchange::phase_timeout` already own parts of the answer.

Have the shared upload pump accept a read outcome with its wait origin and return a typed next action. Use explicit policy for recoverable callback errors. Keep the special case of a read abandoned by the handler separate from a socket failure. Keep the timing of notifying workers of an internal fault distinct in the lent path, where the handler can still panic. The simultaneous read, cancellation and handler scheduling machinery need not be shared.

# TLS of the listener

## SRV-030 - Which protocols are offered and chosen is listed in several places

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`tls.rs::Acceptor::under` lists the default protocols in order. `prepare` separately supplies the empty-list default and makes the restricted configuration. `exchange.rs::check_listener_alpn` lists what is recognised and requires HTTP/1.1. `Acceptor::connection` picks a configuration using a bool passed by the public accept methods, callback listener, `blocking/transport.rs::Socket::open` and Tokio's Handshake. `web/drive.rs::drive` recognises h2 again by comparing raw bytes, then checks driver and configuration support.

The recognised sets agree for listener-produced Info. Empty configuration means HTTP/1.1 alone, whereas the convenience constructors prefer h2. Those are different defaults by construction. The driver check for independently supplied connection metadata is necessary. The fragile part is that every value other than h2 goes down the HTTP/1 path there, while an unknown configured name is rejected. `Info` is non-exhaustive but its fields, including alpn, are publicly mutable on an owned clone. This is a difference in the representable inputs, not evidence of an unknown protocol negotiated by these listeners.

Put a closed HTTP protocol enum and ordered offer policy next to `tls::Offers`. One mapping from the TLS constants should supply parsing, encoding and selection. Derive the restricted offer without reordering the configured list. Distinguish absent negotiation from a recognised selection. Let a driver supply its capability explicitly and check the typed selection again at dispatch. Keep cleartext prior knowledge separate. Preserve the ordering, disabled-driver and rotation tests in `../tests/tls.rs`, `../tests/tls/identities.rs` and `tls.rs`.

## SRV-031 - An identity refuses with errors of a whole configuration

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`tls.rs::Identity::checked` converts AnyPrivateKey to SigningKey itself and supplies a private Wrong string for a non-signing key. Put the fallible conversion beside SigningKey in straumr-tls. Identity construction returns the whole ConfigError universe, so a wildcard maps anything unfamiliar to Certificate(0). IdentityKeyUsage currently reaches that wildcard and does concern the leaf. Future errors need not. Return a closed identity construction error carrying the field, including absent chain and leaf usage, and project it into ConfigError there. The current source chain does preserve the TLS error. The clock-unavailable and expiry-overflow cases in self_signed_with_sources are plain Other strings and merit distinct generation errors.

## SRV-032 - A new stage of a certificate's age would share a bit with another

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`tls/aging.rs` computes a diagnostic stage, then maps a non-exhaustive external enum to bits with a wildcard for expired. A new stage would share a suppression bit. Make a private closed warning kind own its bit and diagnostic conversion. Keep the per-leaf shared warning history across replacements. Keep this advisory time calculation separate from certificate verification.

# Routes and requests

## SRV-033 - Adding a synchronous route can only panic

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Synchronous route registration has no fallible counterpart.** `Routes::synchronous` turns the table's insertion error into a panic for blocking_route, sync_route and collected_route, including the App forwarding methods. The async side has `Routes::try_route`. This is documented startup behavior, not a peer-triggered abort. A caller building routes from configuration cannot handle bad patterns and collisions the same way for both kinds. Return the insertion result through the registration API. Run one invalid-pattern and duplicate-shape table through all registration kinds and lint the shared registration path against panic.

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Registration errors depend on the kind of handler.** In `routes.rs` and `app.rs` the caller can choose `try_route` and `try_mount`. The ordinary names panic on a bad pattern, repeated capture or conflict. Across the boundary in `sync.rs`, `blocking_route`, `sync_route` and `collected_route` all go through `Routes::synchronous`, which turns the same `try_insert` error into a panic with no fallible counterpart. This is documented and happens at registration. An application loading a route table has to risk unwinding or process termination under abort semantics to use these constructors. Make insertion of a prepared handler fallible across the board. Return the router's existing typed errors through both facades. Remove the panic exemptions and test a conflict through each handler kind, including the unchanged table after failure. `tests/routes.rs` already checks mount atomicity and separately expects a panic.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

Keep the generic router responsible for patterns, mounting, specificity and method selection. Put registration of an already adapted handler in one fallible `Routes` operation. Async `try_route` and `sync.rs::Routes::synchronous` both insert a new Route today, but only the async side exposes recoverable registration failure. Blocking, concurrency-limited and collected adapters should construct handler execution plans and use the same fallible path. Keep panicking convenience at the edge. Preserve collected admission's seat-before-read and turn-after-read ordering.

## SRV-034 - Rejected routes are told in full, by text and by panic

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Registration errors are an explicit exception to redaction and refusal.** `router.rs::insert` and `mount` panic on configuration accepted as strings. Both have fallible forms. `RouteError` and `MountError` print the entire rejected text, even invalid input, through Debug, Display and the panic message. `reference/error-model.md` deliberately permits this for identifying registrations. Quoting handles control characters but provides no length or data bound. Prefer fallible registration for dynamic text and identify registrations by caller-supplied label or index, keeping the original for explicit inspection. A checked pattern type can separate static registrations from dynamic parsing. Test long and sensitive-looking rejected patterns and update the current test that requires the full panic text if the policy changes. I found no need to print request targets to do this.

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`router.rs` returns static strings from parse, parse_prefix, distinct_names and vacant. RouteError and MountError expose these as the only reason. Introduce a RouteProblem covering invalid path, unnamed capture, invalid rest position, repeated name, prefix restrictions and occupied method/shape. Preserve the original pattern for direct display only. Use validated Pattern and Prefix values with a composition operation. Root prefix is now an empty vector while a root route has two empty segments. Keep shape equality separate from exact equality because different methods may have different capture names. Replace ranks 0/1/2 with ordered segment specificity and the raw capture tuples with named raw captures. The percent-encoded slash in `../tests/router.rs` must survive.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`router.rs` exposes `RouteError::reason` and `MountError::Prefix::reason` as static prose. `parse`, `parse_prefix`, `distinct_names` and `vacant` know the variants. Return typed pattern, prefix and duplicate-registration reasons.

## SRV-035 - That a route lacks a capture is found at the first request

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Capture shape is checked on the first matching request.** `extract/path.rs::read` can return `PathError::Route` for a fixed tuple arity or absent required field. `typed` has erased the argument contract by the time `Routes::try_mount` adds prefix captures. Its own example of a scalar mounted under a tenant prefix becomes a 500 at use. Carry declared capture requirements with the handler, validate against the final mounted pattern when finishing the app, and identify the registered pattern and argument position on failure. A builder that only serves a finished table and mount tests can enforce this for explicit schemas. Arbitrary Serde visitors can depend on values, so inference of every requirement from `DeserializeOwned` is not enforceable. Keep runtime errors for those.

## SRV-036 - A failed rewrite of the path loses the step and the reason

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Rewriting loses both the reason and the responsible step.** `App::rewrite` validates every intermediate result with `router::is_path` and calls `OwnedRequestHead::set_path` for the final edit. The latter can also refuse the start-line ceiling or head size. `serve` reduces all failures to `is_err()`, and `Miss::Path` invents the same InvalidInput sentence for all. Carry the step index and original `UsageError` through a typed miss, with no path text. Share the path syntax predicate with HTTP core while retaining the intermediate checks. Test invalid syntax versus a syntactically valid overlong rewrite through `Reply::error`. Extend `tests/routes.rs::a_path_that_is_rewritten_into_none_is_a_500`.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`App::rewrite` can fail from validation or from `OwnedRequestHead::set_path`, including length ceilings. `serve` throws away that distinction with `is_err` and `Miss::Path` manufactures a string. Carry the rewrite index and underlying `UsageError` without exposing the request path.

## SRV-037 - A request shows two identities of its connection

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Two connection identities can be visible in one request.** In `../web.rs`, public mutable `Request::info` supplies the IDs for Debug and handlers. Driver-created requests also have a private `whose`, which wins in `Request::whose`. A layer editing info before an inner app can change what the inner handler reports while events still identify the original connection. In-process requests derive the event identity from info instead. Keep immutable driver identity in one shared object with read-only accessors and give synthetic requests a constructor for it. Test nested calls and match the handler's identity to the listener event. Keep the existing per-exchange `claim_refusal` guard in `../events.rs` when doing this. Multiple calls in `Next::run` do not imply multiple counts.

## SRV-038 - A matched route is a tuple with side effects

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`App::dispatch` returns a tuple of endpoint, budget and layers, installs captures by side effect and copies `Route::any_coding`. `App::serve` turns two of those into independent options. `Next::run` may replace the endpoint while retaining both. Introduce a matched route carrying captures, limits, coding policy, layers and handler, distinct from a miss. Model a matched route's terminal action as callable or refused for an upload. This makes "run every matched layer but never call the handler" explicit. A miss clears captures and runs app layers alone. Preflight is a separate early answer. Keep the limit check on **each** entry because a layer can supply a different body.

## SRV-039 - Head, body and framing of a request can be changed apart

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`Request::new` accepts an arbitrary owned head and bytes, while `RequestBuilder::body` derives framing. Public `head`, `body` and `params` can then vary independently. `tests/web/body_limits.rs` explicitly exercises differing lengths. Make construction from a framed request and replacement of content different operations. Preserve the original head for history, provide a coherent current view for extraction, and make a layer say whether it has decoded, replaced or consumed the body. Keep budgets tied to actual bytes. Never substitute the original Content-Length for `Body::length`.

## SRV-040 - A body that was taken looks like an ordinary one

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`Body::take` leaves a source-less body with an unrelated default upload, unlimited budget and unknown length. `refuse` also leaves no source but preserves the upload. Distinguish taken, refused and readable states. Capture initially empty versus unknown versus initially nonempty independently of the remaining byte count. Replace `blocks` in `Body`, `Demand`, `Feed::poll_feed` and `set_blocks` with a read mode. `Multipart::wait` already scopes restoration with a guard. `Body::receive` restores after an await on its normal return path. Its current collected-route caller owns the request, so this is a fragile contract rather than a demonstrated cancellation failure.

## SRV-041 - Captures are sibling strings and decoded for each use

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`router::Matched::params` and `Params` carry name and encoded value as sibling strings. `RawPath` helps only after lookup. Have the router yield named captures with encoded values and preserve the distinction between a segment and a rest capture. `extract/path.rs::read` decodes every value into another vector for each extraction. Store names with the compiled route, retain ranges into a stable matched path or own encoded values, and cache decoded values per match if requested repeatedly. Preserve all-capture validation, order through mounting and hidden values in Debug. Invalidate on redispatch, including misses.

## SRV-042 - Two drivers put together the context of a request

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`drive::request` and `h2::Conn::request` each build an empty request then install expectation policy, context, threads and reporting identity. Both create the upload state and exchange identity, partly in `Conn::track` for HTTP/2. They agree on the common fields. The duplex flag, per-stream busy counter and body feed differ intentionally. Introduce a request factory on a borrowed connection context with explicit upload mode. Have it create the matching request, state and reporting handle together. Keep in-process requests and the layer replacement rules in `app::Next::run` distinct.

## SRV-043 - Dispatch, requests and layers are spread over the module

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

Move `Endpoint`, the layer cursor and matched budget together. Let App own rewrite, expectation handling, preflight, dispatch and outer response policy. Separate request construction from the module root. `drive::request` and `h2.rs` both construct an empty in-process request, install context, threads, diagnostic identity and expectation policy, then install the transport body when needed. HTTP/1 does the latter in the exchange implementations. A request factory taking a transport context and body would remove the temporary held upload and distinguish exchange identity from replaceable body identity. Keep a deliberate no-body fast path.

# Replies and bodies

## SRV-044 - A reply has no single description of its body

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`reply.rs` stores the body in `Response`, `ReplyBody`, `Streamed`, `Source`, an optional `filter::Chain` and a bit in `Beside`. Three lengths matter. They are the source's promise, the filters' final promise and the length that can be advertised before running anything. They can all differ. `Streamed::declared` looks in the response until a chain exists, then in the chain. `Streamed::length` switches again. `Reply::filter_body` has to know that zero output from a potentially nonempty source needs streaming framing. `Reply::answers` needs the old `OutgoingBody::Empty` distinction after that framing has erased it. The compression test `an_explicit_empty_body_keeps_its_encoded_length_for_head` demonstrates why an empty declaration and explicit zero bytes must stay distinct.

* Give `Reply` a head and a body sum with variants for unspecified, bytes (including zero bytes), a stream with a source promise, and a handoff. Keep the original declaration with a transformed body. A filter pipeline owns the sequence of input and output promises. Have it produce a named length plan with source, result and advertisable length, with an explicit reason when the latter must wait. Project that plan into the existing core response only at preparation. An in-process reader needs the result promise even when the wire cannot announce it.

* `Source::default` is an empty held buffer. Taking a source in `Reply::settle`, `write_to` or `stage::furnish` therefore leaves something that appears to be a real, buffered body. `Stage::furnished` guards against a second use. Transfer ownership into a prepared body, with a distinct consumed state if the shell must remain. Preserve the order in which reserved workers, failed readers and application objects are dropped.
* Pending trailers belong to the body they describe. `replace` clears them and `answer_upload` clears them again for retained errors. A handoff can acquire them even though they cannot be sent. Keep optional trailers on content-bearing variants and have preparation explicitly settle their disposition. Preserve HTTP/1's chunked requirement, HTTP/2's ability to follow a known nonempty length and the current drop semantics for local reads. These are different transport capabilities.
* A bodyless switching response and a prospective CONNECT success are different handoff candidates. Encode them at construction and carry the driver requirement of `Upgrade` alongside the candidate. Still check the actual method, unread upload and driver capability before commitment. Today `Reply::invalid` reduces a missing source, a stream on a switch and an invalid handoff to static English in `InvalidInput`. Use a public typed construction error carried through `Reply::error`, alongside the existing `HandoffRefused` for a handoff the driver cannot perform.

## SRV-045 - A prepared response is a set of flags that are checked at run time

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Stage relies on separately maintained state.** `stage::furnish` sets furnished before preparation, moves the source out, and uses running as temporary storage during check_empty. A failed admission restores Work with a default Home. A repeated furnish is rejected and a repeated start yields no source. The tests cover these checks. Model fresh, checking, prepared, running and terminal states as one enum with consuming transitions, retaining the source until error reporting and keeping the existing permit-before-destructor tests. This would let the type express why a failed body cannot be retried and why a zero-length source has already been checked.

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`stage::Stage` has a furnished bit, optional prepared work and optional running reader. A second furnish is a runtime error, starting twice returns None, and `check_empty` temporarily uses the running slot before moving it back to prepared. HTTP/1 also has `Outgoing::handoff`, the engine's `BodyPlan`, the independent `ReplyBody` and a later comparison of `is_upgraded` with the handoff. HTTP/2 carries `ResponseHead`, inspects `takes_body` and `has_body` at different times, and asks the reply again whether it streams.

Have preparation consume the source and return a plan with these alternatives.

- Suppressed content retains whatever must live through the head, with no permission to start it.
- Verified empty owns the completed check and any filter that must stay alive.
- Buffered owns its bytes.
- Streaming owns a reader, a reserved producer or an inline producer and its permission.
- Switching owns the accepted driver handoff and requires an intact input tail.

Let a consuming start operation yield the running body. A protocol-specific commit associates the body token or HTTP/2 head with that plan. Keep the HTTP/1 engine's own framing checks. Treat the source length, filtered output length and length actually announced as distinct fields of a plan. `reply::filter_body` intentionally advertises unknown length for some filters producing zero, so inferring all three from the header would be wrong. Preserve `Runs::Inline = Infallible` where blocking is impossible. That is already a good example of the desired design.

The cleanup order is part of this API. Keep a guard alive across a pending empty check, tell workers why a reply failed before releasing readers, release an unused reservation before dropping user work, and retain an empty filter through commit. The last two are explicitly exercised in `stage.rs`. The double-start and double-furnish tests should become unrepresentable calls.

## SRV-046 - What must happen before a response goes out is ordered twice

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`drive::request` and `h2/job::Job::work` independently order trouble reporting and `Reply::answers`. `drive::{answer,commit}` and `h2/job::answer` decide whether a handoff is acceptable, whether to furnish, whether to replace a failed response, when to clear the stage and which producer to start. `Unsent::stand_in` already owns the status and decoration of the replacement. HTTP/1 explicitly refuses a stream declaration with no stream. HTTP/2 chooses buffered delivery by exclusion and defaults missing bytes to empty. The normal builders keep these aligned. HTTP/2 computes the Date field before potentially waiting for an empty check, HTTP/1 after it. HTTP/2 starts a reserved nonempty producer before publishing the head, HTTP/1 after writing the head. That difference affects when user code can run and which failures prevent it.

Use the consuming plan above and one common preparation operation. Make the Date sampling point and producer activation point explicit. HTTP/2 can reasonably begin once committed to its mailbox, independent of socket delivery. Preserve protocol-specific framing and trailer eligibility. HTTP/1 requires chunked output, HTTP/2 can have trailers after known nonzero content. The preflight of a declared empty source must remain before commit on both.

## SRV-047 - The reason for an answer is inferred from other fields

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`Trouble` has an error, a spoiled error, a refusal, a timeout bit, an upload error and a weak pointer. Some coexist legitimately. `answer_upload` infers whether an error response was deliberate from absence of two errors, unless a pointer says who replaced it. `Reply::too_large` also sets that pointer. `drive::tell` takes the entire structure to consume two errors. HTTP/2's `Job::work` edits one of those first.

Give the answer an origin such as application, handler failure, capacity refusal, deadline or substitute for a particular upload. Give the upload a private identity handle with a same-upload operation, retaining the weak ownership semantics. Keep observations of upload failure and response-production failure separately, and expose a drain of reportable errors that leaves the origin intact. A retained buffered 4xx can be the application's own answer to a failed read. A substitute from a nested call needs its identity checked again. Preserve both cases, and preserve `Values` through replacement as tested in `tests/routes.rs`. Avoid a single mutually exclusive error enum for the whole exchange.

`Reply::settled` returns `Result<Reply, Task<Reply>>` where the error arm means work is pending. Use a ready-or-deferred settlement with one await operation. It should take a single observation pairing an upload with its failure. Today an arbitrary `Arc<UploadState>` and an unrelated `Option<BodyError>` type-check together. Keep the distinction between observing a layer return and calling `UploadState::answer` at the application boundary, particularly for duplex uploads.

## SRV-048 - Trailers are checked, thrown away and checked again

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Trailer validity is established, discarded and checked again.** `h2/job.rs::trailing` calls `Trailers::checked`, allocates a borrowed field vector to ask whether it is empty and hands the original object back. `h2.rs::Stream::send` repeats the conversion and defaults an error to an empty list. The object is unchanged in transit, so I found no present invalid trailer accepted this way. `drive::ended` also defaults a missing Closing result to empty. Have Closing return its result directly and move a checked owned trailer type through End. Only the truly empty variant should mean no fields. Test invalid, empty and nonempty trailers in both protocols including the existing last-block and flow-control cases.

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`h2/mail::Part` is the product of an optional head, possibly empty bytes and an optional end. `End::Whole(Option<Trailers>)` holds an unchecked builder again. `h2/job::trailing` calls `checked`, allocates a vector just to test emptiness, then passes the builder. `Stream::send` calls `checked().unwrap_or_default()` and collects a further vector of header fields. Today's immutable value has passed the check. This is a repeated check of one rule, not two independent trailer policies. But the type forgets the result and the last consumer would silently substitute no fields on failure.

Consume the builder into checked owned fields once, represent empty separately and pass only checked fields to the sender. Preserve the HTTP core's validation at encoding. Split the producer interface into first publication and continuation, with an explicit finish or reported failure. Retain the ability to send head, bytes and end together. Give `Stream::send` named outcomes for more, complete, already reported and engine error in place of `Result<bool, Option<SendError>>`. Distinguish mailbox capacity from passage through both windows. `Mail::collect` frees the slot before `flushed` can acknowledge a nonempty block. The latter still says nothing about socket flush or peer receipt.

## SRV-049 - A chain of filters can be empty

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**A nonempty chain is a convention.** `Chain::new` builds zero stages, `check` and `push` index the first, and callers in `Reply::filter_body` and `Chain::plain` add one before use. No current empty execution found. Require the first stage at construction and store it separately or use a nonempty collection. The compiler can enforce this where the web panic lints cannot.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`Chain::new` makes an empty chain. `Chain::push` and `check` index stage zero unconditionally. Current callers add a stage first. Require the first filter at construction, use a separate plain case and let only the nonempty case implement stage traversal. `Chain::plain` currently manufactures an identity filter so that `write_to` gets length checks. A plain checked sink can use the existing `blocks::Owed` directly.

## SRV-050 - Filters can produce any amount

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Bounded reads do not bound filter output.** `filter.rs::BodyFilter` explicitly grants a raw growable Vec. `Chain::pass` checks declared lengths after production, and `drain` appends the contributions of every stage. `reply.rs::settle` collects the entire transformed buffered answer to a failed upload before sending it. Yielding there limits scheduling delay only. Supply a fallible bounded output sink, allow a stage to resume with more room, and put an independent ceiling on settlement with a fixed fallback on excess. Test expansion through several stages, finish-only output and the failed-upload path. A signature can bound framework-owned buffers. It cannot bound allocations inside application code.

## SRV-051 - Whether a body is forwarded depends on the type of its reader

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Body forwarding depends on the concrete reader type.** `Reader::plain` uses an Any downcast to mark a bare `BodyReader` as sent on. That controls whether a failed source is kept until the driver can tell its worker why the exchange ended. Wrapping the same reader in an adapter or a Box loses that marking. This is a difference in ownership and failure reporting, even if the bytes read are identical. Provide an explicit forwarding operation that transfers the worker lifecycle separately from byte adapters. Extend `tests/filter/sent_on.rs` to cover a wrapped reader and direct application consumption. Arbitrary opaque readers cannot be recognized reliably by a lint.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

Give the body subsystem a consuming preparation interface for local pull, local push and wire execution. `into_reader`, `write_to`, `settle` and `stage::furnish` each open the same internal structure differently. Preserve the real differences in worker admission, inline execution, pre-head empty checks and early settling of buffered errors. `Reader::plain` currently uses an Any downcast to recognize a returned BodyReader and call `send_on`. Wrapping it in another reader hides that identity. Provide an explicit transferable reply body that preserves failure lifetime and worker ownership until intentionally converted to ordinary AsyncRead. Test a direct transfer, a wrapped reader and an ordinary local read separately.

Keep SSE framing and its prefix scanner in `sse.rs`, timing in `quiet::Patience` and the reader's heartbeat capability with the body pipeline. Current `Reader::beats` and `beat` recurse through Filtered, whose measured-chain rule must survive composition. The blocking producer writes its own heartbeats. Avoid inferring this capability from Content-Type.

## SRV-052 - A filter reads the time to decide when to yield

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Scheduling time is ambient.** `Filtered::poll` samples `Instant::now` against JOINING, alongside JOINED_READS. The real-time exception is explained and time does not decide a flush. It still makes the elapsed-time branch hard to exercise deterministically. Supply a scheduler time source or a poll budget with a production real-time implementation. Check a forced early yield and a read-count yield for identical encoded output and wake behavior. Keep scheduling distinct from request deadlines.

## SRV-053 - A failed source, its silence and the end of the connection are ordered in several loops

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`quiet::Quiet::poll` and `Joining::poll` both give the source's own error precedence over late success. Quiet checks before polling and checks success afterwards. Joining polls directly and compares the time afterwards with the previous sample, even for Pending. `drive::Socket::pull` and `runtime::Socket::source` also arbitrate connection expiry against source error, silence and peer loss. The blocking loop checks the connection again for a ready result other than an own error, while Tokio checks after Pending as well. Joining bypasses both loops and their connection checks. The count and elapsed bounds on joining limit how many extra polls can happen, without proving the connection is still live. `h2/job::Page` relies on the connection and mailbox for cancellation.

Give the reader one timed poll operation with explicit outcomes for data, own error, silence and pending. Pass a liveness observation where available. Make joining a caller with a bounded effort and no wait. Decide explicitly whether a Pending attempt starts a wait or releases the current block. Preserve the last-byte hold until EOF and trailer sequencing in `Blocks`. Exercise a manual clock crossing a connection deadline inside the second ready read, in addition to the existing first-poll cases in drive and runtime tests.

## SRV-054 - Which failure wins when a producer catches one is written three times

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`reply::run_empty`'s Nothing/check and final result, `filter::FilterWriter::guard` with `Work::run`, and `drive::Sink::{open,latch,send,end}` implement first failure over producer return, with a special answer for an unwound operation. They agree on precedence. The first and last retain FailureCause, the filter retains Kept alone. Share a producer outcome state with open, in-call/unwound and failed variants, and one finalization rule. Preserve the cause where known and drop a returned copy before reclaiming the original. Keep sink-specific length and liveness checks. The `Chain`'s suppression of partial filter output is a different responsibility.

## SRV-055 - Chunks relies on a view that does not change

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Chunks assumes stable views.** `chunks.rs::poll_read` asks an application-provided AsRef for a fresh byte view after each partial read. A shorter view can make the saved offset invalid, and get(...).unwrap_or_default() silently treats that as exhaustion. A same-length changed view can splice data too. Require stable owned bytes or freeze a piece once when acquired. At minimum return InvalidData on an impossible offset. A test piece that changes its view between reads can enforce the selected contract.

## SRV-056 - A limit for streaming also allows collecting

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**A streaming limit also authorizes buffering.** `extract.rs` passes NO_CAP to typed Json and Form. `body.rs::receive` spells the same maximum again for collected routes. `BodyBudget` still enforces all route limits and addressability. With a very large or unlimited route, however, there is no practical independent memory ceiling. The callback server's collection limit does not apply here. Conversely the typed multipart extractor chooses `Limits::default()` unconditionally, even if the route permits a different form size. Make collection policy explicit on the app or route, including typed multipart limits, and take the tighter remaining allowance. Use a distinct type for streaming versus collection and test typed async, blocking, collected and nested routes under different caps. Manual readers already accept a cap.

## SRV-057 - The largest collection is computed twice

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**The size of one addressable Vec has two definitions.** `../exchange.rs::addressable` and `multipart.rs::room` separately clamp to isize maximum, with different integer conversions and accounting for bytes already used. They agree on the current ceiling. Share the ceiling and checked remaining-space operation, keeping whole-body and per-part accounting distinct. Extend the multipart boundary tests to the common helper and narrow targets. The multipart example also copies the 52 MiB default into a route limit. Derive that example's limit from `Limits::default().total` if the intent is to admit one default form.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`multipart::room` and `src/exchange.rs::addressable` both cap a collection by the maximum addressable Vec size. They agree. Use one collection capacity type with a remaining-room operation for body collection, part collection and header storage. Keep streamed part limits in u64. A stream can exceed one allocation on narrow targets.

## SRV-058 - Which answer goes with a refusal is chosen in several places

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

* `Reply::too_large` hardcodes 413. `failure::BodyError::status` maps TooLarge to 413 and `http-core::limits::OverLimit` maps the body limit to the same status. They agree. At minimum have the early web substitute derive its response from the same BodyError answer as a read failure, retaining its distinct origin. `reply::unreadable` adds Accept-Encoding for UnsupportedCoding while `answer_upload` builds from status alone. Current upload failures and decoder rejections have different paths. Avoid a second, less expressive renderer if those paths expand.
* `files::method_refusal` and `src/router.rs::Router::resolve` build the same 405 plus Allow response from a MethodSet. They agree. Put the response constructor beside server routing, retaining the router's separate 404 decision and the file provider's method-before-negotiation ordering. GET implying HEAD already belongs to MethodSet.
* `web.rs::is_coded` and `reply::unreadable` separately know the only accepted uncoded token. Core `ContentCoding::Identity.token()` already owns the spelling. Tie the diagnostic offer to the same identity-only policy. Keep `Endpoint::call`'s initially empty exemption separate from `media::uncoded`'s unconditional check. `tests/content_coding.rs` deliberately exercises both.

## SRV-059 - Reply, filters and driver parts import each other

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

Move Reader, Streamed, Home, Work, filter adapters and the shared length checks into one body subsystem. `reply.rs` currently owns closure types imported back by `filter.rs`, imports Work from there, and knows concrete blocking and Tokio takeover signatures. Keep the public constructors thin. Move takeover variants and adapters together. Keep pending trailers with the representation and move `Closing`, which turns a future into a reader and a shared result slot, to driver adaptation.

# Extractors, forms and events

## SRV-060 - An absent field and a broken one read alike

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Malformed input and absence collapse early.** `headers.rs::credential`, `basic` and `cookie` return None for absence and several distinct invalid or duplicate cases. `unique` itself loses duplicate versus non-text. `media::declared` flattens those into unsupported type and `cors::preflight` converts all validation errors directly to a bare 400. That early response bypasses application layers and has no reply error. Keep the public refusal policy but carry typed, value-free distinctions to callers that need them. Use Result of an optional parsed value and a classified error, with tests for missing, duplicate, malformed and unsupported fields. A routine 400 need not produce a log per request.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`headers::unique` collapses repeated fields and invalid text into InvalidData. `credential` and `cookie` erase still more into absence. Provide a typed singleton result for callers that need the distinction, with explicit projections for ignored conditions and rejected declarations. Return named, redacted Basic credentials in place of `(String, String)`. `session` takes two strings, a bool and optional seconds. Use checked cookie name/value, transport policy and a lifetime that distinguishes session, deletion and positive seconds. Preserve `cookie_pairs` as the common parser and the intentional difference between enumeration and unique lookup.

## SRV-061 - Errors of cookies, events and forwarding do not name the field

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Validation errors have no subject.** `headers::session` returns bare InvalidData for an invalid name, invalid value and a required secure flag. `sse::event` does the same for id and event name. `forwarded::WalkError` distinguishes classes but loses the selected field and hop budget. Use small errors naming the field and rule, preserving only safe numeric context, register them with `failure::ours!` where appropriate and test Display, Debug and conversion with sentinel input. A typed constructor can also validate a fixed cookie policy at startup.

## SRV-062 - A broken multipart form does not say where or by which limit

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Multipart failures discard the stage.** `multipart.rs::invalid` covers boundary, disposition, headers, text conversion and incomplete framing. TooLarge covers count, header, part, total and the independent collection cap. `settle` correctly preserves the first failure, but there is little left to act on. Carry a reason, part ordinal and limit kind with the existing status mapping. Check the first and repeated errors in `tests/web/parts.rs` and retain its lengths-only Debug test. Do not include names, filenames, parser messages or contents.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`multipart::Limits` doubles as configuration and a mutable countdown. `parts` and `total` shrink, `header` and `part` stay fixed, and `left` and `seen` are meaningful in different states. Put the scan offset on Headers and remaining part bytes on Data. Give the reader an immutable policy and a separate remaining budget. Distinguish number of parts, header bytes, part bytes, encoded form bytes and collection bytes in the reason for a limit failure. All currently become `BodyError::TooLarge`. Likewise `invalid()` collapses missing boundary, part head, delimiter, tail and text errors into malformed multipart. Add a safe reason and part ordinal while retaining 400/413 and sticky first failure. A completion value available only after validating the tail would make the publication point explicit.

## SRV-063 - Two functions recognise the end of a part

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`multipart::find` recognizes CRLF, double dash and refused padding as boundary candidates, including partial lookahead. `scan` classifies the pair again. `advance` independently maps the first pair to Headers or Tail. They agree on accepted suffixes. Return a typed delimiter from one recognizer that can also say incomplete, ordinary content or refused padding. The first boundary requires a delimiter, while a near miss in data can be content. Preserve that context and the independent slow oracle in the cut tests.

## SRV-064 - Faults of the application become general I/O errors

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Application faults can become generic I/O errors.** `Reply::invalid` stores static sentences in InvalidInput and `compress.rs::zstd` returns Other with "stalled encoder". The server's safe formatter in `../failure.rs` recognizes concrete registered payloads, including FileError and NoValue. It cannot grant these strings the same treatment as a known type. Give invalid reply construction and encoder progress failures typed reasons with safe Display and Debug, including the encoder operation. Test both direct replies and the listener's formatted failure. Keep foreign causes behind the existing formatter.

## SRV-065 - A body format allows declarations that are never right

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`media::declared` accepts `Format::Query` and `Path` only to reject them. A body format should bind its declaration matcher, parsed parameter result, decoder and diagnostic format. JSON and form need no retained parameter collection, while multipart needs precisely one validated boundary. Model declared versus explicitly untyped input separately from coding. Keep `Format` for reporting across all sources. `ContentError` in `src/failure.rs` can encode a JSON position on a path or malformed query internally. Use format-specific detail with a named JSON position. Preserve the second JSON parse that distinguishes syntax from a type mismatch.

## SRV-066 - The address of a client does not say how it was found

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`forwarded::client_ip` accepts a bare peer address, header choice, hop count and predicate on every call, and returns the same type for a direct peer and a walked address. Bind the latter three settings to a listener policy and return an address with origin and hop count. `Forwarding` should decide the field, cardinality, list syntax and parser together. Currently the field match is exhaustive but the equality tests for RealIp and Forwarded silently give a new variant the other grammar.

## SRV-067 - Events have two strings that can be swapped, and two counters for one mark

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`sse::event` takes two interchangeable optional strings and reports InvalidData for either. Use named id and event-name fields with checked single-line values, distinct from multiline data. `Lines::bom` and `Events::held` independently count a prefix of the same three-byte mark. Model initial, passing a prefix, withholding a prefix after an early heartbeat, and ordinary text in one prefix machine. Track the event boundary and pending CR separately. Preserve the one-poll lifetime of a due heartbeat and replay of partial prefixes at EOF. The existing split-input tests make good transition specifications.

## SRV-068 - Decoding, declarations and header helpers are mixed

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`web.rs` currently mixes the public module surface, context, request, query parsing and eight JSON/form reader combinations. `media.rs` validates declarations, `extract.rs` chooses readers, and `src/failure.rs` runs serde. Move actual decoding and its error classification into format modules. Let the shared failure layer own safe diagnostic values. Use one declared/any-type choice per decoder and project it through async and blocking collection. Retain the typed-handler macro's useful compile-time restriction that only the final extractor can consume the request. Preserve blocking overrides and the Result extractor's ability to handle rejection.

Separate singleton field access from cookie and authorization helpers in `headers.rs`. Conditional dates, CORS and content declarations currently depend on an authentication/cookie module for text cardinality. Keep their treatment of malformed input local. Share a media essence view where useful. `media::declared` validates the whole declaration, `multipart::headers` stores almost raw part type text after excluding nested multipart, and `compress_for` only needs normalized essence. These are different contracts. A part's `Option<String>` should make its raw status explicit.

# Compression and files

## SRV-069 - What the dynamic encoder can supply is matched twice, once without effect

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**A dead match alternative.** In `compress_for`, `find(|c| *c != ContentCoding::Br)` makes the following `Some(ContentCoding::Br)` alternative unreachable. The shared None arm is live, and Brotli is live for static files. Select directly into an enum of available dynamic choices with `find_map` and exhaustively match it. Test Brotli alone and Brotli followed by a supported option. I found no basis to delete an entire feature, public API or compatibility module.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`Reply::compress_for` skips Br in a predicate and then matches Br together with no choice as a refusal. It maps Gzip and Zstd to `Setup` and `Setup::coding` maps them back for the header. These agree today. Changing only the predicate could turn an unavailable first choice into 406 even when a later usable choice exists. Have an exhaustive offer function return unavailable, identity or a configured encoder whose coding is intrinsic. Rank available offers. Keep the extension map in the disk provider, which really can supply Br. `Setup::head` uses a gzip-only conditional, so a new codec silently gets no wrapper. Make the wrapper decision exhaustive too.

`coding::unavailable` and the no-choice arm in `compress_for` both choose 406 and Vary on Accept-Encoding. They agree on the outcome. Dynamic replacement also copies prior Vary fields and preserves close via `Reply::replace`. Give negotiation one refusal constructor that can retain existing variation metadata. Leave the deliberate no-transform bypass ahead of negotiation. The test `compression_preserves_policy_and_existing_vary` expects that bypass even with identity excluded.

## SRV-070 - The first encoder that comes back sets the budget of the process

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**The first returned encoder selects a process-wide budget.** `compress/spares.rs::keep` samples available parallelism in a function-local OnceLock, silently falls back to one, and multiplies by SPARE_ENCODERS. A first caller with a restricted CPU view, later changes in allocation, or detection failure leave the whole process using that initial allowance. Hosts with many CPUs retain proportionally more memory regardless of memory limits. All apps share eviction and the lock. The cap is on idle charges only, with an estimated SPARE_CHARGE. Live streams keep private encoders. Provide an explicitly shareable pool with a startup byte budget, a visible resolved default and optional admission for live encoder memory. Inject the probe and test failure, high counts and independent pools. Existing tests exercise the deque and a default pair, not the OnceLock decision. The lock already releases evictions before destruction. Keep that property.

## SRV-071 - An encoder and its charge can be given separately

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Charge and encoder can be supplied separately.** `Spares::keep` takes an Idle and an unrelated usize. Production computes the charge first, tests supply artificial numbers. Package the two in a privately constructed charged entry and use a test cost model for synthetic sizes. Assert after each generated take, eviction and rejection that bytes equals the sum and stays within budget. This is a structural opportunity, with no observed accounting mismatch.

## SRV-072 - The distance slots of DEFLATE are computed twice

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`compress/deflate.rs` builds DIST_CODE with one mapping for distances below the split and a shifted mapping above it. `dist_code` repeats that mapping with an additional mask. They agree for valid distances. Use one const slot function for construction and lookup and verify the entire legal distance domain against the base/extra rows at compile time. Pair each base with its extra width. Construct `Seq` from a checked match so its distance and cached code cannot disagree and its biased length is encoded once. Keep the packed representation in the hot loop. `Deflater::RETAINED` also repeats allocation sizes from `new`. Derive the fixed buffer charges from their types and the sequence charge from actual capacity in the pool.

## SRV-073 - The tag of an embedded file is checked by nobody

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Embedded configuration is trusted at use.** `files.rs::Asset` asks for distinct quoted strong tags in prose. `embedded` takes the first matching coding and `Meta::plan` writes the supplied tag while separately parsing it into an Option. A field-safe but malformed tag can therefore be sent while comparisons see no tag. Weak and repeated tags and repeated codings are representable. Build a validated asset set once, including MIME field validation, unique codings and strong, distinct tags. Require that set for serving. Constructor tests should refuse each conflict before dispatch. Whether bytes actually correspond to the declared coding needs publication tests.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`files::Asset` asks for a distinct quoted strong tag per variant in a comment. It accepts any static string. `Meta::plan` emits the string and separately parses it to an option for comparison. Thus a field-safe unquoted string can be emitted as an ETag while conditions see no parsed tag. Weak tags also fit the strong-only API. `embedded` takes the first variant of a given coding, so duplicate codings are order-dependent. Reversing the distinct variants in `tests/web/coding.rs` does not exercise this.

Build a checked asset set keyed by coding. Require a parsed strong tag for each, reject duplicate codings and reused strong tags across different representations at construction. Retain the original wire bytes for emission. Let disk publications produce weak tags through their own constructor. A type can ensure syntax, strength and uniqueness within the set. The publisher still owns the relationship of a tag to bytes over time.

## SRV-074 - The root of a directory is opened by other rules than what is in it

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Root opens and component opens have different assumptions.** Unix `Directory::open` uses ordinary `File::open` before checking directory metadata. A mistakenly configured FIFO can wait for a writer before startup can refuse it. Child opens already have NONBLOCK and directory flags where applicable. Root paths may be relative to the current working directory and the configured root may resolve through a link, whereas children are opened relative to handles with link restrictions. Windows `open_root` likewise uses different options from `open_child`. State the trusted root policy separately, bind relative configuration against an explicit base, and open with directory semantics before inspecting metadata. Test a non-directory, a FIFO with a hang guard and the chosen root-link policy. Restrict production root opens to that constructor.

## SRV-075 - Metadata stands in for the identity of a file

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Metadata is treated as publication identity.** Unix local tags hash length, mtime and ctime, Windows length, creation and last-write times. Equal tuples for different same-size publications produce the same weak tag and can give a stale 304. The Unix test republishes until ctime changes, proving only the different-tuple case. The comment about status change distinguishing replacements is conditional on filesystem resolution. Likewise a sibling with equal mtime passes the freshness test. The source already calls for coordinated publication. Prefer a manifest or the existing immutable release mode with a supplied revision for such deployments. Inject metadata tuples to test collisions and same-tick publication, and check revision changes in the publisher. No local lint can prove publisher discipline.

## SRV-076 - Missing metadata changes what is offered, without a word

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Missing metadata silently changes negotiation.** `Directory::find` uses `modified().ok()` for the original, candidates and selected file. Without that support local mode skips compressed siblings, possibly yielding 406, and omits Last-Modified. Release mode bypasses the freshness comparison but still asks for the original time. Make the selected metadata policy explicit and report degradation once per root or return a classified failure when freshness is required. Test a metadata provider returning Unsupported and an actual I/O failure separately.

## SRV-077 - Whether the case of a name matters depends on the system

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Lookup semantics remain host-specific.** Windows `open_child` explicitly requests OBJ_CASE_INSENSITIVE. Unix `openat` follows the mounted filesystem's case behavior. A differently cased URL may serve a file on one deployment and give 404 on another despite the shared segment policy. Document the lookup contract and use an exact-name publication index if replicas must agree. Test mixed-case requests on both kinds of filesystem. A source rule alone cannot establish the behavior of a mount.

## SRV-078 - An operating failure can look like a missing file

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Absence and operating failures share a classifier.** `missing` treats several Unix errno values including OPNOTSUPP and NXIO as unserved objects. `serve` applies it to the entire `find` result, including clone, metadata and seek, and sibling lookup also turns matching errors into a skipped variant. The special-file rationale belongs to opening a component. Classify at the open boundary and propagate unexpected failures with an operation and component ordinal. The mutable representation out-parameter could become local context at each operation. Wrap later reader failures as well, since `file.take(n)` currently leaves the planning error wrapper behind. Use injected operation failures to check 404, skipped sibling and 500 separately while preserving the OS cause.

## SRV-079 - Times and lengths of a condition can be swapped, and a range can be impossible

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`conditional::plan` takes adjacent `Option<u64>` values for modification seconds and representation length. Swapping them compiles. Give it a selected representation with typed modification time, extent and validator plus a clock observation. Derive the Last-Modified field and comparisons from one bounded timestamp as `Meta::plan` already does. An embedded asset has no modified time and currently passes a made-up `Some(UNIX_EPOCH)` as the clock. Pass absence and skip date work where it cannot affect a decision.

`ByteRange { start, count }` is publicly constructible, including zero and overflow, despite promising a satisfiable range. `Meta::plan` also uses it for a whole zero-byte file. Use a private checked partial span with positive count and a bounded inclusive end. Return a delivery enum for no content, whole or partial in place of `(Response, Option<ByteRange>)`. A whole empty representation remains valid. Put Content-Range formatting, the checked slice and the seek/take parameters on that selection. Keep malformed/ignored, unsatisfiable and satisfiable distinct in `range`, currently `Option<Result<ByteRange, ()>>`. Keep the significant-digit comparison before saturation.

## SRV-080 - How files are published is an optional number

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`Directory::revision: Option<u64>` selects two publication contracts. It determines sibling freshness, validator generation and whether modification dates are exposed. Use `Publication::Local` and `Publication::Release(Revision)` with methods for these decisions. Have `segment` produce a checked component and have both platform `open_child` implementations consume it with an explicit directory or regular-file role. Sibling construction should preserve that invariant. The Windows interface currently depends on a comment about the string. Keep the checks on opened handles. Carry coding and operation with each failed attempt instead of mutating an out-parameter from `Directory::serve` through `find`. `FileError` preserves the OS cause but is crate-private, so callers cannot branch on the representation that its Display prints.

## SRV-081 - Choosing a representation, storing it and coding it share modules

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

Keep HTTP tag grammar in core, conditional precedence and single-range selection in the server, and one response planner for both file providers. Separate the inline disk module into component validation, platform opening, publication policy and selection over opened files. The embedded provider can validate once and index directly. The disk provider must resolve the original before method refusal and try acceptable siblings lazily. Keep those different acquisition costs out of the common plan.

Separate `compress.rs` into negotiation/eligibility, encoding sessions and the existing spare pool. The raw DEFLATE and Huffman code has no dependency on routing or HTTP. Keep it a private codec module with its own tests. The web I/O block size currently also sets the cutoff for eager compression and the zstd output buffer. Changing a driver buffer can therefore change whether a reply has a known length, whether the size-saving check runs and what HEAD advertises. Give the eager cutoff an explicit policy name and tests independent of driver buffer tuning. The raw DEFLATE block size is a separate format constraint already.

# Blocking and Tokio drivers

## SRV-082 - The borrowed upload has a lock that no check sees

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**The borrowed upload is outside the lock checks.** `blocking.rs` expressly uses an unranked poisoning mutex for `Lent`. `Fetching::run` holds it through `Upload::wait`, including socket work and calls to a supplied clock. `Lease::recall` closes the state and then blocks on that mutex, including in Drop. The read slice limits ordinary waiting, and finishing interim output has its own budget. A stalled callback is outside both protections. The lock-order and callback checks described in `docs/lints.md` cannot see this guard. Move the Upload out under a short ranked lock and return it through an ownership guard with explicit in-flight, failed and recalled states. Preserve the poison recovery rule that a panicked read invalidates parser continuity. Test recall during a paused read, callback panic and continued output. Ban this raw mutex exception once ownership is explicit.

## SRV-083 - Permission to block and the runtime come from the thread

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Blocking permission and Tokio context are ambient.** `sync::Leave` combines a process counter, a copyable token and thread-local SCOPE. `lend` relies on callers to ensure a single thread borrows the permission at once. `Ambient::here` samples the current runtime at handoff, with no handle outside Tokio. Work moved by a layer can therefore inherit a different context. Keep the intentional first-poll decision, but make the lending authority unique and distinct from the copyable proof checked by a handler. Give an offload operation an explicit runtime-context policy and capture it at one documented boundary. Test nested lending, unwinding, a second thread, two runtimes and no runtime. A type can prevent simultaneous loans. Whether the origin or current runtime is appropriate needs an API decision.

## SRV-084 - Who gives a worker and which runtime it enters is decided in several places

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`sync::Permits::run` plus `launch` and `Offload::admit` independently acquire a permit before reserving a thread and map failures to Full or NoThread. `sync::layer` and `Routes::synchronous` strip the supplied Offload down to permits and identity. Launch recovers threads from the request and samples Ambient again. `stage::admit`, `reply::into_reader` via `Home::into_offload`, and `sync::{check,pipe}` use the stored worker set and runtime. `app::Next::run` currently reconciles the thread choices. A moved future can have a different ambient runtime at execution than at capture. The distinction between an unclaimed body read by its creator and one prepared by a driver is deliberate.

Pass the full execution context through the handler path and make Offload the only owner of reservation. Keep an explicit choice of capture time for the runtime, and use `Leave::holds` for permission to run a handler inline. Preserve `perform`'s permit lifetime, panic transfer and accounting after cancellation. The worker tests for a replaced request, a reused worker and a body supplied with its own workers belong at that boundary.

## SRV-085 - Two trackers decide when readiness was in vain

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Two implementations decide when readiness was in vain.** `blocking::Crowd` counts short waits against `VAIN_WAITS` (32) and suppresses room interest for PACE. `outbox::room` uses `straumr_time::Vain`, which pauses after the second consecutive fruitless immediate wait. The clocks and threshold differ in what they measure. Partial TLS progress is the stated reason for tolerance in Crowd. Make that an explicit policy of a shared tracker taking elapsed time, observed progress and the permitted streak. Keep transport-specific waiting outside. Test both thresholds, reset after progress and a full-length wait. Equalizing the numbers blindly would discard the TLS rationale.

## SRV-086 - Parking relies on one registration at a time

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Park registration depends on call order.** `blocking/asks.rs::ParkCell::wait` overwrites its Option. `Exec::advance` consumes the last reason and debug-checks a missing one unless woken. `Poller::park` lists times and inserts by key before its debug-only check for a displaced registration. A second writer would discard the earlier ask or task and can leave old timer entries. I found no demonstrated double registration. Encode a single pending reason per turn or explicitly merge simultaneous interests. Use an occupied-entry check before changing the timer indexes and a generation-bearing registration guard. Extend the existing stale-event and one-timer tests with a deliberately duplicated entry and crossed wakeups. Avoid dropping a displaced payload under a lock.

## SRV-087 - Keys and serials of a parked connection are plain numbers

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`park::Key` bundles a connection number and listener only at registration. The connection number, registration serial, deferred job serial and backend event key travel as u64. `recall(key, serial)` takes two interchangeable integers and `park` returns zero after running a final task synchronously. Return a registration token containing connection and generation, or a distinct already-finished outcome. Let recall consume that token. Keep key-only notification and readiness where a hint can legitimately reach a later registration. Preserve the kqueue narrowing and reserved bell value at the backend boundary.

## SRV-088 - Timers of two clocks have one type

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`Times` holds three optional Instants. Wake and end belong to the application clock, look to the system clock. `Now`, `Until`, the two ordered indices and `Times::after` rely on the distinction. Use separate types for system retry instants and application deadlines. Keep wake and end separate even on the same clock, since a failed dispatch can spend the former and still owe the latter. Make a single timer-index abstraction insert, remove and claim both entries under the table lock. The application clock must still be sampled outside it.

## SRV-089 - What wakes a parked connection is read off its kind in many places

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`Ask::Any` allows `Called` with an outstanding stop notification, although `Poller::notify` cannot find it. `blocking::Ashore::poll_wait` deliberately constructs a duplex wait with both directions false for that reason. Encode wake sources independently of socket directions. `Ask::Input`'s optional pair of flag and outbox is a session wake source. `Ask::Sent` transfers continuation ownership to the pump. Make those capabilities explicit. Preserve the post-registration observations that close the race with a call, stop, eviction or pump failure.

`Interest::{input,room,watches,hears_calls}`, `Poller::{park,notify,rouse,forget}`, `Parked::watched` and `Exec::{pace,advance}` independently interpret the wait kind. `Pump::arm` selects Later for a delayed room wait. The backends already consume input and room centrally. The intended matrix today is as follows.

| Wait | Socket | Notification | Future waker | May forget as output pump |
|---|---|---|---|---|
| Input | read | yes | no | no |
| Room | write | no | no | yes |
| Later | deferred | no | no | yes |
| Called | none | no | yes | no |
| Duplex | named directions, possibly neither | yes | yes | no |

The matrix agrees today, including the surprising last row. Failed OS registration can further suppress a socket watch without suppressing signals. Define one exhaustive projection from the wait purpose to these capabilities, then apply registration status separately. Avoid negative wildcard tests for newly added purposes. Keep the stronger restrictions on the waker path, which may run under an arbitrary lock and may take a spare thread but cannot create one.

## SRV-090 - Removing a watch can fail without a word

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Readiness backends discard removal errors.** `park/epoll.rs` and `park/kqueue.rs` bind deletion results to unused locals. Kqueue also uses this path to roll back a partial two-filter add. A fired one-shot filter may legitimately be gone. Other errors, including a failed rollback, are indistinguishable, and a later registration can be where the problem first appears. Classify expected absence in the backend, return unexpected failures to the poller and report them outside its lock. Test partial add, fired filter and unexpected delete failure with a scripted backend. Keep the existing real backend tests.

## SRV-091 - The key for the kernel is a number of the process

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**The kernel key is also a process connection number.** Kqueue narrows to usize and reserves usize::MAX. On a 32-bit kqueue host, once the process-wide counter reaches that value every subsequent fresh connection that needs a watch falls back to timed retries until counter wrap. The counter is shared beyond this server. Epoll reserves u64::MAX without excluding it from connection keys. The latter is theoretical. `straumr-diagnostics/src/client.rs::next_number` uses saturating addition on a wrapping fetch_add, so its last two results coincide before reuse. A local bounded registration slab with generations and a reserved bell token would separate both OS widths from diagnostic IDs. Test narrow boundaries and stale tokens with synthetic IDs. Make the diagnostics allocator's exhaustion policy explicit and test it with a small counter.

## SRV-092 - The way to poll is chosen by system and not by what works

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Backend selection assumes availability from target OS.** `park.rs` chooses epoll, kqueue or poll at compile time. Failure creating the selected queue or registering its bell propagates through `Poller::start` and prevents startup. The fallback implementation is not a runtime fallback for an unavailable facility. Distinguish an unsupported backend from resource exhaustion and choose the existing poll implementation for the former where supported, or attach backend and operation to the startup error. Exercise both choices with injected constructor errors. No version or CPU probe is needed.

## SRV-093 - A Tokio task is described in two containers

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Async task identity has two owners.** `runtime::Tasks` keeps JoinSet and a separate HashMap of task ID to connection data. `ended` treats a missing mapping on panic as default ID, listener and peer. `Held::new` similarly substitutes an unrelated fresh Notify if the holder lookup fails in release. Both should be impossible today. Return the actual holder with the seat and retain panic context inside a task wrapper, or make bookkeeping disagreement an explicit internal diagnostic. Test cancellation before first poll, panic during teardown and eviction immediately after admission. Check the map and set have equal cardinality after each transition if retained.

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`runtime::Tasks` maps task ID to `(u64, Peer, usize)`, reconstructing default attribution if a panicking task lacks an entry. Carry a named connection identity from admission through task tracking, events and poller registration. Represent missing attribution explicitly. `Held::new` similarly falls back to a fresh disconnected notification after a debug assertion. Have admission issue its seat and wake handle together so a holder cannot be fabricated.

## SRV-094 - A seat of one limit can be spent on another

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`Concurrency::turn(Stake::Whole(seat))` accepts a seat from any limit. `Turn::arrive` debits the line passed to it, while `Seat::drop` decrements its own limit. Current `Routes::collected_route` uses the same limit. The interface would allow charging a different one and decrementing a zero counter. Have the seat consume itself into its own turn. Distinguish a collecting reservation from a queued or granted body hold, eliminating the arriving bit. A queued ticket belongs to exactly one of waiting, granted and expired. Store that state under one ticket ID with a FIFO index for waiting tickets. Preserve the release of an unclaimed grant on cancellation. Do not merge the body count and place count. Immediate calls can take a place while a collected upload is still arriving.

## SRV-095 - Which work ends when the client goes is decided in several places

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

Handler watching is selected by `drive::Socket::handle`, `blocking::Direct::handle`, `Direct::exchange` and `runtime::Socket::handle`. Reply watching uses `OnDisconnect::watches` in `drive::Socket::pull` and `runtime::Socket::source`. HTTP/2 uses that predicate for EOF in `Conn::end_of_input`, then reconstructs the policy over the mailbox phase in `Stream::abandon` for stream and connection losses. These agree on the three policies for pending application work. EOF under Ignore can be a half-close, whereas a reset has already lost the stream. Keep those observations distinct.

Give `OnDisconnect` one exhaustive mapping to handler and source behavior. Query it with a two-case work phase. Take the HTTP/2 phase snapshot and close the output atomically as `Mail::disconnect` does now. Keep the driver's ability to detect departure and whether synchronous work is interruptible separate. The memory override and forced cancellation on loss of the connection budget are different inputs.

## SRV-096 - How much a probe may read ahead is worked out on two paths

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Read-ahead policy is shared only halfway.** `Ahead` owns the bound and loss flag. `drive::Socket::look` and `runtime::Inlet::poll_gone` each own the probe loop, input cap, EOF, interruption and scheduling decisions. Blocking continues after Interrupted within the loop, while Tokio breaks and wakes for another turn. TLS has a separate read allowance. Keep those scheduling differences explicit and put common consumption and outcomes in one probe state machine. A scripted sequence across both drivers should check exact capacity, known and unknown outstanding body length, EOF, interruption and whether reuse is allowed after loss.

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`drive::Upload::new/run/attend` and `blocking::Direct::exchange` with `blocking::Upload::read/look` seed a second length from `UploadState::left`, subtract decoded data, then subtract parser-buffered input. Both return zero for finished or unwanted input and unknown for a still-wanted chunked body. The channel path also knows about a deferred terminal error and registers a waker for abandonment. They agree on the arithmetic. The state counting bytes delivered to the application cannot replace the parser counter.

Put parser progress into `../exchange::UploadPump`, updated where it already sees every data event. Expose a typed probe allowance for unknown, protected bytes or discardable input. Let `Ahead` alone turn this into bounded retention or continued discard. Its sticky loss bit survives clearing bytes by design. Make extraction for a handoff require intact input and give the two exits in `drive::http1` one operation to take parser remainder followed by read-ahead. Existing disconnect tests exercise the pipeline and loss boundary.

## SRV-097 - The room of the output queue is a convention of its callers

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Outbox capacity is a caller convention.** `blocking::Stream::write` asks for room and slices application data. `outbox::push` extends the queue with the remaining wire bytes without checking the limit. That operation is also used below the transport and TLS adapters. The documented floor is BLOCK and one TLS write may exceed the setting. The current callers and single caller-thread tracking matter. This is not evidence of unrestricted queued output through the public Stream. Give an admitted write a reservation consumed at enqueue, with explicit bounded TLS overhead. Test repeated writes with no progress, transition between caller and pump, close, and a TLS record crossing the limit. Keep effective_session_output in the public settings tests.

## SRV-098 - The in-memory exchange collects any amount

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**App::exchange accumulates all output.** In `drive.rs`, both Memory write entry points extend the same unbounded Vec. The public method warns that replies must be finite. Even a finite response or series of responses may be arbitrarily large. The in-memory HTTP/1 source can keep producing without socket backpressure. Offer a bounded collector and a streaming sink, with both protocol adapters using one fallible append. Test exact fit, overflow across replies and a producer that keeps yielding. `memory_link` also leaks a boxed Memory per test fixture, including its output. Have tests own the fixture and lend it or implement the link on an owned value. A test-source rule can prevent reintroduction of Box::leak here.

## SRV-099 - The drivers, parking and output are not split where ownership passes

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`drive.rs` currently owns public configuration, driver traits, a blocking socket adapter, the memory driver, protocol selection, upload channels, response construction, inline writes and buffer recycling. `Wire` asks implementors for both HTTP/1 and HTTP/2 operations, and `h2::Link` in turn requires a Wire. The two defaults for `multiplexes` and `multiplex` can disagree. The real dependency is a connection lifetime with an optional way to enter a multiplexed protocol. Give the dispatcher an explicit capability to consume the wire into an HTTP/2 link. Share only admission transitions, close and lifetime operations with that link. Use named transitions for waiting for a head and admitting a request in place of `head(true/false)`.

Model protocol provenance explicitly. `drive::drive` reduces TLS metadata to encrypted and chosen booleans. `runtime::Ready::from` intentionally gives a custom accept hook no TLS metadata, even if it returns a TLS stream. `Http2::prior_knowledge` expressly includes this case. Distinguish a known handshake result, a clear listener and an opaque caller or hook. Permit an explicit handoff of negotiated metadata through the hook. Keep prior knowledge opt-in and preserve the distinct Http2Off and Http2Unsupported errors. Do not infer anything about a hook's transport from its Rust stream type.

Move the blocking socket adapter beside Direct, the memory adapter beside exchange, and the response plan beside stage and blocks. Put `Chunks` with reader adapters. Its use of `sync::terminal` for a purely asynchronous stream shows that terminal error normalization belongs with source errors. Import BLOCK from its actual owner. Tokio currently reaches through `crate::blocking::endpoint::first` to a re-export from `straumr_time::sockets`. Use that shared owner directly. Keep `../goodbye::close`, `../exchange::Exchange`, `UploadPump`, `Pace` and core `BodyLength` as the owners of the rules they already implement.

**Split the blocking driver at ownership transfers**

The listener and worker create an executor. The executor lends a thread for one poll. The HTTP/1 upload can take possession of the socket and parser, while an upgrade can transfer the socket and admission slot to a session. Put the executor, lent upload, HTTP/2 link, and upgraded stream/session in separate modules. Keep `Lent`, `Fetching`, the begun/done counters and `Lease::recall` together. They implement one protocol for the interval during which a handler may run without its socket. Keep the special poison recovery there.

In `park.rs` separate registration and timer indexing from dispatch debt and the watcher loop. A failed OS watch retains a registration that can still be notified. A failed thread submission already owns the job and cannot await the same registration again. Preserve this distinction and the no-user-code-under-lock rule. Keep epoll, kqueue and fallback as adapters of one watch specification.

In `outbox.rs` separate call state, pump state and output lifetime. Call state owns caller thread, first-read admission and deferred read. Pump state owns queue, pending continuation and the progress generation used to date a queue outside the lock. Output lifetime distinguishes accepting, FIN requested, write shut, failed and abandoned, preserving the first failure even after abandonment. `Worker::run` currently installs the same outbox in the transport and a separate optional field on Stream. Construct a parked stream in one operation with its owner and notify handle. Keep the queue's frozen window and the helping writer's current timeout separate. The tests explicitly require both. Avoid collapsing them into the block-based Pace used for HTTP/2.

# HTTP/2 in the web layer

## SRV-100 - Stream numbers, positions and heads are loose integers

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

The engine gives `StreamId`, which already implements Ord and Hash. `Conn::streams`, `turns`, `Queue`, `Stream::next`, `Mail::stream` and `Bell` strip it to u32 and `id` later masks the high bit. Keep the engine type end to end, with a nonzero request ID at admission and optional links or an explicit empty queue. A queue with first zero currently permits a stale last. Masking belongs at wire decoding.

`written`, `owed`, `engine.output_end()` and `acknowledged()` are absolute positions. `Stream::received` is an upload byte count. `buffered_reply` records that a write has crossed into unflushed output. Put the first group in an output progress object with operations for marking reply output, advancing, flushing and confirming. `ResetsSpent` also marks output needing confirmation. Preserve that case. Idle admission, farewell and reporting need different projections of this state.

`head: Option<(u64, Instant)>` associates the identity of a fields block with its start, independently of stream identity. Name that pair. Keep the block identity across repeated observations and start a new timer when a single engine feed finishes one block and begins another. The head timeout tests already explain why a stream ID alone would be insufficient.

## SRV-101 - Losing a connection and resetting a stream are the same option

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`Stream::abandon` and `Mail::leave` use None for both an entire lost connection and the first retained upload after a reset. `Conn::reset_by_peer` applies the aggregate 1 MiB allowance only when there is already retained capacity. This exception is explicit in `../tuning.rs`. Name the three cases, including remaining capacity in bytes. The public wording on `OnDisconnect::Ignore` could explain that the first retained upload may exceed 1 MiB. The existing cancellation test uses 200,000-byte uploads.

## SRV-102 - Connected and disconnected work of HTTP/2 share one state

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

After `Link::release`, `serve` replaces the input with an empty value and constructs a fresh ServerConn just to run `Conn::outlive`. The remaining work needs a job table, bell, clock and cancellation, with no socket or parser. Factor those into a transferable work set. Move the shared mailbox deadline advancement from `settle` and `outlive` onto that set. Keep stream admission accounting for detached synchronous work there. A closed stream with a running handler still occupies a place.

Keep engine mutation in the connected loop. Extract the ready queues and window decisions into a scheduler, the idle/head/block timers into a head tracker, and drain, confirmation and farewell into a close state. These are different questions. A connection may have no open streams, queued bytes, unconfirmed output and a surviving handler simultaneously. Do not replace them with a single busy boolean. `Conn::digest` currently has a catch-all over a non-exhaustive mixed client/server Event. A server-only projection in the core could classify every event there, including deliberately ignored writable and GOAWAY hints, and make a new event require a decision.

Move the choice between caller-polled work and spawned Tokio work behind a job runner supplied by the driver. Today `h2.rs` owns Tokio JoinHandles, abort semantics, the channel keeping a listener alive and the borrowed fallback. `runtime::Owner` already groups the handoff and reporting choices. Let it supply the runner too. Keep the distinction between listener tasks and a borrowed application. In `mail.rs` keep one lock for the begin-reply/disconnect race while grouping the upload buffer and credit ledger, reply slot and acknowledgement, and waker/deadline state into separate structures. Preserve waking and dropping arbitrary values after unlocking.

# Unix sockets

## SRV-103 - The lock file claims a second name that may be somebody else's

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**The lock file has an implicit claim on a second name.** In `local.rs`, `PathLock::take` opens or creates a sibling named `.NAME.straumr-lock`. An existing empty, single-link regular file that the process can open and lock passes the checks. Drop removes it. The final case in `a_path_without_a_lock_is_bound_and_removed` actually writes an empty file and expects its removal. The implementation cannot tell a crash remnant from another owner's empty file. The parent permission check establishes who can write the directory, not whose file that was. Make the reservation explicit in the binding API and both drivers' docs. Prefer a persistent, named lock in a private runtime directory owned by the application serving the socket, agreed upon by all binders, with no unlink of pre-existing files. Never infer a scratch directory from a checkout or build directory. Exercise pre-existing empty, nonempty, linked and replaced entries in Scratch. A test can enforce preservation. Only the deployer can establish exclusive ownership of a directory.

## SRV-104 - Without its lock, a socket path is still taken over

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Lock failure changes the restart contract.** `take_or_report` turns every error, including contention past one second, into permission to proceed. Both `bind` and `SocketFile::drop` then still call `prepare`, which probes and removes in separate operations. Even the second identity check in Drop precedes those operations. This is documented degraded operation and explicitly tested, but the unconditional replacement guarantee in `blocking::Server::bind_unix` needs that serialization. A slow filesystem, unsupported locks and an occupied lock name all select the same policy. Require a guard to remove a stale socket. Without one, permit a direct bind to a free name and leave ambiguous cleanup to the owner with a diagnostic. Test contention, unsupported locking and a replacement between steps using a controlled filesystem adapter. The guard can enforce the rule among cooperating binders only.

## SRV-105 - A failed lookup counts as a changed owner

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Lookup errors masquerade as changed ownership.** `SocketFile::drop` compares `identity(...).ok()` with the saved identity twice. Missing and replaced paths are benign. Losing directory search permission or getting an I/O error also returns silently, bypassing `cleanup_failed`. `is_named` similarly collapses both metadata failures to false, potentially turning a lookup failure into a retry and ultimately WouldBlock. Both lock-file removal sites discard all errors. Return a typed ownership result with a separate error channel. Report unexpected lookup and removal failures once with the operation, retain the original kind, and keep benign absence quiet. Fault-inject each lookup and removal, including at the second check. The existing observer test calls `cleanup_failed` directly and cannot catch omissions in Drop.

## SRV-106 - A probe that says nothing is told as a live listener

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**The probe overstates its evidence.** `prepare` preserves raw ACCESS, removes on ConnectionRefused and maps everything else from datagram connect, including unexpected errors, to a synthetic AddrInUse claiming a live listener. An inconclusive probe should leave the path alone and preserve the actual error. Separate known live/type-mismatch results from unexpected OS failures in a tested classifier. Keep the existing real stream and datagram cases on each Unix platform. A synthetic result table cannot establish kernel semantics.

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`local::check_parent`, `identity` and `prepare` use strings for path policy. The last maps every probe outcome except refusal and access denial to a live listener. Keeping the path is prudent even for an inconclusive probe. Distinguish confirmed use from an inconclusive probe and retain its system cause without exposing the pathname. Name the device/inode pair once for socket and lock identity. Preserve the second identity and liveness checks under the lock.

## SRV-107 - A socket path rests on the working directory and on who owns its folders

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Host assumptions and context.** `bind` resolves relative paths against the process working directory once. That stabilizes later cleanup across cwd changes. `check_parent` follows the parent path and checks the immediate directory's mode and UID against root and the effective user. Legitimate group-writable service directories are refused. This assumes stable operator-controlled ancestors and Unix ownership semantics throughout the lifetime. Capture the absolute socket location at configuration time, accept a directory handle where available and document the remaining deployment assumptions. Test relative resolution against an explicit base and parent replacement with isolated directories. No lint can verify deployment ownership. I found no production writes to another tool's cache or build output in scope.

## SRV-108 - Retiring a Unix listener can block the executor

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Blocking retirement on Tokio.** `runtime::Local` owns a `SocketFile`. Retiring the listener in the async server or dropping its future can synchronously open, stat, lock, sleep, probe and remove. Each contended path can spend `PATH_LOCK_PATIENCE` retrying, with `thread::sleep(PATH_LOCK_PAUSE)`. Multiple listeners retire serially and filesystem calls themselves have no such bound. Synchronous construction also does this work and `UnixListener::from_std` assumes an active Tokio I/O runtime. Give blocking path work to a cleanup owner outside the executor, await normal retirement before drain and arrange the same ownership on cancellation. Document runtime prerequisites for bind. Inject a lock waiter with elapsed time and pause operations. A current-thread runtime test with a contended lock and a separate progress task should verify both normal shutdown and cancellation. Keep one real cross-process locking test. The present tests can vary patience but still wait real time.

# The test stub

## SRV-109 - Verification can wait for ever before it warns

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Verification can hang before it can warn.** `Stub::drop` asks for shutdown, waits by system time for the configured drain, aborts if necessary, joins the listener and only then arms `STUB_SILENCE`. With drain off and a callback that never returns, the first wait can last forever without that message. A stalled join is also outside the warning. After warning, the last wait explicitly uses `Duration::MAX`. Keeping fixture state alive until callbacks finish is intentional. Give callers an explicit bounded finish operation returning the outstanding count and an owner for unfinished work. Start a separate host-time warning before the first wait and cover joining too. Exercise every phase with a held callback, a frozen application clock and controlled host time. No timeout can safely terminate arbitrary Rust callback code.

## SRV-110 - The late warning goes to stderr

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**The one late warning bypasses diagnostics.** The same drop path uses `eprintln!` from a shipped feature. It lacks the stub or server number, and a stderr failure can itself panic during teardown. The event-owner rule exempts `stub.rs`, although it already uses structured stub events elsewhere. Add a typed waiting event with server number, phase and active count. If tests need an unconditional message without an observer, use a single fallible fixture reporter and ignore only its write failure. Enforce the exception narrowly with the print lint or a text rule and test a failing sink during unwind.

## SRV-111 - The text of a failed verification has no bound

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Verification diagnostics are unbounded in rule count and echo a request token.** The destructor builds a vector of every outstanding rule and formats it while holding the counts lock. It prints the first unmatched `http::Method`, which can be an arbitrary extension token, even though it omits targets. The suggestion to inspect `calls()` cannot recover a call beyond retention, including retention zero. Snapshot a bounded summary, release the lock before formatting, show a total and a few rule indices, classify unknown methods as extensions and say whether the offending call was retained. Test a long extension, a large rule set and zero retention. Keep full details available by deliberate inspection.

## SRV-112 - A stub verifies although its answer failed

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Fixture success and response failure reach different channels.** `Incomplete::complete` settles the count when the reply callback returns. `Reply::reply` can subsequently substitute a 500 for an invalid response or fail while framing a stream. Both its failure callback and the outer driver in `Stub::start_on` reduce `Failed` to `ServerStubFailed { connection, kind }`. This loses phase and cause, and even application failures are Debug here while ordinary `ServerFailed` application failures are Warn. A fixture can verify while its response was invalid. The existing invalid-head test deliberately exercises substitution. Retain independent match and delivery outcomes, distinguish scripted transport faults, and route unexpected failures through one phase-aware conversion. Check the event and verification result together for invalid head, bad length, cutoff and client departure.

## SRV-113 - Two calls can run one matcher, and the log has another order

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Concurrent matching and inspection have different orderings.** `Incomplete::complete` appends to the capped call log before invoking matchers. The remaining count is checked before a matcher and checked again before reservation. Two calls can both run the same single-use matcher, and the later logged call can claim the rule first. The second check protects the count. It does not make matcher side effects run once or make log order equal reservation order. Document that distinction, assign a sequence at capture and store the eventual rule alongside it if callers need correlation. Use barrier-controlled matchers to pin the contract. Keep application callbacks outside the locks.

## SRV-114 - The stub needs IPv4

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**The fixture requires IPv4 loopback.** `Stub::start_with_retention` binds the literal loopback address and port zero. Tests repeat the address, including the embedded setup failure test. On an IPv6-only host startup fails before any fixture runs. Accept a prebound loopback listener or an explicit address family and make the default selection one operation. Preserve the loopback restriction. Exercise both families where supported and verify `url()` against the actual bound address. The Windows internal wake pair already tries both families for a different purpose.

## SRV-115 - A disconnect of the stub is a made-up 200

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`stub.rs::Reply` represents disconnect by manufacturing then discarding a 200. It accepts chunks and handoff on a disconnect and silently ignores them. Use Disconnect or Send with a buffered or scripted body and explicit handoff intent. Keep delay and FIN/reset common. Preserve intentional short streams, zero-byte cutoff and missing final chunk. Give script writers a distinction between a computed complete length and a deliberately asserted length.

## SRV-116 - The outcome of a stub is one bit

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`Stub::verified` exposes one bit. Drop alone assembles remaining one-based rule numbers, first unmatched method and incomplete cause into a panic. Expose a structured snapshot and a consuming finish result including listener failure, with Drop retaining its assertion behavior. Distinguish a call still running from a failed call. `Incomplete` defaults to UnexpectedEof even when a completion was skipped for other reasons and maps panic to Other. Rule selection decrements before the reply callback and completion ends before sending. A matched call can therefore be verified despite output failure or a substituted 500. This is consistent with `../tests/stub.rs::close_delimited_stream_and_invalid_head_use_only_the_selected_body`. Retain exact matching semantics and expose send outcomes separately. Retention is independent and cannot reconstruct verification.

# Other

## SRV-117 - What TCP options took effect cannot be asked

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

I found no production environment resolution, current-directory policy, persistent filesystem write or use of another tool's ignored storage in this scope. The Unix socket path lifecycle belongs to the web drivers. The default system wall clock and entropy in `Identity::self_signed` have an explicit alternative in `self_signed_with_sources`. The TCP user-timeout floor is deliberately ignored outside Linux and Android and the cap is documented. A capability query or effective-options result could make that distinction inspectable without warning on every web server start. Platform-specific option tests can check it.
