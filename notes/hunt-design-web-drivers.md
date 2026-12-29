# Web drivers design hunt

Scope is the current web drivers and their tests. Paths below are relative to `crates/straumr-server/src/web` unless qualified. This is a static reading. No build, test, or timing run. I used the closed operations and exhaustive projections in 80782dea as the model. Here the natural closed sets are the ways to finish a reply, wait for work, and lose a peer. The important property is that adding a case obliges each consumer to say what it means.

## Where I would start

1. Give response preparation ownership of the source, the permission to run it and the proof that the head can go out. This removes several runtime consistency checks from both protocols and makes the point of no return visible.
2. Make source timing a property of the driver. There is an observable discrepancy in the memory driver today.
3. Give the blocking executor a single description of each wait, including which signals can interrupt it, which clock each time belongs to, and who can claim it. Keep socket registration and work dispatch separate.
4. Split HTTP/2's connected and disconnected lifetimes. Keep one owner of the engine. Make the request jobs independent of the choice of executor.

## Observations with consequences today

### The same finite in-memory reply can succeed over HTTP/1 and fail over HTTP/2

`drive::App::exchange` explicitly promises no source silence limit and no heartbeat. HTTP/1 uses the default `Runs` for memory, which reads directly and supplies no patience to `Joining`. HTTP/2's memory `multiplex` changes only the disconnect policy. `Conn::start` passes the configuration to `Job`, whose `Page::source` and `Page::patience` unconditionally construct timed reads. This includes reads of pending trailers and empty-source checks. The memory implementation of `Stay::poll_wait` always returns Pending and registers nothing.

For a concrete discriminator, use a finite asynchronous GET body that returns a byte immediately, with zero silence and ordinary head and write budgets. On HTTP/1 the byte can be read. On HTTP/2 with prior knowledge, `Quiet::poll` can return Silent before asking for the byte. For a nonzero budget a source that wakes itself after the deadline can also be judged late. A pending source gets no independent wake at the requested time, so enforcement depends on unrelated progress. A heartbeat can likewise become due on another poll. These are deductions from the paths, not results of a run.

Give `h2::Start` the same explicit source timing mode as the HTTP/1 runner and pass it to each job. An untimed source must bypass both `Quiet` and timed joining, including the trailer reader. Merely setting a large duration still leaves the heartbeat and clock machinery. Preserve the application's own request deadlines separately. Add the paired memory case alongside the existing live HTTP/2 heartbeat test in `../../tests/http2.rs`, including a source that goes Pending once and wakes itself.

### EOF and a transport error can acquire the same identity

`drive::gone` gives EOF the synthetic reason `PeerDisconnected(ConnectionAborted)`. `../failure::departed` also turns an actual transport error of kind ConnectionAborted into that exact reason. `../failure::Kept::is_departure` reconstructs the synthetic value to tell whether the client ended input. `../exchange::UploadState::untold` uses that answer to suppress a short-upload report. After conversion there is no way to distinguish these origins. A reset is separately encoded as ConnectionReset in `h2::Conn::reset_by_peer` and `h2/job::gone`, the latter for a mailbox that is over for any reason.

Carry the observation as EOF, peer reset with its code, transport loss with its kind, or local cancellation. Give a closed mailbox its own result, as `mail::Over` already begins to do. Derive the public I/O kind at the boundary. Suppression should ask whether the same EOF was already reported. I can establish the collision from the code. I have not established a sequence that loses a distinct operator event. Test the suppression rule directly with a malformed short body and each origin.

### Two different kinds of oversized head get different reporting on a stop

`h2::Conn::oversized` calls `admit` and reports a head failure for Gone as well as Yes, skipping Full. `Conn::request` knows that a declared length exceeds the body limit before admission, but returns on Gone or Full before reporting it. The HTTP/1 engine refuses that declared length at the head, and `drive::http1` explicitly reports parse failures when `head(false)` declines the request. This is a difference in events even though no handler starts in any of these declined cases. Preserve the stream-capacity refusal as an explicit case. Normalize both HTTP/2 inputs to a head decision before admission and let a single match on decision and admission say what is reported, reset or answered. Extend `h2/tests/refusals.rs` to cross both kinds of over-limit head with all three outcomes.

### An HTTP/2 refusal can lose the reason it failed to build

`Conn::refuse` drops the error from building a decorated refusal head and installs `End::Broken`. `Stream::send` converts that to `Err(None)`, meaning the cause has already been told. The original request failure has been reported, but the response construction failure has not. In contrast, `h2/job::answer` converts failure to build a replacement head to an internal error with the usage error attached. I did not find evidence that normal decoration produces an invalid refusal. The error branch itself loses information. Give failed construction the actual error and reserve an already-reported marker for code that has reported that failure.

## Axes that belong in types

### A response that can be committed

`stage::Stage` has a furnished bit, optional prepared work and optional running reader. A second furnish is a runtime error, starting twice returns None, and `check_empty` temporarily uses the running slot before moving it back to prepared. HTTP/1 also has `Outgoing::handoff`, the engine's `BodyPlan`, the independent `ReplyBody` and a later comparison of `is_upgraded` with the handoff. HTTP/2 carries `ResponseHead`, inspects `takes_body` and `has_body` at different times, and asks the reply again whether it streams.

Have preparation consume the source and return a plan with these alternatives.

- Suppressed content retains whatever must live through the head, with no permission to start it.
- Verified empty owns the completed check and any filter that must stay alive.
- Buffered owns its bytes.
- Streaming owns a reader, a reserved producer or an inline producer and its permission.
- Switching owns the accepted driver handoff and requires an intact input tail.

Let a consuming start operation yield the running body. A protocol-specific commit associates the body token or HTTP/2 head with that plan. Keep the HTTP/1 engine's own framing checks. Treat the source length, filtered output length and length actually announced as distinct fields of a plan. `reply::filter_body` intentionally advertises unknown length for some filters producing zero, so inferring all three from the header would be wrong. Preserve `Runs::Inline = Infallible` where blocking is impossible. That is already a good example of the desired design.

The cleanup order is part of this API. Keep a guard alive across a pending empty check, tell workers why a reply failed before releasing readers, release an unused reservation before dropping user work, and retain an empty filter through commit. The last two are explicitly exercised in `stage.rs`. The double-start and double-furnish tests should become unrepresentable calls.

### A checked trailer and an ordered HTTP/2 response

`h2/mail::Part` is the product of an optional head, possibly empty bytes and an optional end. `End::Whole(Option<Trailers>)` holds an unchecked builder again. `h2/job::trailing` calls `checked`, allocates a vector just to test emptiness, then passes the builder. `Stream::send` calls `checked().unwrap_or_default()` and collects a further vector of header fields. Today's immutable value has passed the check. This is a repeated check of one rule, not two independent trailer policies. But the type forgets the result and the last consumer would silently substitute no fields on failure.

Consume the builder into checked owned fields once, represent empty separately and pass only checked fields to the sender. Preserve the HTTP core's validation at encoding. Split the producer interface into first publication and continuation, with an explicit finish or reported failure. Retain the ability to send head, bytes and end together. Give `Stream::send` named outcomes for more, complete, already reported and engine error in place of `Result<bool, Option<SendError>>`. Distinguish mailbox capacity from passage through both windows. `Mail::collect` frees the slot before `flushed` can acknowledge a nonempty block. The latter still says nothing about socket flush or peer receipt.

### Identifiers, units and evidence in HTTP/2

- The engine gives `StreamId`, which already implements Ord and Hash. `Conn::streams`, `turns`, `Queue`, `Stream::next`, `Mail::stream` and `Bell` strip it to u32 and `id` later masks the high bit. Keep the engine type end to end, with a nonzero request ID at admission and optional links or an explicit empty queue. A queue with first zero currently permits a stale last. Masking belongs at wire decoding.
- `Conn::track` clamps initial urgency to 7, `digest` directly assigns updates, and `fill` indexes eight buckets. The core parser in `straumr-http-core/src/h2/conn/priority.rs` accepts 0 through 7 and otherwise defaults the member to 3. Valid parsed events agree. An arbitrary public `PriorityParams` can carry any u8. Put a bounded urgency with a bucket count and index in the core and pass it unchanged. The scheduler currently ignores incremental and rotates equals. Document that as scheduler policy.
- `written`, `owed`, `engine.output_end()` and `acknowledged()` are absolute positions. `Stream::received` is an upload byte count. `buffered_reply` records that a write has crossed into unflushed output. Put the first group in an output progress object with operations for marking reply output, advancing, flushing and confirming. `ResetsSpent` also marks output needing confirmation. Preserve that case. Idle admission, farewell and reporting need different projections of this state.
- `head: Option<(u64, Instant)>` associates the identity of a fields block with its start, independently of stream identity. Name that pair. Keep the block identity across repeated observations and start a new timer when a single engine feed finishes one block and begins another. The head timeout tests already explain why a stream ID alone would be insufficient.
- `Stream::abandon` and `Mail::leave` use None for both an entire lost connection and the first retained upload after a reset. `Conn::reset_by_peer` applies the aggregate 1 MiB allowance only when there is already retained capacity. This exception is explicit in `../tuning.rs`. Name the three cases, including remaining capacity in bytes. The public wording on `OnDisconnect::Ignore` could explain that the first retained upload may exceed 1 MiB. The existing cancellation test uses 200,000-byte uploads.

### Waits, clocks and who may wake them

`park::Key` bundles a connection number and listener only at registration. The connection number, registration serial, deferred job serial and backend event key travel as u64. `recall(key, serial)` takes two interchangeable integers and `park` returns zero after running a final task synchronously. Return a registration token containing connection and generation, or a distinct already-finished outcome. Let recall consume that token. Keep key-only notification and readiness where a hint can legitimately reach a later registration. Preserve the kqueue narrowing and reserved bell value at the backend boundary.

`Times` holds three optional Instants. Wake and end belong to the application clock, look to the system clock. `Now`, `Until`, the two ordered indices and `Times::after` rely on the distinction. Use separate types for system retry instants and application deadlines. Keep wake and end separate even on the same clock, since a failed dispatch can spend the former and still owe the latter. Make a single timer-index abstraction insert, remove and claim both entries under the table lock. The application clock must still be sampled outside it.

`Ask::Any` allows `Called` with an outstanding stop notification, although `Poller::notify` cannot find it. `blocking::Ashore::poll_wait` deliberately constructs a duplex wait with both directions false for that reason. Encode wake sources independently of socket directions. `Ask::Input`'s optional pair of flag and outbox is a session wake source. `Ask::Sent` transfers continuation ownership to the pump. Make those capabilities explicit. Preserve the post-registration observations that close the race with a call, stop, eviction or pump failure.

### Ownership of work and admission

`Concurrency::turn(Stake::Whole(seat))` accepts a seat from any limit. `Turn::arrive` debits the line passed to it, while `Seat::drop` decrements its own limit. Current `Routes::collected_route` uses the same limit. The interface would allow charging a different one and decrementing a zero counter. Have the seat consume itself into its own turn. Distinguish a collecting reservation from a queued or granted body hold, eliminating the arriving bit. A queued ticket belongs to exactly one of waiting, granted and expired. Store that state under one ticket ID with a FIFO index for waiting tickets. Preserve the release of an unclaimed grant on cancellation. Do not merge the body count and place count. Immediate calls can take a place while a collected upload is still arriving.

`runtime::Tasks` maps task ID to `(u64, Peer, usize)`, reconstructing default attribution if a panicking task lacks an entry. Carry a named connection identity from admission through task tracking, events and poller registration. Represent missing attribution explicitly. `Held::new` similarly falls back to a fresh disconnected notification after a debug assertion. Have admission issue its seat and wake handle together so a holder cannot be fabricated.

### Failures a caller cannot identify precisely

- `quiet::Silent` becomes another private `../failure::Silent`, exposed as Application and TimedOut. A source can return its own TimedOut. Export one typed source-silence reason or a public classifier that survives sharing through `Kept`. Keep the distinction between an application timeout and a wire timeout.
- `drive::disagree`, the missing home in `stage::admit`, both parser-full cases, the missing lease in `Direct::exchange` and the missing prepared body use prose under Internal. Eliminate impossible states as above and use a closed driver fault for the remaining invariant failures. Preserve the existing typed `UsageError`, `BodyError`, `NoPlace` and `NoWorker` causes.
- `sync::launch` maps a closed result channel to `NoWorker::NoThread` with invented prose about a thread ending before work began. `Checked::poll_read` maps a missing worker result to UnexpectedEof. Both have evidence only that no result arrived. Model worker disappearance separately from reservation failure and source EOF, then project it into a handler refusal or a failed source as appropriate.
- `local::check_parent`, `identity` and `prepare` use strings for path policy. The last maps every probe outcome except refusal and access denial to a live listener. Keeping the path is prudent even for an inconclusive probe. Distinguish confirmed use from an inconclusive probe and retain its system cause without exposing the pathname. Name the device/inode pair once for socket and lock identity. Preserve the second identity and liveness checks under the lock.

## Decisions made independently

### Which work ends on disconnect?

Handler watching is selected by `drive::Socket::handle`, `blocking::Direct::handle`, `Direct::exchange` and `runtime::Socket::handle`. Reply watching uses `OnDisconnect::watches` in `drive::Socket::pull` and `runtime::Socket::source`. HTTP/2 uses that predicate for EOF in `Conn::end_of_input`, then reconstructs the policy over the mailbox phase in `Stream::abandon` for stream and connection losses. These agree on the three policies for pending application work. EOF under Ignore can be a half-close, whereas a reset has already lost the stream. Keep those observations distinct.

Give `OnDisconnect` one exhaustive mapping to handler and source behavior. Query it with a two-case work phase. Take the HTTP/2 phase snapshot and close the output atomically as `Mail::disconnect` does now. Keep the driver's ability to detect departure and whether synchronous work is interruptible separate. The memory override and forced cancellation on loss of the connection budget are different inputs.

### How much input may a probe discard?

`drive::Upload::new/run/attend` and `blocking::Direct::exchange` with `blocking::Upload::read/look` seed a second length from `UploadState::left`, subtract decoded data, then subtract parser-buffered input. Both return zero for finished or unwanted input and unknown for a still-wanted chunked body. The channel path also knows about a deferred terminal error and registers a waker for abandonment. They agree on the arithmetic. The state counting bytes delivered to the application cannot replace the parser counter.

Put parser progress into `../exchange::UploadPump`, updated where it already sees every data event. Expose a typed probe allowance for unknown, protected bytes or discardable input. Let `Ahead` alone turn this into bounded retention or continued discard. Its sticky loss bit survives clearing bytes by design. Make extraction for a handoff require intact input and give the two exits in `drive::http1` one operation to take parser remainder followed by read-ahead. Existing disconnect tests exercise the pipeline and loss boundary.

### What does an upload read failure end?

`drive::receive`, `Upload::run`'s Received arm and `Upload::gather` decide how to feed the parser, recognize an internal fault, charge a phase timeout or lose the wire. The lent path uses `blocking::Upload::{arrived,wait,receive,received,full}`. They agree for ordinary waited reads. The opportunistic channel gather has no progress deadline and a real error there ends the connection. The lent read can already be operating under a deadline. The callback server's `../blocking::cut_off` additionally allows some non-departure I/O errors to reach the application as `BodyError::Io`. That is a real policy difference. `../failure::BodyError::read` and `../exchange::phase_timeout` already own parts of the answer.

Have the shared upload pump accept a read outcome with its wait origin and return a typed next action. Use explicit policy for recoverable callback errors. Keep the special case of a read abandoned by the handler separate from a socket failure. Keep the timing of notifying workers of an internal fault distinct in the lent path, where the handler can still panic. The simultaneous read, cancellation and handler scheduling machinery need not be shared.

### Which request context does a handler receive?

`drive::request` and `h2::Conn::request` each build an empty request then install expectation policy, context, threads and reporting identity. Both create the upload state and exchange identity, partly in `Conn::track` for HTTP/2. They agree on the common fields. The duplex flag, per-stream busy counter and body feed differ intentionally. Introduce a request factory on a borrowed connection context with explicit upload mode. Have it create the matching request, state and reporting handle together. Keep in-process requests and the layer replacement rules in `app::Next::run` distinct.

### What must happen before a response goes out?

`drive::request` and `h2/job::Job::work` independently order trouble reporting and `Reply::answers`. `drive::{answer,commit}` and `h2/job::answer` decide whether a handoff is acceptable, whether to furnish, whether to replace a failed response, when to clear the stage and which producer to start. `Unsent::stand_in` already owns the status and decoration of the replacement. HTTP/1 explicitly refuses a stream declaration with no stream. HTTP/2 chooses buffered delivery by exclusion and defaults missing bytes to empty. The normal builders keep these aligned. HTTP/2 computes the Date field before potentially waiting for an empty check, HTTP/1 after it. HTTP/2 starts a reserved nonempty producer before publishing the head, HTTP/1 after writing the head. That difference affects when user code can run and which failures prevent it.

Use the consuming plan above and one common preparation operation. Make the Date sampling point and producer activation point explicit. HTTP/2 can reasonably begin once committed to its mailbox, independent of socket delivery. Preserve protocol-specific framing and trailer eligibility. HTTP/1 requires chunked output, HTTP/2 can have trailers after known nonzero content. The preflight of a declared empty source must remain before commit on both.

### Who is responsible for a late source read?

`quiet::Quiet::poll` and `Joining::poll` both give the source's own error precedence over late success. Quiet checks before polling and checks success afterwards. Joining polls directly and compares the time afterwards with the previous sample, even for Pending. `drive::Socket::pull` and `runtime::Socket::source` also arbitrate connection expiry against source error, silence and peer loss. The blocking loop checks the connection again for a ready result other than an own error, while Tokio checks after Pending as well. Joining bypasses both loops and their connection checks. The count and elapsed bounds on joining limit how many extra polls can happen, without proving the connection is still live. `h2/job::Page` relies on the connection and mailbox for cancellation.

Give the reader one timed poll operation with explicit outcomes for data, own error, silence and pending. Pass a liveness observation where available. Make joining a caller with a bounded effort and no wait. Decide explicitly whether a Pending attempt starts a wait or releases the current block. Preserve the last-byte hold until EOF and trailer sequencing in `Blocks`. Exercise a manual clock crossing a connection deadline inside the second ready read, in addition to the existing first-poll cases in drive and runtime tests.

### Which signals reach a parked connection?

`Interest::{input,room,watches,hears_calls}`, `Poller::{park,notify,rouse,forget}`, `Parked::watched` and `Exec::{pace,advance}` independently interpret the wait kind. `Pump::arm` selects Later for a delayed room wait. The backends already consume input and room centrally. The intended matrix today is as follows.

| Wait | Socket | Notification | Future waker | May forget as output pump |
|---|---|---|---|---|
| Input | read | yes | no | no |
| Room | write | no | no | yes |
| Later | deferred | no | no | yes |
| Called | none | no | yes | no |
| Duplex | named directions, possibly neither | yes | yes | no |

The matrix agrees today, including the surprising last row. Failed OS registration can further suppress a socket watch without suppressing signals. Define one exhaustive projection from the wait purpose to these capabilities, then apply registration status separately. Avoid negative wildcard tests for newly added purposes. Keep the stronger restrictions on the waker path, which may run under an arbitrary lock and may take a spare thread but cannot create one.

### Who gets a worker and which runtime do they enter?

`sync::Permits::run` plus `launch` and `Offload::admit` independently acquire a permit before reserving a thread and map failures to Full or NoThread. `sync::layer` and `Routes::synchronous` strip the supplied Offload down to permits and identity. Launch recovers threads from the request and samples Ambient again. `stage::admit`, `reply::into_reader` via `Home::into_offload`, and `sync::{check,pipe}` use the stored worker set and runtime. `app::Next::run` currently reconciles the thread choices. A moved future can have a different ambient runtime at execution than at capture. The distinction between an unclaimed body read by its creator and one prepared by a driver is deliberate.

Pass the full execution context through the handler path and make Offload the only owner of reservation. Keep an explicit choice of capture time for the runtime, and use `Leave::holds` for permission to run a handler inline. Preserve `perform`'s permit lifetime, panic transfer and accounting after cancellation. The worker tests for a replaced request, a reused worker and a body supplied with its own workers belong at that boundary.

### Which failure and phase should be reported?

`h2::Conn::reset_by_peer` and `../failure::FailureCause::wire` both classify a peer ResetCause as a cancelled peer with ConnectionReset. They agree. Build the typed error once and use the existing classifier through `Failed::wire`. Keep local resets under Http2Error. `h2/job::learned` deals with a different question, whether a handler merely repeated the upload loss. Preserve its identity comparison.

`blocking::waits` is already shared with `runtime::Unfinished::failure` and connection cleanup. Move it onto Phase or the shared lifecycle policy, and match every phase explicitly. A new phase silently becomes active work with the present positive list. Likewise, the distinction between an HTTP/2 result still in progress, a provisionally excused close and a settled result is currently spread across `Conn::{finish,tell,broken,excused}`, `serve`, and Tokio `Line::{report,excuse,release}`. The latter stores both revocable and final success as Some(Ok(())). Make the connection return a named disposition, with the driver deciding only where to deliver it. Preserve a first reported failure across a later close error and an expired outer timer.

## Structure and test boundaries

### Separate execution from the HTTP/1 exchange

`drive.rs` currently owns public configuration, driver traits, a blocking socket adapter, the memory driver, protocol selection, upload channels, response construction, inline writes and buffer recycling. `Wire` asks implementors for both HTTP/1 and HTTP/2 operations, and `h2::Link` in turn requires a Wire. The two defaults for `multiplexes` and `multiplex` can disagree. The real dependency is a connection lifetime with an optional way to enter a multiplexed protocol. Give the dispatcher an explicit capability to consume the wire into an HTTP/2 link. Share only admission transitions, close and lifetime operations with that link. Use named transitions for waiting for a head and admitting a request in place of `head(true/false)`.

Model protocol provenance explicitly. `drive::drive` reduces TLS metadata to encrypted and chosen booleans. `runtime::Ready::from` intentionally gives a custom accept hook no TLS metadata, even if it returns a TLS stream. `Http2::prior_knowledge` expressly includes this case. Distinguish a known handshake result, a clear listener and an opaque caller or hook. Permit an explicit handoff of negotiated metadata through the hook. Keep prior knowledge opt-in and preserve the distinct Http2Off and Http2Unsupported errors. Do not infer anything about a hook's transport from its Rust stream type.

Move the blocking socket adapter beside Direct, the memory adapter beside exchange, and the response plan beside stage and blocks. Put `Chunks` with reader adapters. Its use of `sync::terminal` for a purely asynchronous stream shows that terminal error normalization belongs with source errors. Import BLOCK from its actual owner. Tokio currently reaches through `crate::blocking::endpoint::first` to a re-export from `straumr_time::sockets`. Use that shared owner directly. Keep `../goodbye::close`, `../exchange::Exchange`, `UploadPump`, `Pace` and core `BodyLength` as the owners of the rules they already implement.

### Split the blocking driver at ownership transfers

The listener and worker create an executor. The executor lends a thread for one poll. The HTTP/1 upload can take possession of the socket and parser, while an upgrade can transfer the socket and admission slot to a session. Put the executor, lent upload, HTTP/2 link, and upgraded stream/session in separate modules. Keep `Lent`, `Fetching`, the begun/done counters and `Lease::recall` together. They implement one protocol for the interval during which a handler may run without its socket. Keep the special poison recovery there.

In `park.rs` separate registration and timer indexing from dispatch debt and the watcher loop. A failed OS watch retains a registration that can still be notified. A failed thread submission already owns the job and cannot await the same registration again. Preserve this distinction and the no-user-code-under-lock rule. Keep epoll, kqueue and fallback as adapters of one watch specification.

In `outbox.rs` separate call state, pump state and output lifetime. Call state owns caller thread, first-read admission and deferred read. Pump state owns queue, pending continuation and the progress generation used to date a queue outside the lock. Output lifetime distinguishes accepting, FIN requested, write shut, failed and abandoned, preserving the first failure even after abandonment. `Worker::run` currently installs the same outbox in the transport and a separate optional field on Stream. Construct a parked stream in one operation with its owner and notify handle. Keep the queue's frozen window and the helping writer's current timeout separate. The tests explicitly require both. Avoid collapsing them into the block-based Pace used for HTTP/2.

### Split HTTP/2 by lifetime and keep one mutator

After `Link::release`, `serve` replaces the input with an empty value and constructs a fresh ServerConn just to run `Conn::outlive`. The remaining work needs a job table, bell, clock and cancellation, with no socket or parser. Factor those into a transferable work set. Move the shared mailbox deadline advancement from `settle` and `outlive` onto that set. Keep stream admission accounting for detached synchronous work there. A closed stream with a running handler still occupies a place.

Keep engine mutation in the connected loop. Extract the ready queues and window decisions into a scheduler, the idle/head/block timers into a head tracker, and drain, confirmation and farewell into a close state. These are different questions. A connection may have no open streams, queued bytes, unconfirmed output and a surviving handler simultaneously. Do not replace them with a single busy boolean. `Conn::digest` currently has a catch-all over a non-exhaustive mixed client/server Event. A server-only projection in the core could classify every event there, including deliberately ignored writable and GOAWAY hints, and make a new event require a decision.

Move the choice between caller-polled work and spawned Tokio work behind a job runner supplied by the driver. Today `h2.rs` owns Tokio JoinHandles, abort semantics, the channel keeping a listener alive and the borrowed fallback. `runtime::Owner` already groups the handoff and reporting choices. Let it supply the runner too. Keep the distinction between listener tasks and a borrowed application. In `mail.rs` keep one lock for the begin-reply/disconnect race while grouping the upload buffer and credit ledger, reply slot and acknowledgement, and waker/deadline state into separate structures. Preserve waking and dropping arbitrary values after unlocking.

### Keep tests with the contract they protect

- `../../tests/conformance.rs` is a valuable exact HTTP/1 transcript matrix. Keep byte assertions there. Add a protocol-independent outcome matrix for handler calls, worker admission, source polls, cancellation, phase and failure identity. Use separate encoders and expectations for HTTP/2 resets, body suppression and trailers. Include memory, standalone streams and both listeners. Agreement between live drivers alone misses the memory discrepancy.
- Keep `h2/tests/{head_timeouts,shutdown,uploads,refusals}.rs` as state-machine tests. Move the flow-control tests in `h2/job.rs` to the producer/consumer contract and retain real-window coverage. Add a test that releasing the socket leaves surviving work able to finish without an engine. Preserve the cancellation tests in `../../tests/http2/cancellation.rs` for the cross-thread lifetime.
- Separate timer/index tests in `park/tests.rs` from backend and thread-exhaustion tests. Exercise every wait purpose against each signal including a stale generation and failed watch. Keep the existing stale-readiness, frozen-clock, wake-before-park and single-claim cases. Pair outbox tests with session-level tests for calls made on and off the owner thread, deferred input and a pump failure during session teardown.
- Keep drop-order and worker-panic tests close to the owning guards. `sync/tests.rs` as a whole is gated on both Tokio and compression, including tests about worker ownership. Split out cases that do not need compression and use the minimal feature gate per group. Keep public route semantics in `../../tests/concurrency.rs`, and put cancellation before and after a grant, expiry, and release of body reservations next to the queue model.
- Keep the Unix path tests with the single shared binder. Both listeners already use it. Test error identity and path omission together, including an inconclusive probe. Keep process-level restart and replacement tests independent of the async runtime.

The highest-value change is to carry decisions across boundaries in the values that cross them. A worker reservation, checked empty response, intact upgrade tail, specific registration and settled failure are all facts already established by this code. Their consumers should be unable to reconstruct a different answer.
