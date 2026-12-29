# TLS streams design review

The highest payoff is to give the handshake one owner of the next action and give an established stream one owner of the state that survives a change of driver. Keep the shared duplex pump. Replacing it with separate blocking and async loops would split the decisions it already makes once.

Two observable discrepancies stand out. An earlier panic is reported as a transport failure even though the stream explicitly records that its origin is unknown. A change of driver preserves the local close but loses the running quiet byte count. There is also a mismatch between the stated one-record write bound and the unit the driver actually limits.

This is a source review of the working tree. No builds or tests were run. Paths below are relative to `crates/straumr-tls/src` unless qualified. I used the exhaustive projections of one definition in 80782dea as the design target.

## 1. Facts that deserve types

### What came in, and who has counted it

`stream.rs` has three paths called `feed`, `fed` and `take_in`. An ordinary read goes through `drive::receive` and `feed`, which handles EOF and charges the quiet counter. In a handshake `exchange` charges first, returns the unit variant `Next::Input` and leaves the bytes in `Shaking.storage`. The next call takes them through `take_in`, or straight to `Connection::feed` in the async verifier job. Input beside a signer goes through the same latter paths **without** a prior charge, deliberately. The bound there is on wire bytes since the connection started. The assertion in `tls/limits.rs` explicitly allows a final chunk beyond the listening threshold.

There is no type difference between already charged, exempt, and unaccounted input. The storage is independently mutable, empty also means EOF, and `fed<T>` even accepts a closure that ignores the connection and substitutes a result from elsewhere. The maintenance risk is moving a feed between threads or phases and silently changing what counts.

Give the read planner a private `QuietBudget` with methods for room, acceptance and reset on obtaining plaintext. Have it issue a normal read or a signer read with bounded storage. Completing that read produces EOF or a nonempty accepted input, consuming the right to charge it. A signer read can only be made through the listening check. Move the accepted buffer into the verifier job and return a named completion containing connection, reusable storage and result. Use the same completion handler inline. This also removes the obligation to remember that an empty slice passed to the stream means truncation while an empty engine feed is a different operation.

### A signer wait has two independent results

`stream/signing.rs::Awaited` allows neither, either or both results. All four combinations are useful. Keep that product. The weak part is `input: Option<usize>` beside a separate buffer and a separate decision about whether reading was allowed. In `blocking::await_signer` an excessive count with room becomes a prose-only InvalidInput error, while **any** count with no room is silently ignored by the filter. An empty read request and a read that returned EOF should be distinct by construction.

Pass a disabled input or a writable input slot that records its own filled prefix or EOF. Let the callback mark it through a checked method, with a typed count error carrying offered and reported lengths. Keep an unfilled slot for the server's early return after a time slice. Make the signer's result a separate ready or failed event. This would simplify `straumr-server/src/tls/stream.rs::Wire::await_signer`, which currently infers permission from slice length and writes the count elsewhere. Keep a failure of the wait operation distinct from a failure of the signing device. Both currently travel in nested `io::Result` values whose meaning depends on the nesting order.

Represent the ongoing wait as a descriptor or an absolute next attempt. The blocking loop's pair of optional readiness and optional deadline permits both or neither, and the missing deadline becomes a zero pause. Construct the plan once from `Step::WantSigner` and the handshake's `SignerPause`. Project the remaining duration for a blocking callback and a sleep or a readiness job for async.

### A read's obligations and the end of the stream

`read_plain` accepts `sends: bool`, an `Answer` and a port with `BLOCKS`. The actual calls are blocking normal, blocking past output, async waiting for an answer, and async offering the answer once. The independent arguments admit combinations such as awaiting a reply that the read may never send. Store the async preference as an enum instead of translating `end_first` on every poll. Have each driver construct only its valid read modes, with named projections for offering output, waiting after loss and handling EOF.

Replace `eof` and `answering` with a read phase such as delivering, end with reply to attempt, and end reported without further reader involvement. Keep the engine's receipt of close separate. Decrypted bytes can still precede the end. Also keep the distinction between asking for a close, sealing it, delivering it and shutting down the underlying transport. `Goodbye::Said` means sealed even while bytes remain in `WireQueue`. This matters to `lost_output`, which intentionally excludes an undelivered goodbye. An output failure while answering can leave `answering` true on blocking reads even though `output_owed` is permanently false. A terminal transition should retire that obligation explicitly.

### A stream error has an origin and a scope

`stream/failure.rs` preserves causes carefully with `Failure`, `Latch` and `TransportError`. The public view loses information. `Panicked` is private, `Other` is shared with unrelated failures, and the only specific public description of an earlier panic is its text. A locally refused write after close is a bare BrokenPipe, indistinguishable by kind from a failed transport write. An operation refusal and a latched failure can even report the same TLS error.

Expose a borrowed stream failure view with local closure, earlier panic, TLS refusal and lower I/O, and a separate per-direction status for whether more operations are possible. Give a local BrokenPipe a private recognizable payload. Keep ordinary I/O kinds, original OS codes and the single-layer rule for nested TLS. A failure view cannot deduce whether an operation is retryable from the error alone. The stream owns that fact. Keep the first cause in each direction and preserve buffered plaintext ahead of failure.

## 2. Decisions with multiple owners

### Which side may still write after a peer close?

`tls/conn/record12.rs::send_application_data` rejects either close. The TLS 1.3 counterpart in `record13.rs` checks local close and write keys, and `receive_alert` leaves the local side open on a peer goodbye. `stream.rs::peer_close_ends_writes` reconstructs the rule from negotiated version, treating everything except TLS 1.3 as requiring a reply and ending writes. `writes_open` and `reached_end` consume that one reconstruction. They agree for the current versions. The independent decision is the version interpretation, not the repeated observation of close at different times.

Have the record implementation report a peer-close disposition through the existing observed connection interface. Preserve it in `tls/connection/session.rs` when the engine is given up. Derive the engine's write gate and the driver's response obligation from the same disposition. The driver still owns when it can send the reply and how to report BrokenPipe. In particular the async waiter change detector should consume the same write status. A new version should require an explicit choice.

### What happens when the signer and the peer both have news?

`blocking::shake_hands` and `asynchronous::shake_hands_async` independently allocate backoff, interpret every `Next`, and convert a failed signer wait via `signer_lost` and `unsigned`. `blocking::await_signer` and `asynchronous::await_signer_async` each decide to take available peer input before acting on a simultaneous signer result. They agree, including when the peer ends the handshake. The async path has to save the result across an awaited verifier job. The tests `a_blocking_wait_hears_an_alert_beside_the_signer`, `an_alert_beside_a_signature_ends_the_handshake` and `input_beside_a_signature_loses_neither` sample this agreement.

Put the ordering in `Shaking`. A completed wait supplies both events. Pending input processing owns the saved signer result until the input succeeds or ends the handshake. Only then may it resume or fail the signer. Keep the difference in scheduling. The default blocking constructor waits solely for the signer, the server callback can also hear the socket, and the async adapter polls both. The async single attempt on Interrupted beside a ready signer has its own test and should survive.

Also narrow the saved `Shaking.step`. `shake` extracts WantSigner early, but `exchange` still accepts any `Step` and classifies everything except Complete and WantRead as Again after a successful send. A new step would silently join that group. Exhaustively translate Step into signer wait or a pending exchange with an explicit continuation after drain. Preserve the saved exchange across a stopped write, as exercised by `a_handshake_finishes_what_the_transport_has_stopped`.

### May queued bytes still go to the peer after failure?

`tls/connection/mod.rs::feed_engine` discards engine output on a peer alert. `stream.rs::tells_peer` recognizes peer alerts again, also excluding truncation and quiet overflow. `drive::told` checks whether output was usable before the feed. `tells_unsigned` and `drive::unsigned` separately exempt ManualSignatureRequired for drive failures. `Connection::drive_signer` knows when this is manual signing and when a device actually failed. The decisions agree in the ordinary paths. The second peer-alert check has a real job because previously popped ciphertext and a pending flush are invisible to the engine. Simply deleting that check would change behavior.

Have the connection return a failure disposition alongside the typed error on internal feed and drive paths. Distinguish abandoning queued traffic from permitting a final ordered send. Stream-generated failures such as truncation can explicitly choose no send. Consume the disposition for both queues, retaining the independent transport usability check. Today `told` converts to I/O and downcasts to recover policy, and `unsigned` assumes every future drive error except one wants a send. Neither the presence of queued bytes nor the text of a failure establishes that permission.

### When has a write been accepted?

`drive::send` and `blocking::request_key_update` independently check writability, drain earlier output, submit work to the connection and ignore the return of the subsequent drain once accepted. They agree. A later failure is still latched, and repeating the submission could duplicate work. Put that boundary in one pump operation taking an explicit application write or key update and returning its receipt. Preserve zero-length write behavior and the different contract of `finish`, which records close intent before draining. `a_close_and_a_key_update_are_taken_once` and the accepted-count integration tests are useful constraints.

### Which timeout kind may escape after permanent failure?

`stream/failure.rs::Failure::output` and `straumr-time/src/over.rs::over` independently turn TimedOut and WouldBlock into ConnectionAborted. They agree. `TransportError::fmt` separately recognizes the same pair for timeout wording. Keep the shared decision in straumr-time as a classification with a reported kind. TLS needs its own repeatable Arc-backed payload and constructor recovery, so blindly wrapping in `over` would change the source chain. `lasting` has different semantics. Preserve the earlier driver decision about resumability in `Blocking::read`, `Blocking::output` and `Polled`. In particular a blocking read timeout is resumable. Rename the permanent-failure constructor to describe that property, since `drive::not_heard` also uses `Failure::output` on input.

### Who caused the failure?

There is a current disagreement. `Failure::of_transport` explicitly excludes Panicked, and the private payload says the origin is unknown. `failure_cause` treats every non-TLS error as transport, so replaying the panic latch yields `TlsCause::Transport(Other)`. The local BrokenPipe from `writable` is likewise classified as transport. The diagnostics type in `straumr-diagnostics/src/tls.rs` already has Unknown. Use that for the panic and give local closure a distinct classification. Derive diagnostics and the loss notification policy from the same typed origin, preserving the difference between a local panic marker and one received through a lower transport. Proxy reporting in `straumr-proxy/src/connector/report.rs` and `src/http.rs` consumes this classifier.

### Which verifier limit was hit?

`stream/crew.rs::Checks::take` chooses the reason, the matching `straumr_diagnostics::TlsVerifierLimit` and the refusal counter together by hand in two branches. The public `VerifierLimit` and the diagnostics enum in `straumr-diagnostics/src/tls_events.rs` describe the same axis. The tests compare examples of both. There is one admission decision here, with a manually paired representation that can disagree. Keep abandoned-first priority in Checks. Select one reason and derive the counter and diagnostic by exhaustive methods on it, or use one shared enum if its owner can supply the error and display implementations. Keep the process-wide counters distinct from the worker pool size.

## 3. Structure and ownership

### Move the driver boundary outside the continuing stream state

`TlsStream<S>` currently combines the transport, connection, plaintext cursor, wire queue, quiet budget, latches, close state, post-loss search, async transport shutdown and task registrations. `into_parts` returns only `(S, Connection, Vec<u8>)`. It correctly rejects failed directions and owed output. It also discards the quiet count. `start` initializes it to zero and reconstructs only the local goodbye from the connection. A successful transfer after a read that consumed control traffic and then returned WouldBlock therefore starts a fresh driver allowance without any intervening application data. The engine's own limits remain independent. Whether the budget is intended per driver or per continuing stream needs an explicit contract. For a continuing stream I would preserve it.

There is a real consumer. `straumr-proxy/src/connector/tunnel.rs::Tunnel::into_blocking` reconstructs a TLS stream and adds a second plaintext cursor to `Blocking::Tls`. Its Read implementation must serve that cursor first. `Inner::leave` instead wants deliberately detached raw parts and discards unread data. Give the former a checked transport conversion carrying the established state, including the existing cursor and quiet counter. Retire old task registrations and explicitly decide eligibility during transport shutdown. Give the latter named detached parts. Keep the existing output and failure checks on both routes. The stream should own the order of plaintext across a handoff. This also avoids compacting the unread suffix just to put it in another cursor.

### Put transitions next to the state they change

Keep `Port`, `Stop`, `WireQueue` and the shared order of operations in `drive.rs`. Factor a handshake controller out of the async and blocking constructors. Move established direction transitions, first failures, close obligations and the predicate for forgetting secrets together. Currently `failure.rs` is both error encoding and a second implementation block for session lifetime. `forget_if_over` depends on calls from feed, close and latch transitions. Have the transition owner derive a named status before and after a change, with projections for forgetting, waking and reporting. Keep two clean goodbyes exportable and a failed, fully ended session forgotten. The existing tests for failed reads followed by close and panic during destruction make these real constraints.

Split `asynchronous.rs` by responsibility. The Tokio and futures-io adapters already share the right mechanism. Separate those adapters, polling and interruption budgets, split-task wake coordination, and handshake job execution. `attend` computes a three-boolean tuple for change detection and indexes a waiter array by enum discriminant, then destructures the same array in reader-writer order during panic recovery. A named pair indexed through an exhaustive Side method and a named observable status would remove the positional contract. Replace the independently mutable `reader`, `alone` and `last_words` flags with explicit output contexts for shared progress, writer-only transport operations and a final best-effort alert. Preserve the distinction tested by `only_the_writer_hears_of_a_flush_or_a_close_of_the_transport`. An async explicit flush can be abandoned and must not pay for a later flush. Its difference from the blocking flush is deliberate.

### Separate executor mechanics from verifier admission

`crew.rs` owns reusable threads, verifier limits, warning aggregation and sliced signer waits. `reactorless.rs` looks like a generic one-shot result but knows the crew's concrete Place. The crew in turn builds that promise. Split thread reservation and execution from admission and put the cancellation lifecycle with the job. A check job owns a permit. A signer job owns a cancellation watch. Make the constructors enforce this distinction instead of using `Option<Place>` in both Reserved and Held.

Represent waiting with optional waker, completed with outcome, and abandoned with cleanup still due as states of the result slot. Preserve the subtle ownership rule in `Promise::let_go` that abandoned work or its result is disposed of before returning its place. Keep arbitrary drops and wake calls outside the lock. Keep a cancelled wait distinguishable from a cancelled check whose blocking work still runs. The latter still counts. A larger architectural opportunity is for the engine to surface a suspended verification request, so only actual verifier calls reserve check capacity. Currently `take_in_async` moves the whole connection and buffer to a worker on every nonempty pre-completion feed for a blocking verifier. Even input that never reaches verification can receive VerifierUnavailable. Moving that boundary requires a real engine continuation that retains the unconsumed input and resumes the same handshake exactly once.

### Test the contracts across drivers

`stream/tests.rs` combines the Pipe transport, signer and verifier fixtures, blocking behavior and general state tests. Async handshake tests sit under `tests/sides/handshake.rs` even when they never involve split tasks. Move shared scripted transport and device fixtures into test support within the module. Organize scenarios by handshake, acceptance and drainage, close and handoff, loss, and executor behavior. Run the shared event sequences against both adapters with explicit expected differences. Keep real runtime integration in `tests/drivers*` and process-global admission isolation in `tests/abandoned_checks.rs`.

The most useful additions would be a handoff partway through quiet accounting, a local closure versus a transport BrokenPipe versus a replayed panic in diagnostics, simultaneous peer input and signer failure through both execution paths, and transfer with unread plaintext and a peer close. Preserve the existing tests of zero room, first failure, abandoned outcomes, interrupted polls and cross-task wakes. A shared test can verify the externally visible order while exhaustive internal types enforce coverage of new cases.

## Other observations

* `tls/limits.rs` describes DRIVER_WRITE_CHUNK as one record. `drive::send` caps plaintext at MAX_PLAINTEXT_FRAGMENT. The record implementations fragment again using `RecordSizeLimit::send_cap` in `tls/config.rs`. A negotiated limit of 64 leaves 63 bytes per TLS 1.3 application fragment, so 16,384 bytes can span 261 application records. The byte bound is real. The one-record claim is false. Name the unit explicitly and test the desired backpressure contract with a small negotiated limit.
* `Polled::turn`, `Again` and `Turn::step` bound different work even though they share ASYNC_POLL_BUDGET. Successful short writes in `send_queued` and `tell_peer` consume no such budget. With an always-ready transport accepting a byte per call, a poll can perform as many calls as there are queued bytes. This is a scheduling observation from the loops, with no timing measurement. If a bound on calls is desired, account for successful writes separately, preserving the final alert's no-extra-wake rule and the distinction between PutOff and Nothing.
* `VerifierLimit` counts admitted checks. `Crew::serve` keeps a worker busy through wake delivery after a result can release its place, and `in_slices` reserves signer workers with no check permit. Describing the limits as a cap on all live TLS worker threads would be incorrect. Keep the resource named in diagnostics and any future metrics precise.
