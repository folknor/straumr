# HTTP client session design review

Scope covers the live client pump, its two protocol adapters, admission and delivery, driver placement, offload, bodies and decoding. Paths below are relative to `crates/straumr-http/src` unless qualified. This is a source review of the working tree. I read the relevant registry and compile-time checks in 80782dea as the design precedent. No builds or tests were run.

The largest payoff is to **give the session a prepared upload and have each engine return an event that already carries its effect on request evidence**. Today both ends of the pump reconstruct facts that were available earlier. There is a smaller, independent win in giving the pool one ordering relation for losses. I would keep one owner of transport I/O and one lock for admission decisions throughout these changes.

## 1. Facts that should have types

### What a request can still send

`body.rs` stores a crate-writable `Option<u64>` beside private `Source`. Byte strings have their own exact length. Streams may have a declaration, including zero, or no declaration. `is_empty` means empty bytes. A stream declaring zero still owes a read. These distinctions control TRACE admission, resume eligibility, whether to acquire a connection, redirect replay, stale replay, framing, Expect and when to mark the upload complete.

`Client::follow` currently remembers the origin of an empty body in a local `probe` bool while replacing that body with `Body::empty()`. The result may be replayed on redirect but cannot qualify the original attempt for stale replay. `Admitted::sent` must be called after the replacement. The type accepted by `Reservation::start` still permits an unprobed stream. `Exchange::new` then replaces the body a second time to move its reader out of the request.

* Put the declaration inside the stream variant. Derive byte length directly. Make preparation consume the body and return empty with provenance (supplied or verified), nonempty shared bytes, a stream with positive declared length, or an indefinite stream. Keep the zero probe under the total deadline before acquisition. Preserve the documented difference in panic handling between that caller-side read and a pump-side read.
* Let the prepared value supply the replay choices and a borrowed framing description to both engines. Move the reader into the exchange with a successful admission. Split request metadata from the consumed source so no dummy body can be replayed. Keep the original stricter resume check on the supplied request.
* `Checked` uses `left` plus `last` and substitutes an empty reader after its final probe. `Exchange` uses a second `left`, a vector, `pos`, `read` and an optional token-reader pair. The counters measure different things. One counts bytes obtained, the other bytes accepted by the engine. Have the checked producer return a block with an explicit finality and retain the unsent suffix with that finality through partial sends. A declared final byte stays withheld until EOF is proven. An indefinite source can finish with an empty final block. Preserve the core's independent framing checks and multipart's checks of each constituent.

### Three different ends of an exchange

In `session.rs`, `Exchange.answered` means a final head was accepted, `pipe::Record.answered` includes interim and rejected answers, and `Record.answering` records partial input. `Record::unprocessed` and `Progress::loss` deliberately use different evidence. For example, partial input alone rules out silence but does not set the complete-answer flag. Calling all of these "answered" makes a future change to retry semantics too easy.

Use a monotone observation enum (nothing, partial, head evidence) for the record and a separate awaiting-final or final-with-status-class state for the exchange. Carry a peer assurance only from the H2 reset event that supplies it. Replace `Failed { error, refused: bool }` with distinct rejection and reset outcomes. Preserve the distinction between an invalid head, a peer refusal, and local proof that nothing was sent. `Loss` should expose the evidence that justifies a replay decision, with private construction. Keep `client/policy.rs::repeats` responsible for method and error eligibility.

Separately, `WriteSpan.end == None` covers both an end that has yet to be queued and one already reached. `tail` can be positive after `upload` disappears. `stopped`, `cut` and `success` decide whether the caller sees a successful status followed by an upload error. Use an upload state with producing, final bytes queued, stopped with reason, and transport-complete cases. Give the write tracker explicit first-byte and final-byte markers in the shared output, including a distinct no-body case. Keep the tracker alive after removal from `active` when it can still learn something. The preface, control frames and another stream's bytes must never count as the first byte of this request. A bodyless request is upload-complete before its head is dispatched.

### Identity, ordering and authority to act

* `pipe::Job.number` starts at zero, is assigned at push, becomes `Queued.number`, crosses `Engine::prepared` and `Ready::Only`, and selects `Through.next`. Introduce a connection-local job ID assigned by enqueue, with an unnumbered submission type. A prepared forward request should carry that ID through authorization. Today `Through::authorize` discards the number and relies on the earlier queue selection.
* `waiting.rs` uses `u64` for waiter identity, opening order and loss order. `Claim::Waiter` carries a reference but `Waiting::take` compares only its numeric ID, which starts afresh per table. The pool supplies the route association today. Bind the claim to its table and verify that association at consumption. Use distinct waiter and pool order types. `slots.rs` can also retain the original type of `ClientConnection.id` instead of extracting integers for both tables.
* A `Slot` can be queued, granted, or serving. `wait` returns a detached future with no lifetime tie to the slot. `serve` silently does nothing if the slot is absent from `held`. Split a pending claim from a granted slot, and require a grant for launch. Account for the concurrent dial owner that needs a separately pollable wait handle. A cancelled claim should have a terminal outcome for that handle. I found no production caller that deliberately serves a queued slot.
* `Reservation::start` takes adjacent connect and total deadlines. `Engine::tick` takes adjacent instants sampled before and after work. Give the former named fields and pass the latter as one poll interval. `Session::judge` uses the earlier sample to judge the peer and H2 uses the later one to grant a new ping its full time. Swapping them compiles. Make a timed cause carry its deadline through selection instead of minimizing a deadline separately from its reason.

### Failure information at the boundary

`BodyMismatch` and `DecodeError` already give callers useful typed causes. Preserve `Missed` as a private provenance boundary so an arbitrary reader cannot manufacture a client length verdict. There is a gap beside it. A pump-caught panic becomes a private `body::Panicked` inside an I/O error. A reader over-reporting its count becomes plain `InvalidData` in `Guarded` or `Apart`. Through `Error::request_body` a caller cannot reliably distinguish these client observations from a reader's own Other or InvalidData. Expose a request source failure with panic, impossible count, length mismatch and foreign I/O variants. Keep the foreign cause and never interpret it as evidence about this HTTP exchange.

`decode::Decoded` has to downcast an I/O payload to the client error and then its source to `DecodeError` to decide whether to report a rejection. Anything foreign becomes corrupt or early EOF by I/O kind. Express codec failure, input failure and local decoder failure separately at the adapter boundary. Map once to public error and optional diagnostic. Keep text conversion outside the content decoder. A wrapped transport failure and an incomplete coded representation have different owners.

## 2. Decisions made independently

### Which empty requests get a length field?

Three answers agree on POST, PUT and PATCH. HTTP/1 goes through `straumr-http-core/src/client.rs::write_request` and its private method kind. `session/http2.rs::H2Engine::begin` matches HTTP methods directly. `straumr-server/src/web/build.rs::RequestBuilder::body` has its own array to simulate the client. Put the implicit empty-length policy on the core method classification and expose a query taking a method. Keep explicit H1 length and chunking choices distinct. A method addition should require deciding this alongside its other method properties.

### Is this resource newer than the loss?

`client/pool.rs` filters connections in `of` with `opened > route.after`. `session/waiting.rs::Table::align` skips offers with `seat.after >= opened`. `client/gate.rs::sort_out` discards a completed dial with `finished.number <= after`. They agree, including equality. These are independent paths for immediate checkout, a later offer and handover. A disagreement could make the waiter wake for a place it cannot take.

Issuance is split too. `pipe::number` supplies `Entry::join` and `Shared::retire`. `Pool::lost` repeats the increment and is also called for a successfully finished dial in `hand_over`. `Pool::number` returns the pre-increment value for other bookkeeping and lookup code sometimes adds one. I found no ordering error in the three eligibility paths. Give the pool a sequence owner that issues typed stamps and a restriction of any age or strictly after a given stamp. All three paths should ask that restriction. Preserve the instant of retirement under the capacity lock and the single stamp shared by requests lost together.

### Has a connection already served another request?

`H1Engine::begin` advances `served` and captures `reused` for `feed`. `Session::admit` separately calls `Capacity::begun` on success to derive reuse for `Progress::begun`. `Capacity::served` reads the same capacity count for refusal and settling policy. The two histories agree for successful starts today. Have admission supply first or reused from one committed count, with a failed begin consuming no ordinal. Keep checking input against the head's own dispatch in H1. The proxy needs the write position at the start of the particular answer, which whole-request dispatch cannot supply.

### Is the response already over at the head?

`straumr-http-core/src/parse/interpret.rs` normalizes zero length to no framing. Core `body.rs::Decoder::start` and `H1Engine::poll` independently classify None and Length(0) as immediately done. The adapter sets `bare` and `response_end` polls again to prove the predicted end. The predictions agree. That last poll is a useful check. Expose immediate completion from the initialized core decoder, or make the core head event carry it. Keep the excess-input and reuse checks before publication. H2 has its own wire fact, END_STREAM, and can legitimately keep a bodyless head open.

### What releases an Expect wait?

H1 core `write_request`, `ReqWrite::resume`, `ClientConn::send_body`, the finalization path and the response parser implement waiting, release on 100 or a started upload, and refusal on a final head while waiting. The session derives waiting in `Exchange::new`, marks timeout in `Session::tick`, releases in `drain` and `poll_upload`, and classifies a final answer in `Exchange::head`. H1 and H2 begin also independently decide when the header applies. The common H1 cases agree. Overdue means permission to try, while a reader still pending has sent nothing. H2 can also accept zero of a nonempty block. Neither is sufficient evidence to release the wait.

Give the prepared upload one Expect decision. Use a common core transition for waiting, continued, started and declined, with the client's timer only granting permission to attempt a send. Alternatively expose the H1 transition as an event and use the same transition type in the H2 adapter. Keep the separate client policy for an unsuccessful final status after sending has begun. The core's refusal of writes after decline is a deliberate check.

### What constitutes answer evidence?

`H1Engine::poll` classifies events once for the `seen` callback and again for translation, plus a separate non-UnexpectedEof error path. `H2Engine::poll` lists Response, Informational and Rejected before matching those events again. Both count interim and final heads, including a head whose conversion fails. Their other cases reflect different protocol events. No contradictory outcome found. The H2 control wildcard makes it possible to add an event without deciding its evidence.

Return observation and disposition together from each translation arm, including an observed connection failure. Use a closed client event projection in core if the shared event enum needs to remain extensible. Require an explicit decision for control events. Record observation before any fallible proxy response hook or header conversion can lose it. Keep `receiving` for partial input and retain the core's assurance on resets. This is where the exhaustive pattern of 80782dea buys more than an agreement test.

### Which coding can be advertised and undone?

`straumr-http-core/src/coding.rs` manually lists variants, ALL, token spellings and an alias. `decode::ACCEPTED_CODINGS` reverses ALL and removes identity. `coding` accepts one known nonidentity coding, `decoder` separately constructs it, and `report` maps the coding again. They agree today. Client advertisement order depends on a shared enumeration order. Adding a variant to the enum and exhaustive matches can still omit it from ALL. The advertised-token test starts from the same list and cannot see the omission.

Generate the core vocabulary, canonical token, aliases and enumeration together. Own client support separately with an exhaustive conversion to optional decoder kind and an explicit preference order checked for completeness and uniqueness. Let that kind construct its adapter and identify the diagnostic coding. Identity then cannot reach the decoder's invariant branch. Preserve pass-through for unknown and stacked codings and the stricter independent resume rules.

### Which interrupted operation needs another poll?

`body::Blocking::poll_read` independently implements the discard, self-wake and Pending behavior already in `straumr_time::poll_again`, which `session::goodbye` uses after bounded immediate retries. These agree. Use the existing helper after recovering the original blocking error and retain the quiet waker. Keep the pump's explicit Interrupted and PutOff branches. They decide whether a read allowed an upload or admission and when a verdict is due, which the helper cannot express.

## 3. Structure and ownership

### Separate admission, delivery and evidence without splitting atomic decisions

`session/pipe.rs` contains three distinct lifetimes. The pool and pump share capacity and the admission queue. A caller and producer share a buffer until the caller lets go. Progress may outlive both while departed output is written or redirects accumulate. Give each a module and a narrow interface.

Keep `Shared::settle`, reservations, expiry, idle permits, retirement and queue removal under the same capacity lock. Replace arbitrary target stages with named transitions that return the effects to perform after unlocking. The current arithmetic assumes no transition back from Free and no second acquisition of a wire lease. Keep `Line` responsible for breaking the queue ownership cycle on task loss. Preserve the distinction between `used` and `leases`, and between `leaving` for slot replacement and `drained` for pump exit. A draining connection with outstanding leases illustrates why those predicates differ.

Move the byte queue, waker registration, credit and terminal publication behind producer and consumer halves. Expose a credit drain and an idle-eligibility query instead of raw atomics to the session. Preserve the ordering in `Hold::poll_read` that credits bytes before exposing an empty buffer, and in `Delivery::finish` that releases the lease before waking the reader. Group `Progress`, its snapshots and the write tracker under evidence. Keep disposal of caller-owned objects outside locks and after the slot can be reused.

### Make the pump schedule explicit

`session.rs` mixes protocol adaptation, scheduling, exchange accounting, connection launch, failed-write recovery and two shutdown procedures. `Engine::exclusive` currently chooses read-ahead, the admission read barrier, output backlog applicability, progress attribution, withdrawal and error classification before a write. The return type is an optional key and byte count. Adding a bounded read policy should not implicitly choose all of those behaviors.

Make protocol capabilities explicit for serial versus multiplexed admission, upload cancellation and input credit. Put proxy preparation in the serial admission path. Leave the shared pump in charge of ordering and fairness. Model a read turn with a disposition derived from `Asked` plus the independent write loss, replacing `nothing`, `unheard` and `put_off`. Preserve a held read as a separate case. Keep pre-I/O total expiry and post-I/O peer judgment separate, including the forced judgment on continuously ready work.

Group `dead`, `search_end`, per-exchange last waits and the pause on read backpressure under failed-write recovery. Keep transport usability for shutdown separate from whether a saved error has been taken. Use a shutdown choice of skip, ordinary close with urgency, or protocol farewell with a byte budget. This keeps an H2 fault's final output independent from an ordinary close that can yield a slot to another dial.

### Compose response reading once

`decode::Plan` currently owns request defaults, redirect cleanup, range handling and resume validation. `client/policy.rs::Sent` forwards two questions to it. `Client::follow` then independently composes the wire bound, optional decoder and `BodyBudget`. Move negotiation and redirect provenance to request policy. Produce one response plan with pass-through, decode with a selected codec, or verified range with exact length. Resolve resume errors before following redirects, as today. Construct the reader and apply header edits together only for a final response.

Keep wire and delivered-byte accounting at different layers. The exact range can replace the wire bound only for undecoded input and only when no larger than that bound. Keep the one-byte excess probe and range precedence at ties. Put Brotli and Zstd adapters beside gzip, with shared input failure and diagnostic conversion. Move multipart assembly out of `body.rs`. A validated part head and its body belong together, and `finish` should return a body with its matching content type. The current MIME check proves header-value syntax only. An arbitrary header-safe string is accepted as a part type. If media type validity is intended, take a parsed media type or name the weaker contract explicitly.

### Keep offload independent of the connection driver

`offload::Later<T>` supports both shared observation in `tls/roots.rs` and single-consumer moves in `run` and `Places::take`. The latter add an inner Option and rely on "taken only here". Split the interfaces into a shared completion and a consuming receiver with a unique publisher. Keep the wake batching and iterative return of a permit when its next recipient vanishes. Keep the dedicated thread for DNS and root loading independent of both the socket runtime and the blocking upload adapter.

One latent liveness issue is worth recording. `run` catches the work panic, then calls `settle` before publishing the outcome. Its source contract forbids a settlement panic. If that contract is broken, the waiting side retains the empty cell and has no producer-gone outcome. The current DNS callback is empty and the root callback settles a claim. I found no demonstrated failure in those callers. A publisher drop outcome would make this guarantee local to the primitive. Preserve publication, permit return, wake and diagnostic ordering even on that path.

### Tests that would distinguish these designs

* Keep the scripted duplex and manual time in `session/tests.rs`. Replace the four-position interruption arrays and numeric selectors with named read, write, flush and close operations. Retain the deadline, loss and shutdown suites as tests of observed ordering. Move the white-box stage and offer tests alongside admission, and the departed-output tests alongside evidence.
* Exercise preparation through both adapters with supplied empty bytes, verified empty streams, known positive and unknown streams. Check redirect and stale replay separately. Combine an overdue Expect with a pending read or zero H2 window, then a final response. Existing upload, exchange and driver body tests supply the relevant pieces.
* Test the same opening stamp before, equal to and after a loss through checkout, offer and finished-dial handover. Test that two route tables with the same numeric waiter ID cannot spend each other's offers.
* `decode::tests::arbitrary_codings_are_bounded` wraps the reader in `take(4096)`, ignores the outcome and asserts at most 4096 bytes. That bound follows from the test adapter even if wire accounting disappears. It still exercises decoder execution. Add a counted input and assert the wire limit plus one probe, the typed failure when crossed, and the delivered limit through the real response budget. Retain the complete-stream, split-input, gzip envelope and sticky response failure tests.
* Keep the reentrant wake and long handoff tests in `offload.rs`. Add producer disappearance with a live waiter and cancellation during permit handoff. The observable facts are completion, permit availability and wake order.

These are proposed checks only. The review changed no implementation or tests.
