# Hygiene hunt · tls-streams

I read the working tree, including the blocking, Tokio and futures-io drivers, their shared machinery and tests. Paths below are relative to `crates/straumr-tls` unless otherwise indicated. This was a source review only. I ran no builds or tests.

The shared `drive::Port`, `Wire`, `Latch` and `tls/limits.rs` already give much of this scope one owner. The remaining decisions cluster around what survives a driver change, how much work a poll or worker may do, and what the tests have to know about the host. Each item below includes a way to keep the change in place.

## What the stream counts

### Changing drivers resets the quiet byte count

`src/stream.rs` charges transport bytes in `hear` and clears the count in `fill` when application data arrives. There is a second reset. `into_parts` returns the transport, connection and unread plaintext, and `start` always sets `quiet` to zero. A partial record and the engine's message counters travel with the connection. The driver's count does not. This is a real handoff in `straumr-proxy/src/connector/tunnel.rs` at `Tunnel::into_blocking`. The amount of traffic allowed before the next application data therefore depends on whether the caller changed drivers. The signer listening threshold already uses a session counter across handoffs.

Give a continuing stream an opaque state object which carries the byte accounting with the connection, including the reset when the handoff itself collects plaintext. Keep the exemption for input during signing explicit. Make the proxy consume that object. Compare an uninterrupted stream and a handed-off one at the quiet boundary with and without buffered plaintext. A signature can enforce the handoff for workspace callers. A caller given the raw connection can always start its own accounting.

### The write bound is expressed in the wrong unit

`src/tls/limits.rs::DRIVER_WRITE_CHUNK` and `src/stream/drive.rs::send` say one record. The code accepts one chunk of up to `MAX_PLAINTEXT_FRAGMENT` bytes after draining. In `src/tls/conn/record13.rs`, `send_application_data` fragments at `outbound_fragment_cap()`. With a negotiated limit of 64, a full 16,384-byte write takes 261 application records of at most 63 bytes each, even before any control traffic. The byte bound still holds. The two comments would mislead anyone sizing a queue or estimating work per poll.

Define the promise once in plaintext bytes and refer to it from the driver. Test the accepted count, queued records and backpressure with a small negotiated limit and with the default. If one record is the intended contract, have the engine supply the current cap instead.

### The signer threshold gates a whole read

`listens` tests the total before the read. Both `blocking::await_signer` and `asynchronous::await_signer_async` can then offer all of `DRIVER_READ_CHUNK`. The 512 KiB in `HANDSHAKE.md` and the guide is a threshold for starting another read. The last read can take the total up to a chunk minus one byte beyond it. The compile-time sum in `tls/limits.rs` and the upper bound in `tests/sides/handshake.rs` already allow this. The two drivers separately decide how much room that boolean grants.

Have one method return a byte count and document the overshoot next to the published number, or clamp to the remaining room if a strict ceiling is wanted. Test both drivers at one byte below, at and above the threshold, including a connection fed before construction. Extend `scripts/check_tls_evidence.py` to check the qualification as well as the number.

### One poll budget controls unrelated decisions

`ASYNC_POLL_BUDGET` is 32. In `asynchronous.rs` it sets the number of reads per open poll, steps per handshake poll, extra interrupted attempts per direction, and the number of deferred looks **across polls** after lost output. The last use in `look_again` changes when a caller gets the terminal error. It is absent from the constant's description. `tests/sides.rs::ONCE` also translates the retry budget into a count of attempts and handshake tests subtract one to get steps again.

Name the cross-poll policy independently in `tls/limits.rs`. Give steps, reads and retries explicit units even if they share a scheduling default. Exercise unequal small values in tests, checking both the self-wake and the final error. Keep `tls-limits-owner` and add a check that the scheduling constant is used only by the scheduling code.

### Successful short writes have no equivalent turn boundary

`drive::send_queued` and `tell_peer` both continue as long as a write accepts anything. `Again` charges interruptions only, and `Turn::step` is outside the loop. A transport accepting a byte at a time can do as many calls in one poll as there are queued bytes, including a flight inherited from another driver. This is finite work, but the handshake step count gives no useful bound on those calls. The final alert loop also independently implements partial progress, zero writes and flushing.

Share a queue pump with an explicit mode for best-effort final output. Charge successful calls against a per-poll allowance, preserve the suffix, and arrange a wake for resumable output only. Test a short-writing transport for the number of calls, progress across polls and the original failure on the final attempt. Preserve the independent opportunity to read when writing stalls.

## Worker ownership and reporting

### Verifier places and live threads have different lifetimes

`src/stream/crew.rs::Crew::reserve` starts a thread whenever the idle list is empty. `Checks` caps concurrent verifier work and limits further admission after abandoned work. It does not cap the crew. Descriptor waits in `in_slices` have no place at all. The 100 ms `straumr_time::SAMPLE` bounds a cancellation check interval, not the number of simultaneous waits. Idle hands stay for five seconds and the static vector retains its peak capacity after retirement.

There is another gap even for verifier jobs. `reactorless::Promise::keep` releases the place before calling the executor's waker. `Crew::serve` gets the hand back only after that returns. The test `an_executor_that_polls_inside_wake_gets_its_outcomes` deliberately obtains two different threads with one place. A long-running wake is outside both counters. The 1,024 and 64 figures in the docs describe checks. They cannot be used to provision a process thread quota. A host that refuses more threads produces a `NamedThread` refusal event and a signer or verifier error at that point.

Give the crew its own process-wide admission and idle retention limits, with a permit owned until thread exit, and multiplex descriptor readiness where available. Preserve release of the check place before a reentrant wake. Refuse excess work explicitly without waiting behind work that may itself need a worker. Test small capacities with a held wake, simultaneous descriptor waits, cancellation and retirement. Include the live worker count in those tests independently of check counts. A bounded collection also bounds retained idle storage.

### A promise relies on every job reaching fulfilment

`reactorless.rs` documents that dropping a promise by itself leaves its waiter pending forever. The work closure's panic is delivered correctly. The guarantee outside that closure rests on `Reserved::run`, the diagnostics carrier and `Crew::serve` continuing to call it. The latter contains a panic around the entire job. A future early return before fulfilment would have no completion path. `Hand::give` similarly asserts that send cannot fail on a reserved thread. I found no normal caller input that trips this assertion.

Use a one-shot result channel with an explicit sender-gone result or a completion guard that publishes worker loss and wakes outside the lock. Return dispatch failure through the same path. Test dropping an unfulfilled sender, cancellation before dispatch, and a panicking job wrapper. Keep the existing distinction between a panic from the work and failure to start it.

### Refusal reporting is tied to the next refusal

`Checks::take` and `Refusals::add` report the first refusal for each limit and accumulate the rest until another refusal arrives at least a minute later. A short burst followed by recovery leaves only the first count visible. The pending count can instead turn up in a much later incident. `Event::TlsVerifierLimitReached` gives the category, count and elapsed time but neither the threshold nor the current taken and abandoned counts. There is no recovery observation. A connection ID would misdescribe a process-wide aggregate.

Keep the rate limit. Expose cumulative counters and current occupancy, or publish a coalesced summary on a timer with the threshold and load snapshot. Capture the snapshot under the existing lock and report afterwards. Test a burst followed by silence and another after the window. Check both categories and the warning level. Thread creation failures already go through `NamedThread` and need no duplicate log.

### Two enums and several copies of the numbers

`Checks::take` selects both `VerifierLimit` and `straumr_diagnostics::TlsVerifierLimit` in each branch. They agree today. Diagnostics cannot depend back on TLS, and the TLS type implements the error contract. One exhaustive conversion from the TLS type would make the correspondence explicit. The existing `the_first_refusal_for_a_limit_is_a_warning` checks both events. Extend it to compare the returned reason with the event for each refusal.

The 64 and 1,024 copies in rustdoc, the handbook and the guides already have coverage through `a_limit_has_the_numbers_it_says`, `published_limits_match_the_engines` and `scripts/check_tls_evidence.py`. The test in `tests/abandoned_checks.rs` spells 64 again as `LIMIT`, and repeats 60 seconds in a conditional assertion. The event's rustdoc in `straumr-diagnostics/src/lib.rs` says a minute. The unit timeline in `crew.rs` independently pins the minute. The integration test has no access to private constants and skips its warning count check entirely when slow. Have the evidence script check these cross-crate copies too, or expose a read-only description of the policy. Keep an independent expected schedule in one test.

### No consumer for two default implementations

The private `Load` and `Refusals` in `crew.rs` derive `Default`. `Checks::new` constructs the load explicitly for static initialization and calls `Refusals::new`. The direct timeline test also calls `new`. There is no default construction of either in the module or its tests. Remove the unused derives and let the const constructors own initialization. The feature builds catch a missed caller. Preventing a new unused derive would take review or a semantic lint.

## Errors, callbacks and shared state

### The terminal timeout conversion is written twice

`src/stream/failure.rs::Failure::output` and `straumr-time/src/over.rs::over` both translate `TimedOut` and `WouldBlock` into `ConnectionAborted`. They agree. The payloads have to differ under `reference/error-model.md`. TLS retains a repeatable cause and distinguishes an error of a lower TLS layer, while time owns `ended_by`. `TransportError::fmt` repeats the pair for wording. `drive::not_heard` calls a method named for output because it needs the same terminal rule.

Put the classification in time as a pure function used by both wrappers and by the wording decision. Name the TLS constructor for terminal transport failure. Test a table including OS errors, custom errors, nested TLS and both retryable blocking reads. Check the direct payload and source as well as the kind.

### A prior panic becomes a transport diagnosis

`Failure::Panicked` explicitly says the origin is unknown and `of_transport` returns false. Yet `failure_cause` maps every non-TLS error to `TlsCause::Transport`, so the stream's own `Panicked` marker becomes `Transport(Other)`. The diagnostics enum already has `Unknown`. Proxy reporting consumes this helper. Distinguish the private marker before the fallback and test it against a genuine transport `Other` and an error wrapped by a second stream. Keep provenance local to one layer.

### Isolation of caller code varies by path

`asynchronous::Both` and `attend` use `straumr_time::apart` for waker operations. Its implementation resets the loss listener and poll mark. It does not perform the lock check described in `docs/lints.md`. `Turn::step` and the interrupted read in `await_signer_async` wake directly. `Waiter` stores a raw waker and has no isolated drop when a pending stream is discarded. `reactorless::Promise` uses an explicit lock check before waking. These paths have different guarantees even though the executor can run code inline in all of them.

The same distinction applies to discarded transport errors. `straumr_time::poll_again` explicitly drops an interrupted error inside `apart`. `Blocking::uninterrupted`, `Polled::read` and `Polled::output` let the payload drop in the enclosing operation. A foreign destructor can participate in a loss listener that belongs to that operation.

Give stored wakers and discarded foreign errors shared operations that check locks and isolate ambient state. Retain the intentional panic propagation in `a_waker_that_panics_does_not_keep_the_other_side_asleep`. Extend the existing `Looking` test in `tests/sides/loss.rs` to pending stream drop, handshake self-wakes and an interrupted error's destructor. A text rule can flag raw waker operations outside the owner. The splitter's external lock remains outside the reach of the crate's ranked locks.

### Driver callbacks disagree on invalid byte counts

`blocking::await_signer` checks the reported count against the offered slice and returns an ad hoc `InvalidInput` message. It silently filters out any input report when room is zero. `drive::receive` slices directly with the result, `exchange` and `await_signer_async` truncate a vector, and `WireQueue::advance` adds the write count unchecked. An over-report from a faulty transport can therefore panic, be silently clamped, or leave an invalid cursor. This concerns the caller's I/O implementation. A conforming transport never reports such a count.

Validate counts at the adapter boundary with a common checked operation that names read, write or signer input, the offered length and the count. Define the empty-buffer callback contract explicitly. Pass checked progress to the queue and test all adapters with an over-report. Preserve the primary failure when a best-effort alert cannot be delivered.

### Best-effort delivery and accepted writes need distinct contracts

`drive::tell_peer` deliberately discards secondary failures, as tested by `an_alert_that_does_not_arrive_changes_nothing`. The constructor documentation in `src/stream.rs` says the peer is told `internal_error` unconditionally. By contrast, the post-accept drains in `drive::send` and `blocking::request_key_update` discard a result because a permanent failure has already been latched and a retry retains the suffix. The two accepted-output paths spell out that ordering separately.

Document the alert as an attempt. If delivery information is needed, expose a secondary outcome by operation and error kind only, preserving the original error. Give accepted output one helper for the final drain and test both call sites against a partial write, a retry and a permanent failure. A source rule can confine discarded drain results to that helper.

## Clocks and test fixtures

### Waiting for a signer uses real time even with a supplied waiter

`blocking::await_signer` computes and rechecks the deadline with `Instant::now`. `new_awaiting` delegates the wait but cannot delegate elapsed time. The server's `src/tls/stream.rs::await_signer` uses its supplied clock for the handshake deadline and the driver's real remaining pause for the device. Async `wait_for_signer` hardwires `SystemClock`. These are deliberate real-time exceptions. A test advancing the connection clock cannot advance the device schedule. The blocking test `what_comes_beside_a_signer_is_bounded` compares resume and piece counts while real time passes.

Give a handshake one signer schedule with an injectable monotonic clock, defaulting to the system clock independently of the application deadline. Use the same schedule for the blocking remaining time and async sleep. Test early input, interruption and exact expiry with `HandClock`. Keep real descriptor tests for the OS boundary. The existing clock rules can confine real-time exceptions to that adapter.

`SignerPause` already reads the three constants and shares `straumr_time::Backoff`. Its two rustdocs, the example sequence in `signing.rs` and `straumr-family-tests/tests/settings.rs::guide_signer` repeat 50 µs, one eighth and 10 ms. The tests pin the implementation and the guide, but the rustdoc copies can drift. Link the method to the type's one description and check that description in the evidence script.

### Several test waits measure the scheduler

* `src/stream/tests/sides/handshake.rs::finish` loops 10,000 times with a 1 ms sleep outside the shared patience setting. `a_server_that_goes_on_is_held_back_until_the_client_has_signed` takes 50 unchanged observations after half the threshold as evidence of backpressure. A delayed verifier can satisfy that condition. Use wake-driven polling with `patience()` and signal the exact no-more-room transition. Keep the bound on bytes and verify the pending read count is stable across controlled polls. A lint can flag sleeps in bounded test loops even with a real-time marker.
* `crew.rs::a_reserved_thread_outlasts_its_time_and_an_idle_one_ends` spins up to five times 20 ms and sleeps three times 20 ms. The worker can still be unscheduled when the sleep ends. Inject the idle timeout notification and acknowledge the retirement decision before giving the reserved hand work. Keep a separate real `recv_timeout` smoke test guarded by shared patience.
* `Checks::take` reads `Instant::now` while holding the load lock. `Refusals::add` already accepts an instant, but the event test asserts it ran in under a minute. Pass an instant into the accounting operation, sampling outside the lock if a caller clock is used. Test the emitted events at the exact boundary with synthetic time. Preserve monotonic accounting if samples arrive out of order.

### Host assumptions in integration and unit tests

* `tests/abandoned_checks.rs::threads` assumes readable Linux `/proc/self/task`, unwraps directory and entry errors and treats every failed `comm` read like a departed thread. `straumr-server/tests/concurrency.rs::workers` repeats the walk and also drops entry errors. Both reconstruct names owned by `NamedThread`. Missing procfs panics and restricted reads undercount. Put the observation in test support, distinguish vanished tasks from denied access, and report an unavailable observation through the host-dependency convention. Keep the functional assertions unconditional. Share the name rendering or check it against the production name. A path rule can confine test procfs reads to that helper.
* `src/stream/failure.rs::a_code_is_repeated_and_survives_a_conversion` assumes Unix timeout errno 110 on Linux and 60 everywhere else. On a target with a different mapping it tests the wrong error. The value 104 called reset is only tested for round-trip identity. Use the existing Unix `rustix::io::Errno` constants for named cases and label arbitrary round-trip codes as such. Assert the initial kind and retain raw-code checks in platform CI.
* `tests/drivers.rs::local` binds IPv4 loopback even when the listener is immediately discarded, including `drivers_reject_bad_name_and_dates` and `drivers_tamper`, which drive two connections in memory. A host without permission to bind fails those tests before reaching TLS. Separate identity and configuration from listener construction. Require socket tests to request the listener explicitly. A source check can catch a discarded listener from the old tuple.
* The date test uses 2023, 2030 and 2050 against `support::identity`, which uses shared validity. It checks only for some certificate error, so a validity change could let a date failure stand in for the bad name. Derive times from `VALID_FROM`, `VALID_UNTIL` and `EXPIRED` and assert the specific reason for every row. This extends the shared-date work in 75be4664.
* The ignored `public_versions` repeats example.com in the server name, endpoint, Host field and printed status. `tests/drivers/http.rs::public_https` repeats the URL. Both depend on external service behavior. Keep the explicit opt-in and derive all representations from one fixture. The printed line belongs to a manual test, and can be derived from the observed result or removed. The ureq test's `check_timeout` and `agent` also spell out the same 8 s, 500 ms and 2 s. Pass one test settings value to both and check what the transport actually received.
* The blocking and async key-update backlog tests use a slack of 64 bytes in `tests.rs` and `tests/sides.rs`. This permits multiple small answers under the byte threshold. Capture the size after one answer and assert no further growth under the same transport conditions. Keep the peer's update count as an independent check.

## Boundaries checked

I found no production environment or filesystem resolution, host paths, writes to tool-owned locations, direct console output, or logging of plaintext or key material in this scope. The stream's debug representation is opaque. Wrapped foreign causes use `Shown`. A constructor deliberately returns the original transport error when possible, so consumers still own the decision to display foreign text.

The ranked lock ordering in `src/locks.rs` permits the check count under a promise. The worker releases the promise lock before waking or disposing of abandoned work, and admission releases its lock before reporting. I found no internal ranked guard held across an await or a blocking receive. The external splitter lock and blocking transport timeout limitations are documented on `TlsStream`. The per-worker channel has an unbounded type but sending consumes the unique hand, so it is not an independently growing job queue. The resource to count is the worker itself.
