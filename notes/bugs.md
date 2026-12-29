# Defects that the hygiene hunt and the design hunt turned up

Code that does something other than it should, says or reports something untrue, or answers one question in two ways that can be observed today, and texts that contradict the code. They were not what the hunts asked for, and most can be fixed one at a time, ahead of the larger moves in the other documents.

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

# Cryptography and TLS

## BUG-001 - An RSA key too small for the encoding is reported as a message that is too long

*Hygiene hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

**An actual misleading RSA error.** `rsa/emsa.rs` and `rsa/pss.rs` use `MessageTooLong` for insufficient encoding room, including a requested PSS salt length. `rsa/mod.rs` displays "message too long for RSA modulus". Shortening the message cannot change a fixed digest's width. Return an encoding-capacity error with scheme, available bytes and required size or requested salt length. Extend the existing PSS boundary tests and PKCS#1 short-modulus tests to check the typed reason and displayed subject. The raw test helpers also reuse "signature length mismatch" for an oversized raw input and for an unsupported key-generation width in `rsa/tests/fixtures.rs`. Use fixture-specific errors or the existing modulus-size error there.

*Design hunt, `crypto-publickey`; paths relative to `crates/straumr-crypto/src/`.*

`rsa/emsa.rs` returns `Error::MessageTooLong` for an encoding that cannot fit. `rsa/mod.rs` tells the operator the message is too long. Shortening a message cannot shrink a fixed-width digest or the selected salt. Use an encoding-capacity error carrying available bytes and the requested scheme dimensions. Represent arithmetic overflow without computing an overflowing required size. Preserve `Verification` for a failed peer check.

## BUG-002 - A panic in an earlier call is reported as a failure of the transport

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`Failure::Panicked` explicitly says the origin is unknown and `of_transport` returns false. Yet `failure_cause` maps every non-TLS error to `TlsCause::Transport`, so the stream's own `Panicked` marker becomes `Transport(Other)`. The diagnostics enum already has `Unknown`. Proxy reporting consumes this helper. Distinguish the private marker before the fallback and test it against a genuine transport `Other` and an error wrapped by a second stream. Keep provenance local to one layer.

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

There is a current disagreement. `Failure::of_transport` explicitly excludes Panicked, and the private payload says the origin is unknown. `failure_cause` treats every non-TLS error as transport, so replaying the panic latch yields `TlsCause::Transport(Other)`. The local BrokenPipe from `writable` is likewise classified as transport. The diagnostics type in `straumr-diagnostics/src/tls.rs` already has Unknown. Use that for the panic and give local closure a distinct classification. Derive diagnostics and the loss notification policy from the same typed origin, preserving the difference between a local panic marker and one received through a lower transport. Proxy reporting in `straumr-proxy/src/connector/report.rs` and `src/http.rs` consumes this classifier.

## BUG-003 - A TLS stream that changes its driver starts the count of quiet bytes over

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`src/stream.rs` charges transport bytes in `hear` and clears the count in `fill` when application data arrives. There is a second reset. `into_parts` returns the transport, connection and unread plaintext, and `start` always sets `quiet` to zero. A partial record and the engine's message counters travel with the connection. The driver's count does not. This is a real handoff in `straumr-proxy/src/connector/tunnel.rs` at `Tunnel::into_blocking`. The amount of traffic allowed before the next application data therefore depends on whether the caller changed drivers. The signer listening threshold already uses a session counter across handoffs.

Give a continuing stream an opaque state object which carries the byte accounting with the connection, including the reset when the handoff itself collects plaintext. Keep the exemption for input during signing explicit. Make the proxy consume that object. Compare an uninterrupted stream and a handed-off one at the quiet boundary with and without buffered plaintext. A signature can enforce the handoff for workspace callers. A caller given the raw connection can always start its own accounting.

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`TlsStream<S>` currently combines the transport, connection, plaintext cursor, wire queue, quiet budget, latches, close state, post-loss search, async transport shutdown and task registrations. `into_parts` returns only `(S, Connection, Vec<u8>)`. It correctly rejects failed directions and owed output. It also discards the quiet count. `start` initializes it to zero and reconstructs only the local goodbye from the connection. A successful transfer after a read that consumed control traffic and then returned WouldBlock therefore starts a fresh driver allowance without any intervening application data. The engine's own limits remain independent. Whether the budget is intended per driver or per continuing stream needs an explicit contract. For a continuing stream I would preserve it.

There is a real consumer. `straumr-proxy/src/connector/tunnel.rs::Tunnel::into_blocking` reconstructs a TLS stream and adds a second plaintext cursor to `Blocking::Tls`. Its Read implementation must serve that cursor first. `Inner::leave` instead wants deliberately detached raw parts and discards unread data. Give the former a checked transport conversion carrying the established state, including the existing cursor and quiet counter. Retire old task registrations and explicitly decide eligibility during transport shutdown. Give the latter named detached parts. Keep the existing output and failure checks on both routes. The stream should own the order of plaintext across a handoff. This also avoids compacting the unread suffix just to put it in another cursor.

## BUG-004 - The key log drops an interrupted error, and can loop, with its writer locked

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`tls/keylog.rs::WriterKeyLog::log` moves the final write and flush results outside the guard, as intended by 75be4664. Inside `Output::write_line`, the Interrupted arm continues and drops that error while still locked. The separator recovery also uses `write_all` under the guard, which can retry and discard interrupted errors internally. A custom error can own a destructor that calls back into this logger. The existing `errors_of_the_writer_are_dropped_with_the_writer_free` tests only returned Other errors. A writer that keeps returning Interrupted holds every connection sharing the sink indefinitely.

Give one owner exclusive access to the writer outside the shared mutex. A bounded queue with one drainer, explicit overflow behavior and wipe-on-drop records can also isolate blocking writes and flushes from handshakes. Bound retries and define shutdown and loss reporting. Extend the existing destructor test with a one-shot Interrupted error for the line and separator, checking `try_lock` on drop. Exercise reentry, a blocked writer and queue exhaustion. Merely moving the last two errors again will miss intermediate drops.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

One writer recovery detail deserves a regression test. `errors_of_the_writer_are_dropped_with_the_writer_free` checks returned write and flush errors. In `Output::write_line` an `Interrupted` error is discarded by the retry arm while the writer lock is still held. The separator's `write_all` can also retry internally. A custom error payload with a destructor that touches the writer therefore sees a different lock state from the one covered by the test. A one-interruption sink with the existing destructor's nonblocking probe would distinguish the cases.

## BUG-005 - A key log appends its first line to an incomplete one, and two writers of one file do not know of each other

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`partial` and `failing` belong to an individual `WriterKeyLog`. Two `file_keylog` calls for the same path get independent guards. A short write can be followed by another writer's line. After a failed partial write and reopen, the new wrapper begins with `partial = false` and appends directly to the fragment. Even a pre-existing file without a trailing newline has this behavior. Current append tests use complete records. Define one owner per destination, require a fresh file or handle an incomplete tail at open, and specify what multiple processes may do. Test a preseeded fragment and interleaved short writes. A type can enforce sharing within a configuration. Independent processes require an OS facility or separate files.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

Also, partial-line state belongs to one writer instance. Reopening an existing unterminated file starts with `partial = false`, so the first appended record can join the old fragment. Decide explicitly whether recovery is per writer or across opens and test that contract.

## BUG-006 - A buffer size of zero in the ureq configuration panics on the first request

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

In the locked ureq source, `config.rs` accepts zero for either buffer size and `build` returns the config unchanged. `unversioned/transport/buf.rs::LazyBuffers::new` asserts both are positive. `connector.rs::TlsConnector::connect` passes the sizes straight through after the handshake and observer. The stock TCP connector constructs the same buffers earlier, so checking only at TLS completion misses the usual agent path. This is a panic on caller-controlled settings. Process termination depends on the panic strategy.

Validate sizes in a fallible agent constructor and again on the effective request config before delegating in `Dialler`. Guard direct custom-chain use at connector entry too. Give the validation one owner and return a typed configuration refusal. Test each zero independently at agent, request and direct connector boundaries, asserting no observer call. An earlier custom connector outside this chain must validate its own input.

## BUG-007 - The warning that a certificate ages is wrong for a validity that begins before 1970

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

tls/src/x509/time.rs Validity::accepts via Time::current_through and server/src/tls/aging.rs stage both decide whether now is inside the inclusive interval. tls/src/tls/pki/search.rs uses accepts. The server converts both endpoints with to_unix_checked().unwrap_or(0) first. They agree for ordinary nonnegative endpoints. They disagree for an interval ending before 1970 at now = 0. Both endpoints become zero, so the server reports neither expired nor ending. The signed comparison says expired. For an interval from -100 to +100 at +85 there are 15 seconds left of 200, inside the last tenth. The server computes 15 of 100 and misses the warning. The event also reports the wrong start. This concerns the diagnostic calculation. I did not establish that every such leaf reaches a live acceptor.

Make Validity return Before, Within { remaining, span } or After using its signed arithmetic, with invalid ordering handled explicitly. Derive accepts from that result and let aging own the last-tenth policy and once-per-stage reporting. Test the two examples alongside aging's existing equality and clock rollback cases. Its stage-to-bit wildcard also assigns every future stage the Expired bit. Put a unique index on the closed stage definition.

## BUG-008 - A violated lock order is reported at the place of the checker and not of the caller

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**The reported caller can be the checker.** In B/lock.rs the tracked `check`, `nothing` and `alone` functions invoke `violated` inside thread-local `with` closures. The ordinary closure breaks propagation of the tracked caller. The abort test checks names only. Capture the location before entering the closure and pass it explicitly. Test a known call site in a different module and check the location too.

# Waiting and events

## BUG-009 - Interrupted reads count as proof that the peer was silent

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`socket.rs::complete` counts interrupted attempts once the deadline has passed or waiting is suspended. On the 64th it returns exactly what an actual empty read returns. `read_by` then records no input for an exchange and can attach the driver's timeout mark. `sockets.rs::at_once` independently makes the same conversion for the server, where `blocking/endpoint.rs` treats it as lack of readiness. The shared number is good. The information lost is the problem.

`interruptions_do_not_start_the_time_over`, `suspended_attempts_end_even_if_every_one_is_interrupted` and the test of `at_once` deliberately bound work this way. But `reference/error-model.md` says an interruption tells nothing about input, and the guide and socket rustdoc promise a look that establishes whether input is available. All attempts can have been inconclusive. The polled equivalent already distinguishes `Asked::PutOff` from `Nothing`. A driver such as the blocking WebSocket can receive a timeout as evidence about its peer here.

Keep the finite retry budget. Give an inconclusive end a distinct payload and outcome through the blocking helpers, exchange and drivers, as is already done for `recalled`. Specify how a caller yields or returns on that outcome so a blanket retry cannot defeat the bound. Enforce with a common attempt result and scripts for all interruptions, success on the last attempt, actual empty input and a hard write bar. Check the classification at the driver as well as the number of calls.

*Design hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`socket::complete` returns the same bare WouldBlock when a real attempt would block and when ATTEMPTS interrupted attempts have accumulated while suspended or past the end. `TimedSocket::read_by` turns either into `no_input` followed by `nothing_by`. In an exchange this can install a watch and on the last step produce `Exchanged::NotNow`. No attempt in the second case needs to have reported an empty socket. The contract on `without_waiting` says a read reports WouldBlock only after finding no more input. The test `suspended_attempts_end_even_if_every_one_is_interrupted` checks termination and explicitly expects WouldBlock. It never checks the conclusion drawn from it.

There are two more paths to this result.

* `sockets::at_once` synthesizes WouldBlock after the same number of interruptions. See `straumr-server/src/blocking/endpoint.rs` in `try_read` and the corresponding write, and `straumr-server/src/tls/stream.rs` in the restless socket calls. The endpoint turns WouldBlock into absence. The server's `blocking/taken.rs` can then record a silent read.
* `straumr-ws/src/dial/blocking.rs::attempt` spends TURN attempts on `Asked::PutOff` or wakes during a poll and returns the same None as a quiet `Asked::Nothing`. Its `Stream::read` registers silence in the suspended case and can report a timeout in either case. This approximation is explicitly acknowledged by the setter there. `straumr-ws/src/ending.rs::ReadFeedback::of` has no way to recover which happened. By contrast, `ask.rs` and `over::poll_again` already preserve deferral through async adapters.

The distinction is observable from the return paths alone. I have no measurement of how often a real socket hits the limit. Keep the finite work allowance. Give the attempt an outcome such as `Completed(T) | Empty | Deferred`, with errors separate. On the blocking boundary carry a distinct retryable payload for Deferred, teach the exchange and drivers to yield control without certifying silence, and bound that return path too. Merely returning Interrupted invites unbounded automatic retries. `Recalled` is worth studying for how to cross io::Error, though it already means a caller-visible request to look up. A write with an expired hard bar must still make zero attempts.

## BUG-010 - A keepalive time can be accepted and not be set

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`tcp.rs::Keepalive::apply` uses socket2 0.6.7. Its `Socket::set_tcp_keepalive` enables keepalive first. The Unix implementation compiles out the idle-setting call on OpenBSD, Haiku and Vita and can return success. There a finite request can leave the host's idle value in effect. On a supported system a failure of the second call can also leave keepalive enabled. The guide and HTTP and server field docs describe rounding and the Linux ceiling without this capability distinction.

Declare supported capabilities in one adapter. Return a distinct unsupported outcome or explicitly document and signal that only enabling succeeded. Give partial failure the option name and original cause. Check the platform matrix against socket2 on updates, test an injected enable-success/set-failure sequence and read back the value where available. Preserve independent boundary tests in HTTP and server for the copied 32,767 s OS constraint. The Windows interval and idle tick also belong in that matrix.

## BUG-011 - The reaper can lose the failure that it had to report to its own reports of a thread refused

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**The process mailbox can lose the reason it exists.** D/process.rs `Mail::push` silently drops the oldest of 256. Every failed reporter start adds another `ThreadStartFailed` to that same queue, retried once a second. After 256 such refusals a lone original process failure is gone even with no new processes. The guide describes a queue of late-process reports. In fact delayed reap failures and reporter failures compete for it too. Coalesce reporter failures outside the queue and expose lost counts by event kind on recovery. Test more than a queue's worth of refusals followed by success. Use the existing server dropped-event accounting as precedent.

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

Mail::push silently discards the oldest event at 256. Desk::post appends another reporter refusal on every failed retry. With no new child events, enough consecutive refusals can evict the very process failure the reporter was trying to deliver. The oldest-first test confirms the policy. Coalesce consecutive start refusals and report a dropped count when delivery resumes. The server channel already distinguishes event loss in its own domain.

# HTTP

## BUG-012 - QUERY is idempotent for a repeated request and not for a pipeline

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`method.rs` assigns nine spellings to `Kind`. `Kind::is_idempotent` lists six. `client.rs` uses this for `RequestPlan::pipelinable` and separately excludes CONNECT, which already fails the predicate. The public `Method` comes from `http` 1.6.0 in Cargo.lock. Its `src/method.rs` recognizes QUERY, includes it in `is_safe` and therefore in `is_idempotent`. In the core QUERY becomes Other and fails the pipeline check. In `straumr-http/src/client/policy.rs`, `repeats` sees an idempotent method under the opted-in stale connection policy. The other replay conditions still apply. The high-level HTTP/1 engine itself has a limit of one outstanding request.

Store the idempotence decision from the exact method when planning the request. Keep pipeline restrictions on uploads, handoffs and persistence separate. If the smaller set is intended, name and document it as an explicit pipeline allowlist. Test both directions of pipeline admission with QUERY, a mixed-case extension and the existing methods. Keep replay tests independent so extending pipeline support cannot grant replay.

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

**Already different.** `method.rs::Kind::from_bytes`, the Kind variants and REGISTERED enumerate nine methods. `MethodSet` uses the array for bit positions and Allow order. `precise_membership_and_allow` compares discriminants to those positions but iterates only that array. The workspace's `http` 1.6.0 defines `Method::QUERY`, parses QUERY as a built-in and includes it in `Method::is_safe` and therefore `is_idempotent`. The core treats it as Other, with extension membership still intact. `RequestPlan::pipelinable` uses `Kind::is_idempotent` and excludes it. `straumr-http/src/client/policy.rs::repeats` uses `Method::is_idempotent` and can repeat it after a silent loss even without proof that it was unprocessed. Pipeline and replay eligibility are separate policies. The underlying idempotence answers differ.

Put the supported method rows in `method.rs`. Derive byte classification, Method mapping, ordered membership and the empty-length and body rules. Assert bit capacity at compile time. Obtain idempotence from the exact Method when preparing a request, storing the result if necessary. If the pipeline should handle only a subset, name that policy separately. Keep Other with exact extension spelling and case. Do not infer a QUERY payload rule from its idempotence.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

* `client/policy.rs::repeats` calls `http::Method::is_idempotent`. The workspace selects http 1.6.0. In that dependency's `src/method.rs`, the predicate includes PUT, DELETE and everything in `is_safe`, including QUERY. `Method::from_bytes` recognizes uppercase QUERY. The general `Request::new` and builder `request` accept it.
* `straumr-http-core/src/method.rs::Kind::from_bytes` puts QUERY in Other. Its `Kind::is_idempotent`, used by `client.rs::RequestPlan::pipelinable` in that crate, recognizes GET, HEAD, OPTIONS, TRACE, PUT and DELETE. That is also the list on `Replay::StaleConnection` and the positive list in the policy test `a_lost_request_is_made_again_if_it_is_idempotent_or_unprocessed`. The test checks POST and PATCH on the other side and never asks about QUERY.
* Consequently a pooled, first, silent Transport loss with a byte body, time remaining, stale replay enabled and `unprocessed == false` qualifies for QUERY. No equivalent proof of idempotence is available to the pipeline. These operations can legitimately have different eligibility rules. Their common factual predicate currently gives two answers. This is a discrepancy in the advertised replay set, not evidence that QUERY itself has side effects.

Give core's method module a single classification for exact tokens with explicit idempotence and empty-length policy. Generate the compact scanner kind and registered method set from those cases, expose the facts for an HTTP Method, and explicitly decide QUERY and unknown extensions. Keep the replay allowlist explicit if it is intended to be narrower. A dependency update should not silently widen automatic replay. Test QUERY, lowercase query, a custom token and the registered methods through both consumers, including an uncertain outcome and a proven unprocessed one.

## BUG-013 - Whether Proxy-Connection counts differs between the engine and the parsers without one

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

**Different with the same request.** `client.rs::write_request` opts in for absolute and authority form. `ClientConn::send_connect` hardcodes true. `parse/response.rs::ParsedResponse::interpret` opts in only for CONNECT, governing `parse_response_head`, `OwnedResponseHead::build` and `UpgradeHeadScan::response`. For an absolute GET with an otherwise persistent HTTP/1.1 fixed-length response and Proxy-Connection close, the engine reports CloseAfter(ProxyConnection) and the method-only API reports KeepAlive. The HTTP/1.0 keep-alive case can diverge in the opposite direction. `tests/pipelining_reuse.rs` covers both engine cases. `crates/straumr-test-http1/src/reference.rs` uses a CONNECT flag in its response logic. Use the response context above and derive the scan policy once. Keep the per-request context through pipelining.

## BUG-014 - A 426 can be written without the Upgrade field that it needs

*Design hunt, `http1`; paths relative to `crates/straumr-http-core/src/`, those of tests to `crates/straumr-http-core/`.*

**A missing invariant on output.** `Response::switching_protocols` and `upgrade_required` choose one token or a list and store a pair of managed fields. `HeadSource for ResponseHeadRef::check` chooses again based on 426. `plan_response` checks that any supplied upgrade belongs to 101 or 426. Only the 101 path requires one in return. `Response::new(UPGRADE_REQUIRED)`, a borrowed 426 with None, and `upgrade_required(...).without_header("upgrade")` can all produce a 426 without the advertisement the builder's own contract says is required. Enforce the complete relation at construction and planning. `FieldBlock::push_upgrade/remove_upgrade`, `Response::without_header`, borrowed `write_fields` and `h2/conn/response.rs::ResponseHead::make` all know the pair belongs together. Store the advertisement once as metadata and let each protocol render what it supports.

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`headers.rs::FieldBlock::push_upgrade` and the borrowed `HeadSource::write_fields` in `server.rs` independently spell and order the Connection and Upgrade pair. Both currently agree. Supply one iterator over the pair to both sinks, retaining rollback in the fallible sink. Check parity for 101 and 426 with additional fields and preserve the partial-capacity rollback test.

## BUG-015 - The size of the HTTP/2 field list that a getter gives can be refused by its setter

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**The same list size can be a default and an invalid setting.** In `conn/mod.rs`, `get_max_header_list_size` delegates to `Limits::field_list_size` unless explicitly set. In `../limits.rs`, `Setting::HeaderListSize` stops at `HARD_CAP` (16 MiB). The calculation that `../limits/tests.rs::a_field_list_has_room_for_whatever_the_limits_allow` explicitly expects at the ceiling is three times that cap plus 65,536 x 64 plus 256, or 54,526,208 bytes. The connection advertises the derived number, gives it to the decoder's list and raises the default block budget to match. Putting that very number through the setter fails. A large trailer limit alone can do this too. The guide's description of a default large enough for the request limits explains the direction of the calculation. Make the maximum reflect the largest supported derived value, or express an explicit setting as a separate ceiling on that derived budget and document the distinction. Test setting the getter's result on default, trailer-heavy and maximum configurations, including through the web wrapper. The existing setter test checks the explicit range in isolation.

## BUG-016 - A quiet HTTP/2 connection keeps the memory of two emptied containers

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Idle cleanup omits two containers.** `Connection::shrink_idle_above` promises to give up empty buffers and empty stream indexes above the threshold. It skips `events` and `pending_priority`. The former can queue one reset per excluded client stream on GOAWAY and retain its capacity after delivery. The latter can empty by removal and keep its root. These are high-water allocations, bounded by prior work. Add both to the cleanup policy and extend `a_quiet_connection_lets_go_of_its_buffers` with an emptied event burst and a consumed pending priority. Check queue capacity directly and use the workspace allocation instrumentation for the map. Preserve active entries and the HPACK tables.

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`shrink_idle_above` handles most reusable stores but omits the events deque and pending_priority map. A large completed batch of GOAWAY reset events can leave an empty deque with retained capacity.

## BUG-017 - The first blocking read of a body can spin for ever if no thread can be started

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`body.rs` sends `Body::reader` through `blocking::Unblock` under either driver. In locked `blocking` 1.7.0, `Executor::schedule` pushes a runnable and calls `grow_pool` with the executor mutex. The loop runs while the queue exceeds five times the idle count and the thread count is below the limit. On spawn failure it restores both counts and lowers the limit to the current count, with a floor of one. With zero workers and one queued read this leaves the loop condition true. Persistent refusal therefore retries inside the scheduling call with the mutex held. The pump cannot get back to its timers or service other streams. The first read of a declared zero length body can do this in the calling task before checkout. With workers already present, failure can instead silently lower the effective ceiling. Neither case gives the caller the spawn error through straumr. The dependency's optional tracing is a separate channel.

Use an owned, fallible blocking reader service with bounded admission, a pipe per admitted read and `NamedThread` startup outside its lock. Return the original local spawn failure and publish it once. Preserve the existing EOF latch, interruption handling and containment of late errors and panics. Enforce with an injected failing spawner, including failure of the first and a later worker, and a dependency rule keeping the general blocking executor out of body adaptation.

## BUG-018 - An address override passes validation and can never be used

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**An address override can pass validation and never be used.** In `client.rs`, `Config::derive` checks the keys of `addresses` with `is_url_host`. That asks only whether parsing a synthetic URL gives back the same spelling. The test in `transport.rs` already has a URL that parses, `https://example.test../`, whose host `OriginHost::from_url` expressly refuses. The key `example.test..` passes the first rule. At send time `RequestPolicy::admit` returns `InvalidRequest::Host` before looking up the override. Give the pin map a key type constructed through the same endpoint parser, retaining the exact canonical spelling check. Extend `tests/driver/settings.rs` with the double dot and a property that each accepted key can make a client endpoint. Keep the separate request-time decision about loopback pins, which depends on scheme.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`Config.addresses` accepts arbitrary Strings. `is_url_host` checks a synthetic URL round trip, `OriginHost::from_url` additionally rejects a lone dot or repeated terminal dots and validates the authority, and `RequestPolicy::route` looks up the serialized host. A canonical string alone does not establish an admissible endpoint. Use a checked pin key derived by the same host admission, preserving brackets, root dot and the deliberate independence from URL port. Keep the separate loopback check on a pin.

## BUG-019 - A connection that is about to go still decides whether callers share the next dial

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**The sharing rule is evaluated on different snapshots.** `Pool::recall` and `enter` both choose newcomer versus unrestricted claims based on HTTP/2 preference and HTTP/1 fallback. In enter, `fell_back` runs before `prune`. A leaving HTTP/1 entry can therefore select the independent dial path even when pruning removes the last fallback. `take` prunes again but does not reconsider sharing. Decide explicitly how long fallback evidence lives and compute it once on the intended set. Test a departing last HTTP/1 entry with simultaneous requests alongside the existing live-fallback tests. The stale observation follows from the order in source. Whether it should suppress sharing is a policy choice.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`client/pool.rs::Pool::recall` chooses Newcomer for preferred H2 with no H1 fallback. `enter` spells that out again with idle reuse enabled, and uses the same decision to join the wait queue. Recall implicitly requires reuse through the path lifetime check. `admit` re-evaluates fallback for an existing waiter. `DialTicket::connected` stirs queued spots on H1. The two initial rules agree given a live remembered path. Their observation time matters.

In `enter`, `fell_back` is captured **before** `origin.prune()`. `Origin::of` filters only route and opening order. A leaving H1 entry therefore counts as fallback for that checkout even when pruning immediately removes the last H1. The next checkout can classify the same remaining set as shareable. Recall and the waiting loop can also see a leaving H1 because neither prunes there. With preferred H2 and only a closed H1 left, the first caller can get an ungated ticket, the next a gated one. With a host cap of one the latter can instead get PoolFull while the first dials. This follows from `Entry::leaving`, `Pool::take` and pending accounting. Establish whether a closed H1 is intended to be remembered. If so, give fallback explicit lifetime and scope. Otherwise exclude leaving entries consistently. A vector cleanup should not change negotiation policy.

Put the answer on an origin's route view, parameterized by freshness and reuse policy. Return immediate or coordinated admission and derive the initial claim and right to queue from it. Preserve the explicit exceptions in `admit` after gate failure and `take` on the final capacity check. `Claim::Any` there can displace offers, as `session/waiting.rs::Waiting::take` shows. Tests for fallback on other routes, disabled reuse and unasked H2 cover important cases. Add a retiring last H1 with two simultaneous new requests, including a remembered path.

## BUG-020 - The port of a resolver's answer is used on one direct route and replaced on the other

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`src/socket/options.rs` returns the custom resolver's nonempty `Vec<SocketAddr>` unchanged. `Target::dial` uses it verbatim. `tests/dials.rs::every_address_refuses` relies on this, returning two different closed ports for an HTTP URL with no explicit port. In `straumr-proxy/src/network.rs`, SystemNetwork uses that same context. In `connector/attempt.rs::lookup` every returned address then gets `set_port(port)`, even for a direct route through that adapter. The replacement is documented for the proxy's Found type. The HTTP Resolver contract never says which party owns the port. Switching connectors can therefore change the destination of the same resolver answer.

Separate endpoint selection from IP lookup. Preserve explicit endpoints when dialing locally, and give a protocol that needs IPs for a fixed port an IP-only result or a distinct conversion with a stated policy. Keep the scope of IPv6 addresses. Enforce with different requested and returned ports in a family test through Direct, the proxy's direct route and local SOCKS resolution. Assert which port the listener or proxy sees. The type can enforce the distinction once the intended semantics are decided.

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

`socket/options.rs` gives a `Resolver` a string and a port and takes back a `Result<Vec<SocketAddr>, DialError>`. That answer can change the port, contain no address, or say the caller's deadline expired even though the resolver never received it. `DialContext::resolve` repairs the last two cases. The type of the repaired result is identical to that of the unchecked answer. `DialContext::dial` accepts the empty vector again. Across the proxy boundary an empty vector even means a successful choice to connect by name.

Give the application two explicit operations. An address lookup returns a nonempty ordered set of candidates for the requested port. An endpoint override supplies complete socket addresses. Preserve IPv6 scope and flow information when binding a port. Do not reduce an arbitrary resolved socket address to an IP. Preserve the ability to choose different ports per candidate that the direct dial tests use. Keep the proxy network's by-name case as an enum variant through to its dial, with a separate operation that requires addresses for SOCKS. The resolver's failure type should contain Local, NoRoute, Unreachable and Silent. Only the owner of a cutoff can add Expired. This removes the current conversion of Expired to Silent with an Expired error nested inside it.

* `transport.rs::Target::dial` passes the result of `DialContext::resolve` straight to `DialContext::dial`. The custom resolver's socket ports survive `socket.rs::interleave` and `race`. In `tests/dials.rs`, Both ignores the requested port and supplies two closed endpoints for a URL without an explicit port.
* `straumr-proxy/src/network.rs::SystemNetwork::lookup` uses that same context and returns `Found::Addresses`. In `connector/attempt.rs::Attempt::lookup`, every address gets `set_port(port)`. This is the documented contract of Found. It also applies when `connector.rs` calls `attempt.dial` for the origin on a direct route. No proxy server needs to be involved for the difference to appear.

For a request to port 80 and a resolver returning an endpoint on 8080, the two direct paths therefore attempt 8080 and 80 respectively. This is a contract mismatch between two layers. It is independent of the explicit address pin. Put the binding rule in the candidate type produced by the dial context. Make application endpoint overrides explicit and preserve them on direct routes. Keep address-only results bound to the requested port, including SOCKS address selection. Test the same resolver through Direct and through an HTTP proxy connector with only a direct route, asserting the actual listener reached and the unchanged HTTP authority.

## BUG-021 - Port zero is refused for a proxy's target and accepted for a direct one

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

HTTP core's authority tests explicitly accept `a:0` syntactically. `OriginHost::from_url` takes `port_or_known_default` without a zero check. `from_parts` compares it with the parsed explicit port. `Config::derive` checks only pin keys, and `Target::dial` uses the pin or resolved address as given. In `straumr-proxy/src/target.rs`, both `Target::at_path` and `at_address` refuse zero. A direct HTTP target can therefore reach the dial stage where a proxy target fails construction. This is a difference in admission, not a claim that a system accepts a connection on port zero.

Let the shared outbound endpoint constructor decide and use a nonzero destination port for network dials. Keep syntax parsing permissive and separate the question of a logical authority on a Unix socket. Cover explicit URL port, pin and resolver result independently.

# Proxies

## BUG-022 - A failed write leaves a password in doubt on a forwarded request and not on CONNECT

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**Two implementations decide whether a password write counts.** `Permit::poll_send` restores the previous pending flag on every returned error. `forward.rs::Watched::poll_write` retains the flag on error because a layer may already have taken bytes. Both count unwinding and preserve earlier short writes. The tunnel code relies on its stream's accepted-plaintext contract. Make the evidence explicit at the transport boundary and give one state transition the cases of definite zero, accepted and uncertain. Test the two adapters against the same table of pending, zero, short, error and unwind outcomes. Keep any stronger transport guarantee in its adapter and test it there.

**A connection-wide bit stands for a particular forwarded request.** `Watched`, `Admitted::authorize` and `Permit::drop` respectively set, reset and interpret one shared atomic. Correct attribution depends on finishing the previous exchange before arming the next and on the watched writer taking only that request while armed. Sequential consistency alone cannot express that contract. Give the stream an exclusive registration for the active request, detached on reply or cancellation, with an identity checked on removal. Test successive requests on one connection, including cancellation before the first write and after a partial write. This is an ordering dependency, not a demonstrated overlap in the HTTP/1 driver.

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

* `connector/leg.rs` routes credential writes through `Permit::poll_send` in `logins.rs`. It sets pending before invoking the writer and restores the old value unless the writer reports a positive count. A panic leaves pending set.
* `forward.rs` in `Watched::poll_write` sets taken before a nonempty write and restores it on pending or zero. An error leaves it set. `Admitted::authorize` resets that connection-wide flag and attaches it to the permit for a request with authorization. `Permit::drop` joins the two representations with an OR.
* `straumr-http/src/session/http1.rs` separately tracks head progress in `consume`, `write_failed`, `feed` and the final response handler. A write failure with head bytes left is MaybeSent. The HTTP engine also knows when the first response byte arrived, a different fact needed to decide whether a complete head was answered.

For an unknown password, with no earlier positive write, a nonempty first write returning BrokenPipe and no reply causes a delay on forwarding and none on CONNECT. A previous short write survives both paths. Compare `logins::tests::no_backoff_when_the_transport_took_nothing` (uses an error result) with `tests/network/forwarding.rs::a_login_is_in_doubt_once_the_stream_can_have_taken_it` (explicitly includes pending followed by failure). This difference has an observable cost on the next connection even when the same custom stream and login are used.

Give the permit one per-message record of possible delivery. Define the transitions for entering a write, pending, zero, positive, error, unwind and settled response once. I would retain doubt on an ambiguous failure and allow rollback on evidence that nothing was taken. If a driver can guarantee that an error took nothing, make that an explicit input. The distinction should follow the writer contract. Have the HTTP engine report progress through the exchange it already owns, including abandonment, so no other request can reset a connection-wide bit. Keep the separate response-start evidence for early replies. Exercise the same transition table with both adapters, including the cases in `each_request_of_a_connection_has_a_doubt_of_its_own` and `an_early_refusal_is_not_remembered`.

## BUG-023 - A back-off of a login is reported without being in force

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**A backoff can be reported without being armed.** In `logins.rs::Permit::drop`, `contain` suppresses a panic of the supplied clock. With an unknown login, `now` then remains absent, `not_before` becomes `None`, doubts increase and the closure still returns the calculated wait. For a positive wait the event `ProxyPasswordBackoff` promises a pause the next caller will never encounter. Keep unconditional turn release. Return a typed outcome from the state change distinguishing an installed deadline from an unavailable clock, report the latter separately and define what the next admission should do. A clock that panics on that read alone can check the event, wakeup and subsequent admission together.

## BUG-024 - An exhausted login is reported as one that the proxy refused

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**Exhaustion and rejection disagree across reports.** `Forwarded::response` maps both `LoginVerdict::Exhausted` and `Refused` to the same fresh rejection. `http.rs::Prepared::response` then derives `ProxyForward407.rejected` from that error, so exhaustion also says rejected. The diagnostics definition of `ProxyLoginExhausted` explicitly says the proxy refused nothing. `Entry::usable` likewise describes both as remembered rejection, although a concurrent success can lift exhaustion. Preserve the typed verdict to the reporting boundary and represent the two blocked reasons separately. Assert the event pair, error and later success in a stale-renewal test with and without refusals returned as responses.

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`Entry::usable` maps both a refused password and exhausted Digest renewal to AuthenticationRejected with remembered true. Fresh Exhausted and Refused also collapse in both HTTP paths. A caller cannot distinguish a renewal limit that an in-flight success can lift from a refused password that survives that success. `ProxyLoginExhausted` is a separate event, and `DigestCountExhausted` is yet another condition. Carry a block reason and whether it was just learned or remembered through `check`, admission, response and `ConnectError`. Keep provider denial and caller-supplied authorization distinct. `auth/nonces.rs` can replace spent/exhausted with Available, Renewed or Exhausted, eliminating the implicit invariant that exhausted implies spent used by `Entry::is_needed`.

## BUG-025 - A failure to make a tunnel blocking blames the connection to a proxy, also where there is none

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**A local conversion failure can blame a nonexistent proxy.** `connect_blocking` converts a failure of `Tunnel::into_blocking` into `Error::Io`, whose Display always says "connection to the proxy broke". The route can be direct and the failing operation can be local socket setup. `ConnectError` then describes a direct failure followed by a proxy failure in the source chain. Add a typed blocking-conversion error with the original I/O source. Test formatting and kind through both direct and proxied routes with a failing conversion seam.

## BUG-026 - The first use of the shared connector can fail although another caller has just succeeded

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**One process snapshot is first-use configuration.** `ProxyConnector::shared` takes the environment on first access. `shared_system` takes that snapshot even if root loading fails, retries failed root reads and pins the first successful trust configuration separately. Thus two settings can come from different moments. Furthermore, concurrent readers that miss `TRUST.get()` each do a fallible read before publication. A failed reader returns its own error even if another has published a success by then. The comment promising all use the first result overstates this. Keep the explicit resolver and policy path, expose eager initialization of the shared instance with a defined retry contract, and test competing success and failure with an injected loader and a barrier. A process test is still appropriate for the real singleton.

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

Concurrent initial callers can perform independent loads. One can return its own read error even after another has populated the cache, because `SystemTrust::new()?` precedes `get_or_init`.

## BUG-027 - The batch of NetworkManager profiles can lose profiles without a word

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**The NetworkManager batch can silently lose profiles.** `with_proxy` guesses the record layout by total line count, stops on missing lines and consumes separators without checking them. For two IDs and successful output `none\nauto\n`, it consumes auto as a separator and returns no candidate. This illustrates malformed output, not an observation of an installed nmcli. The method tokens empty, -- and none are repeated in `network_manager`. Decode one method enum, validate the entire batch against the supported layouts, then retry individual IDs under the original cutoff on ambiguity or return a framing error. Extend `missing_proxy_sections_do_not_shift_later_methods` with missing separators, extra lines, truncation and real empty sections. A single invocation also puts every UUID in argv. The output byte cap does not guarantee that the OS accepts that argument list. Chunk by a bounded budget and test ordering across chunks.

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`system/posix.rs::with_proxy` and `network_manager` independently recognize empty, -- and none as inactive. They agree on those tokens and both keep unknown methods visible. The batch reader also infers record boundaries from a total line count and can stop early on missing lines. Give both paths a Method decoder and return an explicit incomplete-batch result when profile alignment is indeterminate. Re-query individual profiles in that case. Retain the compact and full layouts already exercised in `system/posix/tests.rs`.

## BUG-028 - The password of a forwarded request is copied into buffers that nobody wipes

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`SecretBuf::into_header` transfers a wiping owner to a sensitive HeaderValue, and the inline pointer test verifies that handoff. On forwarding, `straumr-http/src/session/http1.rs` passes its bytes to `straumr-http-core/src/out/request.rs::Request::header`, which pushes them into the request fields. The serialized output is an ordinary Vec whose consume and clear paths drain or clear it. The original owner's wiping cannot cover those copies. This is outside the proxy buffer's lifetime guarantee. Carry a sensitive field through serialization and use wiping storage for the affected head through growth, cancellation and reuse. Extend the freed-memory check in `tests/wipe.rs` through an actual forwarded HTTP head.

# Server

## BUG-029 - A failure to turn off linger on an accepted connection is dropped

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Accepted TCP sockets lose the result of disabling linger.** Both `src/blocking/endpoint.rs` (`Source::accept`) and `src/web/runtime/listener.rs` drop the result of `no_linger`. The helper in `straumr-time/src/sockets.rs` can fail reading the option as well as changing it. It already handles the tolerated failure when setting an option on a connection that is over. A remaining error leaves the server assuming a property it has not established. Positive inherited linger can make close wait past the budgets, and the helper explicitly warns about nonblocking close on Winsock. This matters even for peers never given a slot. The test `no_socket_lingers` checks successful normalization. Make normalization part of constructing an accepted TCP endpoint shared by the drivers. Preserve a failure as a connection setup failure with its OS cause, distinct from a failing listener. Check both failure branches with a supplied option operation and forbid discarding this helper's result. Establish the policy on inherited listener options before accepting where possible.

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Accepted socket setup drops a real error twice.** `runtime/listener.rs::Listen for TcpListener` and `../blocking/endpoint.rs::Source::accept` both discard `no_linger`. The time crate already excuses a connection that is over when setting the option. The getter and other setter failures can still escape it. `TcpOptions::apply` does not retry linger. An inherited positive linger can remain, with a blocking close or a failed nonblocking close on Winsock as described by the helper. Keep this a connection setup failure, away from listener backoff. Use one accepted-socket preparation result, including for queued or rejected sockets, and test injected get/set errors through both drivers. A text rule can forbid discarding this helper's result.

## BUG-030 - A failed look for a disconnect counts as a disconnect in the callback server alone

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

**Disconnect probes.** `blocking/transport.rs::Conn::probe` maps zero and UnexpectedEof to ConnectionAborted and passes other errors through. `blocking/context.rs::Context::probe` then converts *every* remaining error after the life check to PeerDisconnected by kind. `web/drive.rs::Socket::look` uses `gone` for zero, retries Interrupted, and sends other errors through `failure::departed`, `Failed::wire` and `Failed::departure`. These agree on ordinary EOF and reset. A non-departure I/O error such as Other, or a TLS protocol error reaching the probe, becomes a peer departure in the callback API and retains its own classification in web. The callback loses the source. Also `Transport::owes` turns an error from `Channel::offer` into true, indistinguishable from output waiting for room, whereas `Socket::offer` propagates it.

Give the shared transport a probe result with input, end, no input, pending output and failure distinguishable. Use one classification of the error in `failure`. Keep discarding bytes versus keeping them in Ahead with the respective caller. A context may have to stop computation for any failed probe. Give it a way to convey probe failure separately from confirmed departure and retain the original error for the listener. Do not flatten the distinct question in `blocking::cut_off` of whether the upload completion can still answer after half-close. The distinction is exercised in `failure/tests.rs` and `../tests/cancellation.rs`.

## BUG-031 - A failure to reset the connection replaces the failure of the stub's reply

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**A secondary reset error can replace a primary failure.** `impl Final<&Endpoint> for Reply::send` stores the reply result, then uses `?` on `reset_on_close` before returning it. If both fail only the reset survives. Preserve the first failure and record the reset failure separately, or expose both from an explicit finish result. Test all four outcome pairs with an injected reset operation.

## BUG-032 - The in-memory exchange times out a source over HTTP/2, against what it promises

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**The in-memory timeout promise differs by protocol.** The exchange docs say no source times out or gets a heartbeat. HTTP/1 uses the default Runs implementation for Memory. HTTP/2 uses `h2/job.rs::Page::source` and `Page::patience`, which always build Patience from Config. Quiet checks deadlines on poll and can request a beat. Meanwhile Memory's `Stay::poll_wait` always returns Pending and sets no alarm. Time can be observed on another wake without itself scheduling that wake. Pass the driver's timing policy into the HTTP/2 job too. Check both protocols with zero silence, a manual clock and a source that alternates Pending and ready. Do not rely on a wall-clock timeout to drive this test.

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`drive::App::exchange` explicitly promises no source silence limit and no heartbeat. HTTP/1 uses the default `Runs` for memory, which reads directly and supplies no patience to `Joining`. HTTP/2's memory `multiplex` changes only the disconnect policy. `Conn::start` passes the configuration to `Job`, whose `Page::source` and `Page::patience` unconditionally construct timed reads. This includes reads of pending trailers and empty-source checks. The memory implementation of `Stay::poll_wait` always returns Pending and registers nothing.

For a concrete discriminator, use a finite asynchronous GET body that returns a byte immediately, with zero silence and ordinary head and write budgets. On HTTP/1 the byte can be read. On HTTP/2 with prior knowledge, `Quiet::poll` can return Silent before asking for the byte. For a nonzero budget a source that wakes itself after the deadline can also be judged late. A pending source gets no independent wake at the requested time, so enforcement depends on unrelated progress. A heartbeat can likewise become due on another poll. These are deductions from the paths, not results of a run.

Give `h2::Start` the same explicit source timing mode as the HTTP/1 runner and pass it to each job. An untimed source must bypass both `Quiet` and timed joining, including the trailer reader. Merely setting a large duration still leaves the heartbeat and clock machinery. Preserve the application's own request deadlines separately. Add the paired memory case alongside the existing live HTTP/2 heartbeat test in `../../tests/http2.rs`, including a source that goes Pending once and wakes itself.

## BUG-033 - Over HTTP/2, a head over a limit is reported or not by which limit it was

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`h2::Conn::oversized` calls `admit` and reports a head failure for Gone as well as Yes, skipping Full. `Conn::request` knows that a declared length exceeds the body limit before admission, but returns on Gone or Full before reporting it. The HTTP/1 engine refuses that declared length at the head, and `drive::http1` explicitly reports parse failures when `head(false)` declines the request. This is a difference in events even though no handler starts in any of these declined cases. Preserve the stream-capacity refusal as an explicit case. Normalize both HTTP/2 inputs to a head decision before admission and let a single match on decision and admission say what is reported, reset or answered. Extend `h2/tests/refusals.rs` to cross both kinds of over-limit head with all three outcomes.

## BUG-034 - A refusal over HTTP/2 that cannot be built loses the reason

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Two HTTP/2 error paths lose the local reason.** `Conn::hear` takes the expects flag before trying informational headers and ignores the send result. Its comment explains the already-final case. `Conn::refuse` converts failure constructing the decorated rejection head to End::Broken without keeping the head error. The earlier peer error describes a different operation. `Stream::send` then treats Broken as already reported. Match the expected obsolete interim response explicitly, retain unexpected engine errors and report failed rejection construction as a separate local failure. Test final-head races and invalid decorated responses. Require exhaustive conversion of the engine result. I did not establish that every error variant is reachable today.

*Design hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

`Conn::refuse` drops the error from building a decorated refusal head and installs `End::Broken`. `Stream::send` converts that to `Err(None)`, meaning the cause has already been told. The original request failure has been reported, but the response construction failure has not. In contrast, `h2/job::answer` converts failure to build a replacement head to an internal error with the usage error attached. I did not find evidence that normal decoration produces an invalid refusal. The error branch itself loses information. Give failed construction the actual error and reserve an already-reported marker for code that has reported that failure.

## BUG-035 - Vary gets Origin although it is covered already

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Vary and SSE have multiple owners.** `files.rs::Meta::plan`, `coding.rs::unavailable` and `compress.rs::compress_for` each establish variation by Accept-Encoding. Compression checks existing members and star, and copies all Vary fields into a 406. Files construct new responses. `App::decorate` always appends Origin even when already present, whereas `cors::preflight` writes its own list. `sse.rs::event_stream` produces the media type that compression separately recognizes. Give Response a shared Vary merge operation, use one representation refusal builder with optional existing variation, and expose the SSE essence from its producer. Test existing star, mixed-case duplicate Origin, composed CORS and compression, and SSE with the cache-control field removed. The independent heartbeat wire literal in the SSE tests is useful as a golden assertion.

*Design hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

`compress_for` checks all list members for a wildcard or case-insensitive match. `App::decorate` always appends Origin after `cors::permissive_origin`, which removes other CORS fields but leaves Vary. They already differ. A nested permissive app can add Origin twice, and an existing wildcard still acquires Origin. `cors::preflight`, `files::Meta::plan` and `coding::unavailable` start fresh responses and need no merge today. Put a list-aware vary operation on Response and use it for composition. Keep the preflight's three dimensions distinct from ordinary decoration. Test existing wildcard, mixed-case Origin, repeated lines and nested apps.

# WebSocket

## BUG-036 - A close that runs out of time while the output is ended is reported to nobody

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**A shutdown timeout can reach the caller with no WsCloseTimeout.** In `tests/async_driver/closing.rs::test_async_stuck_stream_cannot_hold_a_close` the stuck-shutdown case has already flushed the echo. `Driver::watch` calls `Connection::expire_transport`, which silently changes a drained connection to TimedOut because expiry while waiting only for EOF is ordinary. Then `Driver::shutdown` returns CloseTimeout directly for a pending or interrupted shutdown. Blocking `goodbye` has the same direct return. The event is emitted only by `Connection::give_up(GiveUp::CloseTimeout)`, which also ignores already terminal states. Distinguish waiting for EOF from failing to end output and record the deadline once at the transition that knows the difference. Add observer assertions for stuck write, flush and shutdown, repeated finish and normal EOF expiry. `tests/diagnostics.rs` currently checks engine expiry.

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

There is a separate reporting gap. Connection::give_up(CloseTimeout) emits a report, expire_transport can silently time out an already drained transport, and Driver::shutdown and goodbye can synthesize a CloseTimeout on a pending or interrupted final attempt without passing through give_up. Thus a successful handshake followed by a shutdown that runs out of time can yield a typed timeout with no corresponding WsCloseTimeout. Silent expiry while merely waiting for peer EOF is intentionally successful. Make the transition that first records a *failed* close obligation own the once-only notification. Check both delivery of a held Close followed by the error and direct finish, alongside tests/diagnostics.rs.

## BUG-037 - A close with two faults is refused for another one if the socket is just in use

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

tokio::Item::size dispatches Message into fragments, masked control headers, Close payload and prepared length. Connection::send, Writer::{send_message,send_control,close,send_prepared}, Queue::{write_fragments,frame_size,check_data_room,prepared} and queue_close make the encoding choices. Core::poll_admit exempts Close from send-ahead. Shared::reserve separately exempts Close from max_output and checks the reason. Writer::close validates the code and reason, and queue_close uses control headroom. Item::is_close repeats Message::is_close. The fragment calculator is already shared. The independent decisions are which representation and budget apply.

Wire sizes agree for normal items. The refusal **already differs**. On an otherwise open connection a Close with a reporting-only code and an overlong reason gets CloseCodeNotSendable from Writer::close. A contended start_send gets ReasonTooLong from Shared::reserve first. With only a bad code the reservation succeeds and a later sending operation reports the error. tokio/split's deferred_refusal_survives_a_new_checkout_and_resplit demonstrates that latter timing deliberately. The reservation also owns the caller's spare capacity, explicitly allowed by the module. A wire limit is no bound on that allocation.

Put an outbound plan in conn/send with a validated shape, exact encoded length and budget class. Compute it from immutable role and limits even during contention. Use it for reservation, admission and encoding. Keep send-ahead distinct from hard output accounting, which excludes trailing automatic bytes. Preserve a final live-state and room check when committing, and preserve the separate rules for echoing a peer Close. The agreement tests in async_driver/sink.rs and halves.rs are valuable but cannot force the next message kind to use the same plan.

## BUG-038 - After NotConnected, one driver waits for the last flush and the other does not

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Shutdown recovery has separate owners.** Blocking dial Stream and the generic Tokio core each remember `shut_already`, treat NotConnected as a reason to flush and preserve an earlier write failure. Tokio converts a pending fallback flush after a completed handshake to NotConnected. The blocking adapter keeps waiting under its bounds. A TimedSocket's raw half-close normalizes NotConnected immediately. The lower-level raw socket has no buffered flush to recover. Extract the buffered transition and make the waiting policy explicit. Run a common transcript of close, flush, interruption, pending, expiry and prior failure against both drivers. Preserve `Driver::departed`'s distinction between an OS abort and a wrapped timeout.

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

Driver::departed and said_goodbye already share the rule for resets, OS-coded aborts and missing TLS goodbye. But blocking::sealed's TimedSocket::shut_output treats NotConnected as success unconditionally. dial/blocking::Stream::shutdown and tokio::Core::pump each latch shut_already on NotConnected and try flush. Tokio converts a pending fallback flush after handshake_done to NotConnected, which departed accepts immediately. The blocking dialled stream waits for flush through output, which can return WouldBlock and ultimately CloseTimeout. A custom shutdown_with returning NotConnected goes straight to said_goodbye. These are different answers to how much evidence is still required after the socket says it has ended. The bare socket has no higher layer to flush, a material distinction.

Give each adapter a small transport completion state that reports clean, disconnected with flush unresolved, pending, or failed. Put the decision to stop waiting after both Closes in Driver. Exercise the same dialled Duplex returning NotConnected then a persistently pending flush through both drivers, with and without a completed handshake.

## BUG-039 - After a failed write, one driver still ends the output of the transport and the other does not

*Design hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

There is a second difference. Driver::end checks !conn.transport_broken() before goodbye. Driver::shutdown checks can_shut_down alone, and Connection::transport_end(Drain::Abandoned) returns true for a closed phase. After a failed first write with dirty false, finish can therefore poll shutdown on Tokio while blocking shutdown skips the callback. ending/tests::whoever_only_ends_the_connection_looks_for_no_answer explicitly supplies a pollable shutdown. Preserve any intended ability to end a broken stream as an explicit capability. Keep a poisoned transport impossible to call. Driver::abort currently enforces that by setting shut.

## BUG-040 - An empty port is normalized, sent, or refused as a host or as an origin, by where it comes in

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Empty ports get three treatments.** HTTP core's HostPort returns an explicit empty_port flag. WsUrl normalizes a trailing colon away, as its tests confirm. Direct write_request checks only parse success and emits the given spelling. AcceptPolicy with configured hosts rejects it in host_allowed. With any host, host_allowed returns early and permits_on_transport rejects it as an Origin decision, even before looking at Origin. This also changes the cause in WsRefused. Centralize the WebSocket authority normalization or refusal at the authority boundary, classify a disallowed authority as Host and test the URL, raw writer, host list and default policy together. Keep HTTP core's general parser independent.

*Design hunt, `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`WsUrl::read` normalizes an empty port to the default and omits it. `ClientHandshake::write_request` only requires `HostPort::parse`, so direct use with `a:` emits that spelling. `AcceptPolicy::with_hosts` refuses it in configuration. `host_allowed` refuses it for a restricted host list, but returns true first for unrestricted hosts. `OriginPolicy::permits_on_transport` then rejects it even under Any. Consequently the same invalid authority can be reported as Host or Origin depending on the list. Validate an opening authority once before either policy, give the host failure a stable attribution, and normalize URL defaults before constructing it. Use HTTP core's `Authority` or `OwnedAuthority` underneath. Do not merge host-list defaulting behind a proxy with same-origin defaulting from the origin scheme. They have different evidence.

# SFTP

## BUG-041 - The answer to the opening is accepted before the opening was sent

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**The opening reply follows a different timing rule.** `Session::receive_inner` saves the sent position at frame start. `accept` checks it against the request end, but VERSION checks only duplication and version. A new session can become ready with INIT still in `output()`. `awaits_reply` already knows the opening byte boundary. Decide explicitly whether to allow that sequence and make opening state and readiness follow the same rule. Test VERSION before, during and after INIT handoff, including split input. `tests/suite/wire/session.rs::only_version_three_will_do` sends other versions before consuming INIT and asserts only an error. Consume INIT and assert the exact violation there so a timing error cannot replace the version check.

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`Session::queue` assigns a frame end. `receive_inner` remembers the send position at the first fragment. `accept` checks the end against that position. `awaits_reply` applies the same comparison to both the opening and ordinary requests. But the VERSION arm of `receive_inner` checks only repetition and version number. A fresh session can become ready with its complete INIT still in `output()`. It can also start receiving VERSION before INIT is complete and finish afterwards. The two questions "can an opening answer still arrive?" and "can I accept this opening answer?" have different answers.

## BUG-042 - The blocking driver counts bytes as sent when it queues them, also for what an answer confirms

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

* `driver/tokio.rs::Pipes::poll_output` advances the session by bytes the writer took. `driver/blocking.rs::Shared::hand_over` advances it by bytes copied to an outgoing queue. Blocking `step` and `pump` do that **before** decoding even the input already in `state.received`. The reader stores bytes without the corresponding output position. `Shared::is_mute` later retracts to completed writes on failure. `stop_output` retracts to completed writes plus the current offer. Neither can undo an answer already accepted. `Client::die` even applies available answers before stopping output. Thus the position used to confirm a change can include bytes that the same driver would classify as never sent at shutdown. The public `take_output` contract explicitly transfers responsibility for every byte. The blocking queue can still discard its contents.
* Make output ownership, completed writes and the end of the current writer offer separate positions. Stamp incoming spans when read, before queueing or waiting for buffer space. Preserve the first span's evidence across fragmentation. A reply can race the return of the write that made it possible. Hold that case for reconciliation with the write result, distinguishing an unresolved offer at teardown from bytes still waiting in the queue. Use one frame-end predicate for INIT and ordinary requests, including the abandoned path. Keep idle progress based on completed writes and complete incoming messages. It answers a different question.

The fragment tests in `session.rs` and `tests/suite/wire/session.rs::a_request_cannot_be_answered_before_it_is_sent` exercise the position supplied to the core. `tests/suite/hostile.rs::a_blocking_session_respects_the_last_byte_offered_to_the_writer` exercises shutdown accounting. Neither establishes that the position at input arrival survives blocking handoff. Add deterministic contract cases for opening fragments, queued versus currently offered output, short writer completion and an answer followed by an end in the same read.

## BUG-043 - A small packet limit of the server leads to writes of one byte or to writes over the limit

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**The server's packet limit is advisory in places where the API sounds definitive.** `model::Limits` describes the longest message accepted. Only `Client::write_chunk` uses `packet`. It subtracts 1024 with saturation and raises zero to one. For a limit of 1024 this chooses single-byte writes even for a short handle. For a limit smaller than the framing it still offers a positive write. Other requests check only the local packet cap. `handles` is exposed but never used for admission. The server's incoming packet size need not bound outgoing DATA. Preserve that directional distinction. Make advertised versus enforced limits explicit, compute actual request room in the encoder, reject impossible requests before queueing and document the treatment of handles. Test small packets with several handle sizes, large path requests, zero fields and an exhausted handle allowance. The fallback test in `tests/suite/hostile.rs` and the payload decoder tests do not establish these properties.

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

The actual body budget belongs to `RequestBody`. The client's write estimate reserves 1024 bytes and then forces at least one data byte even if the stated packet budget leaves no room. The encoder enforces only the local maximum. A WRITE body costs 21 bytes plus handle length before data. A stated packet limit below even that cannot be respected by returning 1. For budgets above the actual overhead but below the reserve the result can instead be needlessly tiny. Other requests have no peer packet check. `Limits.handles` is exposed but unused. Separate advisory limits from enforced ones explicitly. Give the encoder a size calculation shared with a negotiated transfer plan, an explicit cannot-fit result, and a defined body versus frame unit. Do not apply a peer's inbound packet ceiling to outbound DATA replies by symmetry.

## BUG-044 - A listing without end is not stopped at the largest limits

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Listing progress can cease to be bounded.** In `client/paths.rs::read_dir_inner`, both the count and `max_entries + 2` saturate. For any of the largest three `usize` settings the comparison can never be true. Repeated dot entries consume no listing bytes and each answer is progress for idle time. There is no overall deadline by default. Even at ordinary settings the slack is a total scan allowance, so three dots alone can fit under a large entry limit. Express the actual rule as a checked remaining scan budget, returning an error on exhaustion even at the type maximum. Test the counter near its boundary without iterating to it. If two dots total is intended, count those separately. The existing endless-listing test uses 1000.

## BUG-045 - An error that names an ended session is given for a path while the session goes on

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Path validation has two meanings of a session error.** `Session::accept` checks the count for OneName and returns raw bytes. `client/paths.rs::name` turns an empty or NUL-containing value into `Error::Protocol { session: Some(...) }` without ending the session. `Error::session()` promises None for a call-only error. `tests/suite/hostile/paths.rs::invalid_atomic_destinations_and_server_paths_are_rejected` actually gets two protocol errors in succession from that same connection. Invalid listing names instead yield recoverable `UnsafeName`. Define typed validated path replies at one boundary. Either keep a recoverable path-result error without an ending session ID, or end consistently through the session failure path. Test the error, ID, usability, next request and end event together. Preserve the deliberate distinction between a path, a component and a local filename.

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`Session::accept` checks single-name cardinality for REALPATH and READLINK. Typed calls still return arbitrary bytes. `Client::name` validates later, collapses Empty and Nul to BadPath, and constructs a session-bearing protocol error while leaving the session usable. An abandoned reply never reaches that check. In contrast a cardinality error ends the session even for abandoned requests. `tests/suite/hostile/paths.rs::invalid_atomic_destinations_and_server_paths_are_rejected` actually uses the same session for both bad paths. This conflicts with the implication of `Error::session` that a reported session ended. The public REALPATH description also promises an absolute form while `RemotePath::new` admits relative paths.

Pick a single contract per success shape. Preserve recoverable bad path content as a typed operation error with its PathFault if reuse is intended, distinguish it from fatal malformed framing, and apply the same interpretation to typed Session calls. Return a SymlinkTarget for READLINK. Either establish an absolute-path invariant for REALPATH under the supported namespace or describe it as the server's spelling. Keep raw NAME decoding lossless.

`RemotePath::new` and `RemoteName::validate` agree on empty and NUL. `file_name`, `RemoteName::validate` and `read_dir_inner` know the dot components separately. Factor a borrowed component classifier with dot, dot-dot, valid and invalid outcomes. The listing can still count and skip dots, and temporary naming can require a real final component. `RemoteName::as_local` is a separate portability policy. Its Option<&str> loses both the proof and the reason for rejection.

## BUG-046 - The blocking driver can lose a last protocol error to an ordinary end

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

The rule in `src/transport.rs` has several implementations.

* Blocking `Shared::hand_over` inhibits new sends on either read end or write failure. `Shared::is_mute` corrects the session's sent count on write failure. `Pipes::is_over` checks drained EOF, then a failed writer with no outstanding complete request. Both `step` and `pump` use it. `Pipes::take_end` implements its own ordering of retraction, drained EOF, outstanding replies and examination of remaining input. `is_broken` answers the narrower question of whether new work is useful.
* Tokio `Pipes::poll_step` and `pump` independently turn a read error or empty successful read into an end, feed data, and handle Pending. Both then consult `is_over`. So does `take_end`. Here `is_broken` means no writer, and `finished` exempts normal shutdown in `is_over`. A read end is returned immediately to the client. There is no read-ahead thread.
* `Client::notice_end`, `looks_usable` and `guarded` use those different questions appropriately. `Session::awaits_reply` owns the test for a complete unanswered request. Even the script in `src/client/end_tests.rs` implements a version of the drain rule.

**There is a difference inside blocking alone.** With a failed writer, no reply still due and bytes in `received`, `take_end` feeds the bytes through the session before deciding. `is_over` can return true with those bytes still in the queue. In `step` the caller can find the queue empty, release the guard, and have the reader publish bytes before `is_over` takes the lock. In `pump` the reader can refill it while the previous batch is decoded. Even if `is_over` sees that the queue is nonempty, the mute branch can still declare an ordinary end. The distinction between a final protocol error and ordinary closure then depends on the path taken. The existing `what_came_before_a_known_end_is_looked_at` exercises `take_end` directly, leaving the other paths uncovered.

Make a shared transport decision with explicit results such as deliver buffered input, wait for an outstanding reply, continue, and end. Give it read state, write state, and the session's answer after correcting the byte count. In blocking, detach bytes and capture the state for that decision under **one** guard. Decode after unlocking. Establish a single point at which a batch counts as observed. Have step, pump and between-call inspection use that decision. Retain the separate question of whether to start new work. The drivers should differ in how they acquire observations and arrange another wake. Tokio can use one read transition with a caller-selected budget for step and pump.

## BUG-047 - At the deadline of a close, the two drivers prefer different outcomes

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**The two close paths choose different winners.** Blocking `close` checks write_failed before late, then `wait_for_process` checks enough before expiry. Tokio `poll_close` tests expiry before output or process observation on every poll. An exit already visible on the deadline wake can count as normal completion in blocking and as SftpShutdownTimedOut on Tokio. Specify precedence by phase in one decision function and run simultaneous failure, exit and expiry cases with HandClock. Keep the existing distinction between request failure and shutdown timeout.

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

The result flows from both implementations of `Transport::poll_close` to `Client::close`. A late shutdown emits `SftpShutdownTimedOut` and can return success. An output failure goes through `fail` and can return `Error::Closed`. These are observably different outcomes.

* Blocking `Pipes::close` samples the deadline, then gives `write_failed` precedence over that sample. Tokio `Pipes::poll_close` returns late before examining output state. A Tokio write error actually returned by a poll is handled in that poll. A blocking worker can publish an error independently. Those differences in available evidence matter.
* More concretely, after the writer is gone, blocking `wait_for_process` observes the child and tests `enough` **before** checking time on each wake. Tokio checks time **before** `Process::poll_end` on each poll. If the wait is already in progress and the next turn sees both an observable child exit and an expired timer, blocking counts the exit and Tokio reports a shutdown timeout. This difference needs no failed write.
* For last words, blocking `poll_failure` also uses that loop and Tokio checks time first. Both ultimately call `known_failure`, which observes again, so this ordering difference need not change the snapshot. Both choose `has_ended` for shutdown and `is_complete` for last words. That choice is repeated in the two close paths and two failure paths.

Put a `WaitGoal` and a pure decision over observed state and time in `process`. Define the tie explicitly, including what an already recorded failure means. I would keep a known output error, take an already observed completion, and prohibit initiating further output once late. Return `Shutdown::Finished | Expired` in place of `Result<bool, TransportEnd>`'s unnamed success bit. Use a hand clock and a scripted child to cover a wake containing both facts. The clock and diagnostics suites exercise waits and late shutdown, but ordinary single-event tests cannot pin this tie.

One related blocking state deserves a test. `close` sets `finish` only once session output is empty. `hand_over` refuses all of it once `read_ended` is set. If EOF becomes known during close with session output remaining, no further handoff can drain it and the writer can wait for `finish` until the deadline. This follows from the local state machine. I have not established a public call that reaches it after `settle_before`. Make that state either impossible at close entry or an explicit unsendable-output result.

## BUG-048 - An interrupted look at the process counts as its end

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**An interrupted wait has two meanings.** `process::observe` caches every try_wait error permanently, emits Wait and treats it as ended. Diagnostics' reaper `look` retries Interrupted and `look_at_all` retains that process. Pipe I/O retries interruptions too. Whether a real try_wait exposes one is platform-dependent. Share an observation result that separates retryable interruption, still running, gone and terminal failure. Exercise the existing injected look closure with Interrupted followed by success, including cancellation and a deadline so retries cannot monopolize a turn.

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

Blocking `Process::observe` and Tokio `Process::poll_end`, `Pipes::known_failure` and the child watcher all reach `process::observe`. It treats **every** error from the supplied look as terminal for observation. `ProcessFailure::has_ended` then prevents another look. In `straumr-diagnostics/src/process.rs`, `look` retries Interrupted for the reaper's initial and subsequent observations. These disagree if Interrupted reaches the boundary. The OS implementation of `Child::try_wait` may hide it. This is a difference in Rust policy, not a claim about frequency on any OS.

Own the classification of a single wait result alongside `is_gone` in diagnostics. Let each scheduler arrange another attempt for an interruption. Reuse the scripted interruption case from the reaper tests at the live observation boundary. Keep the stronger proof needed to give up ownership separate. A permanent wait error can end observation without proving the child gone. `retire` already uses this distinction correctly.

## BUG-049 - Auth::Key promises one identity and lets more be added

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Authentication promises differ.** `Auth::Key` promises just one file, but `template` deliberately excludes IdentityFile from the fixed set and `option` explicitly allows additional identities. The same option can also come from a trusted configuration. Give single-key and additive identity selection separate contracts, refuse contradictory options in single-key mode, and verify effective identities against a test peer that accepts only the second key. The fixed set, option formatter and authentication rules belong together.

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

Resolve a public contract discrepancy. `Auth::Key` says one file only. `SshConfig::option`, the exception in `set`, and `fixed_options_are_rejected_case_insensitively` allow additional IdentityFile entries. The test adds them to the default configuration. The exception also applies when a key was supplied. Choose whether the API promises one identity or an ordered list and encode that choice. The emitted argument list alone cannot establish which identity a particular installed program will use.

# Benches, fuzzers and shared test tools

## BUG-050 - The fuzz runner skips a target on an old pass although a later run failed

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`passed_before` looks past later failures to any matching old pass. A later failure on identical sources does not invalidate it. The key omits corpus, compiler and selected seed by design. The tests in `scripts/tests/test_checks.py` even require skipping a different seed. Distinguish reuse of source coverage from repeating a run, require resolution of subsequent failures before reuse, and test pass/fail/pass, indeterminate outcomes and changed inputs. Record the effective seed and build identity with the result. Currently the seed and per-mark counts are printed separately and lost from the durable row.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

**A newer failure can disappear from the scheduling decision.** In `devtools/fuzz-runner/fuzz_runner.py`, `entries` walks backwards but `passed_before` filters for successful rows before deciding which evidence matters. Suppose a clean 60 second pass is followed by a clean forced 60 second failure on identical sources. The next ordinary 10 second request walks past the failure and skips on the pass. Even a shorter failing run should invalidate that evidence. The previous process did exit unsuccessfully. This is about what the next invocation claims.

Use a run record with package, validated target, requested budget, actual seed, source identity, cleanliness, completion time and a tagged outcome. Fold records newest first for the same subject and equivalent sources. A witnessed failure blocks reuse of all earlier passes until resolved. Distinguish insufficient duration, interrupted infrastructure and uncertain source attribution explicitly. Decide separately whether to permit reuse after infrastructure failure. Keep the human log as a rendering. Today the table parser silently drops malformed rows, the seed is printed separately and the notes field loses it, and two clean endpoint observations cannot prove which tree was built if it changed and changed back while queued. Record the build input identity at the build boundary if it is to certify the run. The current source comparison also deliberately omits the compiler and local corpus. Name that narrower reuse policy.

## BUG-051 - The fuzz runner looks for an earlier pass before it checks the request

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`devtools/fuzz-runner/fuzz_runner.py` parses seconds with int, then consults passes before the engine enforces 1-120 or parses the seed. Zero or negative seconds can skip successfully on a clean matching tree, as can a malformed seed. Invalid explicit targets are discovered one at a time after earlier work. `short.py` indexes missing replay arguments, silently ignores extras and caps only the upper end. Use a shared validated invocation and target list before skip or launch, expose the Rust bounds to both wrappers and test invalid values with a populated log. Preserve the intentional 20-second debug cap and the explicit --again behavior for a different seed.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

**The run request needs validation before consulting history.** Python parses seconds as an unrestricted integer and keeps a seed as text. Rust's engine accepts only 1 through 120 and a u64 seed. A request for zero seconds can be reported as skipped on a previous pass, and a malformed explicit seed can go unchecked. Even a valid explicit seed can be skipped unless forced. Give the runner distinct requests for coverage reuse and deliberate reproduction. Expose the target inventory and legal budget from the engine, validate the whole invocation up front, and retain the engine check for direct callers. The 20 second cap of `short.py` is a separate debug policy.

## BUG-052 - A bench command with an unknown flag works first and refuses afterwards

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`main.rs` calls the family, then `Args::finish`. A valid invocation plus an extra flag can run a complete workload and only then fail. In particular `fixtures::generate` can replace the files under `--out` before rejecting the command. `sftp/transfer.rs` even checks the combination of target and direction after creating directories and possibly writing the source files. `server/load.rs` sets affinity before reading protocol, TLS and file options. Parse into an inert, fully checked plan, consume the remaining arguments and only then allow execution. Make the executor take that plan alone. Test that invalid invocations leave an empty output directory and never call a fake launcher.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

**Usage errors after side effects.** `main.rs` dispatches through the first family returning `Some`, runs the workload, then calls `args.finish()`. `fixtures.rs::generate` takes `out` and starts writing with `std::fs::write`. A valid output directory plus an extra misspelt flag can therefore replace files before the unknown argument is refused. Ordinary workloads can finish a measurement before the same error. Missing values at the pair syntax layer give exit 2, missing required flags inside a workload and unknown leftovers give 1 despite the stated usage contract.

Replace consuming a string map during execution with a closed command registry. A row names the subcommand, its options, build requirements, parser and executor. Resolve exactly one command, consume and validate everything, then hand an owned plan to the executor. Make duplicate spellings a construction error. Distinguish usage, unsupported build or host, peer failure, invalid evidence and I/O with source errors. Map to exit codes once. Test invalid fixture invocations against a prepopulated output directory and assert unchanged contents.

## BUG-053 - The instruments check smaller ranges than the front end does, and products can overflow

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`brokkr.d/benches.toml` explicitly requires the direct instrument to enforce the same ranges. There is real drift. In `benches-sftp.toml` idle sessions are 1-256, seconds 1-3600 and hold 1-600. `sftp/idle.rs::run` checks only nonzero sessions and reads the other two as arbitrary u64. In `sftp/ops.rs`, entries and held need only be positive while the front end caps them at 1,000,000 and 512. `pki/load.rs::roots` permits zero repetitions. The direct programs can build enormous vectors or start a process per session. `held * batches`, the extra request in rename and `size * files` in transfer can overflow, panicking with checks or reporting wrapped work without them. Use checked products and resource budgets before allocating. Test both boundaries, zero, one over and overflowing combinations through the actual option readers.

## BUG-054 - The percentiles of the benches mean different ranks

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

Equal percentile labels mean different ranks. With 100 distinct sorted samples WS `peer::percentiles` picks positions 51 and 100, HTTP client `Latencies::put` picks 50 and 99, TLS connect `percentile` picks 50 and 99. With two samples TLS p99 selects the first and HTTP the second. Server load uses a histogram and nearest rank with a bucket upper bound. Empty samples can give zero or no field. Define rank, empty behavior and precision once, retain the histogram's explicit approximation, and test 0, 1, 2, 99 and 100 samples. Version affected results. Bound the exact latency vectors by the planned sample count and a byte budget.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

For ordered observations of 1 through 10 microseconds, the exact sample implementations give the following results.

| Owner today | Selection | p50 | p99 | Empty |
|---|---|---:|---:|---|
| `http_client/stats.rs::Latencies::put` | nearest rank, one based | 5 | 10 | zero |
| `ws/peer.rs::percentiles` | floor of n times fraction, zero based | 6 | 10 | omitted |
| `tls_stream/connect.rs::percentile` | floor of (n - 1) times fraction, zero based | 5 | 9 | omitted |

`server/load/stats.rs::Histogram::quantile_us` uses nearest rank in thousandths and estimates with the bucket ceiling capped at the maximum. Keep the bounded histogram and label the estimate. The WebSocket helper also supplies handshake and first/last answer statistics. The TLS test uses 200 observations where its ranks coincide with HTTP's. Add tiny, even, odd, empty and exact-boundary samples. Put rank and empty-sample policy in one bench statistics module. A nonempty sample count and a quantile in thousandths can serve all four. Format microseconds directly instead of multiplying nanoseconds by 1000 to reuse `millis`.

## BUG-055 - One instrument takes the processor's tick for a hundredth of a second

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

HTTP client `Span::put_cpu` divides by 100 while server load reads AT_CLKTCK and common says the rate depends on the host. A different rate scales peer cores incorrectly.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

`common.rs::cpu_ticks` and `server/load/stats.rs::cpu_ticks` select the same two proc stat fields. `http_client/peer.rs` sends raw ticks and `http_client/stats.rs::Span::put_cpu` divides by 100. Server `cpu_seconds` and `thread_seconds` consult AT_CLKTCK via `tick_rate`. They coincide at 100 Hz. There is no evidence of a numerical difference on this host from this review. Put proc field selection, nonzero tick rate and conversion in a Linux measurement module. Send CPU duration or include the producer's rate. Keep raw ticks available for explicitly tick-labelled reports.

## BUG-056 - The idle sample of ws-idle can hold keepalives

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`ws/idle.rs` starts keepalive during serial connection setup. It waits another second, labels ten seconds idle, then counts thirty seconds as keepalive. A connection established more than about 19 seconds before setup ends can already ping in the supposed idle sample. The five broadcasts, six batches including echoes, 30/90 s timers, 90 s client waits and five expected timings are spelled at different sites including Lua. Arm or synchronize timers at a common epoch or count actual pings per interval and reject mixed samples. Test staggered starts and derive batch counts from one plan.

## BUG-057 - The broadcast time of ws-idle is zero if a poll sees the whole batch

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

That client's first-to-last broadcast time is obtained by polling a total every 200 microseconds. If a poll sees the entire batch, `first` is absent and the time printed is zero. Partial batches start at observation time. A total alone cannot show which connection got which update. Timestamp arrivals in the receiving tasks by sequence and connection, require one of each, and test a whole batch between polls, repeats and omissions. The server drops task handles, counts only opens, and treats receive errors like closure. The client also discards receive errors. Retain completion results and report the connection and stage that failed. Bound setup even when the child is alive.

## BUG-058 - The count of live bytes subtracts what was allocated before the measurement

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`counting.rs::record` counts before System reports success, unlike Heap and the benchmark allocator. Its live count subtracts every free on this thread. Allocate 64 bytes during measurement and free a 128-byte buffer from setup and live becomes zero while the 64 bytes remain. Cross-thread ownership changes also distort the figure. Define successful requests, signed net change and attributable live bytes separately. Test failed realloc, pre-existing buffers and cross-thread frees. Heap::begin reads current and stores peak separately, so concurrent activity can be lost. Require a quiescent start or serialized snapshot and a scoped fail_above reset.

*Design hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench; names of test crates are folders under `crates/`.*

`straumr-test-support/src/counting.rs` gives thread-local `Measured`, process-wide `Heap` baselines and raw byte counts similar numeric surfaces. `Counting` records before the underlying allocation succeeds and saturates live bytes on frees. Allocate 64 bytes during measurement then free a preexisting 128-byte block and the result is zero even if the new block still lives. This is neither ownership tracking nor a signed net delta. Give attempted allocation events, successful changes, net live change and high-water increase distinct names and types. A heap baseline should be a token owned by that measurement. Keep the control allocation that detects a missing allocator. The process-wide bench allocator has a different scope and counts reallocations separately.

## BUG-059 - The hand clock wakes and drops wakers with its lock held

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`clock.rs::Hand::advance` calls wake_by_ref under the hand mutex, while HandSleep poll and drop clone, replace or destroy wakers under it. A callback asking the clock for the time can block on itself. Follow test support `woken.rs::Word::tell`, moving notifications and old wakers out first. Test reentrant wake and destructor callbacks. The armed vector also doubles as the monotonically increasing sleep ID, retaining every past arm. Separate the ID counter and optional bounded tracing, and test a long cancel loop.

## BUG-060 - A failure of node is hidden by the next command in the Windows workflow

*Hygiene hunt, `tooling`; paths relative to `devtools/bench/src/` for the bench and to `devtools/fuzz/` for the fuzzers; test support, test TLS and family are `crates/straumr-test-support`, `crates/straumr-test-tls` and `crates/straumr-family-tests`.*

`docs/test-environment.md` lists Node 22.15, OpenSSL 3.6, curl HTTP/2 and OpenSSH requirements. The Unix inventory checks presence, and the workflows print selected versions. On Windows the final LASTEXITCODE after node and openssl belongs to openssl. A failed node can be masked there. Linux assumes /home/linuxbrew/.linuxbrew/bin/brew, macOS brew and Windows a particular Git usr/bin layout. Resolve or verify those paths, check every native exit immediately and test a failed first command followed by success. A capability preflight before the expensive suite should share the same check as a single test.

# Texts that say something else than the code does

## BUG-061 - The guide calls 4 MiB a bound on pending output, which it is not

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`docs/timeouts-and-errors.md` describes pending output as bounded at 4 MiB. `limits.rs::MAX_PENDING_OUTPUT`, `Connection::send` and `HANDSHAKE.md` specify the narrower rule. An empty queue can take one larger application write. The handshake is separate too. The large OCSP case in `tests/configs.rs` explicitly asserts a server flight over 2^24 bytes. A driver sizing buffers by the table will underestimate what `pop` can return.

Describe the nonempty-queue threshold, one-write exception and handshake scope in the table. If callers need bounded memory, expose a chunked send with a consumed count and a separate bound for draining handshake output. Keep atomic retry semantics explicit. Check the qualifying text in `scripts/check_tls_evidence.py`, which currently checks only the numeric row prefix. Test empty and partly filled queues separately.

## BUG-062 - The write bound of the TLS stream is called one record and can be hundreds

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`src/tls/limits.rs::DRIVER_WRITE_CHUNK` and `src/stream/drive.rs::send` say one record. The code accepts one chunk of up to `MAX_PLAINTEXT_FRAGMENT` bytes after draining. In `src/tls/conn/record13.rs`, `send_application_data` fragments at `outbound_fragment_cap()`. With a negotiated limit of 64, a full 16,384-byte write takes 261 application records of at most 63 bytes each, even before any control traffic. The byte bound still holds. The two comments would mislead anyone sizing a queue or estimating work per poll.

Define the promise once in plaintext bytes and refer to it from the driver. Test the accepted count, queued records and backpressure with a small negotiated limit and with the default. If one record is the intended contract, have the engine supply the current cap instead.

*Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`tls/limits.rs` describes DRIVER_WRITE_CHUNK as one record. `drive::send` caps plaintext at MAX_PLAINTEXT_FRAGMENT. The record implementations fragment again using `RecordSizeLimit::send_cap` in `tls/config.rs`. A negotiated limit of 64 leaves 63 bytes per TLS 1.3 application fragment, so 16,384 bytes can span 261 application records. The byte bound is real. The one-record claim is false. Name the unit explicitly and test the desired backpressure contract with a small negotiated limit.

## BUG-063 - External signing without a common scheme does not always fail the handshake

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`identity.rs::SigningKey::External` promises a failed handshake when no offered scheme matches. `opts.rs::EngineIdentity::negotiate` documents the distinction correctly. The TLS 1.3 client in `conn/client.rs` forms no signed answer on a miss. With optional client authentication the handshake can complete without a client certificate. The server needs a matching scheme to authenticate itself. Point the public contract at the role-specific behavior. Pair `tests/signing.rs::server_external_signing_rejects_disjoint_schemes` with optional and required client-auth cases asserting both completion and the peer identity seen. Prose accuracy still needs review.

## BUG-064 - A comment says that middlebox compatibility is left out, and it is there

*Design hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

The comment in `Client13::hello` says the rest of middlebox compatibility mode is omitted. `on_server_hello` still emits a dummy CCS. On the server `ask_again` emits one for a nonempty session ID and `start_flight` uses the complementary retry condition. `compatibility_ccs_follows_the_first_server_message` pins the latter behavior for both ID cases. Name the emission rule once per role and describe the actual wire behavior.

## BUG-065 - with_keepalive documents an argument that does not compile

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**The keepalive setter advertises an impossible argument.** In `connector.rs`, the rustdoc of `ProxyConnector::with_keepalive` offers both `None` and `Duration::MAX` to leave probes to the system. Its argument and the stored setting are plain `Duration`. Only the latter spelling compiles. Document the actual API and compile a doctest that disables it. The default of 60 s already comes from the HTTP socket owner.

## BUG-066 - The guide says that small and incompressible replies stay plain, and an excluded identity changes that

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**The guide already disagrees with compression.** The `web::Compression::min_length` row of `docs/timeouts-and-errors.md` says shorter known bodies stay plain and buffered bodies that do not shrink stay plain. Both decisions require identity to be acceptable. `compression_leaves_what_does_not_gain` even expects a gzip stream for zero bytes when identity is excluded. The row's 16 KiB is another copy. `straumr-family-tests/tests/settings.rs` checks the numeric minimum and explicitly ignores the level, gzip fields and callback. Check the cutoff and an exclusion case alongside that table. Prose still needs review. The test comment also says gain is never asked about when the client insists. In fact `gains` is evaluated first, so a typed body meeting the threshold can invoke the application predicate even when its answer cannot change the result. Gate that call on the negotiation outcome and assert calls with a counting predicate.

## BUG-067 - The guides say that every unanswered change is told as unconfirmed, and uploads are not

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**The guides overstate mutation coverage.** The crate README and `docs/timeouts-and-errors.md` say a sent, unanswered mutation yields Unconfirmed or CommitUnknown. `src/error.rs` and `reference/error-model.md` correctly carve out upload data and temporary-file operations. `send_data` uses ordinary tickets and an acknowledged prefix, and `ask` suppresses listing during atomic work. The plain `upload` helper discards its private checkpoint. Also the README lists pipelined `write`, while the shared public file method is `write_at` and waits for each chunk. Correct the public summary and show which API preserves progress. Hold it with compiled examples and scripted loss during an upload WRITE versus a file WRITE and an atomic rename. A prose review is still needed for the claims.

## BUG-068 - The comments on a raised GOAWAY describe neither the engine nor what is kept

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

There is stale reasoning in `straumr-http/src/session/http2.rs::H2Engine`. The comment on raised says the core installed the invalid higher GOAWAY. The core returns GoAwayRaised before assigning peer_goaway, and `server/tests/budgets.rs::a_refused_goaway_is_not_the_latest` tests that. The adapter filters out even the earlier valid value once raised. The pipe separately retains a previous value with goaway.or(shared.goaway). Decide explicitly whether the adapter wants the last valid observation or to invalidate confidence in it. The current comment describes neither the core's actual behavior nor what the pipe retains.

## BUG-069 - A comment says that two limits refuse nothing that the field list allows

*Design hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

`straumr-http/src/client.rs` says the derived compressed-block and continuation limits refuse nothing the list setting allows. The three quantities are independent. The same small decoded list can be divided over more frames than the continuation limit permits. The engine deliberately has separate limits. Describe them as separate constraints in the adapter too.

## BUG-070 - The README and guide of the error helpers promise more than there is

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Error documentation overstates coverage.** B/../README.md says Shown gives the kind of anything else. B/shown.rs emits `(not shown)` for an unknown non-I/O error, as its tests require. The README and guide also promise WithCauses at every crate root with errors. D/lib.rs defines `SetObserverError` under observer and has no such export. Narrow the claims or supply the uniform surface. Check a feature-enabled consumer import and use the tested formatting examples in the README.
