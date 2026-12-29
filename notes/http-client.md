# The HTTP client: calls, pool, sessions and transports

Work whose fix lands in `straumr-http`: requests and their replay, the pool and its dials, the pump of a connection, bodies, sockets, resolvers and the TLS of the client. Waiters and queues without a bound are in `waiting.md`, HTTP rules shared with the server in `http-protocol.md`.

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

# Calls, replay and redirects

## CLI-001 - A request carries decisions that were taken already, and copies them for a replay

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**The request carries decisions already taken.** `send_until` resolves total time and `follow` resolves redirect and replay policy before admission. `Request::again` still copies all three overrides. More specifically its `resume.clone()` can only copy None on the production path. Its only caller is `Admitted::again`, and `decode::Plan::prepare` already took the pin. The live pin is copied in the decode plan. The redirect constructor separately fills these fields with None. Split call options from a prepared hop and give only the latter a replay operation. Test resumed replay and per-request policy across a redirect and a stale connection. Keep the live pin and the per-hop head timeout.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`Request::again`, `Admitted::again`, `Admitted::sent` and `RedirectPolicy::next` each reconstruct a different subset of a request. `Sent` exists before dispatch and holds `Option<Body>` even though Some must itself replay. A zero-length reader is probed, replaced by empty bytes and exempted from stale replay with a local bool. It can now supply an empty redirect body. Preserve that distinction explicitly with prepared content variants for reusable bytes, verified empty reader and single-use stream. Encode Expect only for an upload. `session/http1::begin`, `session/http2::begin` and the exchange setup in session.rs currently decide whether to emit or wait for Continue from emptiness or the upload token plus the flag. They agree for admitted bodies. One prepared upload plan should supply the writer and timer, with protocol checks retained.

Split call overrides (total, replay and redirect policy) from immutable hop metadata and consumed upload. Keep one endpoint from `OriginHost`, derive the origin and the on-wire path from it, and pass the session a ready request. Presently the session takes both Request and OriginHost, while `Hop.origin` and `RedirectStep::Follow.origin` separately supply the pool identity. Keep an origin for pre-admission errors too. This removes repeated URL and plan copies and the eager header-map clone on a potential replay. Measure before promising savings. In particular the original request headers are currently returned via `session::Head` for redirect processing.

## CLI-002 - The state for a replay is copied before anybody knows whether it is needed

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Retry state is copied before eligibility is known.** `Admitted::sent` asks for a replay body even in manual mode. `Request::again` clones the URL and header map before discovering that a stream cannot replay. `Sent`, `Admitted::again` and the redirect literal each list the state that survives. Keep a shared immutable request description and acquire replayable body state before copying fields. Existing policy and replay tests can be supplemented with allocation counts for a pooled one-shot upload and a manual request. A compiler cannot tell whether a particular clone was useful.

## CLI-003 - A call, a hop and an attempt share variables

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`Client::follow` uses `after == 0` both for unrestricted pool age and for the one replay still being available. Reset on redirect, advancement on loss, the pooled flag from `acquire`, the probe flag and the optional clone in `again` jointly enforce the contract. `acquire` returns an anonymous `(Reservation, bool, Deadline)`. Its bool means taken from inventory. `Progress::begun` records actual earlier use on the wire, a different fact. A transport handed over before its first reservation goes through `ticket.connected` and returns false. Do not replace one fact with the other.

Use `Attempt::Initial` and `Attempt::Replacement { lost, newer_than }`, and a named acquisition with origin of reservation and connect end. Only an initial pooled attempt with an eligible body should produce a replay candidate. A successful redirect constructs a fresh initial attempt under the same call budget. Keep the floor derivable from the replacement and impossible to use as a replay counter.

## CLI-004 - The evidence of what was processed is folded in several places

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`Hop` actually spans the whole call. It keeps an optional current Progress, earlier live progress handles and already frozen lost errors. `Progress::evidence` folds redirects using maximum dispatch with at least MaybeSent and forces unprocessed false. `Hop::failure` separately folds lost attempts using maximum dispatch and conjunction of unprocessed. These are different contributions to one aggregate. `Hop::lose` deliberately records the current attempt alone. Preserve all three semantics.

Make session expose an attempt snapshot and put the fold in a call history with explicit Redirected and Lost contributions. Use a named dispatch join instead of depending on enum declaration order. Keep stream, reuse, GOAWAY and silent end on the last attempt only. Keep live handles until their final state can be observed, in particular after reader drop. `From<Unbuilt>` and `Error::of_dial` currently ask the session for `Progress::evidence(None, &[])` to mean nothing sent. Give that fact its own constructor. Separate unknown evidence from known unsent and distinguish dial-only from begun exchanges. The current independent options permit a stream without a connection and a reuse bit with no begun exchange.

## CLI-005 - Which fields may cross to another origin is decided twice

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`RedirectPolicy::next` admits only Accept, Accept-Language, Accept-Encoding and User-Agent with a non-sensitive value. `RequestPolicy::admit` independently lets the configured User-Agent return after leaving the origin if its value passes `can_forward_cross_origin`. That helper knows only the value. These agree today for User-Agent. Dropping the name from the list later would still allow the default back in. Have a field policy decide eligibility from name, value and provenance, used both for retained lines and defaults. Keep the sticky history of crossing an origin separate from the current edge, including on a return to the first origin. The existing tests for sensitive defaults on later hops and ordering of repeated lines are good constraints.

`Request::header` and `headers` already ask core's `fields::is_credential`. TRACE and HPACK consult the same underlying credential classifier even for a directly edited map. Preserve that independent enforcement. There is no reason to recopy the credential vocabulary in the client.

## CLI-006 - Several readers each walk a field that may occur once

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Singleton fields have several readers.** `resume::single`, `request::retry_after` and `RedirectPolicy::next` each walk the first two values. The consequences genuinely differ. Missing Location finishes handling, repeated Location refuses, unusable Retry-After gives None and missing acknowledgement Range means zero while a duplicate fails. Share a byte-level absent/one/repeated result and keep the interpretation at each caller. Test missing, repeated identical, repeated different and unusable text in each role. Keep entity tags byte-oriented.

## CLI-007 - The range of a pinned download is written twice, and offsets are plain numbers

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**The spelling of a pinned range is repeated.** `Request::range` formats an optional end and `Download::validate` separately formats the open-ended case for exact comparison. Both say `bytes=N-` today. Give the pin and the request one range formatter. Round-trip open ranges including the largest offset and keep tests that changing a pinned field is refused. The server's range-set parser and the upload acknowledgement dialect have different rules for lists and overflow. Do not conflate them.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`Request::range`, `Download::validate`, `Download::length`, `upload`, `probe`, `acknowledged` and `next_expected` exchange offsets, inclusive ends, complete sizes and next offsets as u64. Download renders an open range twice, first via Request and then by formatting a comparison. Those spellings agree. The comparison is intentional evidence that later edits preserved the pin. Generate both from a checked range. Use a checked nonempty span with a named exclusive end where the complete length is known, and retain support for an inclusive u64::MAX in general Range. Model a confirmed prefix separately from an earliest reported gap. The latter is not evidence that every later byte is absent.

## CLI-008 - A resumed download does not say which status it got

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Resume failures lack the observed status.** `Download::length` turns every non-206 answer into the same unit reason before a Response reaches the caller. A full response and a refusal become indistinguishable by status. Carry the typed received status and include it in the safe explanation. Test distinct outcomes for 200 and 416 without retaining response fields. Likewise `ResumeError::Multipart` claims several ranges when the check only knows the media type. Describe the observed media type and test the wording independently of body contents.

## CLI-009 - An upload in chunks can be changed after its construction

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`download` installs a private pin that `decode::Plan::prepare` consumes and validates. `put` returns an ordinary mutable request with Manual as a default only. Body, Content-Range and redirect policy can subsequently change independently. Give upload chunks and probes their own request intent if their construction guarantees are to survive edits. `acknowledged` takes only headers and treats missing Range as zero even if the caller supplied a different response status. Offer an operation on an actual 308 response that distinguishes an empty prefix, a confirmed prefix and a refusal. Keep provider-specific JSON gaps separate from HTTP byte-range syntax.

## CLI-010 - The size of a field name is a copy of a private limit

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**A private dependency limit is copied.** `Request::header` uses `u16::MAX` to distinguish a full representation from invalid syntax. The locked `http` 1.6.0 has a private `MAX_HEADER_NAME_LEN = (1 << 16) - 1`. The dependency gives one error for both. The 65,536-byte case in `error/tests.rs` checks evidence and absence of an InvalidRequest source. The explicit HeaderMap kind assertion there concerns `full()`. Classify a rejected but syntactically valid token as a representation failure, or isolate the unavoidable mirror in one adapter. Test both sides of the boundary against the dependency and assert the exact client kind, including an overlong non-token.

## CLI-011 - Fields are inserted in three ways

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Header insertion has three paths.** `Request::header` and `headers` repeat credential marking and map-full translation. `authorization` sets sensitivity and translates the same insertion failure itself. Consolidate checked insertion with replace/append mode, preserving the owned secret buffer. Public mutable headers also permit edits outside these helpers, so any invariant required of all admitted headers belongs at admission. Test single, repeated, pre-marked, edited and helper-built values through the same checks.

## CLI-012 - Building a request loses the cause of a failure

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Request construction loses safe detail.** `Request::new` discards the URL parse category. `query`, `form` and `json` discard the serialization error. The caller learns which operation failed but cannot inspect why. Keep the typed cause behind a redacted error, with a safe category where available, as response JSON already does with `InvalidJson`. Retain the Unbuilt evidence and test with a serializer whose text contains a marker. Neither Display nor Debug should quote it. The existing builder's first-error rule should stay.

## CLI-013 - The history of a chain is copied again and again

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**History grows with the caller's redirect cap.** `Hop::earlier` retains every prior Progress, `lost` retains whole replay errors and `follow` clones the hop into Response. `Progress::evidence` walks the earlier records and `Error::of` copies the loss list again. Manual mode is the default and enabled redirects have a finite cap. This is not unlimited growth under a fixed small cap. Move history into the response once and share immutable loss storage. Compact only finalized progress, since a pump may still update evidence. Test a long chain with delayed completion and check dispatch and the full lost-attempts contract before and after body failure.

## CLI-014 - The call as a state machine lives in one large module

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Move the call state machine out of client.rs.** Keep public client handles and the blocking wrappers thin. Give configuration derivation its own module, response reading its own module and call history a home beside replay and redirects. `Client::follow` currently probes readers, builds retry state, acquires, publishes evidence, processes redirect responses and assembles a decoder and budgets. Have an admitted hop produce a session submission and the continuation needed on completion. Let the continuation choose replacement, redirect or final response. Keep `RequestBuilder::step` as the single sticky-error adapter. Its forwarding methods already use Request's operations.

# Time and errors of a call

## CLI-015 - Cutoffs of the client's own clock can be refused, by driver and by handle

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Default clock identity differs by driver.** `clock.rs` caches one blocking clock, while both `Driver::Tokio.clock` and `session/home.rs::Home::clock` allocate a fresh handle. `send_until` checks Arc identity. Even a cutoff made on the same runtime fails on a default Tokio client. This is documented and the test for a spent Tokio cutoff supplies the same Arc explicitly. Give a bound client or runtime handle a cutoff constructor that uses its actual clock and share the driver clock selection implementation. Preserve strict identity for injected clocks. Test default same-runtime use, two runtimes, and different manual clocks. Runtime absence is a typed send error but direct Tokio clock acquisition panics, and send documents possible panic without time or I/O drivers. Provide fallible runtime binding where detectable and test those host configurations. A runtime existing does not prove both drivers are enabled.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`clock.rs::Driver::Blocking.clock` has a private static SystemClock. `straumr-time/src/system.rs::SystemClock::shared` has another. `session/home.rs::Home::clock` delegates for blocking and constructs a runtime clock for Tokio. `Driver::Tokio.clock` independently constructs one for the current runtime. `Client::send_until` uses Arc identity. A cutoff from SystemClock::shared therefore fails with InvalidRequest::Clock against the default blocking client even though `straumr_time::same_time` accepts the pair. The time crate's waits use that predicate. The HTTP documentation explicitly promises the narrower identity rule, so this is an API inconsistency, not an unexpected violation of that rule.

Use the shared blocking handle. Separate permission to compare instants from ownership of the timer driver. For compatible clocks, use `Cutoff::until` with the client's clock and the outer absolute end, then cap it. Simply accepting the outer handle can leave sleeps on another runtime. Keep rejecting independent pausable clocks. Test both distinct system handles and unrelated manual clocks.

## CLI-016 - Which timeout owns a result is worked out in several ways

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

For result precedence, `too_late/in_time` and `within_total` in client.rs both promote late failures via `Error::behind_total` and reject late successes. They differ for an existing TotalTimeout. The latter preserves it, the former can wrap it in another TotalTimeout when the total has expired. A custom connector can return that kind through `transport::held_to`. Separately, `in_time` keeps an actual failure after only the connect limit and `held_to` lets the connector report its own last failure. Those are compatible. Preserve the final connector poll, the single clock sample in `a_result_is_judged_at_one_moment`, and the distinction between a shared dial result and a given caller's expired total in `tests/driver/deadlines.rs`.

Use one call budget with a connect sub-budget and a result classifier taking the sampled instant. Carry the winning limit forward. `Cutoff::cap` already returns provenance, but picks Added on equality. HTTP gives total priority on equality, so encode that explicitly. `Spent::Deadline(end)` currently recovers ownership by comparing absolute ends. `of_own_limit`, `of_deadline`, `is_shared` and `behind_total` should be operations on a typed timeout, with connector-local, caller-connect and total distinct.

## CLI-017 - The kind of an error is mapped to events twice, and some branches cannot run

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Four diagnostic branches cannot be reached.** `Error::diagnostic` returns immediately for Limit, Truncated, TotalTimeout and TlsSetup. It matches all four again after examining TLS, DialError and Told. Nothing mutates the kind in between. Compute the base mapping once and grant overrides only to eligible kinds. Test priority using conflicting known causes. A compiler's exhaustiveness check alone does not detect these duplicates across two matches.

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

In `src/error.rs::Error::diagnostic` the initial match returns for Limit, Truncated, TotalTimeout and TlsSetup. The later match repeats those exact cases, including TotalTimeout in a group. Those later branches cannot execute today. Use one exhaustive mapping that decides which kinds permit source refinement. Test precedence with a conflicting dial or TLS cause. This is dead branch logic, not grounds to delete the variants. I found no evidence sufficient to call an entire scoped module, public feature or compatibility path unused.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`Error::is_timeout`, `Error::diagnostic` and `From<Error> for io::Error` enumerate the five timeout kinds. They agree on membership. Ping gets a distinct event and every timeout becomes terminal ConnectionAborted for readers. `timed_out_in` has a legitimate narrower concern, the two limits active during acquisition. `diagnostic` itself repeats the Limit, Truncated, TotalTimeout and TlsSetup mappings before inspecting details and again in the final match. They agree. Give each kind one exhaustive description with timeout category, terminal I/O mapping and whether the event is fixed or refined by a cause. Keep the fixed event precedence. The fallback in I/O conversion and the negative default of `repeats` currently require no review for a new kind.

## CLI-018 - The peer and the event of a TLS failure are chosen in several places

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`ErrorKind::of_tls`, `Error::from_tls` and `Error::diagnostic` split peer, certificate, extracted TLS detail and event. `straumr-proxy/src/http.rs::http_kind` delegates kind selection, but `http_error` independently reconstructs the proxy/origin event for an underlying I/O failure, and installs TLS detail separately. They agree on those peers today. Provide a single HTTP failure description for a peer and underlying error, which the proxy can attach to its own typed cause. Keep `DialError::diagnostic` as the existing shared dial owner. Keep truncation and total precedence over nested TLS.

## CLI-019 - A refused redirect finds its reason by a downcast

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`Error::invalid` and admission use typed sources, yet `RedirectPolicy::next` reconstructs an admission failure by downcasting only InvalidRequest. A ReservedHeader would leave Invalid with no reason. Initial admission already excludes reserved headers, so I found no normal redirect that introduces one. Make admission return a closed refusal enum covering request rule, reserved field and limit. Convert that directly to a public error or a redirect refusal. This makes adding a new reason a compile-time obligation.

## CLI-020 - An error combines parts that do not belong together

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`Error` combines public kind, a possible dynamic cause, `Known::Told` or TLS, optional stage and spent limit, call evidence and a private read bool. Its fluent setters can combine unrelated kinds and metadata. `connector_failure` has to strip another call's evidence. Make connector failures carry only their own cause, stage, diagnostic detail and timeout provenance. Attach the call context once at the client boundary. Preserve the distinction tested by `error/tests.rs` between an arbitrary io::Error containing an HTTP error and one produced by reading a response. Use a private reader payload or a typed conversion marker, with the public downcast contract explicitly decided. Preserve terminal I/O kinds and sticky failures.

## CLI-021 - A few errors still lose their meaning at the boundary

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

Keep the typed reasons in reason.rs and the redacted foreign-error behavior in shown.rs. The real gaps are string-only setting identity, the lost admission cause above, and `transport.rs::Target::dial` converting DialWait::Local to an io::Error sentence about a local permit or worker. The nested DialError::Local identifies locality but the waiting state has been erased. Carry the observed wait kind as a typed detail where available. Do not infer permit versus worker when the observer cannot tell. `retry_after` also collapses absent, multiple, unparsable and unrepresentable dates into None. A typed parse result would let a scheduler distinguish no advice from unusable advice while continuing to use core's RetryAfter parser.

# Settings

## CLI-022 - The errors of validation come from two sources and one is not documented

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**The validation contract differs from the implementation.** `Config::validate` promises `Invalid` with an `InvalidSetting` source. The final `self.connector.check()?` propagates an arbitrary client error. Even the built-in `Direct` and Unix connectors return `TlsSetup` with an I/O source. See `transport::tests::construction_checks_policy_without_calling_the_factory` for the constructor case. Document the two origins of failure, preserve the connector error, and run identical bad settings through validation and both fallible constructors. A common checked settings type could also avoid calling a custom check twice when someone validates and then constructs. A static check cannot promise success of a later factory call or file read.

## CLI-023 - One bad address pin is refused without saying which

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**One bad pin invalidates the map without identifying the entry.** The same `.all` reduces every error to `InvalidSetting("addresses")`. With many entries the caller has to reproduce the private predicate to find the problem. A fallible insertion API could return the rejected key to the caller and a typed reason with a text-free Debug representation. Test several valid entries beside one malformed one and check both retrieval and redaction. HashMap iteration order makes an ordinal alone unsuitable.

## CLI-024 - Constructors panic on a bad configuration

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Three constructor paths panic on configuration.** `Client::tokio`, `BlockingClient::new` and hidden public `BlockingClient::for_pac_script` repeat the same expect text. The first two have fallible equivalents. The PAC entry has none. The PAC fetcher constructs its own settings and uses an `Unchecked` connector, so I have no evidence that arbitrary script text causes this panic. Make construction fallible for every purpose and propagate setup failure through the fetcher's result. Enforce with the constructor signatures and a bad connector test. Keep infallible default construction only where validity follows from construction.

## CLI-025 - A refused setting is a text, and the limits of the core are lost

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`InvalidSetting(&'static str)` identifies the field only by spelling. `Config::derive` discards the reason supplied by the protocol builders. Give settings typed IDs with stable display paths and retain bounded reason categories. Use NonZeroUsize for origins, connections, per-origin capacity and H1 read-ahead. Keep zero valid for settings that accept it. Make `Settings` contain the validated policies the pool and sessions consume, instead of dereferencing to the unvalidated shape. `tests/driver/settings.rs` already distinguishes the boundaries.

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

`limits.rs` already distinguishes wire, decoded and buffered bytes. The driver limits still permit a stream count to be exchanged with a receive window, and an origin count with a byte budget. Use nonzero capacities for origins, connections and H1 read-ahead, separate stream and connection window types checked by the core, and an explicit URL budget with the minimum currently in `Config::derive`. Keep zero where it has meaning, including a zero collection allowance. For dials, use `straumr_time::tcp::Keepalive` at the point settings are compiled and a separate stagger setting with sequential and timed choices. Both raw durations accept MAX today with different effects.

The larger loss is in `client.rs::Config::derive`. Its apply macro throws away `straumr_http_core::InvalidLimit`, including setting, supplied, min and max. `reason.rs::InvalidSetting` exposes only a static path. One H1 byte setting drives header, trailer, chunk extension and interim checks. The path cannot say which check failed. Return a closed client setting identifier with a stable path projection and a cause carrying the original core error or a typed local constraint. Retain the outer field even when several core settings derive from it. A caller can then explain or correct a value without reconstructing the validation sequence.

`OriginHost::from_parts` and `from_url` likewise collapse scheme, authority, target, URL parse and changed identity into None. Return a small reason enum with no raw URL. Keep high-level mapping to `InvalidRequest` at admission. For dial reporting, the queued lookup timeout already has typed stage, deadline and Local evidence. Only the reason for that local timeout is prose. Carry a local lookup wait reason if callers need to distinguish it from a local I/O timeout. Do not infer permit versus worker from the current observer, which cannot distinguish them.

## CLI-026 - The options of a dial are taken apart and put together again

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**The connection options are decomposed and rebuilt.** `Config` carries resolver and keepalive, `ClientLimits` carries DNS and attempt delay, and `Client::acquire` rebuilds `socket::DialOptions` field by field. Its own Default separately picks the resolver and DNS fallback. They agree. Store one DialOptions in configuration and clone it into DialContext. A required field in that type forces review, and a recording connector can test that every override reaches direct and routed targets. The PAC fetcher's exhaustive config literal in `straumr-proxy/src/pac/script/cache/fetch.rs` is a deliberate second policy, with its own budget and redirect cap. Keep its exhaustiveness and test its exceptions.

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

`DialOptions::default` already describes the resolver, DNS permits, stagger and keepalive. HTTP splits these across `Config` and `ClientLimits` and reconstructs the options when building a target in `client.rs`. WebSocket `Dialer` holds the options together. The values largely share constants and `DnsPool::default` already owns the shared pool. The duplicated decision is which settings belong to one dial and how to assemble them. Give Config a DialOptions field and pass it whole. Keep a fresh diagnostic connection identity for each dial. Do not move the request's overall cutoff into reusable options.

## CLI-027 - A Unix path is checked at the first request and depends on the working directory

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`src/transport.rs::Unix::check` checks only TLS. `Unix::connect` converts the PathBuf every time. Empty paths, forbidden NULs and an overlong address pass Config validation. `tests/driver/unix.rs::an_unusable_unix_path_is_a_setting` constructs a client and expects the first send to fail. `socket/connect.rs::unix_address` collapses its own checks and socket2's length error to None. There is no way to distinguish the reasons. A relative name such as the accepted `a.sock` is resolved by the OS at each connect. After a working-directory change new connections may reach a different listener while pooled ones still reach the old one.

Make Unix construction fallible and retain a prepared address. Require absolute filesystem names or accept an explicit base directory and validate the joined bytes. Preserve Linux and Android abstract names separately, including embedded zeros. Avoid requiring that the listener already exist. Return a path-free reason distinguishing empty, NUL, relative and too long. Enforce with constructor and client validation tests, boundary lengths from socket2 on each OS, an explicit-base test and the existing Debug marker. A well-formed missing socket must still fail during Dial as the integration test expects.

## CLI-028 - Trust is loaded at the first request, also where there can be none

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`TlsPolicy::check` checks settings without files. Default policy runs `RootCertStore::configured` on first TLS use. With neither root feature there can be no source. With native roots the TLS crate samples SSL_CERT_FILE and SSL_CERT_DIR at load time. Different policies can observe different settings, a failed attempt retries on the next request, and clones keep the first success. The behavior is documented in `docs/tls-trust.md`. The HTTP code does not duplicate environment precedence. A plain HTTP application must still be able to start without roots. Custom factories legitimately require a target.

Expose an explicit startup mode that prepares required trust before returning a ready client, keeping disabled and lazy policies explicit. Use the existing preload mechanism and one TLS-owned source snapshot, with intentional reload by constructing a new policy. Test the root feature matrix, a failed source repaired between attempts, shared clones and independent policies. The existing tests inject loads at Configured and exercise cancellation well. Keep live host trust tests separate under the test-environment guard.

# Pool and dials

## CLI-029 - The order of openings and losses has several writers and conventions

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**The pool's sequence has multiple writers and two conventions.** `Pool::number` returns the old value, recall adds one for lookup, `Pool::lost` returns the incremented value and `session/pipe.rs::number` independently increments the same Arc for entry and retirement. Handing over a successful dial also calls `lost`. These depend on one ordering for replay, LRU and forgotten lookups. Zero has sentinel meaning. Give the shared counter a single allocator and a typed stamp, distinguish absence explicitly and define exhaustion there. Test interleaved checkout, loss, lookup, publication and handover with a stationary clock. Ban direct increments outside that type. No observed ordering failure is needed to remove these copies.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`Pool::number` returns the old atomic value, `recall` adds one for lookup, `Pool::lost` and session's `number` return the incremented value. Recency and event order work on their respective scales today. Separate lookup, recency and connection events with constructors on the sequencer.

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`client/pool.rs` filters connections in `of` with `opened > route.after`. `session/waiting.rs::Table::align` skips offers with `seat.after >= opened`. `client/gate.rs::sort_out` discards a completed dial with `finished.number <= after`. They agree, including equality. These are independent paths for immediate checkout, a later offer and handover. A disagreement could make the waiter wake for a place it cannot take.

Issuance is split too. `pipe::number` supplies `Entry::join` and `Shared::retire`. `Pool::lost` repeats the increment and is also called for a successfully finished dial in `hand_over`. `Pool::number` returns the pre-increment value for other bookkeeping and lookup code sometimes adds one. I found no ordering error in the three eligibility paths. Give the pool a sequence owner that issues typed stamps and a restriction of any age or strictly after a given stamp. All three paths should ask that restriction. Preserve the instant of retirement under the capacity lock and the single stamp shared by requests lost together.

## CLI-030 - Whether a connection is new enough is asked in three ways

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

Three expressions agree on strict order. `Origin::of` requires `opened > after`, `session/waiting.rs::Table::align` skips `seat.after >= opened`, and `client/gate.rs::Spot::sort_out` discards a finished dial with `number <= after`. They independently encode the boundary for inventory, offers and unclaimed transports. The events differ. An installed connection is dated by `Entry::join`, a completed handoff by `DialTicket::hand_over`, and a loss by session retirement or `Client::follow` when no retirement was recorded. Handoff calls the misleadingly named `Pool::lost` just to get a stamp.

Give these events a shared sequencer and a typed eligibility predicate used at all three sites. Preserve the stricter check before handoff even though installation will assign a later stamp. Keep the sequence independent of runtime clocks. The paused-time tests in `client/dial/tests.rs`, `client/pool/tests.rs`, `session/waiting.rs` and the late observer in `tests/replay.rs` exercise distinct paths. Add equality at the boundary for each.

## CLI-031 - What forgets a route can touch another origin

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`forgotten` is a pool-wide high-water mark. Eviction in one origin can suppress learning an older outstanding answer for an unrelated absent path. This is conservative and can cause another lookup. Document the trade in the cache owner and test cross-origin eviction.

## CLI-032 - The number of dials is a count of references

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Host occupancy is an Arc ownership convention.** `Origin::dialing` subtracts one from the strong count of `pending`. Every extra clone counts as a dial and `DialTicket::connected` drops its clone after inserting the entry under the pool lock. A bookkeeping clone would change admission. Use a non-cloneable pending permit minted by the origin and consumed by publication or cancellation. Assert occupancy across cancellation, handover, failed spawn and success. The existing pending-dial test is a useful base.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`Origin.pending` counts tickets by strong references minus one. Replace the freely cloneable unit Arc with a non-cloneable pending lease whose lifetime covers handoff and session startup.

## CLI-033 - The safety of a lock depends on the order of declarations

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**A lock invariant depends on parameter and local declaration order.** `Pool::take` explicitly relies on `origins` dropping before `spot` on early returns because Spot drop wakes callers. `enter` also declares the waiter before the guard. Ranked locks check executions but cannot enforce declaration order. Have the locked operation return a decision and let an outer owner of the spot and waiter handle it after the guard's scope. Exercise reentrant wake on reuse, both full limits, cancellation and failure with the debug lock checks. I found no explicit await across the origins guard.

## CLI-034 - Who holds a turn is checked apart from its use

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Turn ownership is checked separately from its use.** `Spot::look` returns a tag. The caller then follows a convention about which spot can `sort_out`, `take_over` or `finish`. These operations themselves take a Spot without checking the turn. `CLEARING` is a synthetic caller ID, and the take-down sequence of reserving the turn, dropping outside the lock and passing it appears in both Attendant polling and Spot drop. Model clearing explicitly and issue a turn token required by handover operations. Have one cleanup guard finish clearing. Retain tests for late arrivals during teardown, parked callers, panicking drops and runtime loss.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Rewrite the dial handoff around ownership transitions.** The current graph runs from Pool to Gate to Finished to DialTicket back to Pool, and through a weak Driven to a Job with a ticket and optional Spot. The code breaks concrete cycles with weak links and type traversal with Driven and Pooled. `hand_over` must take the spot out before parking a ticket, and `admit` manually puts another back. Split a transferable connection lease from the turn guard. Park only the lease and transport together, never the guard. Represent clearing as a gate state instead of turn ID zero. Have a turn grant authorize finishing, failing or taking over. Make expiry and freshness part of the take operation, retaining early disposal before capacity checks.

## CLI-035 - Two pollers of one dial have the same steps

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Dial completion policy is split by poller.** `Dial::help` and `Driven::poll` both take Stored work out, poll with the same bell, put it back on Pending and unpack the job on completion. The helper catches panics and uses discard, the caller propagates and drops directly. Those differences are intentional. Centralize ownership transitions and leave the panic and delivery choice explicit at the boundary. `Helping` currently has to be forgotten on Pending and calls lost even after normal settlement, where settlement suppresses the duplicate. Use a disarmable guard and test exactly one outcome and event through both pollers. Keep `Driven` and `Pooled` as boundaries for compiler Send traversal, as documented and guarded by `tests/send_depth.rs`.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**One transition for polling ownership.** `Dial::help` and `Driven::poll` both check out a stored job, clear readiness, poll it with Bell and return it on Pending. The caller can poll without a readiness signal and takes the result directly. The helper waits for the offer, catches unwinding and publishes a handoff. These differences are real. Factor exclusive checkout and completion into one state machine with a poller role. Keep wake-during-poll, cancellation while Out, panic delivery and destruction outside locks explicit. Preserve work-before-ticket, transport-before-slot and slot-before-turn release. The field order and `Spot::drop` are currently part of that protocol. Keep the Send boundary and `tests/send_depth.rs` until a replacement proves equivalent.

## CLI-036 - Routes, scheduling and transports of the pool are one piece

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Separate route memory from pool scheduling.** Extract the bounded cache with its lookup and forgetting protocol, keeping origin eviction and cache changes atomic under the pool lock. Group gate and waiting references with the route they coordinate. Preserve shared per-origin capacity and global slots. Make route selection produce one typed demand consumed by recall, checkout and admission. Leave transport polling outside the pool.

## CLI-037 - Test conveniences reach production signatures

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Test convenience reaches production signatures.** `From<RoutePartition> for Way` and the generic `impl Into<Way>` on checkout support tests supplying a bare partition. The only production caller in acquire constructs Way explicitly. Move the shorthand into the test harness and accept Way directly. Similarly `RedirectPolicy::followed` and `left_origin` are accessed only inside their module and its child tests. Make them private. Signatures and module privacy enforce both. The tests themselves are live.

# Sessions

## CLI-038 - A prepared upload is not a value, and its facts are found again

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`body.rs` stores a crate-writable `Option<u64>` beside private `Source`. Byte strings have their own exact length. Streams may have a declaration, including zero, or no declaration. `is_empty` means empty bytes. A stream declaring zero still owes a read. These distinctions control TRACE admission, resume eligibility, whether to acquire a connection, redirect replay, stale replay, framing, Expect and when to mark the upload complete.

`Client::follow` currently remembers the origin of an empty body in a local `probe` bool while replacing that body with `Body::empty()`. The result may be replayed on redirect but cannot qualify the original attempt for stale replay. `Admitted::sent` must be called after the replacement. The type accepted by `Reservation::start` still permits an unprobed stream. `Exchange::new` then replaces the body a second time to move its reader out of the request.

* Put the declaration inside the stream variant. Derive byte length directly. Make preparation consume the body and return empty with provenance (supplied or verified), nonempty shared bytes, a stream with positive declared length, or an indefinite stream. Keep the zero probe under the total deadline before acquisition. Preserve the documented difference in panic handling between that caller-side read and a pump-side read.
* Let the prepared value supply the replay choices and a borrowed framing description to both engines. Move the reader into the exchange with a successful admission. Split request metadata from the consumed source so no dummy body can be replayed. Keep the original stricter resume check on the supplied request.

## CLI-039 - The rest of an upload is counted in several places

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

**Upload length.** `Checked` tracks bytes read and withholds the last byte for the EOF probe. `Exchange::poll_upload` tracks bytes accepted by the wire and infers finality again. The protocol cores check their own framing. Partial writes and independent core callers require distinct counts. Make the checked reader produce a final-chunk indication retained across partial sends, with the core still checking its contract. Exercise every split around the last byte, unknown lengths, multipart parts and zero-length preflight. Keep the separate preflight because an empty request can be complete before any upload poll.

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`Checked` uses `left` plus `last` and substitutes an empty reader after its final probe. `Exchange` uses a second `left`, a vector, `pos`, `read` and an optional token-reader pair. The counters measure different things. One counts bytes obtained, the other bytes accepted by the engine. Have the checked producer return a block with an explicit finality and retain the unsent suffix with that finality through partial sends. A declared final byte stays withheld until EOF is proven. An indefinite source can finish with an empty final block. Preserve the core's independent framing checks and multipart's checks of each constituent.

## CLI-040 - Three different ends of an exchange have similar names

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

In `session.rs`, `Exchange.answered` means a final head was accepted, `pipe::Record.answered` includes interim and rejected answers, and `Record.answering` records partial input. `Record::unprocessed` and `Progress::loss` deliberately use different evidence. For example, partial input alone rules out silence but does not set the complete-answer flag. Calling all of these "answered" makes a future change to retry semantics too easy.

Use a monotone observation enum (nothing, partial, head evidence) for the record and a separate awaiting-final or final-with-status-class state for the exchange. Carry a peer assurance only from the H2 reset event that supplies it. Replace `Failed { error, refused: bool }` with distinct rejection and reset outcomes. Preserve the distinction between an invalid head, a peer refusal, and local proof that nothing was sent. `Loss` should expose the evidence that justifies a replay decision, with private construction. Keep `client/policy.rs::repeats` responsible for method and error eligibility.

Separately, `WriteSpan.end == None` covers both an end that has yet to be queued and one already reached. `tail` can be positive after `upload` disappears. `stopped`, `cut` and `success` decide whether the caller sees a successful status followed by an upload error. Use an upload state with producing, final bytes queued, stopped with reason, and transport-complete cases. Give the write tracker explicit first-byte and final-byte markers in the shared output, including a distinct no-body case. Keep the tracker alive after removal from `active` when it can still learn something. The preface, control frames and another stream's bytes must never count as the first byte of this request. A bodyless request is upload-complete before its head is dispatched.

## CLI-041 - Jobs, waiters and claims are plain numbers

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`pipe::Job.number` starts at zero, is assigned at push, becomes `Queued.number`, crosses `Engine::prepared` and `Ready::Only`, and selects `Through.next`. Introduce a connection-local job ID assigned by enqueue, with an unnumbered submission type. A prepared forward request should carry that ID through authorization. Today `Through::authorize` discards the number and relies on the earlier queue selection.

`waiting.rs` uses `u64` for waiter identity, opening order and loss order. `Claim::Waiter` carries a reference but `Waiting::take` compares only its numeric ID, which starts afresh per table. The pool supplies the route association today. Bind the claim to its table and verify that association at consumption. Use distinct waiter and pool order types. `slots.rs` can also retain the original type of `ClientConnection.id` instead of extracting integers for both tables.

## CLI-042 - A slot can be waited for by nobody, and served without being held

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`Slot::wait` returns a `use<>` future holding the table and numeric ID. If the slot disappears before that future is polled again, the ID is in neither collection and the future returns pending without registering a wake. Multiple waits can also overwrite the single waker. `Slot::serve` silently does nothing if the ID is absent from held slots. `client/dial.rs` currently keeps the ticket beside its work, checks `granted` and starts the connector after the wait. That discipline lives in the caller.

Have a queued claim resolve into a granted slot, with only the latter able to serve. Move the claim into the wait or return a terminal cancellation when its owner disappears. Test cancellation on either side of transfer and make double serving impossible with a consuming method.

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

A `Slot` can be queued, granted, or serving. `wait` returns a detached future with no lifetime tie to the slot. `serve` silently does nothing if the slot is absent from `held`. Split a pending claim from a granted slot, and require a grant for launch. Account for the concurrent dial owner that needs a separately pollable wait handle. A cancelled claim should have a terminal outcome for that handle. I found no production caller that deliberately serves a queued slot.

## CLI-043 - Two instants and two deadlines can be swapped

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`Reservation::start` takes adjacent connect and total deadlines. `Engine::tick` takes adjacent instants sampled before and after work. Give the former named fields and pass the latter as one poll interval. `Session::judge` uses the earlier sample to judge the peer and H2 uses the later one to grant a new ping its full time. Swapping them compiles. Make a timed cause carry its deadline through selection instead of minimizing a deadline separately from its reason.

## CLI-044 - A caller cannot tell why the source of a body failed

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`BodyMismatch` and `DecodeError` already give callers useful typed causes. Preserve `Missed` as a private provenance boundary so an arbitrary reader cannot manufacture a client length verdict. There is a gap beside it. A pump-caught panic becomes a private `body::Panicked` inside an I/O error. A reader over-reporting its count becomes plain `InvalidData` in `Guarded` or `Apart`. Through `Error::request_body` a caller cannot reliably distinguish these client observations from a reader's own Other or InvalidData. Expose a request source failure with panic, impossible count, length mismatch and foreign I/O variants. Keep the foreign cause and never interpret it as evidence about this HTTP exchange.

## CLI-045 - Decoding finds its cause by downcasts

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`decode::Decoded` has to downcast an I/O payload to the client error and then its source to `DecodeError` to decide whether to report a rejection. Anything foreign becomes corrupt or early EOF by I/O kind. Express codec failure, input failure and local decoder failure separately at the adapter boundary. Map once to public error and optional diagnostic. Keep text conversion outside the content decoder. A wrapped transport failure and an incomplete coded representation have different owners.

## CLI-046 - Whether a connection was used before is counted twice

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`H1Engine::begin` advances `served` and captures `reused` for `feed`. `Session::admit` separately calls `Capacity::begun` on success to derive reuse for `Progress::begun`. `Capacity::served` reads the same capacity count for refusal and settling policy. The two histories agree for successful starts today. Have admission supply first or reused from one committed count, with a failed begin consuming no ordinal. Keep checking input against the head's own dispatch in H1. The proxy needs the write position at the start of the particular answer, which whole-request dispatch cannot supply.

## CLI-047 - That a response is over at its head is worked out twice

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`straumr-http-core/src/parse/interpret.rs` normalizes zero length to no framing. Core `body.rs::Decoder::start` and `H1Engine::poll` independently classify None and Length(0) as immediately done. The adapter sets `bare` and `response_end` polls again to prove the predicted end. The predictions agree. That last poll is a useful check. Expose immediate completion from the initialized core decoder, or make the core head event carry it. Keep the excess-input and reuse checks before publication. H2 has its own wire fact, END_STREAM, and can legitimately keep a bodyless head open.

## CLI-048 - What releases a wait for 100 Continue is decided in many places

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

H1 core `write_request`, `ReqWrite::resume`, `ClientConn::send_body`, the finalization path and the response parser implement waiting, release on 100 or a started upload, and refusal on a final head while waiting. The session derives waiting in `Exchange::new`, marks timeout in `Session::tick`, releases in `drain` and `poll_upload`, and classifies a final answer in `Exchange::head`. H1 and H2 begin also independently decide when the header applies. The common H1 cases agree. Overdue means permission to try, while a reader still pending has sent nothing. H2 can also accept zero of a nonempty block. Neither is sufficient evidence to release the wait.

Give the prepared upload one Expect decision. Use a common core transition for waiting, continued, started and declined, with the client's timer only granting permission to attempt a send. Alternatively expose the H1 transition as an event and use the same transition type in the H2 adapter. Keep the separate client policy for an unsuccessful final status after sending has begun. The core's refusal of writes after decline is a deliberate check.

## CLI-049 - What counts as an answer is listed twice for each protocol

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`H1Engine::poll` classifies events once for the `seen` callback and again for translation, plus a separate non-UnexpectedEof error path. `H2Engine::poll` lists Response, Informational and Rejected before matching those events again. Both count interim and final heads, including a head whose conversion fails. Their other cases reflect different protocol events. No contradictory outcome found. The H2 control wildcard makes it possible to add an event without deciding its evidence.

Return observation and disposition together from each translation arm, including an observed connection failure. Use a closed client event projection in core if the shared event enum needs to remain extensible. Require an explicit decision for control events. Record observation before any fallible proxy response hook or header conversion can lose it. Keep `receiving` for partial input and retain the core's assurance on resets. This is where the exhaustive pattern of 80782dea buys more than an agreement test.

## CLI-050 - Unknown events and one status are treated differently by the two protocols

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

**Status and fallback policy.** HTTP/1 produces `h1::status::CONTINUE`, then `Session::drain` compares with literal 100. Use the core constant and lint raw status comparisons in the adapter. HTTP/1 maps an unexpected client event to an invariant while HTTP/2 treats every unlisted event as control, including future variants. Explicitly list ignorable control events and make unknown ones observable. Test both adapters against a shared event matrix. The non-exhaustive dependency boundary still requires a fallback. Similarly retain the original core error in the bare-head `response_end` check where `matches!` currently collapses an error and an unexpected successful event.

## CLI-051 - The pipe publishes one observation in two atomics

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`Hold::poll_read` removes bytes under the pipe lock, adds to `released`, then stores the new `buffered`. `Session::tick` swaps out released credit and `Exchange::patience` checks both independently. The order matters when the last buffered byte is taken at the idle deadline. A zero buffered count must come with either pending credit or a refreshed timer. Sequential consistency orders the operations but does not encode that obligation. The fields are writable from the whole session module. Buffer length is also copied on `Delivery::data`.

Give the pipe exclusive ownership of its counters and expose a drain operation and one coherent idle observation, preferably using the already locked buffer for the snapshot. Keep engine calls and wakes outside the lock. Model interleavings of final read, tick, delivery and judgement and assert conservation of credit and absence of a premature idle failure. Retain the existing deadline and small-read tests.

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

Move the byte queue, waker registration, credit and terminal publication behind producer and consumer halves. Expose a credit drain and an idle-eligibility query instead of raw atomics to the session. Preserve the ordering in `Hold::poll_read` that credits bytes before exposing an empty buffer, and in `Delivery::finish` that releases the lease before waking the reader. Group `Progress`, its snapshots and the write tracker under evidence. Keep disposal of caller-owned objects outside locks and after the slot can be reused.

## CLI-052 - Stages, leases and teardown rely on an order spread over several types

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`Shared::settle` accepts any target stage and replaces the previous one. `leave_wire` reads the stage first and takes the stage lock again via `settle`, relying on every writer also holding the matching capacity lock. `Hold::drop`, `Lease::drop`, `Shared::refuse` and `Job::reject` split accounting and publication. Both refusal functions record `NotSent`, masked by first-write-wins in `Progress::finish`. Rejection after engine admission needs that evidence too. Normal delivery explicitly drops the lease before publishing. Unwind depends on the declaration order in `Delivery`. Similarly `Pump` relies on field order for line, socket, session, slot and deferred drops, plus `Pump::drop` for the proxy turn.

Make the stage transition API accept events with an exhaustive legal transition table and return the wake, evidence and disposal work that must follow unlocking. Bind it to the owning capacity. Give queued and admitted refusals one evidence operation. Represent ordered teardown by an owning guard used by both completion and drop. Check all transitions against used and lease counts, including cancellation before enqueue, during admission and after delivery. Extend the existing release-before-wake tests to teardown during unwinding. Lock ranks alone cannot enforce these orders.

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`session/pipe.rs` contains three distinct lifetimes. The pool and pump share capacity and the admission queue. A caller and producer share a buffer until the caller lets go. Progress may outlive both while departed output is written or redirects accumulate. Give each a module and a narrow interface.

Keep `Shared::settle`, reservations, expiry, idle permits, retirement and queue removal under the same capacity lock. Replace arbitrary target stages with named transitions that return the effects to perform after unlocking. The current arithmetic assumes no transition back from Free and no second acquisition of a wire lease. Keep `Line` responsible for breaking the queue ownership cycle on task loss. Preserve the distinction between `used` and `leases`, and between `leaving` for slot replacement and `drained` for pump exit. A draining connection with outstanding leases illustrates why those predicates differ.

## CLI-053 - Interrupted calls and shutdown are handled at many places

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`pump`, `Session::write`, `flush`, `goodbye`, `farewell` and `body::Blocking` separately classify interruptions, dispose of errors and decide when to poll again. A put-off read must preserve uncertainty about silence. A blocking upload retries after yielding. A fallible chunk stream promises that an error ends the exchange. These differences must survive consolidation. `plain` strips shutdown errors down to kinds and both shutdown paths silently end on terminal errors. The retirement event already went out, so it cannot tell whether the close or final GOAWAY got through.

Use a common interruption classifier with contained payload disposal and explicit phase-specific actions. A bare substitution of `straumr_time::poll_again` would drop the original error directly. Return a typed best-effort shutdown outcome for a debug diagnostic with connection and phase, without changing settled request results. Test interrupts through the deadline, pending close with a waiting slot, write zero, terminal close error and a payload that panics on drop. Whether every abandoned close merits an event needs human judgement.

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`body::Blocking::poll_read` independently implements the discard, self-wake and Pending behavior already in `straumr_time::poll_again`, which `session::goodbye` uses after bounded immediate retries. These agree. Use the existing helper after recovering the original blocking error and retain the quiet waker. Keep the pump's explicit Interrupted and PutOff branches. They decide whether a read allowed an upload or admission and when a verdict is due, which the helper cannot express.

## CLI-054 - The pump combines several protocols and procedures

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`session.rs` mixes protocol adaptation, scheduling, exchange accounting, connection launch, failed-write recovery and two shutdown procedures. `Engine::exclusive` currently chooses read-ahead, the admission read barrier, output backlog applicability, progress attribution, withdrawal and error classification before a write. The return type is an optional key and byte count. Adding a bounded read policy should not implicitly choose all of those behaviors.

Make protocol capabilities explicit for serial versus multiplexed admission, upload cancellation and input credit. Put proxy preparation in the serial admission path. Leave the shared pump in charge of ordering and fairness. Model a read turn with a disposition derived from `Asked` plus the independent write loss, replacing `nothing`, `unheard` and `put_off`. Preserve a held read as a separate case. Keep pre-I/O total expiry and post-I/O peer judgment separate, including the forced judgment on continuously ready work.

Group `dead`, `search_end`, per-exchange last waits and the pause on read backpressure under failed-write recovery. Keep transport usability for shutdown separate from whether a saved error has been taken. Use a shutdown choice of skip, ordinary close with urgency, or protocol farewell with a byte budget. This keeps an H2 fault's final output independent from an ordinary close that can yield a slot to another dial.

## CLI-055 - The plan for a response is put together twice

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`decode::Plan` currently owns request defaults, redirect cleanup, range handling and resume validation. `client/policy.rs::Sent` forwards two questions to it. `Client::follow` then independently composes the wire bound, optional decoder and `BodyBudget`. Move negotiation and redirect provenance to request policy. Produce one response plan with pass-through, decode with a selected codec, or verified range with exact length. Resolve resume errors before following redirects, as today. Construct the reader and apply header edits together only for a final response.

Keep wire and delivered-byte accounting at different layers. The exact range can replace the wire bound only for undecoded input and only when no larger than that bound. Keep the one-byte excess probe and range precedence at ties. Put Brotli and Zstd adapters beside gzip, with shared input failure and diagnostic conversion. Move multipart assembly out of `body.rs`. A validated part head and its body belong together, and `finish` should return a body with its matching content type. The current MIME check proves header-value syntax only. An arbitrary header-safe string is accepted as a part type. If media type validity is intended, take a parsed media type or name the weaker contract explicitly.

## CLI-056 - One probe past a limit is computed twice

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

**Encoded and decoded probes.** `Bounded::poll_read` and `limits::BodyBudget::probe` separately calculate one past the remaining allowance with saturating addition and a platform-sized cap. The latter also handles ranges and `CHUNK`. Share the conversion and one-byte probe primitive. Keep the separate failure precedence for wire, decoded, exact and buffered limits. Test zero, equality, one over and `u64::MAX` with a narrow destination.

# Offloaded work

## CLI-057 - A result can be put twice, taken twice, or never come

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`Later<T>::put(&self, ...)` has only a debug assertion against replacement. The same type supports many readers of one result and a single taker of an `Option` with `expect("taken only here")` in both `run` and `Places::take`. Generic `peek` and `wait` run their closures under the ranked lock. Today's root callers inspect or clone and the other callers take. The signature permits a second producer, a second taker, or arbitrary work under that lock. Also `run` calls `settle` before fulfilling the promise and outside the catch around `work`. If settlement unwinds, the detached thread ends and the caller still owns a permanently empty promise. Current settlers are a no-op and root publication.

Separate a consuming sender and single receiver from a shared result cell with a cloneable handle. Give sender drop a terminal outcome, including during settlement failure. Move result processing outside the lock. Ownership can enforce the cardinalities. Test a panicking settler and a cancelled root leader with remaining joiners.

*Design hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`offload::Later<T>` supports both shared observation in `tls/roots.rs` and single-consumer moves in `run` and `Places::take`. The latter add an inner Option and rely on "taken only here". Split the interfaces into a shared completion and a consuming receiver with a unique publisher. Keep the wake batching and iterative return of a permit when its next recipient vanishes. Keep the dedicated thread for DNS and root loading independent of both the socket runtime and the blocking upload adapter.

One latent liveness issue is worth recording. `run` catches the work panic, then calls `settle` before publishing the outcome. Its source contract forbids a settlement panic. If that contract is broken, the waiting side retains the empty cell and has no producer-gone outcome. The current DNS callback is empty and the root callback settles a claim. I found no demonstrated failure in those callers. A publisher drop outcome would make this guarantee local to the primitive. Preserve publication, permit return, wake and diagnostic ordering even on that path.

## CLI-058 - Loads of roots have a limit with an exception, and nobody sees them wait

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`tls/roots.rs` defines LOADS as 16 and uses process-wide PLACES. `Configured::within` allows unit tests to inject capacity. Applications cannot isolate a slow source the way they can use DnsPool. Sixteen stuck lazy loads block unrelated new lazy loads. `TlsPolicy::configured()` instead calls the synchronous loader directly, bypassing PLACES and the cache. Thus the process limit in the comment applies to lazy loads and preload only. The README scopes its promise to default policies. A broken source can repeatedly start new work, as designed for immediate recovery. Calls already waiting on a returned RootsError share it. Thread start failure or a panic settles the claim with None, so joiners try again individually.

Name the budget for the operations it covers. Offer a bounded startup loader and an injectable sublimit under the global limit. Publish queue and completion outcomes through diagnostics after state settlement, including worker failure and retry, without paths. Distinguish a join from a new load. Test with one permit, a blocked source, failed spawn and a reentrant observer using the existing logger test pattern. Preserve immediate explicit retry and document which failures are shared.

## CLI-059 - Every TLS policy carries a cache that only one source reads

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

Every TlsPolicy has an Arc of Configured. `TlsPolicy::of` initializes it even for Trust, Disabled and Factory. Only Configured ever reads it, and no setter changes source. Even the eager configured constructor returns a Trust policy with an unused lazy cache. Move the cache into the Configured variant. This removes the unused allocation by construction. A clone identity test can retain the current sharing contract.

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

In `tls.rs`, `Source` plus sibling fields lets a factory carry a second client policy, a disabled policy carry ignored settings and every source allocate a lazy root cache. `check_factory` detects the first combination at runtime. Model the choices as disabled, built-in with client policy and either lazy roots or explicit trust, and factory with its own policy. Put the cache only in lazy roots. Expose client-policy selection on the built-in builder. Give enabled sources the common overrides. Replace `Option<bool>` for extended master secret policy with inherit, require and allow legacy, preserving the profile check when building.

Use `straumr_tls::tls::ReferenceName` at the TLS boundary. Today `OriginHost::dial_host` and `tls_name` both return strings, the factory takes a string, and the factory branch later parses the expected name. Preserve the rooted lookup spelling and bracketed wire authority separately. Parse a reference identity only when TLS is requested. A typed builder entry in straumr-tls would let the built-in and factory paths use the same reference value. The existing `ClientConfig::server_name` already returns that type. Retain the comparison against the factory's actual result and the ALPN subset check. A factory may deliberately narrow the offer to nothing.

## CLI-060 - Two lists say which overrides a factory result needs

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`overrides()` enumerates EMS, entropy and clock and `overridden()` enumerates them again. The former gates rebuilding factory configurations. A new override added only to the latter would silently miss factories when used alone. Put overrides in a dedicated value with a single exhaustive application path, or use presence of an override bundle as the rebuild condition. Check each override alone against factory and nonfactory configurations with counting sources. Keep the existing explicit refusal of a separate ClientPolicy beside a factory.

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

`TlsPolicy::overrides` lists EMS, entropy and wall clock to skip rebuilding factory results. `overridden` independently lists which changes to apply. A fourth override added only to the latter would work with built-in trust and appear to work with a factory when another override was also present. Store a single optional nonempty set of changes whose application is exhaustive, or always go through one builder path if rebuilding preserves all factory behavior. Test every override alone on a factory and in combination. `check` and `config` both calling `check_factory` is a deliberate reuse of the same rule.

# Addresses and transports

## CLI-061 - An empty list of addresses is made an error in three places and means something else in a fourth

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`DialContext::resolve`, the empty fallback of `socket.rs::race` and the proxy's `Attempt::lookup` all make Unreachable with NotFound. They agree today. Separate checks are necessary while callers can hand an empty vector to dial and external networks can bypass the HTTP resolver. The proxy also deliberately uses an empty vector for ByName where a socket address is optional. Blanket rejection would break that case. Known hosts are checked before the network hook and again at the HTTP resolver boundary, correctly using the same `known_host`.

Use a validated, nonempty address set with a single conversion error, and keep ByName as a separate variant through dispatch. Test empty custom resolver, empty external network, ByName with and without an address requirement and localhost bypass. Make the internal race take only the validated set.

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

`DialContext::resolve`, the exhausted-with-no-failure branch of `socket.rs::race`, and proxy `Attempt::lookup` for `Found::Addresses` all manufacture Unreachable with NotFound. The same proxy function lowers `Found::ByName` to an empty list when allowed, and `SystemNetwork::connect` reports Local with InvalidInput for an empty list. These are legitimate different outcomes for different facts. The representation hides the difference. Normalize an empty address answer once at the raw lookup boundary and never send a by-name request through an address-only dial. Preserve known-host bypass at both entry points. They already call one owner, `known_host`, before handing work to different extension points.

## CLI-062 - The route to a loopback can hold any address

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`Route::Loopback(Option<SocketAddr>)` can currently hold any address. Represent local-name resolution and a checked local address separately. Derive connector choice and routing eligibility from that route instead of unpacking it twice in `acquire` and passing a bool to the async work.

## CLI-063 - The cutoff of a dial ends only the start of attempts

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`DialContext::dial` documents this. A pending last attempt has no stagger alarm, and an earlier one with delay MAX can also wait indefinitely. `resolve` has no cutoff at all. `Target::phase` supplies the other half for direct HTTP. The proxy needs its own scheduling and a caller using the socket API must supply this independently. `tests/keepalive.rs::check` passes 30 seconds but awaits dial directly, so this does not bound the test. The TLS test helper uses MAX. A deadline checked before polling a step also cannot interrupt synchronous user code.

Make the ordinary operation own a complete timed wait. Give the proxy an explicitly named lower-level attempt scheduler with a start cutoff. Keep separate semantics for `held_to` and `Cutoff::race` where required. The former grants a final poll for a connector to name the stage, the latter checks expiry before work. The existing late-connector test pins that distinction. Add never-ready one-address and MAX-delay tests for both APIs and guard real peer tests with test-support patience independent of the reactor.

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

Make the distinction between an attempt start cutoff and a completion deadline visible too. `dial` stops starting addresses at the cutoff, but a pending attempt can still win or stay pending. `Target::phase` and the proxy's `Attempt::run` own completion. A public operation named `dial_until` that owns completion and an explicit lower-level race with a last-start cutoff would make it hard to accidentally wait indefinitely. Keep the proxy's ability to end a turn early and judge what was still pending.

## CLI-064 - A timeout loses the local failure that came before it

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`race` remembers a Local failure even as it tries further addresses. The proxy consumes DialWait changes. Direct `Target::dial` installs the default ignoring observer for TCP. If one address fails locally and another stalls until expiry, `phase` drops the race and reports a bare Dial timeout. The local evidence that would win a completed race is gone. The unit test `a_local_failure_outlives_the_race_it_happened_in` checks the observer for Local plus Stall but stops at Pending. DNS does preserve a local timeout cause here.

There is a second timing issue for DNS. The direct observer stores a boolean on the task and the offload worker. A worker can publish Resolver after the deadline, even after the waiter is dropped, before the timeout handler loads the boolean. The handler then loses evidence that the budget was spent waiting locally. Acquire/release orders memory but does not establish which state held at expiry. Compare the proxy's Report, which samples time left and has a term that closes. The lookup worker holds its permit until the OS returns, correctly, even on cancellation.

Have the operation own an expiring record of wait transitions, retain the first local dial cause, and return the snapshot with a timeout. Freeze or reject late transitions on the supplied clock. Keep the timeout kind and deadline for sharing decisions. Test with a delayed worker barrier on both sides of expiry, cancellation, and Local followed by a pending attempt. Assert source, stage and HttpDialFailed cause as well as observer calls. Keep callbacks outside locks.

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

`DialError::weight` and `or` decide the winning failure. The `worse` closure in `socket.rs::race` independently recognizes Local as absorbing for the observer, and the first/last Peer publication guard repeats that test. The existing scripted race test covers several orders. Make one accumulator own the strongest error and the transition to permanent local evidence, publishing changes from that state.

There is a visibility difference outside the race. `Target::dial` installs a local-state observer for lookup but a default observer for TCP. A local failure followed by a stalled attempt can therefore end as a direct phase timeout without that local evidence. Proxy `network.rs::Report::pass_on` and `connector/attempt.rs::Attempt::term` preserve it for route judgment. The direct client has no next-route decision to make, but diagnostics could still carry the reason. Preserve deadline ownership separately from the strongest evidence. Test the Local then Stall script through the direct deadline adapter as well as the race.

## CLI-065 - A shortage while resolving is guessed from errno

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`socket.rs::short_of` clears errno before lookup, then substitutes a shortage for a resolver error without a raw code. Its comment correctly calls this heuristic. A libc that leaves no evidence can yield Unreachable instead of Local, affecting proxy decisions. Incidental shortage evidence can suppress failover. Substitution loses the original resolver error. Keep both in a typed cause with the selected classification, preserve the raw code accessor and exercise both outcomes with injected pairs. The glibc-only no_descriptors test is evidence for one host. No lint can establish a portable errno guarantee.

## CLI-066 - Going back to a standard socket is written twice

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`Socket::into_std` duplicates setting blocking mode in both arms. The doc promises deregistration and leaves the mode implicit. Extract the standard socket in the match and set its mode once afterward. Test both drivers with an independent bounded read check. `AsyncIoStream::into_std` also collapses an unexpected outstanding Arc into a free-text error. If retained, give that invariant a typed cause. Exclusive ownership today is suggested by the private field and lack of Clone, but the async-net adapter itself uses owned readiness futures. Do not remove the check on that evidence.

## CLI-067 - A route is chosen with more than its cache key

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

`Connector::route` receives an `OriginHost` containing the whole URL. The client in `client.rs` calls it, then can reuse a recalled route using the origin and `host.url().path()` without polling the returned future. The trait requires query independence and a stable choice of whether routing applies across the origin. Neither follows from the input. A connector can quite naturally read the query or decide to return None for only some paths. The built-in proxy takes only the path in `Target::from_url`.

Split the interface into a routing mode decided from an origin alone, and a lookup taking that origin plus the exact path used for recall. Construct both the cache key and the lookup view from one value. Keep the request URL available for forwarding and the actual request. Let a chosen route carry a dial-only object bound to its identity. Today `Routed` has two independently public fields, and its full `Connector` still has `route` and `check` methods the client promises never to call there. Keep the existing pointer identity and weak lifetime of `RouteId`. They already express a useful fact that a string would lose.

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`Connector::route` relies on each wrapper to forward route selection, rewrap the returned connector and preserve identity. The route decision gets the entire OriginHost URL even though the cache contract excludes query-dependent routes. The high-level request policy strips fragments and rejects userinfo. Public `OriginHost::from_url` itself retains both, whereas from_parts excludes them. Give route selection a view containing only cache-key inputs, centralize URL admission, and provide a wrapping combinator that maps both initial and routed connectors. Test differing queries on one path, distinct paths, wrappers and direct construction with userinfo and fragments. RouteId's Arc identity and weak lifetime already have structural support.

*Design hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

`Connector::route` gets a full OriginHost while the remembered key is origin, HomeId and path. The contract excludes query dependence and requires consistent routing mode per origin. Make the routing input a path view without query and put mode selection at origin scope. The full target still belongs to connect. `Way { partition, asked }` allows Shared with an answer and `Asked` carries no origin. Bind an outstanding lookup to origin, home and path, consume it with the routed answer, and distinguish already recorded routes for the Elsewhere loop. Keep the weak route identity and out-of-order answer rules.

## CLI-068 - The parts of a transport can contradict each other

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`Transport` exposes an independent route, stream, optional TLS peer and optional origin handshake. The TlsPeer documentation excludes PacServer for a transport, but the field accepts it. A forward route can carry an origin handshake. `Target::connect` reports any supplied origin handshake, while session setup separately consumes the peer and handshake. The proxy adapter manually merges the origin peer with the proxy peer. This is a representable inconsistency, not evidence of a wrong built-in handshake.

Make transport fields private. Provide route-specific constructors with a transport-specific TLS enum distinguishing unknown, proxy and origin with optional handshake. Derive event and session metadata from that single value. Keep PAC attribution at error translation. Compile-fail tests can exclude impossible combinations. The existing established and TLS error tests can check proxy-only, origin-over-proxy and plain streams. A type cannot prove what a foreign stream actually did.

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

`Protocol::Http2` in `Target::preferred_protocol` means a fixed first byte protocol over plain HTTP and an offer with fallback over TLS. In `TransportRoute::Origin` it means a settled protocol. The distinction disappears precisely where a custom connector constructs a transport. Make an origin plan with plain fixed protocol and TLS offer variants. Give the offer ownership of the ordered protocols and the no-selection fallback. Keep `Protocol` for what is actually spoken. Application connectors are explicitly allowed to choose a different version by `client.rs`, so preserve that choice as an explicit result.

Replace the public product in `Transport` with private construction of origin and forwarding variants. Bind the forwarding stream to its `ForwardProxy`. An origin can carry plain I/O, proxy TLS underneath plain HTTP, origin TLS with its handshake if available, or an explicitly opaque custom stream. A forwarder can carry plain or proxy TLS or opaque I/O. A PAC server belongs in error attribution only. Today `tls.rs` even documents that no transport declares `TlsPeer::PacServer`, yet the field accepts it. A forwarder can carry an origin handshake and `Target::connect` will report it before any consumer sees the route. `session.rs` copies the handshake and peer independently. Its reset handling consults `tls_peer.is_some()`, so this affects more than logging. Separate knowledge of TLS being present from knowledge of whose error it is. An unknown peer and a known bare socket currently share None.

Make the constructors for a negotiated origin consume the result of `TlsSession::open`. Provide a consuming operation for wrapping I/O without having to rebuild the metadata. Keep explicit obligations for custom I/O. The blanket `Duplex` implementation proves ordinary stream traits only. The meaning of Pending during an idle read, direction of a reported failure, and which writes count as accepted for proxy authorization are additional contracts in the field comments. An explicit adapter for custom streams should declare those semantics. A type alone cannot prove that an implementation tells the truth.

## CLI-069 - Whether an origin needs TLS is decided in several places

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`Target::session` and `origin_session` both construct the cleartext decision, and `Target::start` and `OriginSession::open` both construct the plain transport. The outer branches avoid charging TLS time for plain HTTP. Preserve that property with a single plain-or-TLS plan and a deadline adapter around only the TLS steps. Direct and Unix also repeat the TLS check-to-TlsSetup conversion. Test both with the same stage matrix and a factory that must never run for HTTP.

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

HTTP core already has `Scheme::transport` and `Transport::{Plain,Tls}`. `Target::session` special-cases HTTP and constructs the plain session itself. `Target::origin_session` independently constructs that same outcome. `Target::start` branches again on the optional TLS session and `OriginSession::open` separately constructs the plain transport. Proxy `HttpConnector::transport` computes `secure` from the scheme to decide whether both setup and opening need deadline races, while asking the HTTP target to make the session. `Tcp::connect` has its own plain-only admission check. The HTTP scheme is non-exhaustive, so treating everything except Http as TLS silently answers for future cases.

Have the target build one plain or TLS plan using the core transport mapping. Plain carries the fixed protocol and has no asynchronous setup. TLS exposes setup and handshake operations that the direct and proxy drivers wrap with their own deadlines and error annotations. Let Tcp accept only the plain variant. Leave proxy tunnel ownership and late cleanup in the proxy. `held_to` enforcing an outer deadline, including its final poll, serves a different purpose from timing the phases. Keep both.

## CLI-070 - Default ports come from two sources, and features are repeated

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`OriginHost::from_parts` checks the default port through core Scheme transport while from_url uses url's known defaults. Both currently agree for HTTP and HTTPS. Independent parsing at the URL boundary is useful. Pin the mapping with both schemes, omitted and explicit default ports, nondefault ports and IPv6 in a table test. In lib.rs the driver and high-level feature expressions are repeated for module declarations despite driver_items for exports. Group declarations under one gate per feature set. Check driver-only, both drivers, high-level with each driver and the intentional no-driver compile error.

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

Default ports have a similar split. `OriginHost::from_url` and proxy `Target::of_url` defer to URL defaults, while `OriginHost::from_parts`, WebSocket URL construction and proxy URL rendering use the core transport default. They agree for HTTP and HTTPS. Derive an omitted web port from the core mapping once. Keep the comparison in from_parts that detects identity changes during URL normalization and retain separate handling for non-web proxy schemes.

## CLI-071 - The connector layer needs the whole client

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

`lib.rs` exposes sockets and TLS for either driver, but gates the connector contract, origin, transport and errors with the entire high-level client. The proxy crate depends on HTTP with blocking and turns on high-level-client for http-connector. WebSocket dial enables blocking and high-level-client for the connector. The latter feature also selects compression, JSON, form serialization and body dependencies. None of those is needed to carry a WebSocket upgrade stream.

I would extract a shared outbound transport crate used by HTTP, proxy and WebSocket. Give it the driver clock selection, socket adapters, DNS and address race, TLS policy and roots, origin plan, connector and route contracts, and connection-stage errors. Separate optional HTTP forwarding types from the socket layer. Move the SOCKS outcome vocabulary to the shared connection errors used by both HTTP and proxy, with wire framing and retry policy remaining in proxy. Avoid making the low-level crate depend back on the HTTP client for `Error`, `Dispatch`, `SafeDebug`, lock ranks or offload. Split connection errors from request and body errors, map them once at the client boundary and carry their structured causes through. Move the common worker and synchronization support with its users, preserving lock ordering and diagnostics. Keep pool admission, route retention, replay and request dispatch in HTTP.

Move the HTTP-only scheme type out of HTTP core's H2 connection fields into its existing scheme module. A connector for a plain HTTP/1 Unix socket should not need to reach through the H2 engine for a scheme. Keep the HTTP-only restriction distinct from WebScheme, which also admits WS and WSS.

## CLI-072 - Limits, sockets and transports are not ordered by who owns the state

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

* Split `transport.rs` into endpoint and routing input, negotiation plan, connector execution and forwarding exchange. Move the rules now buried in `Transport::io` onto the stream adapter and the forwarder that depend on them. Keep the route and stream together through teardown. WebSocket `Dialer::establish` already takes care over their drop order.
* Put `DnsPool`, system lookup, Unix errno interpretation and lookup tests together. They currently span `socket/tuning.rs`, `socket.rs` and `socket/options.rs`. Give the address race its own state and scripted tests. Keep `socket/connect.rs` focused on one address, port retry, self-connection detection and reactor registration. Move public failure and progress vocabulary out of that OS implementation. The existing shared settlement procedure for both reactors is worth retaining.
* Keep the reactor-specific I/O behavior distinct. The Windows rearm timer in `socket/reactor.rs` and the Unix full-writer recheck in `socket/unix.rs` solve different problems. The Unix implementations already share `straumr_time::sockets::Look`. The TCP write error normalization currently belongs to the outer Socket wrapper. Preserve that when changing dispatch.
* Keep `tls/roots.rs` separate. Its Claim drop, join of an in-progress attempt, shared failure for waiters and retained success are coherent. Put its Arc in the configured source. A process-wide cache of successful roots would change the existing per-policy reload semantics. The tests for abandoned claims, reentrant logging and independent policies belong with this state.
* Break up `limits.rs`. Move BodyBudget, BodyFailure and the exact-range precedence test beside body consumption. Give the budget a private ceiling enum for decoded versus collecting instead of an arbitrary `LimitKind` alongside an integer. Move route memory, offer and handover constants to the pool, and pump and farewell work limits to session. Keep public setting definitions, defaults and compilation into validated core settings together. The current exhaustive discard pattern in `Config::derive` forces someone to see a new field but does not require them to assign a unit, constraint or consumer. Use a closed setting description to generate identifiers, paths and unit projections, with explicit exhaustive compilation by group. Keep the documented-default test as an independent check.
