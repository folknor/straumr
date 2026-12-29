# What an operator gets to see: events, levels, errors and Debug

Work on what the crates tell about themselves: which event is made and at which level, what it is about, what an error keeps of its cause, and what `Debug` shows of addresses, names and long lists. It touches every crate, and `straumr-diagnostics` above all. An error that says something untrue is in `bugs.md`.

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

# Levels

## DIAG-001 - Local limits of TLS vanish from the warnings

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Local TLS limits disappear at warning level.** D/tls.rs gives `UnreadPlaintext`, `WriteKeyRecords`, `ReadKeyRecords` and `SentKeyUpdates` class `Local`. The independent `TlsFailure::level` sends every `Limit(_)` to Debug. The TLS crate maps all four in tls/error.rs, and D/lib.rs delegates server TLS failures to that level. The guide in docs/timeouts-and-errors.md says a local failure makes the event a warning or error. Decide explicitly whether normal capacity exhaustion is an exception and record that decision in one exhaustive mapping returning both class and level. Check every limit through server, HTTP and proxy envelopes against the documented table. The replay and log tests sample other failures.

## DIAG-002 - A broken invariant has another level in each subsystem

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Invariant failures change severity with subsystem.** D/lib.rs promises Error for bugs. HTTP has `HttpInvariant` at Error. Server failure.rs merges `Invariant` and `NoThread` into `Internal` at Warn. Proxy connector/search.rs passes `Invariant::EmptyPlan` to connector/report.rs, where the fallback makes it `ProxyLookupFailure::Internal` at Debug. Route reporting merges `Internal` with `Misuse`, also Debug. Separate bugs from expected host refusals and bad API use before conversion. Replace the lookup catch-all with an exhaustive conversion. Test each producer through `Event::level`, including a new ordinary error that should never be called internal.

## DIAG-003 - Which event warns of a failure of the host is not settled

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Host failures also lack a common decision.** D/http.rs defaults every non-TLS-cause failure to Debug, including `Local` and `TlsSetup`. D/lib.rs does likewise for proxy local socket failures, login capacity and entropy, while standalone entropy, thread refusal and WebSocket allocation failure warn. A separate warning sometimes exists, e.g. a failed HTTP thread start. It carries different context. Define which event owns the warning for each local failure and whether a second envelope should stay quiet. Enforce with producer tests counting warnings and checking their subject. A blanket promotion of all transport errors would lose the distinction from peer failures.

## DIAG-004 - Which failure explains an event is routed in three places

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Three dispatch tables know the same nested failures.** Compare D/lib.rs `level`, D/subject.rs `judgement`, D/http.rs `level` and `judgement`. For example `ProxyMarkedDown` forwards a TLS judgement but always warns, while `ProxyRouteFailed` delegates both. A mark can deserve its own warning. The drift risk is that the judgement wildcard silently handles a new failure envelope as having no judgement. Have one exhaustive decomposition give subject, handshake and nested cause, with explicit level overrides for the envelope. Check all carriers of one synthetic judgement and one internal error. The existing exhaustive `parts` is a good place to enforce this.

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

There are three levels of duplicated routing.

1. diagnostics/src/http.rs HttpFailure::level and judgement each select OriginTls, ProxyTls and PacTls and default every other variant. They agree. A fourth TLS carrier can compile as Debug with no judgement. Give HttpFailure one exhaustive projection to an optional TLS endpoint and cause, or a single Tls { endpoint, cause } variant.
2. diagnostics/src/lib.rs Event::level and subject.rs Event::judgement separately descend into ServerFailed/Tls, failed HttpConnectionRetired, HttpDialFailed, HttpReplay, ProxyRouteFailed/ProxyTls and ProxyOriginTlsFailed/Failed. The latter also descends into ProxyMarkedDown/ProxyTls. That event always warns even if its cause has another level. Preserve that explicit operational override. The wildcard in judgement silently handles a new failure event as if it had no nested cause. Event::parts is already exhaustive for primary subject, client and handshake. Extend that single classification to include the underlying failure and a severity policy, with a distinct case for a direct judgement. Derive all accessors from it. A server failure about a connection can still lead to a judgement without changing its subject.
3. diagnostics/src/tls.rs TlsCause::level and judgement each unwrap Tls and discard Transport/Unknown for this purpose. Both matches are exhaustive and agree. Project once to Option<TlsFailure>. Keep TlsFailure::class and level separate decisions. Local limits can be Debug, while some local failures are Error. tls/src/tls/error.rs and tls/src/connector/failure.rs already consume class for different outputs.

The subject.rs tests for failed connections, established TLS and client ownership and lib.rs replay test cover examples. Make adding an event require an explicit subject, cause and level policy even for a case with none. Prefer domain enums with exhaustive matches or declarations generating those matches. A catch-all row defeats the point.

## DIAG-005 - The level that is asked for before an event is made is a copy

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

server/src/tls/aging.rs Aging::look asks for Warn and diagnostics/src/lib.rs Event::level assigns Warn to ServerIdentityAges. tls/src/tls/pki/judgement.rs Judgement::begin asks for Debug and Event::level assigns Debug to TlsCertificateRejected, TlsCrlSkipped, TlsDetailOmitted, TlsPathRejected, TlsPeerRefused, TlsStapleSkipped and TlsSystemVerdict. They agree now. Changing only the final severity could suppress the event before it exists. Put the fixed levels and the judgement family membership in the event declarations. Provide interest queries for identity and judgement collection derived from those declarations. For a mixed family ask about every distinct relevant level, since a logger can select levels independently. Keep gather's special handling of the logger. diagnostics/tests/log.rs tests actual filters and the absence of a logger query inside gather, while producers need coverage with only their destination level enabled.

## DIAG-006 - The logger is asked although an observer is installed

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**An installed observer does not short-circuit logger probing.** D/lib.rs `enabled_for` computes logging even when the observer already guarantees true. With both features, this needlessly calls external code on paths such as TLS judgement creation. Return early after the lock check. Extend the isolated logger test with a counting logger and observer. Also derive `enabled`'s list of three levels from the same declaration as `Level` so a new level cannot silently fail to enable reporting.

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

diagnostics/src/lib.rs enabled_for calculates logger interest even with an installed observer, although the result must be true. Short-circuiting after nothing_locked would avoid an unnecessary call into application code. Keep the log path in emit so both sinks continue to receive events.

# What an event is about

## DIAG-007 - The numbers of connections, servers, sessions and judgements can be swapped

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

* diagnostics/src/client.rs gives a ClientConnection a NonZeroU64 and a purpose, but exposes both fields and strips the nonzero guarantee in next_connection_id. ServerConnection in server.rs has two interchangeable u64 fields and a usize. Event in lib.rs takes raw numbers for a server, a WebSocket, a session, a judgement and a search. ProcessOwner repeats the session number. EventSubject tags them only after construction. Even a subject with a zero can be constructed.
* The distinction matters before reporting. In tls/src/tls/pki/judgement.rs, Judgement wraps Option<u64>, Trail::open is Option<(u64, u64)> and Trail::tell hands two u64s to arbitrary code returning any Event. Nothing ties a detail to this search. In tls/src/tls/refusal.rs the judgement goes back to Option<u64>. In diagnostics/src/subject.rs direct judgement zero becomes None through subject(), while a nested TlsFailure::Certificate with Some(0) gives Some(0) through judgement(). This is a representable disagreement. I saw no ordinary allocator producing that nested case.
* Give diagnostics opaque ConnectionId, ServerId, SessionId, JudgementId and SearchId over NonZeroU64, with allocation and read-only access to the number. Keep one connection namespace across clients, servers, proxy routes and WebSocket upgrades. Keep purpose on the client context. Use Option at the boundaries where identity really can be absent. For instance server/src/web/runtime.rs request_timeout can know the connection and listener without having a server. Give it a smaller connection reference. ws/src/conn.rs numbered can take an optional inherited ID. A transferred ID and a request for a fresh one should be distinguishable.
* Give Trail a SearchContext containing the two IDs. Have tell take a SearchDetail enum without either number and attach its own context. Keep deduplication and the omission limit there. Give chain position, OCSP entry and configured CRL index separate types. In particular TlsPeerRefused currently accepts two Option<usize> from different collections. Keep both when both are known.

## DIAG-008 - Four counters treat their end in four ways

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Number allocation has four end-of-range policies in practice.** D/client.rs saturates the addition to a wrapping atomic, producing MAX twice and then 1. Server events.rs `count` wraps through zero. SFTP session.rs `next_id` and TLS pki/judgement.rs `next_number` use ordinary addition, which overflows under checked arithmetic and wraps otherwise. The number spaces are deliberately separate. The nonzero rule is shared. Use one typed allocator with separate instances and explicit exhaustion behavior, tested with a seeded counter near MAX. This is a theoretical lifetime issue. Using a local allocator in tests also avoids depending on global allocation order. Process-wide uniqueness and observer installation additionally assume one linked instance of diagnostics. A dependency check can enforce that for this workspace only.

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

diagnostics/src/client.rs next_number, server/src/events.rs Counts construction via count, sftp/src/session.rs next_id and tls/src/tls/pki/judgement.rs next_number each implement counting from one. Their exhaustion semantics already differ. An atomic fetch_add wraps the stored value. The client saturating addition returns MAX twice then restarts at one. The server wraps to zero. The other two use ordinary addition, which can panic with overflow checks or yield zero without them. This is a theoretical boundary, not a likely operational incident. Use one checked allocator implementation with separate statics per namespace and an explicit exhaustion policy that never aliases live subjects. Keep wrapping statistics separate. The reaper's thread spelling is another smaller instance of duplicated identity, in diagnostics/src/process.rs REAPER and sftp/src/process.rs reaper's WorkerSpawn literal. They currently agree.

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Diagnostic numbering is ambient.** `judgement::next_number` uses one relaxed atomic for judgement and search numbers, as their event contract requires. Other counters live in `straumr-diagnostics/src/client.rs`, `straumr-server/src/events.rs` and `straumr-sftp/src/session.rs`. The TLS spelling adds one directly, while the client helper uses saturating nonzero arithmetic. The difference at exhaustion is theoretical. Use a common counter type with explicit overflow behavior and separate instances for independent namespaces. Test near exhaustion with a local counter. No need to hand an application control over event IDs. `Judgement` is Copy and "settle once" is a caller convention. Split a consuming finalization handle from the copyable correlation token and test that rechecks can emit details but only the outer handshake concludes the judgement.

## DIAG-009 - Events of logins and failed lookups do not name the connection

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**A failed proxy lookup loses the dial.** D/lib.rs `ProxyLookupFailed` has only a cause and D/subject.rs returns no subject. This includes the timeout after earlier attempts in proxy connector/search.rs `run`, where `place` already has `self.means.context.connection()`. Concurrent failures cannot be joined to the earlier routes, contrary to the broad lookup promise in the guide. Pass the connection into `selection_failure` and through `find` for a dial. Reserve an explicit absent case for genuinely independent work. Test two concurrent dials of different purposes with the same failure.

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**Login events lack the subject already used for route failures.** `Permit::record`, `refused` and Drop emit `ProxyLoginExhausted`, `ProxyPasswordRefused` and `ProxyPasswordBackoff` without a route or connection. `connector/report.rs::selection_failure` likewise emits only a cause, even for a search that already has a dial context. Concurrent connections cannot reliably be matched by event order, especially when a waiter polls another attempt in `connector/job.rs`. Carry the originating `ProxyRoute` on the permit, and a connection where available for lookup failures. Pre-pool lookups may have no connection yet. Make that absence explicit. Extend diagnostics subject matching and `tests/purpose.rs` with interleaved connections. Keep names and credentials out of events.

## DIAG-010 - Warnings on certificates, socket paths and key logs do not say of which one

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Several warnings are indistinguishable across instances.** D/lib.rs and D/subject.rs give no subject for `ServerIdentityAges` (only dates and stage), socket path lock and cleanup failures (only kind), or `TlsKeyLogFailed` (only kind). The path lock event even has identical forms for bind and removal, as server web/park/tests.rs expects. Server tls/aging.rs and web/local.rs show why a server number may not exist yet. Give the acceptor/identity generation, socket binding and key log sink opaque handles that the application can associate with its resources. Add operation to the lock event. Test two resources with identical dates or errors and both operations. Keep paths, names and key material out.

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Certificate warnings have no identity.** `Aging::news` sends only stage and validity endpoints. Two acceptors with equal validity periods cannot be distinguished. Sharing an acceptor across servers explains why a listener ID cannot own this event. Give the acceptor or installed leaf an opaque diagnostic number accessible from its snapshot, preserve it with the existing shared aging state on same-leaf replacement and change it on rotation. Test equal dates across distinct acceptors and replacement without logging names or DER. The once-per-stage atomic flag and the outside-lock call to `Offers::look` are worth keeping.

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Two diagnostic events have no subject.** `ServerPathLockUnavailable` and `ServerSocketCleanupFailed` carry only kind. One cannot distinguish bind from retirement, sockets, or multiple servers. These events can precede a server ID. Allocate an opaque binding ID at the path owner and include an operation enum, with a mapping in the application's listener inventory. Preserve path omission, which `web_contract_socket_errors_preserve_the_cause_and_omit_the_path` tests. Check two bindings through the observer and assert that neither actual path is formatted.

## DIAG-011 - Events of a helper have its query or its process, never both

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Process owner is too coarse for a helper.** Proxy system/process.rs `Running::drop` supplies only `ProxyHelper`. Helper exit events know the query but lack the PID, while stop events know the PID but lack the query. A delayed event can even name a recycled PID. Carry the query and an invocation number from launch into both families. Test two overlapping queries. SFTP already carries its session.

## DIAG-012 - Events of HTTP/2 do not name the stream

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**HTTP/2 request diagnostics lose stream identity.** `h2.rs::track` has the stream number and constructs Mail with it, but `Whose` gets only busy and exchange state in addition to the connection identity. `Job::run`, `Whose::failure` and the request-timeout layer cannot correlate simultaneous failures to streams. The layer's event also lacks a server number by design. Carry a request subject containing connection and optional stream through the request, worker and event types. Test two simultaneous streams with the same phase and cause. Keep paths and request headers out of both channels.

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Request attribution stops at the connection.** `refusal.rs::diagnostic` maps to a bounded reason and `Whose::turned_away` supplies connection, listener and total. The same connection can have many concurrent HTTP/2 exchanges, with no stream or exchange identifier in that event. File failures add only tail length and coding. Carry an opaque exchange ID through the event sink and diagnostic conversion, with an optional registered route ID for matched requests. Test simultaneous requests on one connection and keep the once-per-exchange assertion in `tests/refusals.rs`. No raw URLs are needed.

## DIAG-013 - A refused decoding does not name its exchange and says too much of the framing

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`client.rs::follow` gives `decode::reader` only the connection. `HttpDecodeRejected` carries that, the coding and the reason. Several simultaneous HTTP/2 bodies can produce indistinguishable events, and serial HTTP/1 responses can be decoded after the connection has moved on. The event documentation says framing was fine. A decoder can reject the first bytes before the message ends. `Hold` even drains buffered bytes before returning a stored framing failure. The event proves what the decoder saw, without establishing final framing. The guide's rule against repeating single-call errors in events also omits this tested exception.

Pass a small exchange identity from admission through progress to the decoder, including the stream where present and a per-connection ordinal. Keep URLs, headers and decoder text out. Document the exception and what was known. Extend `tests/diagnostics.rs` with two streams on one connection and a decode failure before framing completes. Assert exactly one attributable event and preserve a transport error that arrives first.

## DIAG-014 - Evictions of a pool do not say whose pool it is

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Pool eviction has no client purpose.** `Pool::checkout` emits `HttpOriginEvicted { connections }`. `straumr-diagnostics/src/subject.rs` explicitly tests that it has no connection. That is appropriate for an origin-wide event, but it also has no purpose even though `Pool::new` receives one. Unlike connection events covered by 75be4664 the observer cannot segregate this count by application versus PAC client. Carry purpose independently of connection and check both purposes with synthetic pools. No host or path is needed. The current PAC fetcher disables reuse, so this is a gap in attribution, not a claim about observed PAC eviction volume.

## DIAG-015 - A lookup can be told as queued that never was, and a second address says little

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`HttpLookupQueued` is emitted after try_take fails and before take retries under a separate lock. A permit can return between the two, so a lookup reported as queued may never join the queue. Move the decision into one admission operation returning either a permit or a registered wait. Report after releasing the lock. Test permit return during reporting and reentrant observation. Alternatively name and document this as a contention observation.

`HttpAlternateAddress` identifies the connection, including its purpose after 75be4664. It cannot distinguish a failed attempt from a stagger, the family, the ordinal, or multiple dials of different route legs on one connection. Port retries and self-connect rejection are invisible when a later try succeeds. Preserve privacy with a bounded summary by cause and family, or add a leg and attempt ordinal and a trigger. Test first success, stagger, synchronous failure, simultaneous replacements and local port retry using the existing dials event assertions. Keep ordinary progress at the existing diagnostic level. Avoid logging raw hostnames or one warning per endpoint.

## DIAG-016 - Events on certificate paths leave out the subject

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**The event can lose the subject of a decision.** `search::Work::rejected` gives a child index and an anchor boolean. Different intermediate issuers can produce identical details, which `judgement::Trail::tell` coalesces. `SignatureWork::skipped` gives the CRL ordinal or staple and cause without the certificate or issuer being tried. The event documentation explicitly allows one list to work for another issuer. Pass a search-local issuer ordinal and the affected peer index where known. Test that repeated attempts on one edge coalesce and distinct edges remain distinguishable within `DETAILS`. Keep the cap and omission marker. `error.rs` also maps both forbidden and missing usage to one event, all OCSP refusals to one cause, and a disallowed CRL key to a disallowed algorithm. Introduce safe subcategories where the underlying reason distinguishes them. Enforce by exhaustive matches and event tests, including a direct mapping test for the CRL key case.

## DIAG-017 - Fallbacks of the proxy search are told without where and why

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Fallback discards the useful evidence.** `Inner::detected` collapses native unreachable into None, `Inner::system` discards the named cause on NextSource, and `fetch::search` reports a bare candidate failure even for a host or lease read before any candidate. `ProxyDiscoveryUnavailable`, `ProxyPacFallback` and `ProxyWpadCandidateFailed` lack source, stage and candidate ordinal. Missing engine is Debug while an empty search is Warn, even though both can lead to the same direct decision. Cached absence repeats the warning on every lookup. Emit a typed redacted decision giving origin, search stage, optional ordinal, cause class, cache generation and fallback action. Distinguish a normal empty search from degraded discovery, deduplicate per generation and assert event levels and counts for cached and fresh results. Do not include URLs, paths, credentials or hostnames.

## DIAG-018 - Some events of SFTP cannot be tied to an action

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**The structured channel is used but some events cannot identify the action.** `Session::accept` emits SftpCloseRefused with only a session number for explicit, dropped, directory and transient closes, even with several in flight. `conclude_upload` gives SftpUploadTemporaryRetained a session and confirmed flag. Neither carries a request or upload number or refusal code. A failed entropy attempt emits only the family-wide EntropyUnavailable. No event marks history eviction. Add non-sensitive request or change IDs, numeric status and purpose where known, a session-scoped failure context and an aggregated forgotten count. Ensure the API exposes the same IDs for correlation. Test multiple failures in a single session through the observer and assert level, subject, count and absence of paths, payload and peer text. Do not add direct output. I found no production stdout or stderr bypass in scope.

## DIAG-019 - Failures before the SFTP handshake have no session

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Pre-handshake errors lose correlation.** The guide promises Error::session for failures that kept a session from opening. InvalidConfig can precede ID assignment, WorkerSpawn, Spawn and Pipes carry no ID, and Client::start owns SftpEnded only after setup. Failure to register an already spawned child can produce a stop event with a number the caller cannot recover. Give an opening attempt an ID at one defined boundary and propagate it through setup errors and an exactly-once terminal guard, or narrow the guarantee for pre-attempt validation. Test event and error IDs at each injected refusal. Do not add host or credential text to make up for a missing ID.

# What an event says

## DIAG-020 - An event is printed as whatever its Debug is

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**The log rendering is whatever Debug becomes.** D/lib.rs `emit` prints the whole nested value, including structures such as retirement, earlier retirement, TLS cause and certificate fault. D/../tests/log.rs checks levels and target but never records the message. Static strings such as `CertificateFault.rule` have no length or content restriction from the type alone. Provide a dedicated compact rendering with subject first and reviewed field names. Capture messages in the adapter test and check representative deeply nested events for a single line, a documented size budget and retained identifiers. Content review still needs a person.

## DIAG-021 - A fault of a certificate becomes two strings

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

diagnostics/src/tls.rs CertificateFault is an optional static string and another static string. tls/src/tls/pki/rule.rs painstakingly deconstructs typed Fault::Time, Name, Extensions, Constraint and others into this pair. A consumer has to recognise strings such as `Time.Day`, and can receive a field from the wrong family. The name macro also makes a Rust rename an observable change. Move the small field and rule enums into a dependency leaf shared by X.509 and the event model. Use variants such as Time(TimeField, TimeRule), Der(DerRule), Unspecified and explicit other cases for open upstream families. Generate stable display names from the declarations. Keep the rich source error in TLS. No allocation or foreign text is needed to make this branchable.

## DIAG-022 - Codes of the protocols are plain integers

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

tls/src/tls/connection/mod.rs diagnostic takes a typed version, suite and group and places three u16s side by side in TlsHandshake. Use distinct wire code types with explicit numeric access, also for the u8 alert used in TlsFailure and TlsPeerRefused. Leave support and negotiation in TLS. Similarly split ProxyRouteFailure::SocksRefusal by protocol version and use an HTTP status type for HttpRefusal. Numeric unknown codes must survive.

## DIAG-023 - The position on a route can be impossible, and a 407 says little of the exchange

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

In diagnostics/src/proxy.rs ProxyRoute permits count zero and index >= count. Construct a RoutePosition from the indexed list, with private index and nonzero length. Keep the position in resolver order even after failover. ProxyForward407 in lib.rs deserves a typed account of dispatch and login outcome. Today incomplete and uncertain dispatch collapse together and a completed request without credentials looks like any other completed request without a rejection. The forwarding code knows more at the point of judgement.

## DIAG-024 - A retired connection of HTTP/1 can have a code of HTTP/2

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

HttpConnectionRetired accepts HTTP/1 with a GOAWAY code. Use a protocol-specific summary, e.g. Http1 or Http2 { last_goaway: Option<H2ErrorCode> }. Keep HttpConnectionEnd separately. http/src/session/pipe.rs preserves shared.goaway independently of the first retirement and the final failure. Putting the code only on HttpRetirement::GoAway would lose real information.

## DIAG-025 - Two pairs of enums name the same limits

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Two sets of limit names cross the dependency boundary.** Compare D/tls.rs `TlsFailureLimit` with TLS tls/error.rs `TlsLimit::diagnostic`, and D/http.rs `HttpLimit` with HTTP error.rs `LimitKind::diagnostic`. The drivers own richer behavior and diagnostics cannot depend back on them. The exhaustive matches currently catch an added source variant, but permit swapped names and unused destination variants. Generate the pairs from one declaration or check both variant sets and same-name conversions in family tests. Keep policy and display text with the driver. I found no mismatched pair in those mappings.

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`error.rs::TlsLimit::diagnostic` translates 16 same-named variants to `straumr_diagnostics::TlsFailureLimit`. Diagnostics owns class and level while TLS owns wire alerts and display. Diagnostics cannot depend back on TLS. The exhaustive match protects additions on the TLS side. A wrong same-class target or a diagnostics-only addition need not break that match. The diagnostic test samples ClientHello, while the larger limit test checks kind, alert and text. The current names line up.

Use a shared inventory in the lower crate or a build check comparing both variant sets and every mapping. Keep separate tests for class and wire alert. The analogous independent ordering in `signature_registry/scheme.rs::SCHEMES` already has compile-time coverage, uniqueness and family checks against the algorithm inventory. Preserve those checks because preference order and registry membership serve different purposes.

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Two vocabularies mirror each other.** `error.rs` maps ConnectStage and LimitKind one for one onto HttpDialStage and HttpLimit in `straumr-diagnostics/src/http.rs`. They agree. Diagnostics cannot depend back on the client, and client-specific Display and docs live above it. Move the definitions down if the formatting belongs there, or generate both from one inventory. Current exhaustive matches catch new client variants only. If separate types remain, a workspace check can compare both variant sets and mappings in both directions.

## DIAG-026 - The model of events, their levels and their delivery are one module

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

**Make the event model a dependency leaf.** diagnostics/src/lib.rs mixes the family vocabulary, severity, global installation, feature selection and log adapter. Component files define payload fragments while subject.rs must know most of the event shapes again. Move events and their classification into component modules under a small model crate with no observer, logging, threads or child processes. Use a closed internal declaration per component and an open public boundary. Keep one outer Event for transport. Group TLS failure and judgement projections together. This also gives shared protocol values a home independent of the direction of logging dependencies. Today TLS derives an I/O error kind from a diagnostics type, and server reuses diagnostics types for its own listener API. Preserve those single decisions while removing the dependency on delivery machinery for pure classification.

## DIAG-027 - An event can hold a path of the build

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**A source path is still a path.** HTTP error.rs `InvariantSite::report` uses the compiler location. D/lib.rs explicitly allows it and logs the derived Debug verbatim. An absolute build path can contain a user or checkout name. B/lock.rs also prints location and a forced backtrace on debug abort. Use a crate-relative site or a stable site code for ordinary events, test Unix and Windows path forms, and check path remapping in release builds. Keep the exceptional local crash output documented separately. I found no ordinary producer passing credentials or peer text into the event stream.

## DIAG-028 - Lost tasks, refused threads and bugs look alike

*Hygiene hunt, `http-session`; paths relative to `crates/straumr-http/src/`.*

`launch` reports opened before spawning. On blocking spawn refusal the unused pump drops, `Line::drop` supplies `LocalKind::Task`, the thread facility reports a refusal by name and kind, and the caller receives `LocalKind::Thread`. A cancelled Tokio task and a caught panic in `home::run_on` also reach the task-drop path. `Error::diagnostic` reduces local kinds to `HttpFailure::Local` with an optional I/O kind, usually absent for a lost task. `HttpFailure::level` assigns debug to all non-TLS failures. Invariants have a separate error event and thread refusal has a warning, but the detached task panic has no corresponding classification. A panic hook is outside the structured channel.

Keep the opened/retired pairing, distinguish startup refusal, cancellation and caught panic at the task owner, and carry the local category and connection through retirement. Use the diagnostics level rule for panics and avoid logging payloads. Test the event sequence on refused spawn, runtime teardown and panic for both drivers. Keep normal cancellation distinct from a bug.

## DIAG-029 - A panic of the poller is not reported

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Poller panics are contained without a server event.** `Poller::run` calls `panics::contain` around watch and pauses before retry. A repeatedly failing clock can stop useful progress while the poller stays alive. A panic hook is the only incidental indication here. Wait errors already have streak reporting. Emit a distinct first-panic and recovery event through the same sink, without formatting the payload. Verify one report per streak and retained readiness using the existing panicking-clock tests.

## DIAG-030 - Refused registrations of all listeners share one flag

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Registration reporting is global to the poller.** `Table::refusing` is one bit for all sockets. A success on another socket resets it, while failures on different listeners with different causes can be hidden behind the first. This is the current streak policy, not a missing call to emit. Keep suppression bounded, count failures by listener and kind, and report the count at recovery. Test alternating successes and failures on two listeners. No per-connection history is needed.

## DIAG-031 - Shortage of threads is reported in a way of its own

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Thread shortage streaks have a special reporting implementation.** `threads.rs::start` records a boolean and sends `NoThread` under the refusal lock. `events.rs::Failing` tracks time and emits recovery for accept and poll failures. The thread case deliberately omits recovery, and process-wide `ThreadStartFailed` names the generic worker on every failed spawn. For multiple servers that event alone does not identify the pool. A failed connection spawn has a separate identified failure, but a single pool recovery summary is unavailable. Use a common streak transition with an explicit reporting policy and pool/server identity. Preserve the order of local sends and defer external observers until unlocked. Test two pools failing and recovering independently, including simultaneous attempts. This is a documented discrepancy in observability, not a missing event for every spawn.

## DIAG-032 - Refused verifiers are counted until the next refusal

*Hygiene hunt, `tls-streams`; paths relative to `crates/straumr-tls/`.*

`Checks::take` and `Refusals::add` report the first refusal for each limit and accumulate the rest until another refusal arrives at least a minute later. A short burst followed by recovery leaves only the first count visible. The pending count can instead turn up in a much later incident. `Event::TlsVerifierLimitReached` gives the category, count and elapsed time but neither the threshold nor the current taken and abandoned counts. There is no recovery observation. A connection ID would misdescribe a process-wide aggregate.

Keep the rate limit. Expose cumulative counters and current occupancy, or publish a coalesced summary on a timer with the threshold and load snapshot. Capture the snapshot under the existing lock and report afterwards. Test a burst followed by silence and another after the window. Check both categories and the warning level. Thread creation failures already go through `NamedThread` and need no duplicate log.

## DIAG-033 - Reports put off by WebSocket lose the connection

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Deferred reporting trades attribution for fixed space.** `reports.rs::Pending` keeps eight distinct (connection, report) pairs, then counts by report alone and replays with ID zero. Even a further event about a known connection can lose its ID if its kind is new. The guide documents zero and the unit test checks overflow. EntropyUnavailable always has no subject, including refills after opening. `opening::told` sends WsRefusalWriteFailed through the diagnostics facade directly, outside this deferral. A nested accept can therefore notify during an outer checkout while its policy event is deferred. The observer test in tokio.rs checks unlocked access but cannot establish that the core is back from the default stats it sees. Use one bounded deferred event mechanism with explicit overflow totals and a distinction between an unknown subject and a lost ID. Test nested ordering relative to publication by observing a changed state. Shared diagnostics gather uses a Vec, so replacing the fixed store with it unchanged would lose the bound.

## DIAG-034 - Reports put off by WebSocket are repeated one by one

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Deferred work can outgrow its storage cost.** `Pending::deliver` and `Counts::deliver` synchronously loop once per accumulated occurrence. A transport that drives many other connections in one outer poll can create arbitrarily much callback work even though memory stays fixed. A counted overflow event or a bounded drain with continuation can enforce a work limit. Test callback counts separately from total occurrences. Normal delivery should keep exact per-event semantics where promised.

## DIAG-035 - The guard for reports can be moved to another thread

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**The report guard is thread-local by convention.** `Reports` contains only a bool, so its type permits moving it to another thread where finish or Drop would take that thread's PENDING. Current use stays inside a synchronous poll. Make the guard thread-bound or expose a scoped closure that owns it. A compile-fail check can enforce this. The existing unwind test should remain.

# What an error keeps

## DIAG-036 - Chains of causes and wrapped errors are followed without a bound

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Error text has two different trust contracts.** B/causes.rs `WithCauses` writes every Display unchanged, including control characters, and follows sources until None. A cyclic foreign source never ends. B/shown.rs recursively formats recognized I/O wrappers with no depth bound. Both limitations are acknowledged. Keep the explicit full-chain formatter for trusted output and provide a bounded, escaped operator rendering using the recognizer, a depth budget and a byte budget. Test cyclic sources, nested wrappers, truncation at character boundaries and a foreign formatter that must never be called. A byte budget cannot bound time spent inside foreign code. Guard log adapters against using the raw chain. No current event adapter calls it.

## DIAG-037 - Errors are shown by lists in several crates that overlap

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

**Keep error presentation and provenance distinct.** base/src/shown.rs recognises I/O wrappers and delegates to crate-owned allowlists. The composition in http/src/shown.rs, server/src/failure.rs and ws/src/error.rs has overlapping dependency paths. Reaching the same recogniser twice is redundant work, not two decisions about that type. Keep one declaration beside each owning error family and compose local recognisers without repeating transitive walks. Keep WithCauses an explicit choice to print foreign Display text and SaidByPeer a direct type-bound mark. The TLS source implementation already asks peer_alert, and WebSocket checks the immediate payload. Walking arbitrary causes here would change the meaning. The base tests for forwarding a mark, foreign Debug and chain formatting protect different contracts.

*Design hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`, those of TLS to `crates/straumr-tls/src/`.*

`known.rs` is a hand-maintained list of types safe to show. The crypto error implementations I inspected are represented. Keep explicit review of what can be printed. Tie each admitted type to a generated registration test for the erased error path. `RngError::System` holds a private `SystemFailure` with a foreign source, while `Os` carries an actionable code. Avoid promising finer machine distinctions for the former unless the provider actually exposes them.

## DIAG-038 - The refusal of a certificate does not say where in the chain, or by which rule

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`refusal.rs::CertificateError` keeps certificate position, OCSP entry, alert and judgement. Debug shows them. Display prints only the reason after a generic prefix, and `Error::diagnostic` passes the judgement and cause without the two positions. A caller printing a cause chain cannot distinguish which entry the verifier reported. Add available numeric positions to the owning display and structured event, describing them as the attempted path evidence documented by `position()`. Test absent, equal and differing positions and keep the foreign-cause and no-repetition tests. No names or certificate bytes are needed.

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Plain error reports lose useful non-sensitive fields.** In `error.rs`, all seven `PathLimit` values display as too much work. Name constraints omit the form, key usage omits the bit, and `StoreError::ForbiddenKeyUsage` also drops the bit in text. None of these fields is recovered by walking the source chain. `src/tls/refusal.rs::CertificateError` prints the reason without the certificate or OCSP positions. They survive in accessors and Debug. Render the safe discriminants and available ordinals once in the owning formatters and test the full error chain with distinct certificate and response positions. Keep names, DER and arbitrary extension contents out.

## DIAG-039 - An error of a TLS limit has no number

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`Bound::accept` returns only the tag. `TlsLimit::Display` reconstructs most fixed maxima, but `CertificateMessage` cannot recover the configured bound, `WriteKeyRecords` cannot recover the selected bound, and both early-data variants omit even the fixed budget. `error/tests.rs::a_limit_says_which_it_is` explicitly expects no number for these. `straumr-diagnostics/src/tls.rs` points readers back to TLS for the sizes.

Keep the stable tag for aggregation and carry the actual maximum with the error from the bound or budget owner. Include the measured amount where available without overflowing a counter. Test two configured certificate limits, both early-data cases and different record limits. Keep independent numeric expectations for published defaults where intentional.

## DIAG-040 - A refused offer prints much and leaves out the first shares

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`error.rs::OfferRefused::fmt` always prints every version, group, suite and handshake scheme. Two offers differing only in first shares render identically for the same initial alert. The structured offer retains shares and certificate schemes. `Error::diagnostic` reduces the refusal to the alert code, losing even whether a retry occurred. Keep a short default summary with retry information and expose detailed formatting of the full offer including first shares. Test two offers with identical supported groups and different shares, plus cookie and group retries. A length test can bound default output. Readability itself needs review.

## DIAG-041 - Errors in lists of X.509 have no position

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Errors lose the list position.** `crl::Frame::read` propagates Entry::read errors without an entry index. `ocsp::Basic::read` does the same for rows and embedded certificate framing. `OcspResponse::named` enumerates candidates but retains only the first error when none can be used. `Extensions::read_others` knows the field and count, yet LimitExceeded(Extensions) retains neither the enclosing field nor the position. The same failure can concern a whole list or one row's extensions. Preserve a bounded location with the cause, using indices and field enums. Keep the current rule for when a failed candidate matters. A shared indexed reader and tests failing the second of several entries can enforce this without printing names, serials or raw OIDs.

## DIAG-042 - Results of SCTs and OCSP lose their reason

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**SCT results discard causes.** `Sct::verify_signature` returns false for unsupported identifiers and for every registry error via is_ok. `Sct::verify` reduces distinct signed-data length faults to Malformed. The public per-entry results already have a place to carry the distinction. Retain a typed reason for unsupported schemes, signature failures and encoding faults. Test each result and the unchanged valid-log count. The same loss occurs in `From<Error> for OcspCheckError` where DisallowedKey and DisallowedAlgorithm both become SignaturePolicy. Preserve which rule applied in a small enum and test both through the policy API. No additional logging in the sans-IO reader is needed.

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Two more distinctions matter for callers. `Sct::verify_signature` collapses unsupported hash, unsupported signature scheme and every registry failure into false, which becomes `BadSignature`. `Sct::verify` reduces signed-input construction errors to `Malformed`. Return a typed scheme refusal, verification cause or input fault alongside the per-entry verdict.

## DIAG-043 - The errors of the listeners lose their cause

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Retiring one of several listeners loses the system error.** `admission/door.rs::Door::retire` keeps the original in `ListenerError` only for the last listener. For every earlier failure only listener number and kind survive in `ListenerEvent::AcceptFailed`. A recoverable `AcceptRetry` carries the entire IO error. This is a real difference in what the operator can inspect, especially for several OS errors classified alike. Carry the source in the local event, using a shared error for the last one if necessary. Keep the global diagnostic compact. Extend the multi-listener door tests to inspect the raw OS code on the first retirement as well as the last.

**Listener address discovery silently becomes absence.** `Source::listens_on` uses `local_addr().ok()`. The listening event can therefore lose even the port of an ephemeral bind. The optional address accurately expresses uncertainty but gives no cause. Keep a typed address lookup outcome in the local event and project only a port into global diagnostics. Test lookup failure with a supplied lookup function and retain the existing address privacy boundary.

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Listener address lookup loses its cause.** The same two listener implementations call `local_addr().ok()`. A TCP Listening event can consequently omit the actual port, especially unhelpful for an ephemeral bind. Keep serving if desired, but carry the lookup error kind alongside an unavailable address. Share the listener description constructor and test an unavailable address in both event representations. Preserve the process-wide port-only representation.

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`ListenerError.operation` is private prose supplied as "get ready" and "accept". Give it an operation enum and accessor. The final listener's original error survives, earlier retired listeners have only kind in their events. Keep operation and OS code available without formatting a foreign source.

## DIAG-044 - A rejected connection does not say why

*Design hunt, `server-core`; paths relative to `crates/straumr-server/src/`.*

`AdmissionQueue::push` returns the peer alone on refusal. Capacity zero, full, elapsed wait, expiry while queued, loss of the enter race and clearing at shutdown or listener failure all end in the same `EventSink::reject`. Emit a reason at the decision point and carry it to Rejected while retaining the aggregate counter. Mark unwind cleanup separately where no ordinary decision completed. Do not infer a reason from queue length after a callback has run.

## DIAG-045 - A failed dial does not say at which step

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`DialError::Local` can mean socket creation, nonblocking setup, NODELAY, keepalive, registration, local address inspection or worker startup. The same OS error at different steps has the same display and diagnostic kind. `prepare` and the reactor macros know the operation. Preserve it as an enum alongside the original I/O cause. `check` deliberately discards the result of abortive linger on a self-connection. Keep the original port failure primary but retain a failed cleanup in the same summary. Inject the same error at two steps and a failed cleanup and assert distinct operations with unchanged classification. Keep connection identifiers at the event layer.

## DIAG-046 - Two causes of the transport are free text

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

The queued DNS timeout constructs a string payload directly in `Target::dial`. SafeDebug treats it as foreign. Replace it with a typed local wait reason registered with shown.rs and test both safe formatting and source access. The impossible ALPN selection fallback also returns bare InvalidData. Give it a typed cause without protocol bytes and extend the existing selection unit test. I found no production stdout or stderr writes in scope and no competing event-level selection.

# What Debug shows

## DIAG-047 - Keys and identifiers print whole fields

*Hygiene hunt, `crypto-keys`; paths relative to `crates/straumr-crypto/src/`.*

`der/algorithm.rs::AlgorithmIdentifier` derives Debug over arbitrary parameter bytes. `keys/mod.rs::SubjectPublicKeyInfo` derives it over that identifier and the full key slice. Only framing is established. Even ordinary public keys make long lines. `der/oid.rs` implements Debug via Display, which first materializes a vector of u128 arcs and may print the whole body in hex. Compare the deliberately opaque Debug of `Reader`, PEM blocks, `Choice`, private keys and secret buffers. I found no production log call here emitting these structures or evidence of an actual secret in a log.

Use bounded Debug with known names and lengths, and keep full encodings available by explicit request. Stream OID display if full rendering is needed. Test a sentinel byte sequence and a long field for bounded output. A lint can reject derived Debug on the borrowed input types. It cannot determine the sensitivity of arbitrary bytes a caller formats separately.

## DIAG-048 - A hello prints names and protocols as numbers

*Hygiene hunt, `tls-engines`; paths relative to `crates/straumr-tls/src/tls/`.*

**Internal debug derives give a different answer from the public peeker.** `peek.rs::ClientHelloInfo` deliberately prints presence and count. `codec/handshake.rs` derives Debug for ClientHello and ServerHello including raw extension bodies, session ID and random. A debug print of the internal hello can therefore include the same name and protocol bytes as integer lists. I found no production event printing those structs. Restrict detailed derives to tests or share count-only formatting, and use a lint on raw handshake types plus a sentinel test for both textual and byte-list renderings. Keep the existing peeker and Stapled formatting tests.

## DIAG-049 - A request to sign prints all its bytes

*Hygiene hunt, `tls-config`; paths relative to `crates/straumr-tls/src/tls/`.*

`connection/mod.rs::SignatureRequest` derives Debug for a public, freely constructible message vector. Normal requests contain padding, context and a transcript digest. This is neither a private key nor a raw transcript. It is still a connection-specific value and a long byte dump, and callers may supply arbitrary contents. I found no automatic event printing it. Follow `CertChain` and print the scheme and length only. Test a sentinel vector in both Debug formats.

## DIAG-050 - Reference names and issuer policies print names and fingerprints

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Debug deserves a separate privacy check.** `CertChain` and `CertFields` already conceal the contents. Derived Debug for `ReferenceName` and `DnsName` includes the complete DNS name or address, and `IssuerPolicy` includes every private anchor fingerprint. The latter also grows with the entire configured set. I found no production PKI event emitting those values. Keep deliberate name rendering via Display, use variant and count summaries for incidental Debug, and test with sentinel names, addresses and fingerprints. Whether a caller deliberately prints a name cannot be enforced inside TLS.

## DIAG-051 - OCSP requests and responses print what they hold

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**OCSP formatting depends on which stage is printed.** `OcspResponse` prints a length. Derived Debug on `OcspRequest` prints all DER and its nonce again. Both builders print the nested CertId including issuer Name TLV, key bits and serial. The response builder also prints the issuer subject, optional responder certificate and nonce. This can expose names and correlate requests. These are public data structures with private fields. Use manual bounded summaries giving the stage, hash choice, nonce presence and lengths. Require a formatting test with distinctive bytes in both compact and pretty Debug, including delegated responses. A rule against derived Debug on these owners would catch regressions.

## DIAG-052 - Name constraints print mailboxes and addresses

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Names lose their formatting protection in constraints.** `extension::GeneralName` hides every value and `cert/parse/checked.rs::SubjectAltNames` hides its contents. `name_constraints.rs` derives Debug for DnsSubtree, HostSubtree, EmailSubtree and IpSubtree. `Certificate::name_constraints()` therefore yields a printable tree with mailbox local parts, domains and IP addresses. Hide payloads at each leaf and summarize NameSubtrees by count and form. Test the leaves separately as well as both lists. This follows the name convention in `reference/error-model.md`.

## DIAG-053 - Serial numbers, SCTs and names print without a bound

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Rows and opaque fields.** `serial.rs` derives Debug down through Magnitude, exposing the padded inline array or the entire wide number. That propagates into RevokedCertificate and OcspSingleResponse, which also prints both issuer hashes. `sct.rs` prints opaque extensions and signatures through Sct and ListedSct. These can identify certificates or create large diagnostic records. They are not private signing keys. Use length or presence summaries with explicit accessors for deliberate inspection. Add tests for wide numbers and long opaque values. `name.rs::Name::fmt` already hides attribute values but walks and prints every RDN and attribute OID. Limit the preview and report omissions, with a length test for a large name. I found no direct production logging of these objects. The exposure occurs when a caller formats them.

## DIAG-054 - Reports on roots print paths and whole certificates

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`Skipped::Display` uses `path.display()` directly. A filename containing a line break can split an operator's line. Derived `Debug` on `Skipped` and `NativeRoots` shows full paths, including home directories, and expands every entry. The marker test protects file contents only. `SkippedRoot::Display` already uses a fingerprint, but its derived `Debug` expands the entire public DER byte array. This concerns callers formatting reports. The process events themselves contain counts.

Use bounded default formatting, explicit path access and an escaped opt-in detailed renderer. Give `SkippedRoot` the same fingerprint in both forms. Add marker tests for a username, newline, long path, large skip list and DER. A lint can reject derived Debug on these report types.

## DIAG-055 - Heads and lists of HTTP/1.1 print without a bound

*Hygiene hunt, `http1`; paths relative to `crates/straumr-http-core/src/`.*

`headers.rs` formats every remaining field, header value length and list element length. `write.rs::ResponseHeadRef` implements another complete field list. `parse/scanner.rs` derives Debug for UpgradeHeadScan and UpgradeFields, including all inline slots even when unused and the spill vector on larger heads. A caller logging one parser can get many thousands of spans. Request heads also show the complete method token. These are formatter costs when requested by a caller. I found no direct log emission or demonstrated credential disclosure in the reviewed formatters.

Use a common bounded list formatter and show scan progress, field count and outcome for the upgrade scanner. Bound individual displayed tokens too. Test formatted size with long names, many fields and a fresh scanner alongside the existing sentinel checks in `tests/redaction.rs`. A lint can forbid derived Debug on the storage types. It cannot prove arbitrary custom formatting safe.

## DIAG-056 - Sections and settings of HTTP/2 print without a bound

*Hygiene hunt, `http2`; paths relative to `crates/straumr-http-core/src/h2/`.*

**Debug output scales with complete sections.** `Settings::fmt` prints every parameter, including unknown numeric values. `HeaderList::fmt` and `RequestParts::fmt` print every field, and `Event` delegates to them. At the default frame maximum a SETTINGS map can already print 2,730 pairs. `../redact.rs` allows token-shaped names, with no length bound for display. Values, targets, opaque data and table contents are generally hidden. A name containing a personal identifier remains visible even for a sensitive field. No direct logger of such a name was established. Bound the default preview by count and name length, hide marked names and summarize unknown settings. Extend `crates/straumr-http-core/tests/redaction.rs` for compact and pretty output, long names and large lists. Its raw text marker cannot detect a setting value printed as a decimal number. Use an explicit numeric sentinel too.

## DIAG-057 - Requests and errors of the client print every field name

*Hygiene hunt, `http-client`; paths relative to `crates/straumr-http/src/`.*

**Debug output has no field-count bound.** `request::DebugHeaders` prints each name once per value. Request, builder and response Debug use it, even before admission. Error Debug prints the entire lost-attempt vector. Values, origins and bodies are intentionally omitted. A large set of repeated fields or a long history can still dominate a diagnostic line. Limit the summary by count and output bytes, state the omitted count and keep structured accessors complete. Test long individual names, repetitions and multiple losses with marker values. I found no direct stdout or stderr channel in the production scope. The absence of per-request refusal events follows the explicit caller-reporting rule in `docs/timeouts-and-errors.md`.

## DIAG-058 - Sockets print addresses and paths

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`Unix` hides its path, but `AsyncIoUnixStream::fmt` includes the Async socket. async-io 2.7.0 derives Debug over its inner standard stream. `Socket` and `AsyncIoStream` derive Debug too. async-net 2.0.0 delegates to its inner Async, and Tokio's Compat and TcpStream delegate through Mio to the underlying stream. These paths can include local and remote IPs, ports or Unix socket paths with user or service names. The Tokio Unix wrapper in straumr-time also prints its socket. This concerns formatting the public stream, including in assertion failures. I found no production event here printing those streams. DialError separately uses SafeDebug correctly.

Use opaque Debug for each public wrapper, including directly extractable variants where the crate owns the type. Exercise normal and alternate Debug with connected peers and a marker in a scratch Unix path. Require no path, addresses or raw handles. A field/type lint against derived Debug on socket owners can supplement the tests.

*Hygiene hunt, `time`; paths relative to `crates/straumr-time/src/`.*

`unix.rs::UnixStream::fmt` prints the Tokio socket. Tokio 1.55.1 forwards to Mio 1.2.6, whose Unix stream and `IoSource` forward to the inner socket. The HTTP async-io wrapper also prints its socket. This makes diagnostic detail depend on foreign formatting, potentially including local or peer pathnames containing account names. `TimedSocket` deliberately omits the socket. I found no direct emission of a pathname by the time crate's logger.

Use a bounded structural debug view for both wrappers. Test connected named sockets with a distinctive path component and assert it is absent in both debug formats. Keep explicit address or peer credential access separate.

## DIAG-059 - Errors, addresses and login policies of proxies print hosts

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**Debug exposes endpoint inventories.** `route.rs::ConnectError` deliberately prints the route and every failed alternative, and `http_error` passes it as a plain source. `ProxyAddress` prints scheme, host and port. Derived Debug on `LoginPolicy` includes every exact host and wildcard suffix, inherited by `Ntlm` and `Sspi`. These can identify internal networks or personal machines and make large debug records. This is separate from the host-free event channel. No password or login token was seen in those formatters. Default to counts, schemes and route positions, with explicit endpoint access for trusted inspection. Test sentinel names through nested HTTP errors, both providers and policy Debug.

## DIAG-060 - Targets, routes and settings of the proxy search print hosts

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Debug exposure differs by entry point.** Resolver, builder, Bypass and PAC sources redact values. `Target::Debug` prints the destination and port, and derived Debug on SystemSettings traverses ManualProxies, ProxySlot and Proxy to show internal addresses. Route and ProxyAddress do too. This can disclose private hostnames in application debug logs. Proxy Display deliberately renders an address. No credential value or raw script was found in the structured discovery events, and no direct production stdout or stderr writes were found. Use redacted Debug across these containers and an explicit opt-in address view. Extend the sentinel checks in `tests/config.rs` to nested settings, routes and target formatting. Keep skipped entries available only through the explicit accessor.

## DIAG-061 - Events of the server print the address of the client

*Hygiene hunt, `server-core`; paths relative to `crates/straumr-server/`.*

**Local event formatting prints client addresses.** `events.rs` formats the full `Peer` on rejected, failed, panicked, lingering and refused connections, including task panics. `lib.rs::Peer::Tcp` derives Debug over a socket address. `blocking::ConnectionInfo` derives it too. Logging a local event with Debug thus prints client IP and port. The process-wide projection already uses numeric connection identity and limits listening addresses to ports. Keep deliberate access to the local address fields and give ordinary Debug a shared redacted peer representation. Test formatting with a distinctive IPv4 and IPv6 address across variants while checking that the structured recipient still sees the original. `tls::Info` already demonstrates this distinction for server names and certificates.

*Hygiene hunt, `web-drivers`; paths relative to `crates/straumr-server/src/web/`.*

**Peer addresses are present in a diagnostic surface.** The Tokio task map supplies Peer to TaskPanicked, and failures travel through Whose. `../events.rs::ListenerEvent` explicitly includes peer addresses in Debug, including rejected connections. This is documented personal data available to the application channel. The process diagnostics omit it. Prefer redacted Debug by default with peer available through explicit structured access. Test formatted listener events and corresponding observer events with a distinctive peer, path and foreign error. I found no direct production stdout/stderr writer or credential-bearing log in the scoped drivers. The direct path and request-timeout reports are marked diagnostics-only, consistent with server-event-owner. The stdin use in the blocking example is not a driver output path.

## DIAG-062 - Extractors print the values that their parts hide

*Hygiene hunt, `web-features`; paths relative to `crates/straumr-server/src/web/`.*

**Typed wrappers undo local Debug redaction.** `Params` and `RawPath` hide capture values and `Values` prints only types. `extract/path.rs::Path<T>` and `extract.rs` State, Extension, Query, Json and Form derive Debug, which delegates directly to T. Formatting a Path of String prints the decoded capture, and an Extension of String prints the attached value. This requires somebody to format the wrapper. I found no automatic listener log of these values. Omit Debug or implement a type-only view, with sentinel tests covering every feature and a lint against deriving Debug on these wrappers.

## DIAG-063 - Addresses, policies and keys of WebSocket print by different rules

*Hygiene hunt, `ws-protocol`; paths relative to `crates/straumr-ws/`.*

**Debug detail depends on the entry point.** WsUrl prints the full hostname or IP and port. Its test explicitly requires that output. ServerHandshake prints host length and HTTP core hides Host and OwnedAuthority. A user-specific hostname or literal address can therefore appear when an application logs the URL object. AcceptPolicy prints entire host and origin lists through nested Debug even though host contents there are hidden. ClientHandshake allocates and prints all configured extra header names. Prefer counts and lengths and make endpoint detail explicit opt-in. Extend test_driver_opening_debug_omits_wire_values to URLs, long lists and both Debug modes. AcceptKey's own Debug prints the entire public handshake answer while enclosing objects hide it. Keep Display for explicit serialization and align Debug if the intent is to hide wire values. I saw no message bodies, credential values or close reasons in the inspected production event payloads, and no direct production console logging.

## DIAG-064 - The dialer prints an address and leaves out settings

*Hygiene hunt, `ws-drivers`; paths relative to `crates/straumr-ws/`.*

**Endpoint disclosure in Debug.** `Dialer::fmt` prints the full address override, including IP and port. This may identify a person or internal endpoint when applications print configuration. It omits the attempt delay and whether the route was customized. Print presence and safe policy fields, and test with a sentinel address. I found no direct production stdout/stderr or logging of message contents in these drivers. The scope of this observation is Debug, not automatic event dispatch.

## DIAG-065 - Handles, names and messages of SFTP print all their bytes

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Debug protection stops at particular variants.** Request WRITE, Reply DATA, Answer DATA and raw extended replies use Hidden. Derived Debug on Handle, Status, Name and ExtensionRecord prints the full byte vectors. This also reaches RemoteFile, decoded attributes, messages, calls and `Mutation::SetAttrs` inside errors. Opaque handles, filenames, server messages and extended metadata can contain identifying or private bytes. `Answer::OneName` prints the full byte array as well. This is a formatting surface, not evidence that the structured logger emits those values. Give opaque fields length-only Debug and use the bounded escaped representation where peer text is deliberately shown. Extend `tests/suite/wire/session.rs::debug_shows_no_file_contents` with sentinels in nested fields and both ordinary and pretty Debug, checking decimal byte output too.

## DIAG-066 - A path from the server prints like one from the caller

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Caller and peer path provenance is lost.** `reference/error-model.md` intentionally allows whole caller paths and shortened server names. `RemoteName` uses Line while a path returned by REALPATH or READLINK becomes a RemotePath with whole Display and Debug, including when embedded in later requests. The quick-start README prints the raw `as_local()` string, which can include Unicode line separators or directional marks that `text::escaped` would escape. Keep exact bytes for operations, use an explicit display policy at the diagnostic boundary, and print the escaped name in the example. Test long returned paths, directional controls and invalid UTF-8. A check can cover formatter behavior but cannot infer provenance after a caller reconstructs a path.

## DIAG-067 - Text from ssh can name the host

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**A raw SSH message can name the host.** The README and timeout guide say no error names it. The Tokio process test explicitly expects the authentication failure text to contain u@h. Login strips marks while preserving that text. Failure and ForeignText Display and Debug quote it, including possible account, host, key path or helper output. Even a pending unterminated mark can be copied verbatim by ProcessFailure::failure. Escaping and excerpting are not redaction. The error model deliberately allows foreign messages, but the guide also says the outer error quotes nobody else. Distinguish absence of a structured host field from absence of personal data. Offer a metadata-only log view and make foreign text opt-in there. Test sentinels in complete, pending and custom process output across Display, Debug, WithCauses and structured events. Automatic identification of every secret in arbitrary text is infeasible.

## DIAG-068 - Settings of SFTP print a path when they stand alone

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Standalone Debug differs from the prepared configuration.** Secret, SshConfig, ValidatedSshConfig and SshCommand redact themselves, while derived Debug of Auth::Key and SshConfigFile::File prints the configured path. Error::LocalFile prints a whole caller path by design. The README's report example directly interpolates host, which may be the very string refused by validation. Use redacted Debug for setting-bearing enums and a validated caller label or session ID in examples. Extend the invalid-setting sentinel tests to these standalone values. No direct production stdout or stderr printing surfaced in this scope. The diagnostics events carry IDs and kinds, and the stderr and wait warning levels match the guide.

## DIAG-069 - The list of unsettled changes is short in one form and whole in the other

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Display size and Debug size have different bounds.** Unsettled shows up to three changes plus three uploads and prints full paths. Derived Debug traverses the entire retained DroppedChanges. The test of a thousand changes uses only short paths and Display. A count limit cannot bound a log line with caller paths of arbitrary length. Preserve lossless access and the reference model's whole-path user display, give logs a total escaped byte budget and omission counts, and test mixed long paths, invalid UTF-8, changes, uploads and forgotten entries.
