# Hygiene hunt: http-client

Scope: `crates/straumr-http`. Followed outward into `straumr-http-core` (`limits.rs`, `fields.rs`,
`scheme.rs`, `h2/conn`, `h2/hpack`), `straumr-proxy` (`http.rs`, `network.rs`, `work.rs`, `tuning.rs`),
`straumr-ws/src/dial.rs`, `straumr-tls/src/roots.rs`, `straumr-diagnostics`, `straumr-test-support`, the
guides in `docs/` and `reference/error-model.md`, and the sources of `blocking` 1.7.0, `mzstd` 0.2.19 and
`tokio` 1.55.0 in the cargo registry.

All of it is from reading. Nothing was built or run. All production code of the crate was read. Of the tests,
those in `session.rs` and most of `tests/driver.rs` were read only by name or in part. Paths are relative to
`crates/straumr-http/src` unless they start with a top-level folder.

"Enforce" says whether the repaired version can be held mechanically, and by what.

## Settings that are accepted and then not used

### 1. Three settings do nothing once a proxy connector is installed

`Connector::connect_until` takes the client's `resolver` and `limits` as arguments that an implementation
may ignore. `HttpConnector` in `straumr-proxy/src/http.rs` names both `_`. Its `SystemNetwork`
(`straumr-proxy/src/network.rs`) calls the free functions `resolve` and `dial`, which use
`DnsPool::default()` and `DEFAULT_ATTEMPT_DELAY`.

So a caller who sets these and then puts an `HttpConnector` into `Config::connector` loses them, also for
targets that go direct:

- `Config::resolver`. Names go to the system's resolver.
- `ClientLimits::dns`. The lookups take the process-wide 16 permits, not the caller's pool.
- `ClientLimits::attempt_delay`.

`Config::validate` accepts the combination and no event tells of it. The rustdoc says "for direct
connections" of the first two, which reads as "when no proxy is used", not as "only with the `Direct` type".
For a resolver that was set for privacy or for a split DNS this is a wrong answer and not only a lost
tuning. `straumr-ws/src/dial.rs` passes `None` and `ClientLimits::default()`, so the WebSocket dialer offers
none of the three at all.

Repair: see 2. In the meantime the proxy connector can take the resolver and the limits into its `Means`.

Enforce: a family test that sets a resolver, a one-permit `DnsPool` and a delay, and asks each built-in
connector, direct and through a proxy, what it used.

### 2. The connector trait has two entrances, and the simple one forgets the settings

`Connector` has `connect(target)` and `connect_until(target, resolver, limits)`.

- `Tcp`, `Direct` and `Unix` each implement `connect` by cloning themselves and calling `connect_until` with
  `None` and `&ClientLimits::default()`. That is the same adapter three times.
- The default `connect_until` calls `connect` and names the other two arguments `_resolver` and `_limits`.
  A wrapper around `Direct` that implements only the required method therefore drops the resolver and the
  limits without a word. `Asked` in `tests/driver.rs` is such a wrapper.
- The test `driver_a_timeout_is_shared_only_if_it_is_the_connectors_own` has to write
  `unreachable!("the client brings a deadline")` for the entrance that the client never uses.

Repair: one method. Move the resolver, the DNS pool and the attempt delay into `Target`, which already
carries the address, driver, keepalive and deadline. A wrapper that passes the target on then passes
everything on. Offer the deadline race as a free helper for connectors that do not end by themselves.

Enforce: by the signature.

### 3. A keepalive that the system refuses is found at the first dial

`Config::tcp_keepalive` says "A time the system does not take fails the dial: Linux takes 1 to 32767
seconds". `Config::derive` does not look at it. `tests/driver.rs` pins the outcome: 40,000 seconds gives a
client that is built without complaint and whose every request fails with `Local(Socket)`. A value in the
wrong unit is a startup mistake that surfaces as a fault of the host.

Repair: in `derive`, set the option on a fresh socket through `socket::connect::prepare`, and refuse with
`InvalidSetting("tcp_keepalive")`. That asks the running system and needs no table of ranges. If a client
must be constructible where no socket can be made, distinguish the failure to make one from the failure to
set the option.

Enforce: a row in `driver_refuses_a_setting_that_no_request_can_work_with`.

### 4. A TLS policy that cannot work is found at the first `https` request

Nothing asks the connector whether it can be used. These are all known when the client is built:

- `PolicyBesideFactory`, a `TlsPolicy` with both a factory and a client policy.
- No root source compiled in, or `SSL_CERT_FILE` with a typo.
- A client policy that cannot be combined with the issuer rule or the EMS override.

Each comes as `ErrorKind::TlsSetup` on the first `https` request, which can be hours in for a client that
mostly speaks to a loopback service. `TlsPolicy::configured()` loads early for one constructor only.

Repair: `Connector::check(&self) -> Result<()>` with an empty default, called by `try_new` and `try_tokio`;
for `TlsPolicy` everything that needs neither a name nor a file. An explicit `preload` for the roots.
Make the first case unrepresentable: `with_client_policy` belongs to a builder that a factory does not have.

Enforce: the first case by types, the rest by tests of `try_new`.

### 5. `Settings` proves the HTTP/1.1 limits and only promises the HTTP/2 ones

`Settings` exists so that "starting HTTP/1.1 on a connection that has been made finds no limit it cannot
use". `H1Engine::new` takes `&Settings`. `H2Engine::new` takes a plain `&Config` and works out its
`conn::Config` for every connection again, with `u32::try_from(cfg.limits.h2_streams)
.expect("validated h2_streams")`. Nothing in the signature says that it was validated, and the tests in
`session/http2.rs` do build engines from a `Config` that was not.

The windows have the same split: `Config::derive` refuses what is outside `65_535..=MAX_WINDOW`, and the
core clamps the same range silently (`h2/conn/mod.rs`, `stream_window` and `connection_window`).

Repair: `Settings` holds both `h1::Limits` and `h2::conn::Config`, derived once. Make `h2_streams` a
`NonZeroU32`, which removes a check, an `expect` and a paragraph of rustdoc.

Enforce: by the types.

### 6. Setting names are strings beside the fields

`derive` pairs `"limits.h2_streams"` with `limits.h2_streams` by hand for 14 entries. The string is API: it
is what `InvalidSetting::setting` gives. A renamed field keeps its old name in the error, and a pasted line
names the wrong one. The table in `tests/driver.rs` repeats all of the names, so it catches a wrong pairing
but not a check that is missing for a new field.

Repair: a macro that takes the path once and gives both the value and `stringify!` of it. Better still:
`NonZeroUsize`, `NonZeroU32` and `NonZeroDuration` for the six settings whose only rule is "not zero".
`IdlePool` and `Redirect` already do that, `max_connections_per_host` beside them does not.

Enforce: by the macro and the types. A destructuring of `ClientLimits` without `..` in `derive` makes a new
field fail to compile until somebody has decided about it.

## Values

### 7. Nothing lists the tunables of this crate or their defaults

The defaults live in four places, and each place is a mix of names and literals:

| Where | What |
|---|---|
| `limits.rs` | named constants for some; literals in `ClientLimits::default` for `h1_response_fields` 100, `h2_streams` 32, `h2_stream_window`, `h2_connection_window`, `buffered_body`, `connections` 256 |
| `client.rs`, `Config::default` | literals for four timeouts, the ping pair, the idle pool (60 s, 8), 64 connections per host |
| `socket/tuning.rs` | keepalive, connect timeout, attempt delay; the 16 DNS permits as a literal inside `DnsPool::default` |
| at the site | `PORT_TRIES` 3 in `socket/connect.rs`; `FIELD_BLOCK` and `SPARE_CONTINUATIONS` in `session/http2.rs`; the zstd window 24 and the yield after 16 reads in `decode.rs`; the 1 s Windows probe interval in `socket/connect.rs`; the 1 ms rearm timer in `socket/reactor.rs` |

The reader has it worse. No field of `Config` or `ClientLimits` says its default in rustdoc.
`docs/timeouts-and-errors.md` has the times, `docs/security.md` and the README a few of the sizes. I found no
document that gives `origins` (256), `connections` (256), `max_connections_per_host` (64),
`IdlePool::max_per_host` (8), `request_fields` (2048), `url_bytes`, `request_field_bytes`,
`h1_response_head_bytes`, `h1_response_fields`, `h1_read_ahead`, `wire_limit` or `body_limit` (2 GiB each).
The last two matter most: a caller who streams to memory has a 2 GiB ceiling and is not told.

`max_connections_per_host` is a pool limit in `Config`, while `connections` and `origins` are pool limits in
`ClientLimits`. Whoever looks for one does not find the other.

Repair: one module of named defaults for the crate, a "Default:" line on each public field, one table in the
README or `docs/`. Put the three pool limits into one struct with `IdlePool`.

Enforce: yes. A doctest on `Config` that asserts each default by value fails when a value changes without its
text. A textlint in the shape of `tls-limits-owner` can keep `const ...: Duration|usize|u32` out of the other
files.

### 8. Documentation restates defaults that no test compares

`docs/timeouts-and-errors.md` repeats nine defaults of this crate, `docs/security.md` five and the README
one. The rustdoc of `socket::dial` says "or 250 ms pass" where the code says `DEFAULT_ATTEMPT_DELAY`, and
that of `DnsPool` says "16 permits". `LimitKind::ResponseLine` says "8 KiB each" of a default that belongs to
`straumr_http_core::Limits`. All agree today.

This copy is forced: a guide has to say numbers. What is missing is something that keeps the two in step.

Enforce: a unit test that reads the table of the guide and compares, or the asserting doctest of 7 with the
guide linking to it. For rustdoc, name the constant.

### 9. `BODY_BLOCK` is one constant with six meanings

`limits.rs` calls it the "upper bound on bytes moved by one body read or pump operation". It is also:

- the size of the read buffer that every connection keeps (`pump`), and of each upload's chunk;
- the high-water mark of the output queue, over which no request is admitted and no upload goes on
  (`Session::take`, `Exchange::poll_upload`);
- the point at which a `Backlog` begins and ends (`Session::take`, `Session::written`);
- the refill threshold of the HTTP/1.1 pipe (`read_room`);
- the size of a chunk given to the caller (`Response::chunk_into`).

Raising it for throughput changes how long requests wait behind a slow peer and when they are refused.
Nobody who reads the comment would expect that.

Repair: separate names, equal today: `READ_BLOCK`, `UPLOAD_BLOCK`, `OUTPUT_HIGH_WATER`, `CHUNK`.

Enforce: not by a tool. Names are the enforcement.

### 10. The HTTP/2 header bounds of the core are copied

`FIELD_BLOCK = 64 * 1024` and `SPARE_CONTINUATIONS = 32` in `session/http2.rs` are the defaults
`max_header_block: 64 * 1024` and `max_continuations: 32` of `straumr-http-core/src/h2/conn/mod.rs`. The
comment gives a reason for the first of its own; for the second it says "what the engine allows by itself",
which is a statement about the other crate. `docs/security.md` says that the client "allows a few more
frames", which holds only while the two agree.

Repair: getters on `conn::Config`, as `get_max_concurrent_streams` already is, and derive from
`Config::new()`.

Enforce: by reading instead of copying.

### 11. 65,535 is written as a literal wherever the initial window is meant

`frame::MAX_WINDOW` and `frame::DEFAULT_MAX_FRAME_SIZE` have names, the initial window has none. The literal
is in `Config::derive`, in `ClientLimits::default`, in the rustdoc of `h2_stream_window`, and seven times in
the production code of the core's `h2/conn/mod.rs`. `H1_READ_AHEAD` is 65,535 as well, for no protocol reason
that is stated.

Repair: `frame::DEFAULT_WINDOW` in the core. Say of `H1_READ_AHEAD` that it is a size of our own.

Enforce: a textlint on `65_535` outside `h2/frame`.

### 12. The 32 bytes that each field counts are spelled again

`RequestPolicy::admit` in `client/policy.rs` does `.checked_sub(32)`. The core exports
`h2::hpack::FIELD_OVERHEAD` and `HeaderField::size()`, and `Config::derive` uses the latter for the least
response. The test beside it writes `64` for two fields.

The rustdoc of `request_field_bytes` does not say that 32 bytes are counted per field, although that of
`h2_response_header_list_size` does. With the default limits the overhead alone uses the 64 KiB budget at
2048 fields, so `request_fields` at 2048 can never be reached by fields that have a name. The two defaults
have been chosen without looking at each other.

Repair: `HeaderField::from((k, v)).size()`. Document the count. Pick defaults that both can bind.

Enforce: a unit test that a request can hit each of the two limits at their defaults.

### 13. `"h2"` has an owner in every crate but none in common

`straumr_tls::ALPN_HTTP_11` is public and used by all crates. For HTTP/2 there is a literal in
`transport.rs`, `ALPN_H2` in `straumr-server/src/exchange.rs`, and a private `H2` in
`straumr-tls/src/tls/config.rs`, which the TLS crate applies rules to. A protocol name cannot change, so this
costs only the search.

Repair: `straumr_tls::ALPN_H2` beside the other.

Enforce: a textlint on `b"h2"` in `crates/*/src` with one exception.

### 14. The scheme of a URL is decided again at nine places, by string

`"http"` and `"https"` are compared in `client/policy.rs` (`well_formed`, `RequestPolicy::route`, the
downgrade check), in `transport.rs` (`Tcp::connect_until`, `Target::session`, `Target::origin_session`), in
`session/http1.rs` (`begin`), in `session/http2.rs` (`begin`), and in `straumr-proxy/src/http.rs`.
`straumr_http_core::WebScheme` exists and has the ports and the transport kind too.

What an unknown scheme does differs by site:

- `RequestPolicy::route`, `Tcp`, `Target::session`: `InvalidRequest::Scheme`.
- `H2Engine::begin`: anything but `https` is sent as `http`.
- `Target::resolve`: `DialError::Local(InvalidInput)` when there is no port, with the comment "Both schemes
  that get here have one".

`Target::session` checks the scheme and then calls `origin_session`, which checks it once more.

None of this is reachable wrongly through the client, since admission comes first. `Target` and `OriginHost`
are public, though, so a connector can be handed any scheme.

Repair: `OriginHost` parses the scheme once and gives `WebScheme` and a port that cannot be missing. The
matches become exhaustive, and the odd error in `resolve` goes away.

Enforce: by the type. A textlint on `scheme() ==|!=` holds the rest.

### 15. Where name lookups and root loading run is decided by what other crates enable

`offload::run` picks its thread pool by Cargo feature and not by driver: with `blocking` on it is the
`blocking` crate's pool, otherwise `tokio::task::spawn_blocking`. `straumr-proxy` and `straumr-ws` turn
`straumr-http/blocking` on unconditionally. So adding either of them to a Tokio-only application moves the
lookups and the root loading of its unchanged `Client::tokio` to other threads:

- The pool's size then comes from the environment variable `BLOCKING_MAX_THREADS`, read by the `blocking`
  crate, with 500 as its default and as the fallback for a value that does not parse. Tokio's
  `max_blocking_threads` no longer counts.
- A panic in the work is raised again in the caller with one pool and becomes an `io::Error` with the other.
- The pool is shared with every `Body::reader` of the process, which holds a thread for as long as its read
  blocks, and with the proxy's lookups. Enough stalled uploads delay all name lookups, see 20.

`Driver::default()` changes with the same feature: `Tokio` alone, `Blocking` as soon as somebody else enables
`blocking`. Tokio code that relies on the default would get sockets on the async-io reactor. In this
workspace only one test uses it.

Nothing in the README names `BLOCKING_MAX_THREADS` or says that the pool is shared.

Repair: pass the `Driver` or `Home` to `offload::run`. Remove `Default` from `Driver`. Document the pool.

Enforce: the first two by signature. An all-features test that a Tokio client offloads into its own runtime
holds the behaviour.

### 16. `Duration::MAX`, `None` and "no timer" are three spellings of off

For one pair of settings: `ping_interval` is `Option<NonZeroDuration>`, where `None` and `MAX` both mean off.
`tcp_keepalive` is `Option<Duration>` with the same double, `ping_timeout` a bare `Duration`, and
`IdlePool::timeout` a `NonZeroDuration`. The rule for `MAX` is applied to the keepalive in `Client::acquire`,
in the WebSocket dialer, and once more in `socket::connect::prepare`.

Byte limits have three spellings as well: `WireBytes` for `wire_limit`, `DecodedBytes` for
`Request::decoded_limit`, `BufferedBytes` for `buffered_body`, but a bare `u64` for `Config::body_limit`,
which is the default of `decoded_limit`.

Repair: one `Limit` type for times in `straumr-time` whose only "off" is a variant. `Config::body_limit:
DecodedBytes`, or better the name `decoded_limit` in both places.

Enforce: by the types.

## Errors

### 17. An invariant that breaks does not say which one

`Error::invariant()` has no argument and no source. Sixteen sites use it: the poisoned pool lock, an origin
missing from the pool (twice), an exchange that ends without a head or an error, a poisoned body buffer (twice), a decoder limit that was refused, an identity coding, a lost decoder state, a second
head, a `feed` that takes nothing, two states of a forward proxy, an unexpected client event, a missing
`ResponseEnd`, and an outstanding probe. The operator reads "the HTTP client broke an invariant of its own"
in all of them. The kind is documented as "A bug here", so the one thing that it is for is a bug report,
and the report cannot say where. No event is sent either.

The sites that wrap a cause (`not_begun`, `send`) are fine: they have a source.

Repair: `Error::invariant(Invariant::...)`, a plain enum as the source, or the caller's
`std::panic::Location` through `#[track_caller]`. Report it as an `Error` level event: today no event of the
client has that level.

Enforce: by the signature.

### 18. `Inadmissible` throws the reason away

`RedirectPolicy::next` admits the next request and maps any failure to
`RedirectStep::Refused(RedirectRefusal::Inadmissible)`. What is lost is exact: `InvalidRequest::UrlCredentials`,
`SchemePolicy`, `PinnedAddress`, `LimitKind::UrlBytes`, `RequestFields` and others. The rustdoc of the variant
lists the possibilities, so the caller can only guess. Raising a limit helps in one case and is wrong in
another.

Repair: keep the `Error` beside the refusal, on `Response`, or make the variant carry the
`InvalidRequest` or the `LimitKind`. Both are `Copy`, as `RedirectRefusal` is.

Enforce: by the type.

### 19. A decoder limit is reported as a corrupt body

`decode.rs` limits the zstd window to 2^24 bytes. `mzstd` answers a larger one with
`DecodeError::WindowLimitExceeded { window_size, limit }`. The reader maps every error of the session with
`|_|` to `DecodeError::Corrupt(Zstd)`, whose text is "the zstd content is corrupt". A frame that needs a
dictionary gets the same.

`reason.rs` admits it: "It breaks the rules of its content coding, or needs more memory than the decoder may
have". Rule 1 of `reference/error-model.md` asks for the opposite: where two events ask for different action,
the error tells them apart. For a limit of ours the action is to lift it or to ask for another coding, and the
crate has `ErrorKind::Limit` for just that.

The bound itself is a literal with no comment, no setting and no line in the documentation.

Repair: `LimitKind::DecoderWindow` with the source kept as a plain reason, a named constant, and a sentence in
the README. Match the other `mzstd` variants instead of dropping them; none quotes the body.

Enforce: a test with a frame header that declares 32 MiB.

### 20. A lookup that waits on this side looks like a slow resolver

`socket::Waits` was made to tell whether a dial was waiting for this side (`Wait::Local`, a place in the
lookup queue), for the resolver or for the peer. The proxy uses it. `Target::resolve` and `Target::dial`, the
crate's own direct route, pass `Waits::default()`, which ignores the news.

So if 16 lookups hang in the system's resolver, which has no timeout and keeps its permit until it returns,
every later request of the process fails with `ConnectTimeout` and "looking up the host". There is no source
and no event. The operator looks at DNS for a host whose name was never asked for. The same goes for a full
`blocking` pool (15).

Repair: hear the `Waits` in `Target::phase` and give the timeout a source, for instance
`DialError::Local` with "no place for a lookup". Report an event when a permit is not there at once.

Enforce: a test with a one-permit `DnsPool`, as `lookup_budget_is_shared_and_bypassed_for_loopback` has, that
goes through the client and checks the source.

### 21. A connection that fails while idle tells nobody why

If nothing is under way when a pooled connection ends in an error, the pump puts the error into the `Bin`,
which only drops it, and reports `HttpConnectionRetired { reason: Failure }`. That covers a TLS alert, bytes
that nobody asked for on an HTTP/1.1 connection, a protocol violation of an HTTP/2 peer, and a reset. For
HTTP/1.1 the second is the sign of response smuggling or of a broken server, and it is exactly the case in
which no request exists that could carry the error.

A request that was queued gets it as the source of `ConnectionClosed`. An idle connection has none.

Repair: give `Retirement::Failure` what failed, as an enum of the `ErrorKind` classes with the peer's numeric
code. `HttpTlsFailed` and `ProxyRouteFailed` show that the diagnostics crate allows that much.

Enforce: a test with an observer, in a test binary of its own as `straumr-tls/tests/diagnostics.rs` has.

### 22. Lock poisoning has four answers

| Lock | What a poisoned one does |
|---|---|
| the pool's origins (`client/pool.rs`) | every later request of the client fails with `Local(Invariant)`, for good |
| `Slots`, `Waiting`, `Capacity`, `LastWord`, `Bin`, `Progress` | taken anyway (`PoisonError::into_inner`) |
| the body buffer of a pipe | that exchange fails |
| `Place::stage` in `Drop for Lease` | `is_ok_and(..)`: a poisoned lock counts as "not on the wire", so the lease is not given back |

The first three have a stated reason. The last contradicts `Shared::settle`, which takes the same lock with
`into_inner` a few lines above. If that lock were ever poisoned, `leases` would stay above zero, the connection
would never expire and never leave, and its slot would be gone. I found no way to panic under it, so this is
a divergence and not a defect.

Repair: `stage` needs no lock of its own. Its comment says that it is changed "only by `Shared::settle`, under
the capacity's lock". Keep the stage inside `Shared`, keyed by a place number, and the question is gone.

Enforce: by the structure.

### 23. `try_tokio` validates the settings and `send` still panics

`Client::try_tokio` is the constructor for callers who do not want a panic. `Client::send` then calls
`Home::current`, which is `tokio::runtime::Handle::current()`, and that panics outside a runtime. The rustdoc
of `Driver::clock` has a `# Panics` section, `Client::tokio` says "to be used inside a Tokio runtime", and
`send` says nothing. A runtime without the time or IO driver panics later, inside a timer or the dial.

The crate has a better answer for a neighbouring mistake: a cutoff on the wrong clock is
`InvalidRequest::Clock`.

Repair: `Handle::try_current()` and an `InvalidRequest::Runtime`. For the missing drivers a `# Panics` section
is all that is possible, since Tokio has no way to ask.

Enforce: a test that polls `send` without a runtime.

### 24. The async client has no `send_within`

`BlockingClient::send_within` ends a request at a caller's `Cutoff` and keeps the error whole: kind, stage,
`dispatch`, `unprocessed`. The Tokio client has the machinery (`Client::send_until` is async and private), but
the README and the guide send its users to `Cutoff::race`. That drops the request from outside, and with it
everything that is known about whether it was sent. A Tokio caller with an outer deadline cannot decide on a
retry, which is what `docs/timeouts-and-errors.md` tells them to use `unprocessed()` for.

Repair: make `send_until` public under the same name on both.

Enforce: not needed once it exists.

## Diagnostics

### 25. An event of the client cannot be tied to anything

The server's events have an `id`. None of the eleven that this crate sends has one. They are
`HttpConnectionRetired`, `HttpDialFailed`, `HttpDialFailureReused`, `HttpOriginsEvicted`, `HttpGoAway`,
`HttpPingTimeout`, `HttpTlsFailed`, `HttpAlternateAddress`, `HttpRedirect`, `HttpDecodeRejected`, and
`EntropyUnavailable` for a multipart boundary.
With several connections at once, a `HttpGoAway`, a `HttpPingTimeout` and three `HttpConnectionRetired` do not
say which belongs to which. A host may not be printed, but a number may. `Slot` already has a unique `id` for
each connection of a client, and `Error` could give the same number to the caller.

Repair: `connection: u64` in every connection event and `Error::connection()`.

Enforce: a test in the diagnostics crate that lists the `Http` variants with a connection, by an exhaustive
match.

### 26. The same class of failure is told with a cause at one place and without at the next

- `HttpDialFailed` has no field. It is sent at one place, `DialTicket::failed`, which holds the `Error`.
  `HttpTlsFailed` has the `io::ErrorKind`, `ProxyRouteFailed` a whole enum.
- `HttpGoAway` has no code, although `h2::ErrorCode` is a number and the module says that events can include
  "numeric protocol codes".
- `HttpPingTimeout` is a warning. The other timeouts (connect, head, idle, total) are no event at all.
  Neither is a request that is refused for `PoolFull`, the first thing to look for when a client is slow under
  load.
- `HttpRedirect` is sent for a redirect that is followed. One that is refused, which is the unusual one, is
  not reported.
- `HttpConnectionRetired` has no counterpart for a connection that was opened, so reuse cannot be computed
  from the events. An HTTP/2 client that is served by a fallback to HTTP/1.1 is not told either.
- `HttpTlsFailed` is sent for a session that could not be built, with `certificate: false`, and for a
  handshake that failed. It is not sent for one that the deadline ended, and does not say whether it was the
  proxy's or the origin's.

Repair: one method of this crate that turns an `Error` into its event, called where a request's failure is
settled (`Hop::failure`) and where a connection ends. Then every kind has one level and one form.

Enforce: an exhaustive `match` over `ErrorKind` in that method, and a textlint in the shape of
`diagnostic-facade-owner` that keeps `report!(..Http..)` in the owning file.

### 27. Which bad bodies are reported depends on the coding and on the fault

`HttpDecodeRejected` is sent at three places in `decode.rs`: trailing data after Brotli, trailing data after
zstd, and a zstd session that makes no progress. It is not sent for a corrupt gzip, Brotli or zstd stream, for
one that ends early, or for anything wrong with gzip, trailing data included. `Decoded::poll_read` is the one
place that every decoding error passes, and it reports nothing.

Repair: report there, once, with the coding and the `DecodeError` variant as fields. Remove the three.

Enforce: extend `only_a_complete_stream_in_a_complete_body_ends_well` with an observer count, or make `fault`
the only maker of such an error and report in it.

### 28. The reason `PoolDropped` covers more than `notes/todo.md` says

`notes/todo.md` records that the idle limit uses it. In `session.rs` it is also the reason of a pump that ends
with `Ok(())` while the connection is still open, and it is given for each eviction made to find room for
another origin or host. The last has an event only in the case of a whole origin (`HttpOriginsEvicted`, whose
`count` is always 1). A client whose `connections` or `max_connections_per_host` is too low evicts on every
request, and the log says that the pool was dropped.

Repair: `IdleLimit`, `EvictedForHost`, `EvictedForClient`, `PoolDropped`. Drop the constant `count`.

Enforce: `drain(reason)` already asks for one; `Drop for Entry` is where the reason is lost, so an
`Entry::retire(self, reason)` that the pool has to call.

## Policy in more than one version

### 29. Two rules for what a credential is, and TRACE has the narrow one

`Request::header` marks a value as sensitive if `fields::is_credential(name)` says so: `x-api-key`,
`x-auth-token`, `x-session-id` and others. The redirect policy goes by the mark. The HPACK encoder goes by the
mark and by the same name rule.

The TRACE check in `RequestPolicy::admit` goes by `fields::trace_credential(name)`, which knows
`authorization`, `proxy-authorization` and `cookie` only, and does not look at the mark. The rustdoc of that
function says "Callers must also omit their own sensitive fields". This caller does not: a TRACE with
`x-api-key` set through `Request::header`, or with any value that the application marked itself, goes out and
is echoed, while the crate's own type knows that it is a secret.

Repair: refuse if `trace_credential(name) || value.is_sensitive()`.

Enforce: two rows in `a_trace_has_neither_a_body_nor_credentials`. Better, a core function that takes the
field and not only its name.

### 30. Root loading starts over whenever its caller gives up

`TlsPolicy::configured_roots` holds an async lock across `offload::run(RootCertStore::configured).await`. That
is meant to have one load for many callers. But the load belongs to the future of the first caller. When its
connect timeout passes, the future is dropped: the work goes on in its thread, its result is thrown away, and
the next caller takes the lock and begins the same load again.

If reading the certificates takes longer than the 10 s of the connect timeout, for instance from a network
file system, no request ever succeeds, however often it is tried. Every try leaves one more thread at work in
the pool that lookups also use.

`straumr-proxy/src/work.rs` has the solution and names the problem. `Flight` keeps a result "also when every
caller has given up. Ending it with the last caller would mean that callers with less time than the work takes
never get a result, however often they ask". So the policy exists twice, and this crate has the version that
the other was written to replace.

That a failure is cached for good is in `notes/hunt-tls-trust.md`.

Repair: move `Flight` down into this crate and use it for both.

Enforce: a test with a loader that blocks and two callers with short deadlines, which must run it once.

### 31. The lock order is prose in two files, for some of the locks

`session/slots.rs` and `session/waiting.rs` both say "pool, slots, capacity, waiting". Not named there are
`Place::stage` and `Progress::record`, which are taken inside the capacity's lock, `LastWord`, which `next`,
`fail` and `close` take inside it too, and the lock of `Bin`. Many comments beside the code explain that a
waker, an error or a reader may not be dropped under a lock, and the code follows them everywhere I looked.
Nothing but review keeps it so: one reordered `drop` compiles and passes most tests.

Repair: a small `Ranked<T, const RANK: u8>` around `Mutex` that asserts in debug builds, through a
thread-local, that ranks only rise. The same thread-local answers "is any of our locks held?", which can be
asserted in `Calls::drop`, `Cause::drop` and `Guarded::drop`, where foreign code runs.

Enforce: that is the enforcement. A textlint can keep a bare `Mutex<` out of `client/` and `session/`.

### 32. Whether an upload is complete is recorded twice

`Progress` says of its `record` "One lock: facts from two moments could together say something that never was
so". Beside it is `upload_complete: AtomicBool`, public in the crate, written in `Progress::complete` after the
record and set directly in `Exchange::new`. For a request without a body the two disagree from the beginning:
the flag is true before the head has gone, while `dispatch` is not yet `Sent`. That is intended and explained
at the write, not at the field, whose name says something else.

Repair: a field of `Record`, with `complete` and `no_body` as its only writers, and a reader method for
`Response::upload_complete`.

Enforce: by privacy.

## Resources

### 33. Every blocking connection is a thread

`Home::Thread` spawns one system thread for each connection, also for idle ones and for each single-use one,
so with `idle_pool: None` every request makes a thread. The default limit is 256 connections. That bounds it,
and `LocalKind::Thread` reports a failure. What is missing is a word about it: neither the README nor the
rustdoc of `BlockingClient`, `ClientLimits::connections` or `IdlePool` says that a pooled connection costs a
thread with the default stack. All threads have the same name, `straumr-http`, and without the number of 25 a
stack dump of a stuck process does not show which is which.

Repair: document it, put the connection number into the thread's name, and consider one driver thread for all
connections of a blocking client. The pump is a future already, so a shared executor needs only `Home` to
change; readers of the caller run elsewhere already if they come through `Body::reader`.

Enforce: the shared driver by a test that counts threads.

### 34. The memory of a client is bounded per connection only

Nothing gives the product. With the defaults and a fast peer: the HTTP/2 connection window may grow to
16 MiB, 256 connections, so 4 GiB of response data that callers have not read. That needs many slow readers
at once. `docs/security.md` gives the bound per connection. No setting bounds the sum, and a server program
that uses the client as a backend has no single number to set.

Repair: document the product. If a limit is wanted, a semaphore of bytes shared by the pumps, taken before a
window is raised (`adaptive_window`), costs nothing in the normal case.

Enforce: for the documentation, no.

## Tests and shared shapes

### 35. Ten hand-made clocks beside the one in the support crate

`straumr_test_support::HandClock` can be moved with and without waking. This crate still has: `TestClock`,
`Ticking` and `Manual` in `client.rs`, `Ticking` and `Leaping` in `socket.rs`, `Still` in
`socket/connect.rs`, `Behind` in `transport.rs`, `Script` in `session.rs`, `Manual` and `Recorder` in
`tests/driver.rs`.

`Manual` in `client.rs`, `Still` and `Behind` are a `HandClock` that nobody moves or that is moved by
`slip`. `Manual` in `tests/driver.rs` is a second implementation of it, with waiters released by a dropped
channel; the only thing it adds is a count for one deadline (`waiting_for`). `Ticking` is there twice, the
same but for one type path. `Leaping` is also in `straumr-time/src/clock.rs`. `Script` and `Recorder` do
something of their own. The other crates have several more of each kind.

Repair: `HandClock::waiting_until(at) -> usize`, and `Ticking` and `Leaping` as modes of the support clock.

Enforce: a textlint on `impl .*Clock for` in tests, with a list of owners, as `test-environment-owners` does.

### 36. Tests that wait for real time

`tests/driver.rs` has `T = 70 ms` and sleeps for one to three of it in about a dozen places, some to let a
timer be armed and some to let the client notice something. `until` spins for up to 5 s and returns without a
word when the condition never came, so the test then fails somewhere else, if at all. The clock is injectable
and half of the file uses it.

Where the sleep stands for "the pump has seen this", there is no hook for it: nothing tells a test that a
connection has become idle or has left. The connection number of 25 with an opened and a retired event would
be that hook.

Repair: `until` should panic with what it waited for. Move the deadline tests to the hand clock.

Enforce: a textlint on `thread::sleep` in the tests of this crate, with a marker for the exceptions, as
`no-kernel-timeouts` has.

### 37. Skipped tests are announced in two ways

`has_peer` prints `SKIPPED: host program .. is missing` past libtest's capture. In `tests/interop.rs`, `both`
adds `eprintln!("Node unavailable")`, which is captured and says less, and the case of a curl without HTTP/2
writes its own `SKIPPED:` line with the same `writeln!` to standard error that the support crate has.

Repair: `straumr_test_support::skipped(reason)` for all, and drop the extra line.

Enforce: a textlint on `SKIPPED` outside the support crate; `tls-kernel-report-owner` is the model.

### 38. One `cfg` is written more than twenty times in `lib.rs`

`all(feature = "high-level-client", any(feature = "blocking", feature = "tokio"))` stands before nearly every
item, and `any(feature = "blocking", feature = "tokio")` before the rest. One item with the wrong one compiles
in the sweeps and is missing for somebody. The two dimensions are "is there a driver" and "is there a client".

Without a driver the crate builds and is empty but for the re-export of `straumr_tls`. A caller who turns the
defaults off and forgets a driver learns that from "cannot find `Client`".

Repair: two private modules, `driver` and `client`, each with one `cfg`, re-exported by two lines. Each item
states nothing. A `compile_error!` for `high-level-client` without a driver, which no valid setup has.

Enforce: by the structure; a textlint can count the predicate.

## Small things

- **`Settings` and the forward proxy.** `Config::validate` promises that settings are checked "for HTTP/1.1 and
  HTTP/2 alike", and `Protocol::Http2` with a forward proxy is refused with `InvalidRequest::Route` only after
  the connection is made (`session::spawn`). `Transport` could make the pair unrepresentable: an enum of
  `Origin { protocol }` and `Forward { proxy }`. The rustdoc of `Transport::forward` spends a paragraph on
  how to take that field out safely, which would go too.
- **`ErrorKind::Invalid` for a connector's mistake.** The same `Route` error is about the connector and not
  about the request, yet `Invalid` says "The request or the configuration cannot be used".
- **`Response::hop.stage`** is cloned into each response and is always `None` there.
- **`Multipart` reads its boundary from the `getrandom` crate**, while TLS has an entropy source that can be
  handed in through `TlsPolicy::with_entropy`. It has an injection point, `with_boundary_salt`, but one that
  a caller has to use for each form. A source in `Config` would serve both. Other crates of the family use
  `getrandom` the same way.
- **`Drop` of `Slot` and `Slots::claim`** walk every held connection and take each one's lock, while the pool's
  lock is held. With 256 connections that is cheap; `ClientLimits::connections` has no upper bound.
- **`NOTICE`** describes borrowed code that is not in the published package, whose licence texts are. That is
  allowed by `scripts/check_workspace.py` and the file says so. If `tests/peer.js` is the last of it, replacing
  that file removes a notice, two licence files and a borrowed line.
- **The Windows rearm timer** in `socket/reactor.rs` reads `Instant::now()` directly. It is a workaround for
  the reactor and not a timeout, so it is right to ignore the client's clock. `notes/structural.md` has when it
  can go.

## Looked at and found in order

- Nothing in the crate reads the environment, a home directory or an absolute path, and nothing writes files.
  The roots are read by `straumr-tls`. The only variable that acts here is that of the `blocking` crate (15).
- Nothing in production code writes to standard output or standard error.
- `Debug` and `Display` of `Error`, `Request`, `Response`, `Config`, `Unix`, `TlsPolicy` and `DialError` give
  no URL, header value, path or foreign text. `Error` leaves the origin out of `Debug`, and `Config` its pins.
- The queues that a peer can influence are bounded: interim responses, header blocks, unread body data, output
  that is not taken (`Backlog`), decoders that use input without output (`Bounded`). `Origin::gates` and
  `Origin::waiting` hold weak entries that are cleaned when a new route comes, so they are bounded by what is in
  use.
- `HttpHeadRejected` looks unused from here. `straumr-http-core/src/grammar.rs` sends it.
- Production code does not panic on what a peer sends, as far as I could read. The `expect` and `unwrap` calls
  that are left concern our own state (`h2_streams`, the host of a parsed URL, the pinned download, the last
  byte in `Checked`).
