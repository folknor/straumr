# Hygiene hunt: straumr-http

Scope: `crates/straumr-http/` (client, pool and pump, both drivers, socket,
Unix, TLS setup, `TlsPolicy`, redirects, resume, decompression, features,
tests). I read every module outside `h1/` and `h2/` in full. In `h1/` and `h2/`
I read the parts the client uses and the constant and name tables. Nothing in
the tree was changed. Where I could not confirm a point I say so. Findings are
grouped by the template's questions and are not ranked.

Enforcement in use today: workspace clippy lints (`Cargo.toml`
`[workspace.lints]`), `brokkr.toml`'s single all-features sweep, and the
`docs/check-time.md` rules. Nothing in them covers duplicated constants or
header-name tables, the error vocabulary, or crate boundaries. Every
"enforceable by" below would therefore be a new mechanism.

---

## 0. The headline: three diverged copies of the HTTP/1.1 engine

- `crates/straumr-http/src/h1/` (17 grammar files plus `client.rs`, `mod.rs`),
  `crates/straumr-server/src/` (the same file names), and the new
  `crates/straumr-http-core/src/` all hold the h1 engine. `cmp` shows that
  only `redact.rs` is byte-identical between straumr-http and straumr-server.
  Every other shared file differs (`git diff --no-index --stat`: `head.rs`
  588 lines changed, `server.rs` 441, `scan.rs` 287, `raw.rs` 233, `buffer.rs`
  180, `limits.rs` 148, ...). The copies have already diverged in API:
  straumr-http's `Limits` has `with_max_interim`/`with_pipeline_depth`, and
  straumr-server's has `with_max_head_bytes` in their place. straumr-http-core
  currently differs from both, because the agent creating it is still mid-way.
- **What is dead in straumr-http:** the server half of its h1 copy
  (`h1/server.rs` 1720 lines, `write.rs`, `date.rs`/`DateCache`, `forward.rs`,
  `parse_request_head`, `MethodSet`, `message::Response`) has no production
  caller. `session.rs` uses only `h1::ClientConn`, `h1::Request`, `h1::Limits`,
  `h1::HttpError` and `h1::ClientEvent`. No sibling crate imports
  `straumr_http::h1` (grep over straumr, -ws, -proxy and -server). The server
  half is reached only by straumr-http's own tests (`tests/common/mod.rs`
  `drive_server`, `adversarial.rs`, `smuggling.rs`, `conformance.rs`,
  `rfc_cases.rs`, `prop_*`, `alloc.rs`, `wipe_growth.rs` ...) and by
  `h2/conn/fields.rs` for the h2 *server* role. Roughly half of this crate's
  integration tests therefore pin server behaviour of a copy nobody ships. The
  copy that serves traffic, straumr-server's, has drifted from what those
  tests check.
- The h2 engine's `Connection<Server>` role is likewise unused in production:
  straumr-server speaks HTTP/1.1 only and does not depend on straumr-http.
- `h1::VERSION` and `h2::VERSION` (`h1/mod.rs:50`, `h2/mod.rs:18`) are relics of
  the vendored `http-net`/`h2-net` crates ("Sans-IO http-net engine"). Both now
  report straumr-http's version, so the published constant says something
  false. Each has a test that only checks it equals `CARGO_PKG_VERSION`. Dead
  compatibility.
- **Fix:** HTTP-CORE should become the one owner, and *both* copies should be
  deleted, not just one. straumr-http keeps only client glue. The h1 server
  tests move to straumr-http-core (or to straumr-server, if the server engine
  stays there). Reconcile the `Limits` API split deliberately: today each side
  has knobs the other lacks. Decide whether the h2 server role stays at all.
  If it does, it belongs with the grammar, not in the client crate.
- **Enforceable:** yes, by a structural rule. A brokkr/CI text check can fail
  when a file under `crates/*/src` has the same name and more than N% line
  overlap with one in another crate, or more simply when any crate other than
  straumr-http-core defines `fn parse_request_head`, `struct Limits`, etc. A
  dependency rule can require straumr-server and straumr-http to depend on
  straumr-http-core and forbid them a private `scan.rs`.

## 1. One value, one owner

1. **Header-name tables, at least eight independent lists, already diverged.**
   - `client.rs:295-312`: request headers a caller may not set (11 names,
     including `expect`, `te`, `host`, `proxy-authorization`).
   - `h1/message.rs:175 REQUEST_RESERVED` (7), `RESPONSE_RESERVED` (8),
     `TRAILER_FORBIDDEN` (33).
   - `h1/forward.rs:19 HOP_BY_HOP` (7).
   - `h2/conn/fields.rs:20 CONNECTION_SPECIFIC` (5).
   - `h2/hpack/encoder.rs:11 NEVER_INDEXED` (4: authorization,
     proxy-authorization, cookie, set-cookie).
   - `request.rs:91` marks a header sensitive only for three of those names
     (no `set-cookie`, which does not matter for requests). This is the flag
     HPACK never-indexing and cross-origin redirect cleanup rely on.
   - `h1/redact.rs:18 CREDENTIAL_PARTS`: substring rules (`auth`, `token`,
     `key`, `secret`, `session`, ...).
   - `client.rs:419`: headers kept across an origin change (`accept`,
     `accept-language`, `accept-encoding`, `user-agent`).
   - `client.rs:429`: headers dropped on a 301/302/303 rewrite.

   Divergence that is already fact: redaction treats `x-api-key` or
   `x-auth-token` as a credential, but `Request::header` does not mark it
   sensitive. HPACK then puts that value in the dynamic table, which is the
   compression side channel `NEVER_INDEXED`'s comment exists to prevent. Only
   the four names in the HPACK table are protected on the wire, while
   redaction's broader rule protects them in `Debug`. Also, a header put
   straight into the public `Request::headers` field is never marked
   sensitive, because the flag is set only in the `header()` builder.

   **Fix:** one `fields` module (in straumr-http-core) owning name classes
   (`is_framing`, `is_hop_by_hop`, `is_credential`, `is_trailer_forbidden`).
   Sensitivity is decided when the request is encoded, not at insertion, so
   the public field cannot bypass it. **Enforceable:** yes. A text rule can
   forbid string literals `"proxy-authorization"`, `"keep-alive"` etc. outside
   that module. A test can assert `is_credential(n) => hpack never indexes n`.

2. **Default-limit constants spelled at each site.** Pairs like these could
   be read as one value or two, and nothing records which was meant:
   - 16384 as a read/write block: `session.rs:25 BLOCK`, `client.rs:515`
     (`chunk()` buffer), `client.rs:551` (per-read cap). Also the h2
     `DEFAULT_MAX_FRAME_SIZE`.
   - 65536 as the outgoing request URL cap and outgoing header-bytes cap
     (`client.rs:349,355`). It is also the incoming h1 head cap
     (`session.rs:828`, which overrides `Limits`' own default of 16384,
     `h1/limits.rs:239`) and the h2 `max_header_list_size` (`session.rs:836`).
   - 65535: H1 read-ahead high-water mark (`session.rs:800`) and h2
     `stream_window` (`session.rs:834`). One is a byte buffer and the other is
     flow-control credit. Their equality looks deliberate (same backpressure
     for both wires) but is not stated.
   - `2 << 30` for both `wire_limit` and `body_limit` (`client.rs:74,76`). That
     is 2 GiB written as a shift.
   - The 256 pooled origins cap (`client.rs:144,150`, spelled twice in one
     function), 2048 headers (`client.rs:335`), 16 interim responses (h2 only,
     `session.rs:608`; h1 uses `Limits::max_interim` instead), 32 streams
     (`session.rs:24`), and `1 << 23` connection window (`session.rs:835`).
   - 250 ms Happy Eyeballs delay (`socket.rs:169`), the 32-iteration pump
     budget (`session.rs:885`), and the 16 decoder yield turns
     (`decode.rs` `Bounded`).
   - `Body::reader`'s 32768 `Unblock` capacity (`body.rs:40`).
   - zstd `max_window_log(24)` (`decode.rs:35`).
   - `after()`'s 315360000-second fallback (`request.rs:181`).

   **Fix:** one `limits.rs` in straumr-http whose named constants cite their
   reason, with `Config` and `Session` reading them. The values a user could
   reasonably tune (origin cap, header count, interim cap, stream cap,
   windows) move onto `Config`. **Enforceable:** partly. Clippy has no "magic
   number" lint worth turning on. A text rule forbidding integer literals of
   1024 or more outside `limits.rs` and tests is cheap and would hold.

3. **Accept-Encoding offer and the decoder match are two copies of one
   list.** `client.rs:347` sends `"gzip, br, zstd"` and `decode.rs:530-556`
   accepts `identity|gzip|br|zstd`. Dropping a decoder (for example making
   brotli a feature) would leave the offer advertising it. **Fix:** derive the
   header from the decoder table. **Enforceable:** yes, by construction (one
   `const CODINGS: &[(&str, ctor)]`) or by a unit test asserting the two agree.

4. **Status-code sets restated.** `client.rs:394` (`301|302|303|307|308`),
   `client.rs:403` (rewrite rule), `client.rs:463` (`204|206|304`: no
   decoding), and `session.rs:218-223` (status range and 204 framing). The h1
   engine already owns `status_allows_body` and `status_class`. The 204
   framing check is in `Exchange::head` and probably also in the h1 engine;
   I could not confirm which is authoritative. **Fix:** an `is_redirect` and a
   "body is representation" predicate next to `status.rs`.

5. **Three HTTP-date implementations.** `request.rs:retry_after` uses the
   `httpdate` crate, `h1/date.rs` has its own formatter, and parse-net supplies
   a third (`parse_net::HttpDate`, `civil_from_days`). HTTP-CORE is meant to
   drop parse-net. `httpdate` should go too, so the client parses
   `Retry-After` with the same grammar the server formats with.
   **Enforceable:** a dependency rule (`cargo deny` bans or a brokkr manifest
   check) can forbid `httpdate` once replaced.

6. **The "failed before dispatch" error set is spelled in `send()`
   (`client.rs:263-271`) and has already diverged from the enum.** The README
   says "a later redirect hop that fails admission or connection setup yields
   `RedirectAfterDispatch`". The list covers `Invalid, Limit, Connect,
   OriginTls, ConnectTimeout, NotSent, Refused`, but connection-setup failures
   through a proxy (`Proxy`, `ProxyTls`, `Socks(_)`, `ProxyRefused(_)`) are
   missing. A redirect hop that fails at the proxy therefore surfaces as a
   plain proxy error and hides that a previous hop ran. This is a bug against
   the documented contract (only proxy *authentication* is carved out in the
   README). **Fix:** a method `Error::before_dispatch(&self) -> bool` as an
   exhaustive `match` on `Error` (no `_` arm), so adding a variant forces a
   decision. **Enforceable:** yes, by the exhaustive match.

7. **The authority/host slicing is written three ways.** `Target::authority`
   (`transport.rs:27`), `Wire::begin` (`session.rs:286`, the same
   `url::Position` slice), and `Target::host` (`transport.rs:139`, which trims
   brackets). `TlsPolicy::client` strips a trailing dot (`tls.rs:95`), but the
   pool key (`url.origin()`) and `Config::addresses` lookup
   (`host_str()`) do not. As a result, `example.com.` and `example.com` are
   different pool entries and different address-override keys, yet the same
   TLS name. **Fix:** one normalised `Authority` type built once per request.

8. **`Config::addresses` lookup is duplicated** (`client.rs:212-215` and
   `client.rs:320-323`). The two copies apply the override differently (one
   for dialing, one for the loopback check).

## 2. Values nobody can find, change, or trust

1. **There is no answer to "what are this crate's tunables".** `Config` holds
   about 20 of them. Another 15 or so (item 1.2) are literals in
   `client.rs`/`session.rs`/`decode.rs`/`socket.rs`, and some of those fix
   behaviour a user will hit: `Error::Limit` at 257 distinct origins, at 2049
   headers, or at 17 h2 interim responses, and 32 concurrent h2 streams no
   matter what the peer allows. The README's only reference is "the origin
   cap".
2. **`Config` is never validated.** `Client::new`/`BlockingClient::new` accept
   anything. With `max_connections_per_host: 0`, every request fails `NotSent`
   at request time. A zero `ping_timeout` with pings enabled times every h2
   connection out after its first idle interval. `https_only` together with
   `https_or_loopback` silently means `https_only`. `Redirect::Follow(0)`
   returns `Error::Redirect` on the first redirect instead of the response.
   `max_idle_per_host: 0` and `pool_idle: 0` are two spellings of "no reuse",
   each checked separately (`client.rs:182-183`, `session.rs:477`). **Fix:**
   `Config::validate()` run in the constructor, returning `Result`, or a
   builder. **Enforceable:** yes, by signature (`Client::new -> Result`).
3. **Defaults load at the moment of first use.** `TlsPolicy::default()` loads
   `RootCertStore::configured` on the first HTTPS connect (`tls.rs:121-124`),
   so a broken or empty system bundle shows up as `Error::OriginTls` on the
   first request, hours in. The load is also retried on every connect after
   a failure, because the error is not cached. **Fix:** an eager
   `TlsPolicy::system()` that returns `Result`. Keep the lazy default if
   wanted, but cache its failure.
4. **No clock injection anywhere.** Every timeout reads `Instant::now()`
   directly (`client.rs:138,229,233,237,253,378,542`, `session.rs:886`) and
   arms `async_io::Timer`. `tests/driver.rs` therefore runs on wall time with
   `T = 70 ms` and `thread::sleep(T * 3)` (lines 14, 156, 167, 182, 378, 444,
   535, 627, 635, 719). Those tests are slow and race-prone on a loaded gate
   host (the gate runs test binaries in parallel across all cores). **Fix:**
   the sans-IO `Session` already takes `now` as an argument everywhere except
   `pump()` and `Client::acquire`. Pass a `Clock` (or a `now` source) from
   `Config` into `pump`/`acquire`/`Response`, and test `Session` directly with
   a synthetic clock. **Enforceable:** a clippy `disallowed-methods` entry for
   `std::time::Instant::now` outside one `clock.rs` would hold it. clippy.toml
   supports this, and LINTS could add it.

## 3. One channel, one implementation

1. **The crate has no diagnostic channel at all**: no `log`, no `tracing`, no
   hook. Significant events go unrecorded: connection retirement, GOAWAY
   (`session.rs:581`), ping timeout, TLS failure cause, the pool evicting
   origins at 256, dial failure cached and replayed to other waiters
   (`client.rs:192-197`, `237`), Happy Eyeballs fallback, decoder rejection,
   and redirect hops. An operator learns only the final `Error` variant. If
   the project wants no logging dependency, an optional `Config::observer:
   Option<Arc<dyn Fn(&Event)>>` would serve, with an event enum owned here.
2. The example `examples/straumr-fetch.rs:16` writes `eprintln!` status. That
   is fine for an example.
3. `Display for Error` is `write!(f, "HTTP {self:?}")` (`request.rs:45`).
   Operator-facing text is therefore whatever `Debug` derives
   (`HTTP ConnectTimeout`, `HTTP Reset(8)` with a raw h2 code), with no
   subject.

## 4. Errors

1. **`Error` is a `Copy` unit enum, and every conversion sheds context.**
   `Error::Connect` covers DNS NXDOMAIN, refused, unreachable and
   socket-tuning failure (`transport.rs:146-151`). The real `io::Error` is
   discarded by `map_err(|_| Error::Connect)` at four sites. `Direct` and
   `Unix` map every TLS failure to `OriginTls` (`transport.rs:85,128`), which
   throws away the `straumr_tls::tls::Error` that `tls::is_certificate_error`
   (`tls.rs:141`) exists to inspect. A caller can therefore never tell an
   untrusted certificate from a reset during the handshake. All h1 parse
   errors become `Protocol` (`session.rs:526-531`, keeping only
   `UnexpectedEof`), all h2 errors become `Protocol` (`session.rs:571`), and
   any `io::Error` not carrying an `Error` becomes `Transport`
   (`request.rs:51-57`). No error names the URL, host, address or stream.
   `Copy` is load-bearing: `p.failure` (`client.rs:87,196`) replays one error
   to many waiters by copying it. **Fix (big, worth it):** `Error { kind:
   Kind, url: Option<Url>, source: Option<Arc<dyn std::error::Error>> }`, with
   `kind()` for matching. `Arc` keeps the replay cheap. **Enforceable:** by
   the type, and by a clippy `disallowed-methods`/text rule against
   `map_err(|_|` in non-test code.
2. **Misfiled categories.** `getrandom` failure in multipart is reported as
   `Error::Invalid` (`body.rs:455`). Thread-spawn failure is reported as
   `Error::Connect` (`session.rs:868`). The 256-origin pool cap and the body
   limit are both `Error::Limit`. `Error::NotSent` means admission refused, the
   origin was evicted mid-acquire (`client.rs:169,245`), or the deadline had
   passed (`session.rs:415`). The pump's normal idle exit also returns
   `Err(Error::NotSent)` (`session.rs:708,713`) as its "done" signal. That
   value then reaches `x.finish(result)` for any remaining exchange
   (`session.rs:974`), though `active` should be empty there.
3. **Swallowed:** `let _ = job.tx.try_send(..)` at `session.rs:207,234,415,419,
   429,972`. These are intentional when the receiver is gone. However,
   `Exchange::head` ignores a *full* channel too. The channel has capacity 1
   and one send per exchange, so this is safe only by count, not by type.
4. **Aborts on caller-controlled state.** None found on input. Every pool or
   pipe `std::sync::Mutex` is `.lock().unwrap()` (`client.rs:93,143,168,236,
   244`, `session.rs:121,171,212,243,253,680,800`). A panic in one user's
   body reader polled under `uploads()` does not hold these locks, but a
   panic while any one is held poisons the whole pool for every clone of the
   client. `Dial::drop` would then panic during unwind and abort. **Fix:**
   `parking_lot`-style non-poisoning, or `lock().unwrap_or_else(|e|
   e.into_inner())`.

## 5. Policy invented per call site

1. **Body framing is decided twice, differently.** The h1 path sends
   `Content-Length` only for non-empty bodies and chunked for unknown length
   (`session.rs:306-310`). The h2 path adds `content-length: 0` for empty
   POST/PUT/PATCH (`session.rs:325-330`). An empty POST over h1 therefore
   carries no length header at all, unless `h1::Request` adds one; I did not
   confirm whether it does. One "outgoing framing" function should serve both
   wires.
2. **Timeout budgets are applied at several layers with different checks.**
   `until()` races a timer (`client.rs:107`). `send()` races the total timer
   again (`client.rs:257`). `acquire` re-checks `Instant::now()` against both
   deadlines after the connect future returns (`client.rs:229-234`).
   `Response::poll_read` keeps its own `Timer` and also compares `now >= end`
   (`client.rs:542`). `Session::tick` applies head, idle and total per
   exchange. These implement one budget in five places. The ledger rules
   "redirect deadlines are cumulative", but no single type owns a `Deadline`.
3. **Header validation for the response map** (`session.rs:392-402`) is
   separate from the h1 engine's field validation. Bytes the engine accepted
   can then fail `HeaderValue::from_bytes` and become `Protocol`, so the two
   rules can disagree.
4. **Retry/backoff:** none by design (README). `retry_after` takes a
   `SystemTime` argument, which is right.

## 6. Ambient dependencies

- Clock: see 2.4.
- Randomness: `getrandom::fill` for the multipart boundary (`body.rs:455`) and
  `.os_rng()` in every `TlsPolicy` constructor (`tls.rs:31,46,58,126`).
  Multipart output is therefore untestable byte for byte. Inject an RNG
  through `Multipart::with_boundary` or a config RNG.
- DNS: `async_net::resolve` (`socket.rs:122`) has no resolver injection point.
  Tests must use IP literals or `Config::addresses`.
- The tokio driver still uses `async_io::Timer` for every deadline
  (`client.rs:110,258,502`, `session.rs:880`, `socket.rs:169`). It also needs
  `async-io`, `async-net` and `blocking` unconditionally (`Cargo.toml`: not
  optional, even with `client` off). A tokio user therefore gets async-io's
  background reactor thread and the `blocking` pool alongside tokio's.

## 7. Shared state and locking

1. **Pool eviction uses `Arc::strong_count(&p.gate) > 1` to mean "someone is
   waiting on the gate"** (`client.rs:147`). Holding a clone of `gate` across
   the `.await` is what keeps an origin from being evicted between the two
   lock sections of `acquire`. If anyone refactors that clone away, the
   origin can vanish and `get_mut(&key).ok_or(Error::NotSent)` (`client.rs:169,
   245`) turns the race into a spurious `NotSent`. Nothing names this
   invariant.
2. **`uploads()` copies `active` keys into `[H1; STREAMS]`** (`session.rs:728`)
   and would panic on index out of bounds if `active.len() > 32`. The bound
   holds only because `Capacity::max` is at most `STREAMS` *and*
   `reserve_initial` is the only path to a `Job`. `drain()` also lowers `max`
   to the peer's `stream_limit` while reservations above it are live. Use a
   `Vec`/`SmallVec` instead of a fixed array, or assert the bound where
   `admit` inserts.
3. **`Capacity` is written by two parties with no shared lock:**
   `used`/`retired` by the client side (`Permit::drop`, `reserve_initial`)
   and `max`/`retired` by the pump. That is correct for the atomics, but
   `idle()` then `swap_remove` in `acquire` (`client.rs:199-201`) can drop an
   entry that a concurrent `reserve()` on another thread just claimed. The
   `Entry` is cloned into the `Reservation`, so the request still runs, but
   the connection leaves the pool's accounting and the per-host cap
   under-counts.
4. **`pipe.data` is a `std::sync::Mutex` locked inside `poll_read` and inside
   the pump's poll.** This is short and never held across `.await`, which is
   fine. Note that `Exchange::deadline` locks it on every tick for every
   stream (`session.rs:253`).

## 8. Unbounded growth

1. **One OS thread per connection with the blocking driver** (`session.rs:865`).
   The caps are 256 origins times `max_connections_per_host` (64 by default),
   about 16k threads. That is an effectively unbounded count reachable by a
   crawler or by redirects to many hosts.
2. **DNS lookups are not cancelled.** `async_net::resolve` runs `getaddrinfo`
   on the `blocking` pool, and the connect deadline only abandons the future.
   A hung resolver fills the pool (up to its 500-thread cap), and `Body::reader`
   uploads queue behind it on the same pool.
3. **`p.failure` is never cleared** except by overwrite. It is bounded per
   origin, so this is a hygiene point only.
4. **The default `body_limit` is 2 GiB**, and `Response::bytes`/`text`/`json`
   read the whole body into memory. A misbehaving peer can make a default
   client allocate 2 GiB on `.json()`. The README tells users to lower it.
   A smaller default for the buffering helpers would be the structural fix.
5. **Pool origins are capped at 256**, but eviction runs only when a 257th
   origin arrives, and it keeps any origin with a non-idle connection.
   Bounded.

## 9. Secrets in diagnostics

- Good: the `TlsPolicy` Debug output is opaque, and `Error` carries no data.
  The h1 `Debug` impls redact through `redact.rs`.
- Gap (see 1.1): custom credential headers are not marked sensitive, so HPACK
  indexes them. This is a wire-level leak channel, not a log leak.
- `Request`, `Config` and `Response` have no `Debug` impl at all, so users
  will write their own `{:?}` of `headers` (`HeaderMap` prints values). A
  redacting `Debug` here, reusing `redact.rs`'s rule, would close that.

## 10. Code that is no longer load-bearing

- The h1 server half, the h2 server role, `h1::VERSION` and `h2::VERSION`
  (section 0). The evidence is grep across every workspace crate: no caller
  outside straumr-http's tests and the h2 server role itself.
- `Socket::into_std` (`socket.rs:79`) is called only by `socket.rs`'s own test
  in this crate. straumr-proxy re-exports `straumr_http::socket`; I did not
  confirm whether it calls `into_std`.
- `Driver::Blocking` and `Socket::AsyncIo` are two names for one thing (the
  async-io reactor). "Blocking" is the name of the client flavour, not of the
  reactor.
- parse-net `=0.7.0` is a pinned dependency used only by `h1/date.rs` and
  `h1/scan.rs`. It goes away with HTTP-CORE (the ledger says so), and the
  pinned-outdated-dependency report (0.7.0 to 0.10.0) disappears with it.

## 11. Host assumptions and writes

- **The interop tests silently pass when `node` or `curl` is missing**
  (`tests/interop.rs:60,162,291,331`: `return;`). On a host without node they
  report green while testing nothing. They should be `#[ignore]` with a reason
  (the `docs/check-time.md` rule for external dependencies), or fail loudly.
  `tests/peer.js` is resolved relative to the working directory, which cargo
  sets to the package root. That works under cargo but not elsewhere.
- **Unix-socket tests write into `CARGO_TARGET_TMPDIR`** (`tests/driver.rs:889`).
  That is cargo's sanctioned per-test scratch location, so it is correct. The
  sockets are not removed afterwards. They are keyed by PID, so they
  accumulate across runs until `cargo clean`.
- `Unix` connector silently ignores `Target::address` and `keepalive`
  (`transport.rs:110-130`). A configured `addresses` override has no effect
  there and nothing reports it.
- Root store: `RootCertStore::configured` is straumr-tls's question, but
  straumr-http decides *when* it runs (first connect, on the blocking pool).
  See 2.3.
- Core count, locale and timezone: not assumed anywhere I found.
  `retry_after` takes the caller's clock.

## Other things noticed

- **Possible bug:** in `session.rs:600`, `fields.iter().skip(1)` assumes
  `:status` is the first field of the h2 response, and only that. If the h2
  engine ever yields another pseudo-header first, or none, a real header is
  dropped or `HeaderName::from_bytes(":status")` fails as `Protocol`. Filter
  on the `:` prefix instead. I did not confirm the engine's ordering
  guarantee.
- **The proxy error vocabulary lives in straumr-http's `Error`** (`Proxy`,
  `ProxyTls`, `ProxyAuthentication*`, `ProxyRefused`, `Socks`). That is
  straumr-proxy's concern owned by the crate below it. It is forced by the
  `Connector` trait returning `straumr_http::Result`. With a boxed source
  (4.1), the connector could carry its own error type and these variants
  could leave.
- `Wire::One`'s output `Vec<u8>` is consumed with `drain(..n)`
  (`session.rs:275`), which is O(len) per partial write. It is not a hygiene
  item, but a `VecDeque` or an offset would remove it.
- `Response::chunk` allocates a fresh 16 KiB `Vec` per call (`client.rs:515`),
  including through `bytes_stream`.
- `follow()` clones `req.headers` once per hop (`client.rs:374`) purely so it
  can rebuild a `Request`. Restructuring `Request` into a reusable head plus a
  one-shot body would remove both the clone and the long field-by-field
  rebuild at `client.rs:439-454`.
