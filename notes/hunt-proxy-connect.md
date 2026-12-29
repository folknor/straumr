# Hunt: proxy-connect

Scope: how `straumr-proxy` reaches a target through the proxies that were found. Read from the code alone. Nothing was built, run or tested, so every behavioural claim below is a reading. Where I say "bug", a test should confirm it first.

Paths are relative to `crates/straumr-proxy/src` unless they begin with `tests/` or `crates/`.

## Summary

The logic is careful, and much of it is already well owned: `connector/verdict.rs` (what an end means), `down.rs` (memory of dead proxies), `auth/nonces.rs`, `Entry::usable`, `Scheme::protocol`. The weaknesses are of four kinds.

1. **One `Error` serves five layers.** Eight functions reclassify it, and they disagree on whose fault a failure is.
2. **How a proxy is logged in to is never decided as a value.** A dozen sites re-derive it from two `Option`s and the scheme.
3. **Which proxy it is has two answers.** `ProxyAddress` equality keeps `10.0.0.1` and `[::ffff:10.0.0.1]` apart. The login policy, the bypass list and the SOCKS wire form treat them as one. The refusal memory uses the first answer.
4. **The state of an attempt is spread over six locks and flags**, and its scheduling over parallel vectors and a sentinel error.

The moves I would make, in order:

| # | Move | Why |
|---|---|---|
| A | Canonical proxy and origin identity (2.1) | A likely real defect in a security property |
| B | Split `Error` by layer, with one classification (1.1, 2.2) | Removes most exhaustive matches and the known disagreements |
| C | A `ProxyLogin` value inside `Proxy`, resolved once per attempt (1.2, 2.3) | Makes the login rules readable in one place |
| D | One `Progress` per attempt behind one lock (1.4) | Merges three lock classes into one and removes an ordering argument |
| E | Cut the sans-IO protocol (`handshake`, `auth`, `secret`, `drive`) from the connector, as a crate (3.1) | It has no need of the HTTP client |
| F | Regroup tests by subject, with one scripted network (3.6) | Nine hand-written `Network`s in the tests, two pairs of same-named files |

---

## Possible bugs and surprises

**P1. A refused password can go out again under the other spelling of the same address.** `logins.rs` keys on `ProxyAddress`, whose derived `Eq` compares `url::Host` as parsed. `host::parse_host` does not canonicalise an IPv4-mapped IPv6 address. So `http://u:p@10.0.0.1` and `http://u:p@[::ffff:10.0.0.1]` have separate refusals, turns, backoff and nonces, although `host::ip` says in a comment that they are the same peer. Two sources (environment and PAC, say) can spell it both ways. The down memory, the check for "already asking this proxy" in `Search::begin` and default logins split in the same way. See 2.1.

**P2. A forwarded request fails where a tunnel recovers.** A Basic head can be prepared, and another connection can then learn that the proxy wants Digest. In a tunnel `Connect::before_write` rebuilds the request with Digest, if no byte is out. In `Forwarded::before_write` the same event is `Error::AuthenticationRequired`, so the caller hears "the proxy requires authentication" although a working login is configured and nothing was sent. It is rare, since it needs a login already proven by Basic. The `ForwardExchange` contract has no way to say "prepare again". It should.

**P3. Digest with a user that is not UTF-8 is reported differently by the two paths.** `Forwarded::response` checks whether Basic could be encoded for `Plan::Basic`, but answers `AuthenticationRequired` for `Plan::Digest`. A tunnel gives `Invalid(DigestCredentials)` at once, from `Session::write_user`. The forwarding caller gets that only on the next request. It looks like an oversight from adding the check for one scheme.

**P4. A SOCKS 4 proxy ends the search for an IPv6 target.** `Unsupported(Ipv6ThroughSocks4)` is not `unreachable()`, so `leaves_next` is false. With `socks4://p` before `DIRECT`, an IPv6 literal, or a name with only IPv6 addresses, fails without trying the direct route. Nothing was sent and the proxy was not even dialled. "Every local failure is final" protects against leaking around a proxy that refused, which is not the case here. It may be intended, but it deserves a decision: "this route cannot carry this target" is a third thing beside "failed" and "refused".

**P5. A SOCKS proxy takes header fields and ignores them.** `Proxy::with_header` accepts any scheme. `has_custom_authorization` masks the value for SOCKS, and nothing reads `connect_headers` there. A caller who sets `Proxy-Authorization` on `socks5h://` gets a proxy without a login and no error. SOCKS credentials, in contrast, are checked when set.

**P6. A deficiency of the proxy is reported as invalid input of the caller.** `UnsupportedFeature::NtlmWithoutUnicode` comes from parsing the proxy's challenge (`auth/ntlm.rs::parse_challenge`). `http::http_error` maps every `Unsupported` to `ErrorKind::Invalid`, documented as "the request, configuration or connector-provided route cannot be used". Every other malformed NTLM challenge is `Protocol` and becomes `ErrorKind::Proxy`.

**P7. Exhausted places of ours are blamed on the proxy.** `LoginCapacity` and `LookupCapacity` become `ErrorKind::Proxy` ("the proxy failed in another way, or its settings did"). `io_kind` says `QuotaExceeded` for both.

**Smaller things**

- `logins.rs`: the doc comment "Decided here, from memory." stands in front of `State`, which it does not describe. It is left over from something that moved.
- `locks.rs`: `Reached` has two doc lines, and the first ("When an attempt is given up.") belongs to a lock that is gone.
- `connector/dial.rs`: `nonces` is taken from the first permit and passed to every later `Handshake::selected`, also after `destinations.renew` has fetched a new permit, whose entry can be another one if the refusals were cleared meanwhile. It is harmless today, as only SOCKS renews and SOCKS has no nonces. A permit that carries its nonces into the handshake would make it impossible.
- `drive.rs::advance` zeroes a 4 KiB buffer on each poll, also when it only writes. SOCKS and CONNECT replies are small.
- `Search::begin` clones the whole `ProxyConnector` for each attempt: 16 fields, two TLS policies among them. One `Arc<Config>` would do.
- `HttpConnector` answers a URL that makes no `Target` without calling the `on_failure` observer (`open` and `Router::route`). `Forwarding::request` does report the same failure, under the target of the connection.
- `tests/support/mod.rs`: `http_origin` and two neighbours are not formatted (`()->`).

---

## 1. Axes that should be types

### 1.1 `Error` is one flat type for five layers

`error.rs::Error` has about 35 variants: lookup of settings and scripts, dialling, proxy TLS, handshake and login, origin TLS, misuse of the sans-IO API, and one variant that is no failure. Every layer accepts all of them, so the impossible has to be handled:

- `error/stage.rs` rebuilds the missing structure as `Failure::{Lookup, Route, Origin, Invalid, Internal, Timeout}`. `SelectionFailure::new` then maps `Route | Origin` to `Other`, and `route_failure` returns `None` for `Lookup | Origin`. Both arms exist only because the type cannot exclude them.
- `ProxyConnector::tunnel` turns `Opened::Forward` into `Invariant::UnexpectedForward`. `Mode` is a value, so a tunnel-only search cannot promise a tunnel. Two entry points over a shared search, or a mode type with an associated result, removes the invariant.
- **`Error::NotReady` is not a failure.** Its own docs say "Nothing has failed: call `drive` again". It is excluded by hand in `drive::poll_drive`, and needs an arm in `unreachable`, `failure`, `io_kind`, `http_error`, `Debug`, `Display` and `source`. `drive` should return it as `Progress::NotReady(io::Error)`.
- **`Error::Timeout { step: Routes }` is a sentinel.** `Attempt::new` starts in `ConnectStep::Routes`. `Search::failed` recognises an attempt that never began by finding that step in its error, and calls `Policy::unstarted`. Anybody who gives an attempt a better first step breaks the scheduler. The work should end in `enum Ended { NotStarted, Failed(Judged), Reached(Reached) }`.
- `Error::Dial { source: DialError::Expired }` can be built, although the dial path converts it (`Attempt::undialled`). The classifiers disagree about it: `unreachable` says final, `route_failure_cause` says `Timeout`, `ErrorKind::of_dial` says `ConnectTimeout`.

Proposed shape:

```rust
pub enum LookupError { .. }     // settings, scripts, capacity. Discovery owns it.
pub enum HandshakeError { .. }  // refused, socks, login, protocol, closed, io, misuse
pub enum RouteError {
    Dial { .. }, ProxyTls { .. }, Login(..),
    Handshake(HandshakeError), Timeout(Timeout), CannotCarry(..),
}
pub enum ConnectFailure { Lookup(LookupError), OutOfTime, OriginTls(..), Route(..) }
```

`FailedRoute.error` is then a `RouteError`. `ConnectError::route() == None` stops meaning three things at once (lookup failed, no time for the next route, origin TLS could not be set up before a route was chosen). Its `Display` says "no route to the target could be tried" for all three.

### 1.2 The login of a proxy is two independent options

`Proxy` holds `credentials: Option<Credentials>` and `authorization: Option<HeaderValue>` beside `connect_headers`. Both can be set. The header wins, by a rule repeated wherever it matters (2.3). For SOCKS the header means nothing (P5). `ConfiguredLogins::apply` fills `credentials` whether or not `authorization` is set.

```rust
enum ProxyLogin {
    None,
    Password(Credentials),
    Header(HeaderValue),     // only over HTTP
}
```

If it is built with the scheme, the wrong pairs cannot exist: `Socks4 { user }`, `Socks5 { user: BoundedUser, password: BoundedPassword }`, `Http { login, connect_headers }`. That also ends the second validation in `Socks5::receive` (`socks_lengths()?` in the middle of a handshake, for a value checked by `with_credentials`).

### 1.3 A refusal says where it was found, not what follows from it

`AuthenticationRejected { remembered: bool }` says that the answer came from memory. What a caller needs is whether the login is now blocked, and that cannot be told. A fresh `REFUSED` comes out of `Attempt::judge` with verdict `Refused` (blocked from now on). It also comes with verdict `Unknown` for a custom header, for an exchange that had disclosed nothing, and for a provider's `AuthenticationRejected` before disclosure (not blocked, and the next attempt sends again). Error and verdict are decided in separate arms and travel as a tuple, `(LoginVerdict, Result<Plan>)`.

Make the judgement one value, with the error derived from it:

```rust
enum Judgement {
    Continue(Plan),
    Refused(Refusal),   // Password, CallerHeader, Exchange { disclosed: bool }
    Exhausted,
    NoAnswer,           // nothing that we have fits the offers
}
```

`Error` then carries the `Refusal`, and a machine caller can branch between "ask the user for a new password" and "your header was not accepted".

Related: `Sent::Credentials` stands for both Basic and a disclosed exchange. The comment in `LoginVerdict::judge` ("Basic failed at a proxy that accepts Basic") holds only because `Attempt::judge` returns early for exchanges.

### 1.4 What is known of one attempt is six separate cells

`AttemptProgress` has `reach` (lock), `refusal` (lock), `wait` (lock), `tunnel` (`AtomicBool`) and `heard` (`AtomicBool`). `Attempt` has `waiting` (lock). `Running::standing` reads two of them one after the other and needs a paragraph on why a torn read is safe.

- `tunnel: AtomicBool` is "what the proxy is asked for", which starts unknown. It should be `Option<Asked>` with `Tunnel | Forward`.
- `heard` is "answered on this connection" and `reach` is "answered in this attempt". One struct with `ever: Reach` and `here: Reach` says that.
- `Reach` documents that `TlsAnswered` and `ProxyReady` are of different kinds of proxy and never meet, and `ProgressMark::advance` then defines what happens when they do. `enum Reach { NotStarted, Dialing, Plain(PlainReach), Tls(TlsReach), Answered }`, or just an ordered enum with `max`, replaces the hand-written table. (In the present order `max` would be wrong, as `ProxyReady` comes after `TlsAnswered`.)
- A direct route has no progress, so `standing` invents `Reach::Dialing` for it.

One `Progress` behind one lock, with methods `dialling`, `connected`, `first_byte` and `answered`, gives atomic snapshots. It also joins the three places that note that the proxy has spoken: `Heard::poll_read`, `Leg::read` and `AttemptProgress::answered`, each of which sets a different subset today.

`WaitTime::{Allowed, Elapsed}` is the opposite case. Nobody ever looks at which one it is (`duration()` is the only reader), so it is either unused or a check that was meant and never written.

### 1.5 Whose time limit it was: four vocabularies and three bools

| Where | Type |
|---|---|
| `crates/straumr-time/src/clock.rs` | `CutoffSource::{Outer, Added}` |
| `error/dial.rs` | `TimeLimit::{Connector, Caller}` plus `shared_out: bool` |
| `crates/straumr-http/src/error.rs` | `Spent::{Connector, Deadline(..)}` or `None` |
| `crates/straumr-diagnostics/src/proxy.rs` | `Timeout { caller: bool, shared_out: bool, routes_known: bool }` |

`http::connector_error` reads the pair and finds three cases, not four: the connector's own, all of the caller's, a part of the caller's. That is the enum: `Spent::{Own, Caller, CallerShare}`. The diagnostic event has eight combinations of bare bools and should carry the same enum, and "no routes yet" or "routes known" as its variant.

### 1.6 Coverage is an enum on the outside and a bool inside

`network::Coverage::{Partial, All}` is public. `Dial::trying` turns it into `News::Peer { all_tried: bool }`, `Attempt::peer(all_tried: bool, ..)` and the HTTP crate's `DialWait::Peer { all_tried: bool }`. Move `Coverage` to `straumr-http::socket` beside `DialWait` and use it all the way. `News` is `DialWait` with a time added, plus one variant (`Asked`) that is handled exactly as `Peer { all_tried: true }`. `struct News { wait: DialWait, left: Duration }` would do.

### 1.7 The `Network` contract is prose

An implementer has to call `Lookup::asking` or `Dial::trying` before each try, `waiting_here` when it waits locally, and stop calling `trying` after a local failure. Forgetting it compiles and has an effect far away: an unreported silence counts as local, and no further route is tried (the case "unreported" in `tests/suite/network.rs`). Let the type carry it: `Dial::attempt(coverage) -> Result<Trying, DialError>`, where the guard is the statement that the peer is waited for and its drop goes back to local. A local failure can consume the `Dial` into a form without `attempt`.

`Found::Addresses` and `Found::Endpoints` differ only in whether the port in the list counts, and that rule is resolved in `Attempt::lookup`, with an exception for SOCKS. Return `Vec<IpAddr>` in the one and `Vec<SocketAddr>` in the other, and the first can have no wrong port.

### 1.8 `Assessment` reports a fact that is not there

`Forwarded::response` returns `Assessment { dispatch, result }` for every status. For anything but 407 the dispatch is filled with `Sent(ForwardLogin::Anonymous)`, which is false for a request that had a login. `Prepared::response` keeps that out of the diagnostics by testing the status again, and tests it once more for `refusals`. `enum Heard { Passed, Challenged { dispatch, error } }` says it once.

### 1.9 The scheduler works on parallel vectors of indexes

`ProxyConnector::open` builds `routes: &[Route]`, `choices: Vec<Choice>`, `Tunnels::through: Vec<bool>` and `order: Vec<usize>`, all joined by position. `Search` wraps the index in `Position` once inside, but `DownList::order` still returns bare `usize`. Build `struct Candidate<'a> { route: &'a Route, place: ProxyRoute, login: Choice, asked: Asked }` once and pass a `Vec<Candidate>`. `report::place`, which rebuilds the `ProxyRoute` with an `unwrap` at each use, goes away too.

### 1.10 Login state allows combinations that mean nothing

`logins::Login` is `state`, `doubts`, `not_before`, `holder`, `turns`. Doubts, a pause and a holder make sense only for `Unknown`. `enum State { Unknown { doubts, not_before, holder }, Proven, Refused }` makes a proven login with a backoff impossible, and would shorten `wait`, `Permit::drop` and `is_needed`. `Login::pass(Option<u64>)`, which compares two options so that `None == None` also clears, becomes a method on the holder.

### 1.11 SOCKS numbers

`handshake/socks.rs` uses literals for method (`0`, `2`, `0xff`) and address type (`1`, `3`, `4`). The address type is decided in three functions: `request` writes it, `needed` maps it to a length, and `receive` lists the valid ones. `needed` ends in `total - self.buf.len()`, which does not underflow only because `receive` has already rejected unknown types at the fourth byte. An `AddressType` with `parse` and `reply_len` removes the dependency.

### 1.12 Outcomes that a caller cannot branch on

- `ProxyRouteFailure::Authentication` covers a refused password, a login provider that broke, an exhausted nonce count, and "no login configured" (`RouteFault::Login`). An operator cannot tell a wrong password from a broken SSPI.
- `InvalidInput` mixes what the caller configured, what a target cannot be, and `SspiTokenLength`, which is about a token of the proxy. `SelectionFailure` maps everything but `EmptyRouteList` to `InvalidTarget`.
- `UnsupportedFeature` mixes configuration (`SocksPath`), route against target (`Ipv6ThroughSocks4`), the caller's `Network` (`BlockingStream`) and the proxy (`NtlmWithoutUnicode`). See P4 and P6.

---

## 2. Decisions made in more than one place

### 2.1 Is this the same proxy, or the same origin?

| Site | Answer for `10.0.0.1` and `[::ffff:10.0.0.1]` |
|---|---|
| `proxy::ProxyAddress` (derived `Eq`, `Hash`): `Logins`, `DownList`, `Search::begin`, `ConfiguredLogins` | different |
| `down::place` (the origin of a tunnel) | different |
| `host::HostPattern::matches`: `LoginPolicy`, bypass | same |
| `host::ip`, `Target::ip`: SOCKS wire form | same |
| `connector/destinations.rs::family` | same, by a `to_canonical` of its own |
| `handshake/connect.rs`: CONNECT authority | sent as written |

**They already disagree**, with the consequence in P1. The comment on `family` ("As the handshake sends it") shows the coupling: it is held in step by hand.

Owner: `host.rs`. Give the crate its own `HostName` type, canonical once parsed, in place of `url::Host<String>`, and use it in `ProxyAddress` and `Target`. If the original spelling matters for a CONNECT authority or a certificate name, keep it beside the identity and not as it. Address family is then a method on it.

### 2.2 Whose fault is this error, and what follows?

Eight sites classify `Error` independently:

1. `Error::unreachable`: may another route be tried
2. `Error::failure`: layer
3. `Error::step`: step
4. `Error::io_kind`: `io::ErrorKind`
5. `http::http_error`: `straumr_http::ErrorKind`
6. `http::connector_error` with `stage`: phase and whose time
7. `report::route_failure_cause`: diagnostic for a route
8. `report::SelectionFailure::new`: diagnostic for a lookup

Each is exhaustive, so a new variant is noticed, but nothing holds the answers together. Disagreements found:

| Error | One site | Another |
|---|---|---|
| `LoginProvider` | event: `Authentication` | HTTP: `Proxy`, though the provider is on this side |
| `LoginCapacity`, `LookupCapacity` | `io_kind`: `QuotaExceeded` | HTTP: `Proxy` |
| `Unsupported(NtlmWithoutUnicode)` | event: `Unsupported` | HTTP: `Invalid`, the caller's fault |
| `ProxyTlsSetup`, `OriginTlsSetup` | `io_kind`: `Other` | HTTP's own `TlsSetup` gives `InvalidInput`. Event: `Invalid` |
| `DigestCountExhausted` | grouped with `DigestRenewalExhausted` in `io_kind` and `failure` | HTTP: `Proxy`, while renewal has a kind of its own |
| `Dial { Expired }` | `unreachable`: final | event and HTTP: timeout |

Owner: `error`. One table, `fn nature(&self) -> Nature { blame, step, next_route }` with `Blame::{Caller, Here, Proxy, Origin, Network, Time}`, from which the others are derived. With 1.1 the tables also get short.

### 2.3 Which login does this proxy get, and does it need a turn?

Every one of these asks some form of it, by its own combination of `is_socks`, `has_custom_authorization`, `has_credentials` and `provider.is_some`:

- `Proxy::has_custom_authorization` and `auth::provider_for`
- `LoginIdentity::configured`, and the check after it in `provider_for`
- `logins::remembered`: is anything remembered (no for a custom header, no for SOCKS 4)
- `connector::needs_password_gate`, called in `via_proxy` (twice) and in `check`
- `forward::Mode::tunnels`: a provider forces a tunnel
- `Attempt::initial`: header, then provider, then known nonce, then Basic, then nothing
- `Attempt::judge`: the same precedence on the way back
- `Plan::identity`, `Plan::disclosed`, `Active::configured`, `Active::disclosed`
- `Handshake::holds_secret`, `needs_credentials`, `sends_credentials`: per protocol
- `Socks5::new`: offer a password or not

They agree today as far as I can see, and comments keep them so ("Keep this guard before select()", "Admission and the handshake must agree"). `Choice`, a `OnceLock` around the provider's answer, is the right idea for one of the inputs. Extend it to the whole decision:

```rust
enum LoginRoute {
    Nothing,
    Socks4User,                       // private, never judged
    Password(Turn),                   // Basic, Digest, SOCKS 5
    CallerHeader,                     // private, never judged
    Provider { selected, identity },
}
```

It is resolved once per candidate and handed to the ordering, admission, the handshake and `check`. Owner: `auth`.

### 2.4 May Basic go out to this proxy now?

`Plan::carry_out` (`allow_basic`), `Connect::before_write` (`matches!(login, Basic)` and `wants_digest`), `Forwarded::before_write` (`matches!(used, Basic)` and `allow_basic`) and `Attempt::initial` (a known nonce comes first). They read one fact in `Nonces`, but what follows is decided per site, and two disagree (P2). Owner: a prepared request that knows its scheme and has `recheck(&nonces, untouched) -> Go | Rebuild | TooLate`.

Beside it, `Permit::check` is called at admission, before a login step and before each write. That is one answer confirmed again, and fine.

### 2.5 `check` predicts the search by a second implementation

`ProxyConnector::check` computes the reader, the order, the rule that "a refusal leaves those that come before in the list", and the password gate. `Search` with `Policy::stop_at` implements the same rules. The comment "As in `open`" is the only link. It has drifted in scope at least: `check` always assumes tunnels (`|_, _| true`), while the same connector under `HttpConnector::forward_http` orders forwarding proxies differently, and it does not apply the connector's timeout to the lookup.

Owner: `Policy`. It needs no clock or socket, so `check` can drive it with a stub that answers "would fail with a remembered refusal" or "could go on", and stop at the first that could.

### 2.6 How much time do the remaining routes get after a verdict?

`Policy::allocate` uses `limit.share(now, self.count)` for a route that begins under a verdict. `Search::end_early` uses `Share::at(end, now, self.routes.len())` for those that already run, "and has as much time" says the comment. `count` is `routes.len()` by construction. Let `Policy::stop_at(now)` return the share and keep it for `allocate`.

`ProxyConnector::reader` divides the time by the number of routes as well, to choose an evidence class. That is another question with the same formula, and is documented so.

### 2.7 Is it too late for this step?

`Waiting::beyond` is compared with the time left in five places with two rules:

- `is_late`, `admit`, `begun`: late if `left <= beyond`, so with `beyond == 0` also late when nothing is left
- `here`, `peer`: late only if `beyond != 0 && left <= beyond`

The second rule is deliberate for a dial that has judged its own time, and for "answered" arriving late (the table in `what_begins_too_late_is_no_evidence` fixes it). But it means that whether a late answer changes the evidence depends on whether some other route has failed for good. Name both: `Waiting::may_begin(left)` and `Waiting::still_counts(left)`, each written once.

### 2.8 Which limit is first?

`Cutoff::cap` in `straumr-time` decides it, ties included. `ProxyConnector::lookup_budget` decides it again (`own.end() <= outer.end()`), because it needs the uncapped end too. `cap` should return both ends, or accept an already computed `Cutoff`. Two tests in `connector.rs` hold the two in step.

### 2.9 What broke a TLS stream to the proxy?

- `connector/proxy_tls.rs::fault`: certificate, transport or handshake, by the `Wire` mark and `Truncated`
- `connector/leg.rs::broken`: after the handshake, `ProxyTls { Handshake }` or `Io`
- `straumr_http::TlsFailure::new`, called from `http_error`: certificate or not, from the source and not from `fault`
- `straumr_tls::failure_cause`, for the event: `Tls`, `Transport`, `Closed`

`straumr-tls` has already done this work in `StreamFailure::of` and `transport_error`. The `Wire` wrapper exists to prove that an error came from the socket, which the TLS stream itself knows best. If `straumr-tls` returned that origin as a type from a failed `open`, then `Wire`, `fault` and `broken` could go, and `ProxyTlsFault` could be computed once.

### 2.10 Has any of the password left?

`logins::sending` with `forward::Watched` records it at the stream. `crates/straumr-http/src/session/http1.rs` records `head: Dispatch` for the same bytes and hands it over in `ForwardExchange::response`, but not when the exchange is dropped. `Watched` closes that gap, through a `Weak<AtomicBool>` that the permit registers on the stream (`Permit::watch`, `Writing`, a lock class, and an `OutOfOrder` misuse if two overlap).

The two agree in the cases I compared: pending and zero are nothing, a failure is "maybe". The duplicate is defended by third-party drivers and by panics. Still, a `ForwardExchange` with `writing()` and `wrote(n)` around the write it already approves in `before_write` would have the fact in one place and drop the registration.

### 2.11 Plain or TLS below

`http.rs::transport` maps `is_tls()` to `Hop` twice. `Inner::hop()` is the owner. Small, but it decides `tls_peer` and so whom a later TLS error is blamed on.

### 2.12 Numbers held in step by tests

`tuning.rs::guide_proxy_resource_limits` repeats constants as literals, and `settings_discovery_budgets` greps the guide for them. `crates/straumr-family-tests/tests/settings.rs` has its own copy of `CONNECT_MARGIN`. The rustdoc in `connector.rs` writes out "9 seconds", "4 by default", "1.5 seconds" and "60 seconds" with no check at all. Link to public constants, or to `ConnectorSettings::default()`, instead of writing the numbers down.

---

## 3. Structure

### 3.1 The protocol is a crate of its own that nobody has cut out

`handshake*`, `auth/*`, `secret.rs`, `drive.rs` and `util.rs` are a sans-IO engine: bytes in, bytes out, no sockets, no routes. It has its own public API (`Handshake`, `Step`, `drive`), its own fuzz targets and its own test file. Yet whoever wants only that depends on `straumr-http` with its client, because `error.rs` imports `SafeDebug`, `TlsPeer` and `DialError` from it. `straumr-http`, in turn, has to name `SocksReply`, which therefore lives in **`straumr-time`**, a crate about clocks.

Cut `straumr-proxy-protocol` (or a module that obeys the same rule):

- contents: the handshake engine, the login schemes, `Nonces`, the secret buffers, `Proxy`, `ProxyAddress`, the target endpoint, `SocksReply`, `HandshakeError`
- depends on `straumr-base`, `straumr-crypto`, `straumr-http-core`, `straumr-diagnostics`
- both `straumr-http` (for `ErrorKind::Socks`) and `straumr-proxy` depend on it. `straumr-time` loses `socks.rs`. If one more crate is unwanted, `straumr-http-core` is a better home for `SocksReply` than a clock crate.

A test of the cut is that the public API becomes complete. Today `drive` is public, but `before_write`, `needs_credentials`, `sends_credentials` and `share` are crate-private. So a driver written from outside, for its own async I/O, cannot know that `Step::Login` is about to use the password, nor recheck a head before writing it. `Observation::release_turn` is the reverse: a public field that only the connector's own permits can use. Replace the four optional fields and bools of `Observation` by an event: `ProxyAnswered(Reply)`, `Judged(LoginVerdict)`, `PasswordDone`, `NeedsMore`.

### 3.2 Modules that depend on each other in circles

- `connector` uses `forward::{Mode, Forward}`, and `forward` uses `ProxyConnector` (`Mode::prepare`, `Forward::admit`).
- `http` uses `forward::adapter`, and `forward::adapter` uses `http::{connector_error, http_error}`.
- `auth/basic.rs` adds methods to `Proxy`. `proxy.rs` uses `auth::Credentials`, and `auth/credentials.rs` uses `Proxy`, `Route` and `Scheme`.
- `logins` uses `forward::Writing`, and `forward` uses `logins::{Permit, sending}`.
- `connector::attempt` and `connector::network` refer to each other (`WaitSink`, `Report`).

`forward.rs` is where most of them meet, because it has three jobs: whether to forward (a routing rule), a login held over a request (login code), and a watched stream (I/O). Split it that way: the rule to `route/eligibility`, `Admitted` and `Forwarded` to the login side, `Watched` to the streams.

### 3.3 `connector.rs` does five things

1. the public builder and its docs
2. process-wide sharing and `FirstTrust`, a generic "initialise once, retry after failure" cell with nothing about proxies in it. It belongs in `straumr-base`, or with `SystemTrust` in `straumr-tls`
3. inspection (`settings`, `validate`, `prepare`, `check`)
4. the entry points and the reporting to the observer
5. `find` and `open`

It is also the import list of its children: `connector/dial.rs` and `connector/destinations.rs` begin with `use super::*`, so `connector.rs` imports `Socks5Reply`, `bare`, `Reach` and others that it does not use itself.

`connector/dial.rs` does not dial: it is a whole route, from login to TLS to handshake. The dial is `Attempt::dial`, in the file about time. `connector/attempt.rs` holds shares of time, the wait state machine, name lookups, the dial, and the evidence about the proxy.

### 3.4 Proposed layout

```
straumr-proxy-protocol
  endpoint/   proxy, address identity, login value
  handshake/  connect, socks, driver
  login/      challenge, basic, digest, nonces, ntlm, sspi, provider, policy
  secret, error

straumr-proxy
  discovery/  (the other reader's scope)
  connect/
    config       builder and settings, behind one Arc
    shared       process-wide connector
    search       scheduler
    policy       order, budgets, stop rule. Pure, and also what `check` runs
    attempt      time and what is waited on
    progress     evidence of one attempt, one lock
    route        one route: login, dial, TLS, handshake
    destinations
    verdict
  memory/     logins (with turn and board), down
  network/    trait, SystemNetwork, wait reports
  stream/     tunnel, blocking tunnel, unclaimed, watched
  http/       connector, forwarding, ways, error mapping
  error/      lookup, route, connect, nature, diagnostics
```

`work/grant.rs` is used by `logins` and `connector/job` and by nothing in `work`. It belongs to `memory/logins`. `work/board.rs` serves both sides and is generic, so it could go to `straumr-base` beside `wakers`.

### 3.5 Names that mean several things

Reading this scope was slowed more by names than by logic. Within these files:

- **Attempt**: a login on a connection (`auth`), and a route being tried (`connector`)
- **Plan**: an answer to a challenge (`auth`), and a time budget (`connector`)
- **Turn**: the right to try a password (`work/grant`), and a route's part of the time (`search`), in the same directory
- **News**: a login verdict (`auth`), a wait report (`network`), settings (`resolver`)
- **place**: a route in diagnostics (`report`, `Way`), and the host and port of an origin (`down`)
- **Phase**: of a handshake, and of a wait
- **Lookup**: a request to the network, and a class of error
- **Progress**, `ProgressMark` and `AttemptProgress`: three unrelated types
- `Shared`, `Inner` and `State`: several each

Suggested: `LoginStep` and `RouteAttempt`, `Answer` and `Budget`, `PasswordTurn` and `Slot`, `OriginKey` and `RouteLabel`.

### 3.6 Tests

- `tests/suite/` is one binary whose modules pull further files from `tests/http`, `tests/network` and `tests/tunnel` through `#[path = "../..."]`. The split of directories is an accident of how the binaries were merged. Moving them below `tests/suite/` removes ten `path` attributes.
- The grouping is by fixture (real sockets, or a fake network) and not by subject. So SOCKS address retry is in `tunnel/socks.rs` and `network/socks.rs`, forwarding in `http/forwarding.rs` and `network/forwarding.rs`, and logins in `suite/logins.rs`, `tunnel/login.rs`, `network/forwarding.rs` and `src/logins.rs`. Somebody who changes a login rule has to know four places. Group by failover, time, logins, SOCKS, forwarding, proxy TLS and goodbye.
- `Network` is implemented by hand in `suite/network.rs` (`Fake`, `Around`), `suite/goodbye.rs`, `suite/established.rs`, `tunnel/socks.rs` (two), `parked.rs`, `diagnostics.rs` and `wipe.rs`, most with a scripted `AsyncRead + AsyncWrite` of its own. One scripted network with scripted peers, in a `straumr-test-proxy` crate beside the other `straumr-test-*` ones, would replace most of them and be of use to the WebSocket and HTTP tests.
- The literal of `straumr_http::Target` with eight fields is written out about six times in `network/forwarding.rs` and `network/failover.rs`.
- `Socks5Reply::decode(code).unwrap_err()` is how every test makes a refusal. A constructor `Socks5Reply::refusal(code) -> Option<Self>` would say what is meant.
- `verdict::cases` is a fixture used by three modules, and well done. The same could serve `error/tests.rs`, which rebuilds the same errors.

---

## What I would leave alone

- `verdict.rs`: two questions on one pure value, tested as tables. It is the model for the rest.
- `job.rs` and the turn that waiters can push along. The complexity is needed: the answer to a password can lie in a socket that nobody polls.
- The re-check of the login policy in `Ntlm::start` and `Sspi::start`, and `Permit::check` before each write: one answer at every chokepoint.
- `DownList`, with evidence kept per class of budget. It is dense, but it owns its question completely.
- `Unclaimed`: one owner for "who says goodbye".

## Not covered

- `auth/sspi.rs` was read, but Windows behaviour was not judged beyond the types.
- `resolver`, `system`, `pac` and `work.rs` were followed only where a question led there.
- `tests/suite/goodbye.rs`, `tests/suite/established.rs`, `tests/suite/http.rs`, `tests/suite/logins.rs`, `tests/suite/tunnel.rs`, `tests/suite/shared.rs`, `tests/http/{clocks,pac,whose_tls}.rs`, `tests/tunnel/deadlines.rs`, `tests/handshake.rs`, `tests/diagnostics.rs`, `tests/parked.rs` and `tests/wipe.rs` were read by their outline, not line by line. `tests/network/failover.rs` and `down/tests.rs` were read in part.
