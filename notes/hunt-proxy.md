# Structural hunt: straumr-proxy

Scope: `crates/straumr-proxy/src/` (about 8.7k lines), plus the places where
`straumr-http`, `straumr-ws` and `straumr-http-core` answer proxy questions.
This report comes from reading the code only. Nothing was built or run.

Headline: the crate is careful at each site, but it has no owners for its
central questions. The questions are these. Did the proxy answer? Is the
password right? Which proxy serves this scheme? What does "socks" mean? Does
this request go forward or through a tunnel? Each is answered in three to
seven places, and on several of them the answers already disagree (see D1,
D3, D5 and D6). The recommended shape follows `81fc0c9` and `be5b631`: one
typed owner per question, and every caller asks it.

---

## 1. Axes that should be types

### 1.1 `Error` is mostly prose, and its two real axes are implicit
`error.rs`: `Invalid(&'static str)`, `Unsupported(&str)`, `Protocol(&str)`,
`Pac(&str)`, and the `Fetch(&str)` / `Evaluate(&str)` / `Native(&str)` cases
of `PacFailureCause`. More than 60 construction sites pass a free-form
string. The wording is the only thing a caller or operator can read. Nothing
can branch on "response head too long" versus "login took too many
requests" versus "SOCKS address type".

Two axes that matter are not present as types:
- **Whose fault**: origin, proxy, local configuration, or the PAC script.
  Today it is spread over the variant names (`OriginDial`, `ProxyDial`,
  `ProxyTls`, `OriginTls`, and `Io`, which means "the proxy broke").
- **Did the proxy say anything**. Today `AttemptProgress` tracks this with
  three `AtomicBool`s in `connector.rs`, and the error loses it.

Because neither axis is typed, five functions rebuild them from variant
lists (see D1). Proposed shape:
`Error { stage: Stage, peer: Peer, answered: bool, kind: Kind }`, or nested
enums such as `Kind::Protocol(ProtocolViolation)` with a closed
`ProtocolViolation` enum. `Display` then becomes a function of the type.

`Error::Dial` is never constructed anywhere in the crate. It is still
matched in four places (`http.rs:184`, `error.rs:226`, `connector.rs:406`,
`connector.rs:823`, `pac/script.rs:696`), so it is a dead variant that
every classifier keeps in step.

### 1.2 `Target.scheme: String`
`proxy.rs`. Several places branch on string compares of the scheme:
- `slot()`: `"http" | "ws"`, `"https" | "wss"`.
- `http.rs:50`: `target.scheme() == "http"`.
- `HttpConnector::path_dependent`: `url.scheme() == "http"`.
- `pac_url()`: picks the path or `/` and the default port through `slot()`.

A `TargetScheme { Http, Https, Ws, Wss, Other(Lowercase) }` would carry
`is_secure()`, `default_port()` and the proxy slot as methods. Today
`Target::new("imap", …)` and `"http"` share one representation. The
security rule "only the origin of a secure URL is shown to PAC" depends on
`slot()` returning `Https`.

### 1.3 Proxy slot: `ProxyVariable` sits in `error.rs`, and `SystemSettings` keys slots by strings
- `ProxyVariable {Http, Https, All}` is named after environment variables
  and lives in `error.rs`. It is also the routing-slot key: `Table.proxies:
  HashMap<ProxyVariable, Option<Proxy>>` and `Target::slot()`.
- `SystemSettings` has the fields `http`, `https` and `socks`, where
  `socks` plays the role of `All`.
- `SystemSettings::set(key: &str, …)` and `set_at(key: &str, …)` take
  `"http"`, `"https"` or `"socks"`. Any other key is silently ignored
  (`wininet.rs` feeds `ftp=` through it).

This is one slot axis with two enums and a string. See D6 for where the two
already disagree.

### 1.4 `SystemSettings.unreadable: bool` and the PAC fields
- `unreadable` is one flag for the whole settings, but "unreadable" is a
  property of a single slot. D6 shows the routing bug this causes.
- `auto_detect: bool`, `pac_url: Option<String>` and
  `pac_script: Option<String>` can all be set together, and `Inner::system`
  quietly prefers url over script. The internal `pac::Source`
  (`Detect | Location | Text`) is already the right type. `SystemSettings`
  should hold `detect: bool, pac: Option<Source>`, or an ordered
  `Vec<Source>`, and say the precedence once.
- All fields are `pub` while the struct is `#[non_exhaustive]`, so callers
  can still build inconsistent states.

### 1.5 `Credentials { user: Vec<u8>, password: Vec<u8> }`, checked per scheme at use time
What makes a login usable is decided lazily, in a different place for each
wire format:
- Basic: no `:` and no control bytes, in `Proxy::basic_authorization`, and
  only when a value is built.
- SOCKS5: user length 1..=255 and password length ≤255, in
  `Handshake::with`, and again with `Protocol` errors in `socks()`.
- SOCKS4: no NUL in the user. The password is silently dropped, so a
  configured password is never reported as unused.
- Digest: the user must be UTF-8 (`digest.rs:339`).
- NTLM and SSPI: user and password must be UTF-8, and the
  `DOMAIN\user` / UPN split is done separately (`auth::windows_account`,
  called from both `ntlm.rs` and `sspi.rs`).

A validated `Login` with per-scheme views (`basic() -> Result<BasicPair>`,
`socks5() -> Result<Socks5Login>`, `windows() -> Result<WindowsAccount>`),
built once at `Proxy` construction, would reject an unusable login before
any dial. Today a bad Basic login is discovered after the TCP connect.

### 1.6 Handshake state is a set of loose bools and a mixed enum
`handshake.rs` keeps these side by side: `disclosed`, `accepted`, `renewed`
and `secret` (bools), `legs` and `left` (counters), `exchange: Option<…>`,
`digest: Option<Arc<Session>>`, and `next: Vec<u8>`. On top of that,
`State` mixes the HTTP states (`Head`, `Body`, `Chunked`, `Reconnect`) with
the SOCKS states (`Method`, `Login`, `Socks5`, `Socks4`). Each SOCKS state
reads fields that exist only for CONNECT, and the reverse.

The `ed029df` typestate move applies directly:
`enum Handshake { Connect(ConnectHandshake), Socks4(..), Socks5(..) }`,
with the login progress as an enum:
`Login::{None, Basic{disclosed}, Digest{session, renewed}, Exchange{scheme, ex}}`.
That would turn "Digest once a provider is active" and "Basic after a
disclosed Digest" from bool combinations in `challenged()` into states that
cannot be built.

### 1.7 `Plan { full_budget: bool, forward: bool }` and `AttemptProgress` (three atomics)
`connector.rs`. Several decisions read combinations of these:
- `mark_down` reads `contacted && !proxy_ready && (full_budget || !Timeout)`.
- Error selection reads `silent || answered`.

A single monotonic `Reach { NotStarted, Dialing, ProxyReady, Answered }`
(one `AtomicU8`) and `Budget { Full, Shared }` would make that ladder
readable and make its order explicit.

### 1.8 `Limits { head, total, legs: usize }` are public and unvalidated
- `head: 0` makes `HttpLimits::try_with_*` fail on every reply, as
  `Error::Invalid("proxy head limit")`. That happens during the handshake,
  not at configuration time.
- `legs` counts requests and `head` counts bytes, and both are bare
  `usize`.

Use `NonZero` fields and a validating constructor.

### 1.9 Scheme vocabulary as raw words and numbers
Seven parsers map vendor vocabulary to `Scheme`, each with its own table.
See D5.

### 1.10 Host patterns as `String`s with a `*.` convention
- `LoginPolicy.hosts: Vec<String>`, where `*.x` means "below x, not x
  itself".
- `bypass::Rule::Suffix`, where `*.x` means "x and below".
- PAC `dnsDomainIs`, which is a literal suffix.

The same syntax carries different apex semantics. A `HostPattern` type with
an explicit `apex: bool` would remove the trap.

### 1.11 Typed outcomes that reach callers only as prose
- `Error::Pac("the script takes too long")` is used both for worker
  quarantine and for a spent budget. A caller cannot tell a script that
  loops forever from a slow network.
- `Error::Unsupported("no Windows identity for this login")` from SSPI
  hides the SSPI status code.
- `Error::WinHttpSettings(u32)` is typed, but WinHTTP PAC failures go
  through `Error::Pac(&str)` (`winhttp.rs:244`) and lose the code.

---

## 2. Decisions made in more than one place

### D1. "Did the proxy never answer, so the next route may be tried?" and "how does this error map out?"
Five sites each classify `Error` on their own:

| Site | Question it answers | Variants it treats as unreachable/silent |
|---|---|---|
| `connector.rs:405` `silent` | Fall through to the next route, and mark the proxy down? | Dial, OriginDial, ProxyDial, Timeout, **Closed, Io**, and ProxyTls when not a certificate error |
| `pac/script.rs:694` `on_failure` | Is the PAC server unreachable, so `NextSource` applies? | Dial, OriginDial, ProxyDial, Timeout (**not** Closed or Io) |
| `connector.rs:818` `route_failure` | Which diagnostics cause? | its own table |
| `http.rs:170` `http_error` | Which `straumr_http::ErrorKind`? | its own table; `LoginCapacity`, `Closed`, `Protocol` and `Pac` all collapse to `Proxy` |
| `error.rs:223` `From<Error> for io::Error` | Which `io::ErrorKind`? | its own table |

**They already disagree.** A PAC server that accepts TCP and then resets
counts as "silent" for routing but as "fetch failed (hard error)" for PAC.
That case therefore does not fall back to the manual proxies under
`PacFailure::NextSource`, even though from the user's side it is the same
"no server here" situation.

**Owner:** methods on the typed error from 1.1, such as
`Error::reach() -> Reach` and `Error::peer() -> Peer`. All five mappings
become total matches on those methods, so adding a variant forces a
decision in one place.

### D2. "Which auth schemes did the proxy offer, and with what token?"
Three parsers handle `Proxy-Authenticate`:
- `handshake.rs:673` `Fields::offers`: a hand-written comma and quote
  splitter that takes the first space-delimited word of each part. It is
  used for Negotiate and NTLM, and through `challenge()` for the base64
  token.
- `digest.rs:43` `parse`: an RFC 9110 §11.6.1 grammar parser, used for
  Digest (`Session::pick`) and for `offers_basic`.
- `straumr-http/src/session.rs:592`: gathers the `proxy-authenticate`
  values itself for the forward path, then hands raw bytes to
  `Exchange::response`.

The first two **disagree on edge cases**:
- `offers` treats each comma part after a parameter as a candidate scheme.
  `digest::parse` knows that `nonce=x` is a parameter.
- `offers` splits only on a space after the scheme. Tabs and other OWS fall
  to `digest::parse`'s rules instead.
- `offers` performs no token68 validation, so any non-empty rest is fed to
  base64.

So a field that `digest::parse` rejects as malformed (and therefore "offers
nothing") can still make `offers("NTLM")` succeed.

**Owner:** one `Challenges` type, parsed once per 407 with `digest::parse`
promoted to `auth::challenge`. Handshake, forward and Digest all query it.
The RFC 9110 challenge grammar is general HTTP, so `straumr-http-core`
(next to `fields.rs`) is the better home. The HTTP client will need the
same parser for `WWW-Authenticate`.

### D3. "Did this response accept, refuse, or say nothing about the password?"
Two independent state machines answer this:
- Tunnel: `Handshake::head` / `challenged` / `digest` (`handshake.rs:337-473`).
  - Only **2xx** counts as accepted and proves the Digest session.
  - A second stale nonce is refused (`renewed`).
  - Any other status is `Refused`, with no password verdict.
- Forward: `http.rs:112` `Exchange::response`.
  - **Any status other than 407** counts as accepted and calls
    `session.prove()` and `permit.accepted()`.
  - There is no `renewed` limit.

`auth::password_refused` is shared, but it is only the 407 branch. The
surrounding classification is decided twice, and **the two sites already
disagree**:
- **Accept on 403 or 502.** A forwarding proxy that answers 403 or 502
  (before or regardless of checking auth) marks an unknown password
  Proven. A Proven login skips the one-at-a-time gate in
  `Logins::admit_with_clock`.
- **Proven Digest session.** A proven Digest session makes later 407s look
  like a stale nonce, not a refusal (`password_refused`: `!stale &&
  !last.proven()`).

This weakens the "do not send a rejected password again until the account
locks" guarantee on the forward path only.

**Owner:** a sans-IO `LoginVerdict` in `logins.rs` or `auth.rs`:
`fn judge(status_class, &Challenges, &AttemptState) -> Verdict
{Accepted, Refused, Retry(Session), Unknown}`. Both paths feed it. The
`Permit` updates (`accepted` / `refused` / `keep` / `pending`) move behind
it, so neither caller sets `permit.pending` by hand. Today it is set by
hand in `connector.rs:601`, `connector.rs:619`, `http.rs:121` and
`logins.rs:168`.

### D4. "Does this request go forward (absolute-form) or through a tunnel?"
The answer is assembled from four places:
- `http.rs:48`: `forward && !request.tunnel && scheme == "http" &&
  address.is_none() && protocol == Http1`.
- `connector.rs:345`: `plan.forward && proxy.scheme ∈ {Http, Https} &&
  !provider.wants(proxy) && headers ⊆ {Proxy-Authorization}`, then
  `headers.len() > 1` is an error.
- `straumr-http/src/session.rs:471` and `:878`: refuse a forward transport
  for a non-http URL or for h2.
- `straumr-ws/src/dial.rs:288`: refuse a forward transport.

The last two are deliberate re-checks at chokepoints, which is fine. The
first two are one decision split across two files by accident of which
data is in scope. The HTTP layer decides the request half, and the
connector decides the proxy half inside a 50-line closure that also does
login admission.

**Owner:** `fn forward_plan(&Proxy, &RequestShape, Option<&dyn LoginProvider>)
-> Option<ForwardPlan>` in one module (a new `forward.rs`). It should take
the `Forward` struct and the forward branch of `open()` with it.

### D5. "What does this vendor's proxy word or number mean as a `Scheme`?"
Seven sites, and **they disagree on a bare "socks"**:

| Site | `socks` means |
|---|---|
| `Scheme::parse` (env, `ProxyConfig`, `Proxy::parse`) | **invalid**, so `ALL_PROXY=socks://h` gives `InvalidEnvironment` (curl reads it as SOCKS4) |
| `pac/mod.rs:63` | `SOCKS`/`SOCKS4` → Socks4, `SOCKS5` → Socks5h |
| `SystemSettings::set` | rewritten to the caller's `default` |
| `wininet.rs:38` | Socks4 |
| `winhttp.rs:282` | Socks4 (numeric scheme 4) |
| `cfnetwork.rs:166`, `macos.rs:52`, `posix.rs:71,128` | Socks5h |

In the same way, "HTTPS" means TLS to the proxy in `Scheme::parse`, PAC and
WinHTTP. In CFNetwork, macOS, GNOME and KDE it means a proxy for https URLs
(there it maps to `Http`). `wininet` passes `https=https://b` through
`Proxy::parse` and gets TLS to the proxy. That is probably right, but
nothing states it.

**Owner:** `Scheme::from_vocabulary(word, Vocabulary::{Curl, Pac, WinInet,
WinHttp, CfNetwork, GSettings, Kde})` in `proxy.rs`, with one table and one
test that covers every row.

### D6. "Which proxy serves this target, and what if that setting is unreadable?"
Two routing tables answer this:
- `resolver.rs:51` `Table::routes`, for the environment and `ProxyConfig`.
  - Lookup is `slot`, falling back to `All`.
  - An unreadable slot is `None` and gives an **error, even when `All` is
    set**. The `BAD` test asserts this.
- `system/mod.rs:114` `SystemSettings::manual`.
  - Lookup is `slot`, falling back to `socks`.
  - Unreadability is one global bool, checked only when no proxy matched.

**They disagree, and the system side fails open to the wrong proxy.** Two
examples:
- **Unreadable http slot.** Settings with `http=<unreadable>` and
  `socks=s:1080` route `http://` targets through the SOCKS proxy. The user
  named a proxy for http, it could not be read, and the target silently
  takes another proxy. The environment side would error.
- **Unrelated slot.** With `https=<unreadable>` and no http or socks proxy,
  plain `http://` targets error even though their own slot is simply unset.

**Owner:** one `ProxyTable { http: Slot, https: Slot, fallback: Slot }` with
`enum Slot { Unset, Set(Proxy), Unreadable }` and one `route(target)`
method. `Table`, `SystemSettings` (minus PAC) and the explicit config are
all built into it. `Target::slot()` becomes the only scheme-to-slot map.
`straumr-ws::http_url` maps ws to http before the connector sees it, so the
`"ws"` arms in `slot()` are reachable only through `Target::new("ws", …)`.

### D7. "Is this host loopback?"
- `bypass.rs:92`: `localhost`, `*.localhost`, or a canonical loopback IP,
  so `::ffff:127.0.0.1` counts.
- `auth.rs:82` `LoginPolicy::allows`: a literal loopback IP only. This is
  deliberately stricter for credential disclosure, and fine as a distinct
  question.
- `straumr-http/src/client.rs:452` (`https_or_loopback`): exact `localhost`,
  or a v4/v6 loopback IP. It does **not** count `*.localhost`, and
  `::ffff:127.0.0.1` is not canonicalised. So `http://a.localhost/` goes
  direct (bypassed) at the proxy layer but is refused as non-loopback by
  the client.

**Owner:** one classifier, `Host::loopback() -> Option<LoopbackKind
{Literal, LocalhostName}>`, in `straumr-http-core` or a shared host module.
Each policy then picks the kinds it accepts, explicitly.

### D8. "Which fields may a CONNECT or forwarded request carry, and where may Proxy-Authorization go?"
- `Proxy::with_header` (`proxy.rs:162`) has its own deny list: Host,
  Content-Length and Transfer-Encoding. It does **not** use
  `straumr_http_core::fields::is_h1_managed_field`, so `Connection`,
  `Upgrade`, `TE`, `Keep-Alive` and `Proxy-Connection` are accepted onto
  the CONNECT request.
- `straumr-http/src/client.rs:447`: `is_h1_managed_field`, plus `host`,
  `expect` and `proxy-authorization`.
- `straumr-ws/src/dial.rs:227`: rejects `proxy-authorization` on its own.
- `connector.rs:354`: "only Proxy-Authorization headers" as the forward
  eligibility test.

**Owner:** `straumr-http-core::fields`, extended in the style of
`be5b631`, with `is_proxy_credential(name)` and
`is_connect_forbidden(name)`. The CONNECT writer (`Handshake::request`)
should also use http-core's `h1::Request` builder rather than `format!`.
Today it is a third HTTP/1 request serializer.

### D9. "Will the connection survive this 407?" (persistence)
`handshake.rs:701` `Fields::framing` re-decides keep-alive. It reads
`Connection` / `Proxy-Connection` tokens and the HTTP/1.0 default by hand,
while `ResponseHead::keep_alive()` in http-core already answers this for
the response it just parsed. The only extra is `Proxy-Connection`.

**Owner:** http-core's head parser. Either expose `keep_alive()` with an
opt-in flag that honours `Proxy-Connection`, or let the proxy crate add
only that one rule on top of the parser's answer.

### D10. "What time is it?" (two clocks)
- `tuning::Budget` always uses `SystemClock` (`monotonic_now`).
- `Resolver`, `ProxyConnector`, `PacScript::runtime.clock` and the PAC
  `Cache` use the injected `straumr_http::Clock`.

Inside one `PacScript`, quarantine expiry uses the injected clock while
call deadlines use the system clock. `Resolver::lookup` budgets with the
system clock while caching settings by the injected one. With a test clock
or a paused clock the two disagree.

**Owner:** `Budget::new(&dyn Clock, Duration)`, with `Budget` holding the
clock.

### D11. "Does `*.x` cover x?"
- `LoginPolicy`: no.
- `Bypass`: yes.

This is intended, but it is the same syntax with no shared type, and
nothing ties the two documented behaviours together. See 1.10.

---

## 3. Structure

**S1. `proxy.rs` holds four modules in one file.** It contains:
- `Scheme`;
- `Credentials`;
- `Proxy` with Basic encoding;
- `Target` with PAC exposure rules;
- host parsing (`parse_host`, `split_port`, `bare`, `ip`).

Split it into `host.rs` (Host, port splitting, loopback for D7), `target.rs`
(TargetScheme, slot, the PAC view) and `proxy.rs` (Scheme vocabulary for
D5, Proxy). `Proxy::basic_authorization` belongs with the auth schemes.

**S2. The auth code is scattered by accident.**
- `auth.rs`: the provider traits, `LoginPolicy`, `password_refused` and
  `windows_account`.
- `digest.rs`: the generic challenge grammar plus Digest.
- `handshake.rs`: a second challenge parser and the login progression.
- `http.rs`: a second login progression.
- `logins.rs`: the refusal memory.

Target layout: an `auth/` directory with `challenge.rs` (D2, or move it to
http-core), `basic.rs`, `digest.rs`, `ntlm.rs`, `sspi.rs`, `policy.rs` and
`verdict.rs` (D3), with `logins.rs` holding only the shared table. The
handshake then drives an `auth::Attempt` and does not reason about Digest
staleness itself.

**S3. `md.rs` reimplements machinery straumr-tls already provides.**
`straumr-tls/src/hash/block.rs` says it is the "Shared 64-byte
Merkle-Damgård buffering for the MD4 / MD5 / SHA-1 / RIPEMD-160 family",
yet `md.rs` has its own `Engine` block loop. MD4 and MD5 should live in
`straumr_tls::hash` behind a `legacy-digests` feature, built on `MdState`.
They would then share its test vectors and Wycheproof harness. The proxy
crate keeps no hash code.

**S4. `handshake.rs` holds three protocols and the drivers.** It contains:
- the CONNECT and login exchange;
- SOCKS 4 and 4a;
- SOCKS 5;
- `poll_drive`, `drive` and `handshake_io_error`.

Split it into `connect.rs`, `socks.rs` and `drive.rs` (see 1.6). `drive`
and `poll_drive` are a fine sans-IO boundary. Keep them, but give them their
own module.

**S5. `connector.rs::open` is a 140-line function with a 55-line closure.**
It does route iteration, budget sharing, forward eligibility (D4), login
admission, down-marking, error precedence (D1) and diagnostics. Moving D4
to `forward.rs` and D1 to `Error` leaves `open` as a short loop over
`attempt(route) -> Outcome`. Down-proxy memory (`Shared.down`, `mark_down`,
`order`) is a separate concern and could be a `DownList` type beside
`Logins`.

**S6. Types are owned by the wrong module or crate.**
- `ProxyVariable` sits in `error.rs`, although it is a routing type (D6).
- `Origin` is `straumr_diagnostics::ProxySettingsOrigin` re-exported. So a
  public routing type of this crate is defined by the diagnostics crate,
  and the dependency runs from proxy's API into diagnostics. Define
  `Origin` here and have diagnostics take it, or keep a mapping.
- `straumr_http::Target` (the connector input) carries `tunnel: bool` and
  `address`, so the HTTP crate encodes proxy concepts in a bool. A
  `RouteRequirement { Any, Tunnel }` enum on that struct would be clearer.

**S7. PAC fetch reaches back up the stack.** `pac/script.rs::fetch` builds
a full `ProxyConnector` + `HttpConnector` + `BlockingClient` and infers
"unreachable" through an `on_failure` closure writing to a
`Mutex<bool>`. That inference is the D1 disagreement. It should call a
typed fetch helper that returns `Fetched | Unreachable | Failed(Cause)`
directly from the typed error.

**S8. `Resolver::lookup` mixes route choice with login injection.** The
`logins` vector (filling credentials by `ProxyAddr`) runs after every kind.
It is policy about credentials, not routing, and it uses exact `Host`
equality, so a trailing dot (`p.` versus `p`) yields a different
`ProxyAddr`. The same goes for the keys of the `Logins` refusal table.
Normalise the host once in `parse_host`.

**S9. The test layout follows the files, not the decisions.** Unit tests
live in whichever file owns the code. Nothing exercises the shared
decisions across their sites:
- D1 has no test that compares the routing and PAC classifications.
- D3 has no test that feeds the same 403/407/502 sequence to the tunnel and
  forward paths.
- D6 has no table test that puts the env and system tables side by side.

Once each decision has one owner, each owner should get one table-driven
test. The cross-path tests then go away rather than becoming pairwise
agreement tests.

---

## 4. Other findings

- **The forward path proves the password on any non-407** (D3). This is a
  security-relevant weakening of the refusal memory.
- **System settings fall open to the SOCKS proxy when the per-scheme entry
  is unreadable** (D6).
- **`socks://` is rejected in `HTTP_PROXY`/`ALL_PROXY`** (D5). curl users
  will hit `InvalidEnvironment`.
- **A misplaced doc line** at `connector.rs:173`: "How an `https://` proxy
  is authenticated." sits on `with_down_ttl`. It belongs on
  `with_proxy_tls`.
- **`Error::Dial` is dead but matched in four places** (1.1).
- **A configured SOCKS4 password is dropped silently** (1.5).
- **A Latin-1 PAC file is cut off.** `decode` maps each byte to a `char`,
  and every non-ASCII byte becomes two UTF-8 bytes. A Latin-1 file just
  under `SCRIPT_BYTES` therefore exceeds the limit in `PacScript::load` and
  is refused as "too long", after `fetch` already capped the read at
  `SCRIPT_BYTES + 1`. This is minor, but the limit is applied in two units
  (bytes read and UTF-8 bytes after decoding).
- **Hand-written cnonce hex.** `digest.rs:285` formats the cnonce in hex by
  hand next to `crate::util::hex`. This is a harmless duplicate.
- **`Handshake::with` reads the provider policy for SOCKS.**
  `provider.filter(|p| !is_socks && p.wants(proxy))` calls `wants` even
  when the scheme makes it irrelevant. Harmless, but it shows that the
  provider policy belongs in the CONNECT-only type of S4.
