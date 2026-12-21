# Bugs from the design hunt

Defects the design hunters turned up on the way. Each entry is a hunter's
reading of the code, not a verified fact: it may be wrong. Where the defect is
the visible end of a scattered decision, the whole account of that decision
lives here rather than in `consolidations.md`.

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

## BUG-263 - TLS 1.2 accepts tickets arbitrarily far ahead of the server clock

`straumr-tls/src/tls/conn/server12.rs` in `try_resume` computes ticket age
with `now.saturating_sub(parsed.creation_time)`. A nonzero issuance time
in the future therefore passes the lifetime check with age zero, however
large the difference. This can extend ticket acceptance after a clock
rollback or across listeners sharing keys with skewed clocks. TLS 1.3
already limits future issuance to 60 seconds of skew. Decide the allowed
skew for TLS 1.2 and test both edges with an injected clock and a sealed
ticket. A rejected ticket should fall back to a full handshake.

## BUG-211 - A TLS 1.3 abort can send a graceful closure alert

`Connection::abort_with_alert` in `tls/connection.rs` promises a fatal
alert but accepts any `AlertDescription`. After a TLS 1.3 handshake,
passing `CloseNotify` sends level 2 with code 0. RFC 8446 §6 gives the
description precedence, so the peer reports a clean end of data. Code 90
(`UserCanceled`) lets the peer continue. `CertificateVerifier::verify` can
also choose either code for a rejection. Restrict fatal alert choices
at both API boundaries, including the equivalent `Unknown(u8)` values,
and test what the peer observes.

## BUG-005 - An RFC 5958 v2 RSA PKCS#8 key is rejected; five PKCS#8 envelope parsers

Reported by the tls-crypto-asym hunter.

PKCS#8 envelope acceptance has five parsers and three answers:
- EC: version `0` or `1`, outer `[0]` attributes skipped, `[1]` publicKey
  checked (`ec/boxed.rs:949-1006`).
- Ed25519 and X25519: `ed25519::read_pkcs8_header` plus
  `check_pkcs8_public_key`, v1 or v2 (`ec/x25519.rs:308-337`).
- RSA, boxed and fixed: version `0` only (`rsa/boxed.rs:2055`,
  `rsa/encoding.rs:300`). An RFC 5958 v2 `OneAsymmetricKey` RSA key is
  rejected, while the same envelope around an EC key is accepted.
- `x509/privkey.rs:113` dispatches on the OID with its own
  `Pkcs8ReadOptions`.

`read_pkcs8_header` lives in `ed25519.rs` and is called from `x25519.rs`, which
suggests it has no home.

Owner proposed: one `der::pkcs8::PrivateKeyInfo::parse(der) -> { version,
alg_oid, alg_params, private_key, public_key: Option }` that wipes as it goes.
Each key type supplies only the inner decoder and the "public key matches"
check.

## BUG-009 - Policy processing ignores self-issued certificates; three self-issued answers

Reported by the tls-pki hunter.

The question: is this certificate self-issued, and does it count?
1. The `is_self_issued` closure in `enforce_constraints` (`verify.rs:542`)
   counts a parse error as not self-issued, so the certificate consumes a
   pathLen slot.
2. `enforce_anchor_constraints` (`verify.rs:635`) has its own closure where a
   parse error counts as non-self-issued (`_ => true`). It agrees with (1) by
   inversion.
3. `enforce_name_constraints` (`verify.rs:723`) treats a parse error as a hard
   `BadCertificate`.
4. `policy.rs::prepare_for_next` (see the comment at `verify.rs:456-462`)
   ignores self-issued entirely and decrements the counters for every
   certificate. The comment calls this "strict-but-safe".
5. `is_self_signed` (`verify.rs:1311`) and `search.rs`'s
   `pinned = child.subject != child.issuer` use the same name equality for
   different questions.

The defect is (4). A CA that re-keys under its own name trips
`requireExplicitPolicy` one level early, which RFC 5280 §6.1.4(h) and (l) and
OpenSSL do not do. That makes it an interop rejection. Sites (1) to (3)
disagree only in their error handling.

Owner proposed: `ParsedCert::is_self_issued() -> bool`, computed once at
decode, since `decode_checked` already validates both names. Policy processing
uses it too. See the `ParsedCert` and `PathState` entries in `structural.md`.

## BUG-010 - Anchor policyConstraints and inhibitAnyPolicy are not honoured

Reported by the tls-pki hunter.

The anchor honours pathLen, EKU, name constraints and keyUsage, but not policy
constraints or inhibitAnyPolicy, and nothing documents why. pathLen itself is
counted by two separately written loops, `enforce_constraints`
(`verify.rs:587`, in-path CAs) and `enforce_anchor_constraints`
(`verify.rs:632`, the anchor), for one rule (RFC 5280 §6.1.4(m)).

Owner proposed: seed the anchor's constraints into the same state machine the
in-path CAs feed, which is already how name constraints work
(`in_scope.push(anchor nc)`). RFC 5937 handling is then uniform, and the two
pathLen loops become one function over the path with a "constraint source"
parameter. See the `PathState` entry in `structural.md`.

## BUG-011 - `LocalSigner` offers too few RSA schemes and ignores the requested scheme

Reported by the tls-session hunter.

The question: which signature schemes can a key sign under? Sites:
- `signer.rs:282 LocalSigner::schemes`: a hard-coded RSA list of
  PSS-RSAE-SHA256 plus three PSS-PSS schemes. RSAE-SHA384 and RSAE-SHA512 are
  missing, although the engine supports them.
- `crypto/sign.rs:268 signature_scheme_for`: one scheme per non-RSA key.
- `crypto/sign.rs:52 tls_signature_scheme_for_curve`.
- `crypto/sign.rs:120 TLS12_RSA_SCHEME_PREFERENCE` / `tls12_rsa_scheme_for`.
- `crypto/sign.rs:254 leaf_permits_scheme`.
- `config.rs:801`: `validate`'s own list of acceptable ECDSA curves (P256,
  P384, P521), a third copy of "which curves have a scheme".

So a `LocalSigner` RSA key never offers `rsa_pss_rsae_sha384/512`.

Separately, `LocalSigner::start_sign_with_entropy` (`signer.rs:338`) ignores
`scheme` for non-RSA keys ("informational"). A scheme the key cannot sign is
never refused there: it signs with the key's own scheme, and the peer then
rejects the signature.

Also, `LocalSigner::start_sign` uses `OsRng` directly and bypasses the
configured `EntropySource`. `drive` always calls `start_sign_with_entropy`, so
this matters only for direct callers, but it is a second answer to "where does
randomness come from".

Owner proposed: `SigningKey::schemes(version, leaf_form) -> SchemeSet` in
`crypto/sign.rs`. `LocalSigner`, `validate` (non-empty means usable) and both
engines use it, and `start_sign` refuses a scheme the key cannot sign, with a
typed error.

## BUG-012 - "May this response carry a body?" has six answers; the client refuses a valid 204

Reported by both the http-core and http-client hunters.

Sites:
- `straumr-http-core/src/status.rs:217` `status_allows_body(status, method)`,
  public: HEAD, 1xx, 204, 304 and CONNECT 2xx.
- `straumr-http-core/src/response.rs:126-127`, its own expression
  `asked.head || 1xx || 204 || 304 || tunnel`.
- `straumr-http-core/src/server.rs:1210` `bodiless = 1xx || 204 || 304`, plus
  `is_tunnel` and `method == Head` at `:1236`.
- `straumr-http/src/h2/conn/mod.rs:1782` (client receive) and `:1929` (server
  send): `is_head || 204 || 304`, with no CONNECT rule. A 204 or 304 with
  `content-length` is accepted and normalised to `Some(0)`.
- `straumr-http/src/session.rs:237-246` `Exchange::head`, for both protocols:
  rejects TE plus CL, and rejects a 204 with TE or CL.

The defect: the core's client parse accepts a 204 carrying `Content-Length` and
frames it as bodiless, which is correct per RFC 9112 §6.3. The h2 engine does
the same. `session.rs:241-245` then refuses any 204 with `Content-Length`, even
`Content-Length: 0`, plus any response with both TE and CL, which the core
already refused. Over HTTP/1 the h1 engine has already framed the body before
the session's verdict arrives. So the policy ends up living in the session, not
the core. `status_allows_body` has a test of its own, but nothing ties
`response.rs` or `server.rs` to it.

Owner proposed: `Status::allows_body(method)` in http-core (see the `Status`
entry in `types.md`), called by `interpret_response`, `start_response` and h2.
Each engine returns one `ResponseFraming` verdict, and the session consumes it
without ever inspecting `TRANSFER_ENCODING` or `CONTENT_LENGTH`. If 204 plus CL
is to be fatal, the engine says so, for both protocols, as a stated rule (an
option on `ClientLeniency` if wanted).

## BUG-013 - Outgoing reserved-field policy has six owners; a proxy credential can reach the origin

Reported by the http-core, http-client, ws and proxy hunters.

The question: which field names may a caller set on an outgoing message, and
why not?
- `straumr-http-core/src/message.rs:285` `Response::header` refuses
  `is_h1_managed_field`.
- `straumr-http-core/src/request.rs:277` `Request::header` refuses managed
  fields minus `te`, and handles `host` on its own.
- `straumr-http-core/src/request.rs:242` `forward_from` has its own list:
  `content-length`, `host`, `proxy-authorization`.
- `straumr-http/src/client.rs:444-449` rejects (`Error::Invalid`) managed
  fields plus `host`, `expect` and `proxy-authorization`, which also covers
  `te`.
- `straumr-http/src/h2/conn/mod.rs:2355` (`send_request_sensitive`) silently
  drops connection-specific fields and `host`, and accepts `content-length`
  but cross-checks it. `send_head` (`mod.rs:1941`) also drops them silently.
- `straumr-ws/src/handshake.rs:205-219` `reserved`: `host`, `upgrade`,
  `connection`, `content-length`, `transfer-encoding`, `origin` and
  `sec-websocket-*`. `straumr-ws/src/dial.rs:227` refuses
  `proxy-authorization`, but only on the dial path. `ws::check_extra`
  re-implements `message::check_field`, and agrees only because both call the
  same grammar functions in the same order.
- `straumr-proxy/src/proxy.rs:162` `Proxy::with_header` has its own deny list
  (Host, Content-Length, Transfer-Encoding). It does not use
  `is_h1_managed_field`, so `Connection`, `Upgrade`, `TE`, `Keep-Alive` and
  `Proxy-Connection` are accepted onto the CONNECT request.
  `straumr-proxy/src/handshake.rs:319-334` writes caller headers with no check
  at all. `http::HeaderValue` blocks CR and LF, so this is not an injection,
  but framing and hop-by-hop names are accepted on a CONNECT.
- `straumr-proxy/src/connector.rs:354` uses "only Proxy-Authorization headers"
  as the forward-eligibility test.

Defects:
- **Proxy credential leak.** `straumr-ws` `blocking::connect_with` and
  `tokio::connect_with` with `.with_header("Proxy-Authorization", ..)` send the
  credential to the origin server. Only `Dialer::prepare` refuses it.
- **`te` without `Connection: te`.** `te` is allowed on a core `Request`, but
  `Connection: te` is never written. RFC 9110 §7.6.1 requires a sender to list
  it. The `straumr-http` client refuses `te`.
- **ws allows hop-by-hop names** (`keep-alive`, `te`, `trailer`,
  `proxy-connection`) on a handshake request whose framing the handshake owns,
  where every other builder refuses them.
- **The h2 engine drops silently** where the client rejects. The http-client
  hunter notes that silent dropping is how framing smuggling survives a
  refactor.

The refusal reason (framing, hop-by-hop, handshake-owned, routing) is lost
everywhere: names are `&str` and the verdict is a `bool`.

Owner proposed: a `FieldRole` enum in http-core `fields.rs`, computed once per
name: `Framing`, `HopByHop`, `Routing` (host), `Expectation`,
`ProxyCredential`, `Credential`, `TrailerForbidden`, `EndToEnd`. Add one
exported `check_outgoing_field(name, value, policy)`. Each builder (core
`Response` and `Request`, the http client, both h2 directions, the ws
handshake, the proxy CONNECT) states a policy over roles and keeps no list. The
engines reject rather than drop. `ReservedHeader` carries the role. The proxy
also gets `is_proxy_credential(name)` and `is_connect_forbidden(name)` in the
style of `be5b631`. The proxy's CONNECT writer is filed in `structural.md` (the
proxy should drive `ClientConn`).

## BUG-016 - "Is this host loopback?" has four answers that disagree

Reported by both the http-client and proxy hunters.

Sites:
- `straumr-http/src/client.rs:451-465` (`https_or_loopback`): only the literal
  `localhost` (mapped to 127.0.0.1 only) and loopback IP literals.
  `::ffff:127.0.0.1` is not canonicalised.
- `straumr-http/src/socket.rs:129-132` `loopback_name`: `localhost`,
  `*.localhost`, a trailing dot, any case, resolved to both v4 and v6.
- `straumr-proxy/src/bypass.rs:92-95`: `localhost`, `*.localhost`, or a
  canonical loopback IP, so `::ffff:127.0.0.1` counts.
- `straumr-proxy/src/auth.rs:82` `LoginPolicy::allows`: a literal loopback IP
  only. This is deliberately stricter for credential disclosure, and the proxy
  hunter considers it a distinct question.

Defects:
- `http://app.localhost/` resolves to loopback without DNS, and the proxy
  layer bypasses it, yet `https_or_loopback` rejects it as non-loopback.
- `localhost.` is rejected by the client but resolved as loopback by the
  socket.

Owner proposed: one `Host::loopback() -> Option<LoopbackKind { Literal,
LocalhostName }>` on a typed host, in http-core or a shared host module. Each
policy then picks the kinds it accepts, explicitly. See the host-identity entry
in `types.md`.

## BUG-021 - An HTTP/1.0 client gets 505 from the web layer and a close-delimited body from the stub

Reported by the server hunter.

The question: what happens when a reply has an unknown length and the client
is HTTP/1.0?
- `straumr-http-core/src/server.rs:1243`: the engine frames `Chunked` on
  HTTP/1.0 as close-delimited and forces `connection: close`.
- `straumr-server/src/web/drive.rs:549`: `answer()` replaces any chunked reply
  to an HTTP/1.0 request with 505, before the engine sees it.
- `straumr-server/src/web/compress.rs:249`: `compress_with` refuses to compress
  unless the request is HTTP/1.1. It does this because compression always
  switches to chunked, which would then get the 505.
- `straumr-server/src/stub.rs:116-118`: the stub uses the engine directly, and
  its doc says `None` gives "chunked HTTP/1.1 (close-delimited on HTTP/1.0)".

So the stub and the web layer answer the same reply differently, and a client
test that passes against the stub can fail against `web::Server`. `compress`
carries a workaround for the web layer's choice.

Owner proposed: the engine, which already implements the close-delimited rule.
Delete the 505 override, or, if 505 is the policy, make it an engine option
that every driver gets. Then `compress` can drop its version check.

## BUG-023 - The server ignores `x-gzip`; three content-coding negotiations break ties differently

Reported by the server hunter, with the client side from the http-client
hunter.

Vocabulary: codings travel as `&str`. Examples are
`web/coding.rs::score(h, name: &str)`, `files.rs` (`Asset::encoding: &'static
str`, the `[("gzip", ".gz"), ("br", ".br"), ("zstd", ".zst")]` table, `coding
= "identity"`) and the `compress.rs` literals. On the client,
`straumr-http/src/decode.rs:25` matches the same names plus the `x-gzip`
alias. The server's `score` does not treat `x-gzip` as `gzip`, which RFC 9110
§8.4.1.3 asks recipients to do, so the two ends of the family already
disagree.

Negotiation:
- `files.rs:179-185` (embedded): `max_by_key(score)`, so the last variant in
  caller order wins a tie.
- `files.rs:368-388` (disk): iterates gzip, br, zstd and skips when `q < best`,
  so a later coding wins a tie, and identity loses a tie to any sibling.
- `compress.rs:284-294`: compresses unless the best of gzip and zstd is below
  identity, and between those two, `zstd >= gzip` picks zstd.
- The 406 response is built twice (`files.rs:176`, `compress.rs:289`).
- `coding.rs` re-implements list and parameter parsing, although
  `RequestHead::header_list` exists in http-core (`head.rs:1768`).

On the client, `ACCEPTED_CODINGS` (`decode.rs:11`) and `coding()`'s match arms
(`decode.rs:23-29`) are kept in step only by the pairwise test
`which_coding_is_undone`. The "decode or not" decision is split between
`follow` (`cfg.decode && !range` when advertising, and `cfg.decode && !range &&
method != HEAD && has_complete_representation` when decoding,
`client.rs:475, 599-603`) and `Request::range` forcing
`accept-encoding: identity` (`request.rs:361`). `resume.rs` then requires
`identity` again (`resume.rs:69, 93-94`).

Owner proposed: `ContentCoding { Identity, Gzip, Br, Zstd }` in
`straumr-http-core`, with parse (including the alias), token, file suffix and
weight. Add one `ContentCoding::negotiate(head, offered) ->
Result<ContentCoding, NotAcceptable>` with one documented tie-break order. On
the client, one `DecodePlan` computed once per request, with both the header
string and the matcher derived from `ContentCoding::ALL`.

## BUG-025 - The documented server-side WebSocket recipe has no Origin check and wrong refusals

Reported by the ws hunter, with the family-test side from the sftp and
family-tests hunter.

Three sites write the 101:
- `straumr-ws/src/handshake.rs:697` `ServerHandshake::write_response`.
- `straumr-ws/src/handshake.rs:731` `ServerHandshake::response_fields`.
- `straumr-http-core/src/message.rs:248` `Response::switching_protocols`.

Each writes `upgrade` and `connection`. Using `response_fields` together with
`switching_protocols`, the natural combination behind straumr-server, emits
both fields twice.

The defect: the straumr-server docs (`web.rs:511-523, 548-558`) build the 101
by hand with only `sec-websocket-accept`. They skip `AcceptPolicy::check`
entirely, so the documented recipe has no Origin check and no CSWSH defence,
and they answer every refusal with 400 instead of `err.status()`. That means
426 for a bad version, without the required `sec-websocket-version` header.

The family tests show the same gap. `Upgraded.state: Box<dyn Any + Send>`
(`straumr-server/src/web/drive.rs:69`) is recovered with
`*up.state.downcast().unwrap()` in three places (`family.rs:98, 259, 351`). The
handshake glue that validates the request and builds the 101 exists only in
`straumr-server/examples/support/upgrade.rs`, which the family test pulls in
with `#[path]`. Every user of server plus ws has to rewrite that glue, and the
downcast fails only at run time.

Owner proposed: `straumr-ws` owns an `Upgrade` value built only from `Decision`
(see the `Decision` entry in `types.md`), behind a `server` feature, for
example `ws::upgrade::reply(&RequestView) -> Result<(Response, Connection)>`.
Pair it with a typed hand-off (a generic `Upgraded<S, St>` or a ws-side
`downcast` helper). The server consumes it through `Response::from(upgrade)` or
a `websocket_upgrade(policy)` helper, and never assembles the fields itself.
The family test then calls the crate API, not an example file.

## BUG-028 - The forward proxy path proves a password on any non-407

Reported by the proxy hunter.

The question: did this response accept the password, refuse it, or say
nothing? Two state machines answer it:
- Tunnel: `Handshake::head`, `challenged` and `digest`
  (`handshake.rs:337-473`). Only 2xx counts as accepted and proves the Digest
  session, a second stale nonce is refused (`renewed`), and any other status is
  `Refused` with no password verdict.
- Forward: `http.rs:112` `Exchange::response`. Any status other than 407 counts
  as accepted and calls `session.prove()` and `permit.accepted()`. There is no
  `renewed` limit.

`auth::password_refused` is shared, but it covers only the 407 branch.

The defect: a forwarding proxy that answers 403 or 502 (before checking auth,
or regardless of it) marks an unknown password Proven. A Proven login skips the
one-at-a-time gate in `Logins::admit_with_clock`. A proven Digest session also
makes later 407s look like a stale nonce rather than a refusal
(`password_refused`: `!stale && !last.proven()`). So the guarantee "do not send
a rejected password again until the account locks" is weakened on the forward
path only.

`permit.pending` is set by hand in `connector.rs:601`, `connector.rs:619`,
`http.rs:121` and `logins.rs:168`.

Owner proposed: a sans-IO `LoginVerdict` in `logins.rs` or `auth.rs`:
`fn judge(status_class, &Challenges, &AttemptState) -> Verdict { Accepted,
Refused, Retry(Session), Unknown }`. Both paths feed it, and the `Permit`
updates move behind it. Nothing in the tests feeds the same 403/407/502
sequence to the tunnel and forward paths.

## BUG-029 - Give manual settings one slot representation and named PAC one source

Environment, explicit, and system lookup share slot selection, but environment
storage is still keyed by `ProxyVariable` and `SystemSettings` stores its
manual proxies separately from the unreadable-slot markers. Replace both
representations with a table of unset, set, or unreadable slots. Keep
environment variable names at the environment and error boundary.

Represent the named PAC as one source rather than two public options with
URL precedence. Keep discovery ahead of the named source. Update the
`SystemSettings` construction in `straumr-proxy/tests/http.rs` for both
changes.

## BUG-033 - Two `Proxy-Authenticate` parsers disagree, so a malformed field can still offer NTLM

Reported by the proxy hunter.

Three parsers handle `Proxy-Authenticate`:
- `handshake.rs:673` `Fields::offers`: a hand-written comma and quote splitter
  that takes the first space-delimited word of each part. It is used for
  Negotiate and NTLM, and through `challenge()` for the base64 token.
- `digest.rs:43` `parse`: an RFC 9110 §11.6.1 grammar parser, used for Digest
  (`Session::pick`) and for `offers_basic`.
- `straumr-http/src/session.rs:592` gathers the `proxy-authenticate` values
  itself for the forward path and hands raw bytes to `Exchange::response`.

The first two disagree:
- `offers` treats each comma part after a parameter as a candidate scheme,
  where `digest::parse` knows that `nonce=x` is a parameter.
- `offers` splits only on a space after the scheme. Tabs and other OWS fall to
  `digest::parse`'s rules instead.
- `offers` performs no token68 validation, so any non-empty rest is fed to
  base64.

So a field that `digest::parse` rejects as malformed, and that therefore
"offers nothing", can still make `offers("NTLM")` succeed.

Owner proposed: one `Challenges` type, parsed once per 407, with
`digest::parse` promoted to `auth::challenge`. The handshake, the forward path
and Digest all query it. The RFC 9110 challenge grammar is general HTTP, so
`straumr-http-core` next to `fields.rs` is the better home: the HTTP client
will need it for `WWW-Authenticate`.

## BUG-215 - A late HTTP/1.1 upload call can write to a later request

After a streamed upload finishes and its response is read, a caller can
reuse the same `ClientConn` for a second streamed upload. A late `send_body`
from the first upload writes into the second one and can end its wait for
100 Continue. A late `end_body` or `end_body_with_trailers` can finish it.
The methods check only `body_refused` and the current `ReqWrite` in
`crates/straumr-http-core/src/client.rs`. Bind these calls to the request
that opened the upload and reject stale calls before changing its framing,
output or continue state. This occurs with sequential reuse at depth one.

## BUG-275 - The HTTP/1 client can send a new request after EOF

In `crates/straumr-http-core/src/client.rs`, feed a complete HTTP/1.1
response with `Content-Length: 0`, record EOF and poll through
`ResponseEnd`. With no unread bytes, `can_send()` is false but
`is_reusable()` is true. Before another poll, `send_request` changes the
settled connection to idle and writes a new request that cannot get a
response. The same write succeeds after EOF on an idle connection.

Check EOF consistently when advertising reuse and admitting new requests.
Keep processing buffered responses to already pipelined requests and keep
reporting truncation for incomplete ones.
