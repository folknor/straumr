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

## BUG-300 - TLS 1.3 enforces our record size limit only from the application keys

Both TLS 1.3 engines hand the core our negotiated RFC 8449 limit only when
the read side reaches the application epoch (`install_application` in
`tls/conn/common.rs`, called from the client's `finish_client_flight` and the
server's `on_client_finished`). RFC 8449 §4 binds protected records, so the
client's handshake-protected flight (Certificate, CertificateVerify,
Finished) can exceed the limit the server echoed and still be accepted; the
client, which learns the outcome in EncryptedExtensions, has the same gap
for the rest of the server's flight. Accepted 0-RTT records fall under the
limit of the handshake that issued the ticket, not this one. Arm the limit
on the handshake epoch once it is known and test both roles with an
oversized protected handshake record.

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

## BUG-332 - CONNECT can settle a stored password on a caller's authorization header

A proxy can have both credentials and a caller-supplied `Proxy-Authorization`
header. In `straumr-proxy/src/connector.rs`, the tunnel path admits the
password even though `Handshake::own_authorization` suppresses Basic and
Digest. A 407 to the replacement header can then block the unsent password
on a later request to the same proxy, and a 2xx can mark it proven. The
forward path skips admission for a replacement header. Separate the
replacement header's outcome from the stored password throughout admission,
`ProxyConnector::check`, and the handshake. Cover both status classes and
a later request without the replacement header.

## BUG-333 - Forwarding hides a login that Basic cannot carry

For a proxy username containing a colon, `Proxy::preemptive_basic` correctly
holds back the login. Given only a Basic challenge, CONNECT surfaces
`InvalidInput::BasicCredentials`. In `straumr-proxy/src/http.rs`,
`Exchange::response` reports `AuthenticationRequired` instead. Repeating
the request can only get the same challenge. Report the invalid login
when the challenge selects Basic, while keeping Digest available where
offered and leaving an unsent password out of the refusal cache.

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

## BUG-304 - A policy mapping through anyPolicy can lose its issuer policy

In `crates/straumr-tls/src/tls/pki/policy.rs`, `apply_policy_mappings` updates
existing nodes only. With mappings allowed, an intermediate asserting only
`anyPolicy` and mapping A to B, followed by a leaf asserting B, leaves only
B in the user domain. The internal policy verifier rejects a requirement
for A. RFC 5280 §6.1.4(b)(1) also creates a sibling for A under the
anyPolicy parent when the current row has anyPolicy but lacks A. Give it
the full mapped subject set and count it against the same node cap.
Cover both allowed and inhibited mapping with explicit policy inputs.

## BUG-336 - SFTP sends a write before checking for offset overflow

In `crates/straumr-sftp/src/client.rs`, `Client::write_at` waits for a
successful WRITE before calling `advance`. A one-byte write at `u64::MAX`
can therefore change the file even though the caller gets
`LimitExceeded(Limit::Offset)`. This also matters with append access, where
the server may ignore the offset. `send_file` queues a chunk before checking
its end offset, so settling pending requests can deliver that chunk after
the local limit check fails.

Check the whole range before the first write for a known buffer and check
each streamed chunk before queueing it. Use a scripted peer to verify the
last fitting range succeeds and the overflowing write never arrives.
