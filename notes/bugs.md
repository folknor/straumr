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
- `straumr-http/src/client/policy.rs` `ReservedHeader::classify` still
  classifies reserved roles locally. A shared classifier must preserve
  admission's typed refusal source on `ErrorKind::Invalid`.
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

The low-level boolean checks lose the refusal reason (framing, hop-by-hop,
handshake-owned, routing).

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

## BUG-016 - Share the loopback classifier between HTTP and proxy

`straumr-http` uses `socket::loopback_name` for admission and local resolution
and canonicalises IPs in `RequestPolicy::route`. The proxy uses its own
`host::loopback` for bypass and login policy. Share one typed classification
of canonical loopback IP literals and localhost names across the crates.
HTTP and bypass accept both. The loopback exception in `LoginPolicy::allows`
must stay limited to literals.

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

## BUG-025 - Two server Reply doctests bypass the WebSocket acceptance policy

The `Reply::takeover` and `Reply::session` examples in
`straumr-server/src/web/reply.rs` build a 101 directly from
`ServerHandshake::from_request`. This skips the Origin check and lets a
foreign page open a socket with the user's cookies. Both examples turn
all errors into 400, losing the version negotiation response.

Use `AcceptPolicy::upgrade(&req.head.view())` in both routes. Pass the
response and connection from `Upgrade::into_parts()` to the handoff and
its closure. Return `refused.response().into()` on failure so a foreign
Origin gets 403 and an unsupported version gets 426 with
`sec-websocket-version: 13`.

## BUG-376 - Installing an identity can retain the previous signing plugin

In `straumr-tls/src/tls/config.rs`, `ConfigBuilder::private_key` installs a
signer and an external identity together. A subsequent `identity` or
`try_identity` replaces the identity alone, including on a builder from
`Config::to_builder`. When the replacement is a manually brokered
`SigningKey::External`, `Connection::drive` can send its signing request
to the previous plugin. With a local key the config still reports that
a plugin is installed.

Clear the previous signer when installing an identity without a plugin.
Test both replacement paths and a builder cloned from an existing config.
Decide whether the other per-identity state cleared by `replace_identity`
should also be cleared on these paths.

## BUG-382 - A TLS write can report failure after accepting the plaintext

In `straumr-tls/src/stream.rs`, the blocking writer calls `conn.send` and
then propagates a failure from `flush` on that same write. In
`stream/asynchronous.rs`, `poll_send` similarly propagates an immediately
ready error from `drain_wire` after accepting the input. If the underlying
writer accepts the full record and then fails flushing it, the peer may
have the entire message while the caller sees an error on the first byte.
A caller relying on write counts to decide whether to retry can send twice.

Test with a writer that accepts the record and fails its flush, in both
blocking and async streams. Account for accepted bytes and preserve the
terminal failure for subsequent operations, including explicit flush.
The HTTP pump conservatively reports uncertain dispatch on a failed write
that offered request bytes.
