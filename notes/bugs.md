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

## BUG-016 - HTTP and proxy classify loopback hosts independently

Reported by both the http-client and proxy hunters.

`straumr-http` uses `socket::loopback_name` for both admission and local
resolution, but `straumr-proxy/src/bypass.rs` repeats the localhost suffix
and trailing-dot rules. IP canonicalisation is also separate in HTTP
`RequestPolicy::route` and proxy host handling.

Share a typed host classifier distinguishing canonical loopback IP literals
from localhost names. HTTP direct loopback and proxy bypass accept both.
Keep `LoginPolicy::allows` stricter for credential disclosure, accepting
only literals for its loopback exception. See the host-identity entry in
`types.md`.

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
