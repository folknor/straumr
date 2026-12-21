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

## BUG-001 - Four error-to-alert tables, already disagreeing

Reported by both the tls-handshake and tls-session hunters.

Sites: `tls/conn/client.rs:3651`, `tls/conn/server.rs:4237`,
`tls/conn/client12.rs:2404`, `tls/conn/server12.rs:2150`, each a full
`match Error -> AlertDescription` with a `_` arm. There is also a shared
prefix in `Error::certificate_alert` (`tls/error.rs:413`), and
`Platform::verify` (`tls/connection.rs:219`) applies
`certificate_alert().unwrap_or(BadCertificate)`.

Disagreements found:
- `MissingExtension` maps to `missing_extension` on the 1.3 engines and to
  `handshake_failure` (the default arm) on both 1.2 engines.
- `UnsupportedExtension` is mapped on client12, but server12 has no arm and
  falls to `handshake_failure`.
- `InappropriateFallback` maps to `inappropriate_fallback` only in the server
  copies. The client copies send `handshake_failure`, which is probably
  unreachable.
- `ExtendedMasterSecretRequired`, `OutputBufferFull`, `NotTls`,
  `UnsupportedKeyType`, `IdentityKeyMismatch` and `Config(_)` fall to
  `handshake_failure` in every table, and nothing records whether that was
  chosen.

Any new `Error` variant has to be added four times, and the wildcard arm hides
an omission.

Owner proposed: one exhaustive `impl Error { fn alert(&self) ->
AlertDescription }` with no wildcard, in `tls/error.rs`. Where a role really
needs a different alert, that should be a different `Error` variant, not a
different table. `Engine12::alert_for` (`record12.rs:459`) then goes away. The
session hunter points to `81fc0c9` as the same move for certificate policy.

## BUG-002 - RSA key-size bounds answered in eight places; staples fail under a lowered floor

Reported by both the tls-pki and tls-crypto-asym hunters.

The question: which RSA modulus sizes are acceptable, and under which bounds is
a key parsed?

| Site | Lower | Upper |
|---|---|---|
| `RsaPolicy::DEFAULT` (`rsa/mod.rs:53-62`), used by every boxed parser | 1024 | 16384 |
| `RsaPolicy::LEGACY`, which `decode_checked` always uses for the subject key (`x509/cert.rs:496`): search candidates, store anchors and OCSP responders | legacy | legacy |
| `tls/pki/verify.rs::rsa_parse_policy` picks DEFAULT or LEGACY from `policy.min_rsa_bits` for `cert_key`/`spki_key`, but not for the search, which goes through `decode_checked` | | |
| `tls/pki/verify.rs:116 check_key` | `policy.min_rsa_bits` | 8192, a literal |
| `SignaturePolicy::permits` (`signature_registry.rs:347, 376`), which re-parses the SPKI on every signature | `min_rsa_bits` | none |
| `permits_certificate`, which repeats the floor for its sha512 special case | | |
| `rsa_bits` probe (`rsa/registry.rs:155-167`) | none | none |
| `x509/identity.rs::Ps256Signer::checked` (signing) | `DEFAULT_MIN_RSA_BITS` | |

Observed consequences:
- A 12288-bit key parses under `RsaPolicy` and passes
  `SignaturePolicy::permits`, but `check_key` refuses it.
- The doc on `rsa_bits` promises it returns `None` when the entry would not
  accept the key, "so the key-size policy hook agrees with `verify`". It
  actually returns `Some(20000)` for a modulus that `verify` rejects through
  `from_pkcs1_der`. The direction is safe today, but nothing enforces it.
- `x509/ocsp.rs:648` and `tls/pki/ocsp.rs:108` parse the issuer key with
  `AnyPublicKey::from_spki_der`, meaning `DEFAULT`. With `min_rsa_bits`
  lowered (say, for a 1024-bit legacy anchor), the chain verifies but every
  staple for it fails with `OcspResponseInvalid`. That fails closed, but the
  two halves of one verification disagree about whether the issuer key exists.

ECDSA has the same split. `check_key` maps curve to bits by hand
(`verify.rs:118-126`), `SignatureAlgorithm::ec_curve_bits` does it again, and
`supported_key` is a third "which curves" list.

Owners proposed:
- pki hunter: `SignaturePolicy` owns a `KeyPolicy` (`rsa: RangeInclusive<u32>`,
  `ec_min_bits`, `curves`, and a derived `rsa_parse: RsaPolicy`) with one
  `KeyPolicy::admit(&AnyPublicKey) -> Result<KeyStrength>`. Key parsing
  everywhere, OCSP included, takes the policy.
- asym hunter: `RsaPolicy` is the single structural bound, and
  `SignaturePolicy` carries its own floor and refers to `RsaPolicy` for the
  ceiling. Delete the 8192 literal, and make `rsa_bits` run the same
  `check_modulus_size(policy)`.

See also BUG-003, which describes a second acceptance path for the same keys.

## BUG-003 - `verify(spki)` and `verify_key(&AnyPublicKey)` accept different keys

Reported by the tls-crypto-asym hunter.

Every signature-registry entry implements both methods
(`ec/registry.rs:203-216`, `rsa/registry.rs:210-217, 247-294`):
- `verify(spki)` re-parses the SPKI with its own walker (`ecdsa_spki_curve`,
  `parse_ed25519_spki`, `rsa_spki_key_der`). For RSA it always parses under
  `RsaPolicy::DEFAULT` (`parse_rsa_spki` → `from_pkcs1_der`).
- `verify_key` takes an `AnyPublicKey` that may have been parsed under
  `RsaPolicy::LEGACY` (`x509/cert.rs:720`
  `subject_public_key_with_rsa_policy`).

The two disagree today: a 512-bit key parsed under LEGACY verifies through
`verify_key` but fails through `verify` on the same bytes. The tests at
`ec/registry.rs:556-640` (`spki_trailing_junk_rejected` and similar) are
pairwise-agreement tests. They catch the trailing-junk drift they were written
for and nothing else.

Owner proposed: one `AnyPublicKey::from_spki_der_with(policy)`.
`SignatureAlgorithm` keeps only `verify_key` (and `_with_params`), and a
default `verify(spki)` parses once and delegates. The `rsa_modulus_bits` and
`ec_curve_bits` probes become methods on `AnyPublicKey` (`modulus_bits()`,
`curve()`), so they read the same parsed value. This depends on moving the
registries out of the primitive modules (see `structural.md`).

## BUG-004 - `Certificate::public_key::<LIMBS>` accepts a malformed SPKI; seven SPKI walkers

Reported by the tls-crypto-asym hunter.

The question: what is a well-formed SPKI or AlgorithmIdentifier for key type
X? Seven walkers answer it:
- `x509/pubkey.rs:401-460`, `AnyPublicKey::from_spki_der_with_rsa_policy`:
  the canonical one.
- `ec/registry.rs:45-64` `ecdsa_spki_curve`. Its comment says it "mirrors
  `x509::pubkey::from_spki_der`".
- `ec/registry.rs:131-147` `parse_ed25519_spki`.
- `rsa/registry.rs:66-85` `rsa_spki_key_der`.
- `rsa/boxed.rs:1736-1753` `BoxedRsaPublicKey::from_spki_der_with_policy`.
- `rsa/encoding.rs:205-219` `RsaPublicKey::<L>::from_spki_der`.
- `x509/cert.rs:666-678` `Certificate::public_key::<LIMBS>`.

The defect is the last one. It reads the algorithm OID and ignores the
parameters (no `read_null`, no `algid.finish()`), and it never `finish()`es the
SPKI sequence. Trailing junk after the BIT STRING and a missing or garbage NULL
parameter are both accepted, where every other walker rejects them.
`verify_signature::<LIMBS>` (`:688`) then verifies with that key, outside
`SignaturePolicy`.

The `id-ecPublicKey` OID is also duplicated as `ec/boxed.rs:19
EC_PUBLIC_KEY_OID`. Its comment says "`ec` cannot depend on `x509`", which is
false: `ec/curves.rs:120` and `ec/registry.rs:40` already import
`crate::x509::oid`. `ed25519.rs:32 ED25519_OID` and `x25519.rs:290 X25519_OID`
are the same.

Owner proposed: `x509::pubkey`, or a new `spki` module under `der`/`pki`. The
primitives expose `from_sec1`, `from_pkcs1_der` or `from_bytes` for the inner
key only, and never walk an SPKI.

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

## BUG-006 - The only public RSA public-key constructor is unvalidated and panics

Reported by the tls-crypto-asym hunter.

`BoxedRsaPublicKey::new(n, e)` (`rsa/boxed.rs:917`) is public, validates
nothing, and panics on an even or zero modulus inside `BoxedMontModulus::new`.
The checked `try_new` and `try_new_with_policy` are `#[cfg(test)]`, so a
downstream crate has only the panicking constructor. The const-generic
`RsaPublicKey::new` (`rsa/keys.rs:109`) returns `Option`, but it also skips the
exponent and size checks.

Fix proposed: make the checked constructor the public one and the unchecked one
`pub(crate)`. Better, add a `ValidatedRsaPublicKey` that only the parsers and
the checked constructor can mint. The wider pattern of public API that exists
only under `cfg(test)` is filed in `structural.md`.

## BUG-007 - `HmacDrbg::reseed` exists only under `cfg(test)`

Reported by the tls-crypto-sym hunter.

`rng/hmac_drbg.rs:151-169`. The public type's docs, its
`RngError::Unavailable` contract and its panic message all tell callers to
"call reseed()". A production build has no such method, so a DRBG that reaches
its reseed interval is dead for good.

A related surprise: `HmacDrbg::rekey` (`hmac_drbg.rs:117-135`) has a
"`provided.len() > 3`" slow branch guarded by `debug_assert!(provided.len() <=
3)`. With `reseed` test-only, every caller passes at most three parts, so the
slow branch is dead in release builds and asserted against in debug builds.
Pick one.

## BUG-008 - Per-key record limits disagree between TLS 1.2 and TLS 1.3

Reported by the tls-crypto-sym hunter.

The question: how many records may one key protect?
- TLS 1.3: `tls/crypto/aead.rs:88-92` uses `MAX_RECORDS_PER_KEY = 1 << 23` for
  every AEAD, with a read-side ceiling at `:94`. The comment justifies 2^23 by
  "AES-CCM_8 ≈ 2²³", a suite this crate does not implement.
- TLS 1.2: `tls/crypto/aead12.rs:50-66` uses 2^24.5 (`23_726_566`) for GCM and
  `u64::MAX` for ChaCha20-Poly1305.

So ChaCha20-Poly1305 is capped at 2^23 under 1.3 and effectively uncapped under
1.2, and GCM is 2^23 under 1.3 and 2^24.5 under 1.2. The per-message caps live
elsewhere again (`Gcm::MAX_PLAINTEXT_LEN`,
`ChaCha20Poly1305::MAX_PLAINTEXT_LEN`).

Owner proposed: an `AeadAlg` descriptor in `cipher/` that holds the
confidentiality and integrity limit and the per-message cap, which both
crypters apply. Whether TLS 1.2, which has no KeyUpdate, uses the same number
is a policy choice. Today the difference is an accident.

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

## BUG-014 - Keep-alive is decided five times; the forward-proxy path ignores `Proxy-Connection: close`

Reported by both the http-core and proxy hunters.

Sites:
- `straumr-http-core/src/head.rs:1042-1045` (request).
- `straumr-http-core/src/response.rs:141-145` (response, plus
  `framing != UntilClose`).
- `straumr-http-core/src/server.rs:1231-1235`, which combines it with
  `allow_keep_alive`, `body_read` and `failed`.
- `straumr-http-core/src/client.rs:1181` `reusable()`.
- `straumr-proxy/src/handshake.rs:701-714` `Fields::framing`, which re-derives
  it from the raw `connection` and `proxy-connection` fields with its own comma
  split and `trim_ows`. The splitter is not quote-aware, unlike core's
  `list_elements`.

The defect: the proxy crate honours `Proxy-Connection: close` and
`Proxy-Connection: keep-alive` for HTTP/1.0, and the core ignores
`Proxy-Connection` entirely. So `straumr-http`'s forward-proxy path
(`session.rs:590`, through `ClientConn::is_reusable`) can reuse a connection
that the proxy marked `Proxy-Connection: close`, while `straumr-proxy`'s
CONNECT path would not.

The value travels as a bool: `keep_alive` is in `RequestInfo`,
`ResponseInfo`, `ServerConn`, `ClientConn` and `Queued.close`, with
`allow_keep_alive`, `body_refused`, `response_failed`, `upgrade_asked` and
`asked.connect` on top of it.

Owner proposed: `scan_fields` records the proxy-connection tokens in
`FieldFacts`, and one `persistence(version, facts, framing)` function produces
a `Persistence { KeepAlive, CloseAfter(Reason), HandOff(Tunnel |
Upgrade(proto)) }` that requests and responses share.
`ResponseHead::persistence()` exposes it, so the proxy reads it, possibly with
an opt-in to honour `Proxy-Connection`. The hand-off half is the tunnel
question filed in `consolidations.md`.

## BUG-015 - A non-redirect 3xx with two `Location` fields is refused

Reported by the http-core hunter.

Sites:
- `straumr-http-core/src/status.rs:189` `is_redirect`: 301, 302, 303, 307 and
  308.
- `straumr-http/src/client.rs:523` uses `http::StatusCode::is_redirection()`
  (all of 3xx) for the "multiple Location" refusal.
- `straumr-http/src/client.rs:538-539`: the method-rewrite rule (303 unless
  HEAD; 301 and 302 for POST) lives only in the client.

The defect: a 300 or 304 with two `Location` fields is refused as
`Error::Redirect`, although the core says it is not a redirect and none would
be followed.

Owner proposed: `Status::redirect() -> Option<Redirect {
rewrites_method_for(method) }>` in core. Alternatively, all of it stays in
`straumr-http`. Either way, use one predicate.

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

## BUG-017 - The h2 engine puts `content-length: +5` on the wire; four content-length parsers

Reported by the http-client hunter.

Sites:
- h2 `fields::check_response` (`h2/conn/fields.rs:309-318`): digits only,
  non-empty, a single field.
- h2 `send_request_sensitive` (`h2/conn/mod.rs:2366-2374`):
  `str::parse::<u64>()`, which accepts a leading `+`. `check_regular` lets
  `+5` through, so the public `ClientConn::send_request` API puts
  `content-length: +5` on the wire. The high-level client never produces this,
  because the session writes `n.to_string()`, but the engine's own rule is
  wrong.
- h2 `map_request`: delegated to http-core's parser (comma lists and repeats
  under http-core's rules).
- `resume.rs` `decimal(single(h, CONTENT_LENGTH))`: a fourth parse, applied to
  response headers the engine already validated.

Owner proposed: one `ContentLength::parse(&[u8])` in http-core's grammar, used
by both h2 directions and by resume. Better still, the engines expose a typed
`content_length()` that resume reads.

## BUG-018 - `straumr-http` errors drop their stream and origin context

Reported by the http-client hunter.

`request.rs:9-85` declares every variant twice, in `Error` and in `ErrorKind`.
`kind()` (lines 137-171) is a 30-arm hand mapping, and a new variant means
editing four places: both enums, `kind()` and `before_dispatch()`.

The defect: `at_origin` and `on_stream` (lines 113-135) change only
`WithSource`. `Exchange::finish` (`session.rs:214-222`) calls `on_stream(key)`
on every HTTP/2 failure. But the errors that matter most per stream, namely
`Error::Reset(code)`, `Error::Refused`, `Error::Limit` (the interim cap) and
the timeouts, are plain variants (`session.rs:670, 697-699, 753`). So
`err.stream()` and `err.origin()` return `None` for them, and a caller cannot
tell which stream was reset or at which origin a timeout happened.

Also: `PartialEq` compares only `kind()`, so two errors with different origins
or streams are "equal". `Reset(u32)` should carry `h2::ErrorCode`,
`ProxyRefused(u16)` should carry `StatusCode`, and `Socks(u8)` should carry a
SOCKS reply enum.

Shape proposed: `struct Error { kind: ErrorKind, source: Option<Arc<dyn
Error>>, origin: Option<Origin>, stream: Option<StreamId> }`, with one
`ErrorKind` enum that carries typed payloads. `before_dispatch` becomes a fact
set where the error is minted (see the dispatch entry in `consolidations.md`).

## BUG-019 - A proxy connector timeout is never reported as a timeout

Reported by the http-client hunter.

`straumr-http/src/route.rs:94-96` treats a connector error as a stage timeout
only if `kind == ConnectTimeout && source().is_none()`. `straumr-proxy` maps
its own `Error::Timeout` through `HttpError::with_source(ConnectTimeout,
error)` (`proxy/src/http.rs:173,187`), which always has a source. So a proxy
connector timeout under `ConnectRoute::Custom` reports
`RouteError::Connector(..)`, never `Timeout(Connector)`. The heuristic stands
in for a typed "this was a deadline" flag.

Relatedly, the `Direct` connector (`transport.rs:122-125`) wraps every
`Target::origin` failure as `OriginTls`, including the plain `InvalidInput`
for an unknown scheme.

Fix proposed: make the connect stage a field of the one `Error`
(`ConnectStage` on the connect kinds). The two connect stacks are filed in
`structural.md`.

## BUG-020 - An idle pooled HTTP/1 connection closed by the server is classified as a protocol error

Reported by the http-client hunter.

`Session::received` on HTTP/1 with no active exchange returns `Protocol` for
an EOF (`bytes.is_empty()`, `session.rs:542-544`) before `pump` can return
`Truncated`. Nothing observes it today, but the hunter notes it would mislead
any future diagnostics.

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

## BUG-022 - The public `Router` answers 405 for HEAD on a GET route

Reported by the server hunter.

`router.rs:160-165` maps HEAD to a GET route only when `fallback` is set, which
`App` does. The public `Router::resolve` does not, so a bare-router user gets
405 for HEAD with `Allow: GET`, advertising a method set that RFC 9110 says
implies HEAD.

The HEAD rule is also answered elsewhere: `files.rs:104-105` builds its own
`405 Allow: GET, HEAD`, and `web/drive.rs:762`, `stub.rs:176` and the engine's
`head_only` each decide again that HEAD means no body.

Owner proposed: `MethodSet` in http-core (`allows(method)`, including the
HEAD-implies-GET rule, and the `Allow` rendering), used by the router and by
`files`. Route methods as strings are filed in `types.md`.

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

## BUG-024 - The two public cookie parsers give different answers for the same header

Reported by the server hunter.

`headers::cookies` (`headers.rs:51`) splits each pair with
`trim_ascii().split_once('=')`. It accepts a space before `=` and keeps it in
the key, does not validate values, and yields duplicates. `headers::cookie`
(`:58`) requires `i == key.len()` (no space before `=`), validates the value,
and fails closed on duplicates.

Owner proposed: one `CookiePairs` iterator yielding validated `(name, value)`,
with `cookie()` as "unique by name" over it.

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

## BUG-026 - Tokio `poll_recv_into` past the deadline overwrites the caller's buffer with a dropped message

Reported by the ws hunter.

`tokio.rs:649`: when `into` is given, `poll_owned` has already moved a data
message into the caller's buffer (`detach_message` clears and swaps), and then
the `late` arm drops it with `continue`. The caller's buffer is overwritten
with a message that is never reported, which contradicts "Cancelled, it has
taken nothing". The blocking driver has the same shape (`blocking.rs:619`).

## BUG-027 - WebSocket send refusals are misreported as "closed"

Reported by the ws hunter.

- `Error::refused` (`error.rs:438`) turns any `InvalidState` into
  `Error::Closed` whenever `state != Open`. A fragment-in-progress refusal
  during `Closing` is therefore reported as "closed", so a caller who wants to
  retry once the fragment finishes cannot tell that case from a close.
- `check_can_send` (`conn.rs:811`) reports "a Close frame was already sent"
  for a connection that failed without sending one.

Both come from the lifecycle being five loose bools, and the refusals being
`&'static str`. Those two types are filed in `types.md`.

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

## BUG-029 - Unreadable per-scheme system proxy settings fall through to the SOCKS proxy

Reported by the proxy hunter.

Two routing tables answer "which proxy serves this target, and what if the
setting cannot be read?":
- `straumr-proxy/src/resolver.rs:51` `Table::routes`, for the environment and
  `ProxyConfig`. Lookup is `slot`, falling back to `All`. An unreadable slot is
  `None` and gives an error even when `All` is set. The `BAD` test asserts
  this.
- `straumr-proxy/src/system/mod.rs:114` `SystemSettings::manual`. Lookup is
  `slot`, falling back to `socks`. Unreadability is one global bool
  (`SystemSettings.unreadable`), checked only when no proxy matched.

Defects:
- With `http=<unreadable>` and `socks=s:1080`, `http://` targets go through
  the SOCKS proxy. The user named a proxy for http, it could not be read, and
  the target silently takes another proxy. The environment side would error.
- With `https=<unreadable>` and no http or socks proxy, plain `http://`
  targets error even though their own slot is simply unset.

The slot axis is spelled three ways. `ProxyVariable { Http, Https, All }`
lives in `error.rs`, is named after environment variables, and keys
`Table.proxies`. `SystemSettings` has `http`, `https` and `socks` fields, with
`socks` acting as `All`. `SystemSettings::set(key: &str, …)` and `set_at` take
`"http"`, `"https"` or `"socks"` and silently ignore any other key (`wininet.rs`
feeds `ftp=` through it). Also, `auto_detect`, `pac_url` and `pac_script` can
all be set together, and `Inner::system` quietly prefers the URL over the
script. All fields are `pub` on a `#[non_exhaustive]` struct.

Owner proposed: one `ProxyTable { http: Slot, https: Slot, fallback: Slot }`
with `enum Slot { Unset, Set(Proxy), Unreadable }` and one `route(target)`
method. `Table`, `SystemSettings` (minus PAC) and the explicit config all build
into it, and `Target::slot()` becomes the only scheme-to-slot map.
`SystemSettings` holds `detect: bool, pac: Option<pac::Source>` (or an ordered
`Vec<Source>`) and states the precedence once. `ProxyVariable` moves out of
`error.rs`.

## BUG-030 - `socks://` is rejected in `ALL_PROXY`; seven vendor vocabularies disagree

Reported by the proxy hunter.

The question: what does a vendor's proxy word or number mean as a `Scheme`?

| Site | bare `socks` means |
|---|---|
| `Scheme::parse` (env, `ProxyConfig`, `Proxy::parse`) | invalid, so `ALL_PROXY=socks://h` gives `InvalidEnvironment` (curl reads it as SOCKS4) |
| `pac/mod.rs:63` | `SOCKS`/`SOCKS4` → Socks4, `SOCKS5` → Socks5h |
| `SystemSettings::set` | rewritten to the caller's `default` |
| `wininet.rs:38` | Socks4 |
| `winhttp.rs:282` | Socks4 (numeric scheme 4) |
| `cfnetwork.rs:166`, `macos.rs:52`, `posix.rs:71,128` | Socks5h |

Similarly, "HTTPS" means TLS to the proxy in `Scheme::parse`, PAC and WinHTTP,
but in CFNetwork, macOS, GNOME and KDE it means a proxy for https URLs (which
maps to `Http`). `wininet` passes `https=https://b` through `Proxy::parse` and
gets TLS to the proxy, which is probably right, but nothing states it.

Owner proposed: `Scheme::from_vocabulary(word, Vocabulary::{Curl, Pac, WinInet,
WinHttp, CfNetwork, GSettings, Kde})` in `proxy.rs`, with one table and one
test that covers every row.

## BUG-031 - A PAC server that resets after connecting is not treated as unreachable

Reported by the proxy hunter.

Five sites each classify the proxy `Error` on their own:

| Site | Question | Treated as unreachable/silent |
|---|---|---|
| `connector.rs:405` `silent` | fall through to the next route and mark the proxy down? | Dial, OriginDial, ProxyDial, Timeout, Closed, Io, and ProxyTls when not a certificate error |
| `pac/script.rs:694` `on_failure` | is the PAC server unreachable, so `NextSource` applies? | Dial, OriginDial, ProxyDial, Timeout (not Closed or Io) |
| `connector.rs:818` `route_failure` | which diagnostics cause? | its own table |
| `http.rs:170` `http_error` | which `straumr_http::ErrorKind`? | its own table; `LoginCapacity`, `Closed`, `Protocol` and `Pac` all collapse to `Proxy` |
| `error.rs:223` `From<Error> for io::Error` | which `io::ErrorKind`? | its own table |

The defect: a PAC server that accepts TCP and then resets counts as "silent"
for routing but as "fetch failed (hard error)" for PAC. That case does not fall
back to the manual proxies under `PacFailure::NextSource`, even though from the
user's side it is the same "no server here" situation. `pac/script.rs::fetch`
builds a full `ProxyConnector` + `HttpConnector` + `BlockingClient` and infers
"unreachable" through an `on_failure` closure writing to a `Mutex<bool>`.

`Error::Dial` is never constructed anywhere in the crate, yet it is matched in
`http.rs:184`, `error.rs:226`, `connector.rs:406`, `connector.rs:823` and
`pac/script.rs:696`.

Owner proposed: a typed error with methods `Error::reach() -> Reach` and
`Error::peer() -> Peer` (see the proxy error entry in `types.md`). All five
mappings become total matches on those methods, so adding a variant forces a
decision in one place. The PAC fetch calls a typed helper returning `Fetched |
Unreachable | Failed(Cause)`.

## BUG-032 - A configured SOCKS4 password is silently dropped; logins are validated only at use

Reported by the proxy hunter.

What makes a login usable is decided lazily, in a different place for each
wire format:
- Basic: no `:` and no control bytes, in `Proxy::basic_authorization`, only
  when a value is built. So a bad Basic login is discovered after the TCP
  connect.
- SOCKS5: user length 1..=255 and password length ≤255, in `Handshake::with`,
  and again with `Protocol` errors in `socks()`.
- SOCKS4: no NUL in the user. The password is silently dropped, so a
  configured password is never reported as unused.
- Digest: the user must be UTF-8 (`digest.rs:339`).
- NTLM and SSPI: user and password must be UTF-8. The `DOMAIN\user` or UPN
  split is done separately (`auth::windows_account`, called from both
  `ntlm.rs` and `sspi.rs`).

Owner proposed: a validated `Login` with per-scheme views (`basic() ->
Result<BasicPair>`, `socks5() -> Result<Socks5Login>`, `windows() ->
Result<WindowsAccount>`), built once at `Proxy` construction, so an unusable
login is rejected before any dial.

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

## BUG-034 - A Latin-1 PAC file just under the size limit is refused as too long

Reported by the proxy hunter.

`decode` maps each byte to a `char`, so every non-ASCII byte becomes two UTF-8
bytes. A Latin-1 file just under `SCRIPT_BYTES` therefore exceeds the limit in
`PacScript::load` and is refused as "too long", after `fetch` already capped
the read at `SCRIPT_BYTES + 1`. The limit is applied in two units: bytes read,
and UTF-8 bytes after decoding.

## BUG-035 - SFTP `is_fatal()` and the session's real liveness disagree

Reported by the sftp hunter.

The question: is the session still usable after this error? Sites:
- `Error::is_fatal()` (`error.rs:192`): a fixed list of variants that includes
  `Protocol`.
- `Client.dead`, which `die()` sets from `step()`/`fail()`, `give_up()`,
  `close()` and `abort()`.
- `Session.failed` (`session.rs:57`), set when `receive` fails.
  `Session::request` does not check it; only `Client.dead` protects it.
- The doc comment on `Error` (`error.rs:74`): "After TimedOut, Closed or
  Protocol the connection is gone".
- `Client::local` (`client.rs:295`), which uses `is_fatal()` to decide whether
  to kill the session.

The defect: `RemoteName::new` returns `Error::Protocol` for an unsafe listing
name (`types.rs:211`). `read_dir_inner` passes it up, `finish` settles, and the
session stays live (`dead == false`, `is_usable() == true`), while `is_fatal()`
returns true. A caller who follows `is_fatal()` throws away a working session.
A caller who follows `is_usable()` keeps one that the error docs call gone.
`refused()`'s "an unfit reply" `Protocol` has the same shape, although the
session should make it unreachable. A `Limits::decode` failure in `handshake`
(`client.rs:149`) is a `Protocol` error after the session is ready, which is
harmless in practice because startup fails.

Owner proposed: make liveness a property of the `Client`/`Session` state that
the error reports, not predicts. Either errors carry `session_ended: bool` set
by `die()`, or `is_fatal` is deleted in favour of `is_usable()`. A hostile name
becomes a non-fatal variant of its own (`UnsafeName`). See the SFTP error entry
in `types.md`.

## BUG-036 - SFTP upload with a checkpoint beyond the local file's length "succeeds" without sending anything

Reported by the sftp hunter.

The local-resume rule (create only when the offset is 0, refuse a local file
shorter than the checkpoint, truncate to the offset, then seek) is written per
driver: `LocalFile::file` (`blocking.rs:463-481`) and `open_download`
(`tokio.rs:73-89`). The two agree.

`upload_file` is also duplicated (`blocking.rs:681-696`, `tokio.rs:548-565`),
and neither copy checks that the local source is at least `checkpoint.offset`
long. A seek past the end succeeds and the upload then sends nothing. The size
check at the end compares only against `next`, so this passes silently, even
though the remote file was cut back to the checkpoint. It should refuse, as the
download side does.

Owner proposed: a sans-IO `LocalResume { offset }` that returns the open plan
and the check, which each driver runs with its own file API.

## BUG-037 - The Tokio SFTP driver never fills `Failure::cleanup`; process supervision is written twice

Reported by the sftp hunter.

The questions are when the process is gone, what was learned when it ended,
and how it is killed and reaped. Each driver answers them on its own:
- Blocking: `Process::failure`, `Pipes::stop` (kill, reap thread, records a
  `cleanup` `PipeFailure`), `poll_until`, and the stderr thread with
  non-blocking backoff (`blocking.rs:184-336, 586-620`).
- Tokio: `Pipes::poll_failure`, `abort` (`start_kill`, a reaper task only when
  a host-key log exists, otherwise `kill_on_drop` with orphan reaping), and the
  stderr task (`tokio.rs:91-102, 259-330, 446-463`).

The defect: Tokio never sets `Failure::cleanup` or records a kill failure into
`Failure`, and blocking does. When there is no host-key log, Tokio relies on
`kill_on_drop` and Tokio's orphan reaping, so it never sees a reap failure.
Also, blocking's `complete` condition requires both "exited or wait failed" and
"stderr ended", while Tokio gives up on stderr at `late`.

Owner proposed: a shared sans-IO `ProcessFailure` accumulator that takes
events (exit, wait error, stderr chunk, stderr end, kill error) and answers
`is_complete()` and `failure()`. The drivers only feed it events. The
`REAP_BACKOFF_*` doubling loops in `poll_until`, the blocking stderr thread and
`windows_pipe::read_async` would be absorbed too.

## BUG-038 - SFTP startup-failure classification changes with the diagnostics switch

Reported by the sftp hunter.

The question: why did the connection attempt fail (`Connect`, `HostKey` or
`Authentication`)? Sites:
1. `Client::start` (`client.rs:131-138`) maps `TimedOut` to a connect timeout
   and `Closed` after `is_ready` to `Connect`, and otherwise calls
   `ssh::startup_error`.
2. `ssh::startup_error` / `classify` (`ssh.rs:862-888`) works from the stderr
   text.
3. `HostKeyLog::finish` (`ssh.rs:801-844`) re-runs `classify` on the `-E` log
   and then rewrites `failure.message` back to stderr, but only for `Connect`.
4. The connect wrappers repeat `match log { Some(log) => log.finish(result),
   None => result }` four times (`blocking.rs:528-547`, `tokio.rs:386-408`).

The defect: (3) exists because `-E` moves OpenSSH's own messages out of
stderr, and `for_driver` adds `-E` only when `straumr_diagnostics::enabled()`.
So which text gets classified, and what ends up in
`HostKey`/`Authentication`'s `message` (the log text, where `Connect` carries
stderr), depends on whether diagnostics are enabled.

Owner proposed: an `ssh::Startup` value made by `for_driver()`. It owns the
optional log, holds both text sources and exposes one `classify(Failure) ->
Error`. `Client::start` takes `Option<&Startup>` in place of the `is_ssh: bool`
that is threaded through `from_process` → `start` → `Client::start` →
`ssh::startup_error` (`client.rs:99`, `blocking.rs:559`, `tokio.rs:420`), and
the four wrappers collapse into one.

## BUG-039 - TLS 1.2 drops record-write and close_notify failures that TLS 1.3 latches

Reported by the tls-handshake hunter.

- `record12.rs:183 emit_plain` drops `write_record` errors (`drop(...)`),
  where the 1.3 core latches them in `write_error`. It is unreachable today,
  because fragmentation keeps payloads small, but the failure policy differs by
  version without explanation.
- `record12.rs:215 send_close_notify` drops the `emit_alert` result. A
  close_notify that failed to encrypt (at the sequence cap) vanishes silently.
  In 1.3 the same failure is latched and surfaced.

## BUG-040 - The family-test CONNECT tunnel can panic, and the blocking origin can wait forever

Reported by the sftp and family-tests hunter.

In `crates/straumr-family-tests`, `tunnel()` asserts inside a spawned thread,
and its `io::copy(...).unwrap()` can panic after the client hangs up, which
makes the test flaky. The blocking origin's `join().unwrap()` waits without a
limit if the client never connects. Socket timeouts bound most paths, but not
`listener.accept()`.

## BUG-041 - `ct::select_limbs_into` and `assign_limbs` silently select over the common length

Reported by the tls-crypto-sym hunter, tagged as a hazard.

`ct/select.rs:75,85` operate on "the common length" of their slices, so a
length mismatch becomes a partial select instead of a panic. Lengths are
public, so the hunter proposes `debug_assert_eq!` or `assert!`.

## BUG-042 - The WebSocket TCP helpers leave socket timeouts overwritten on the error path

Reported by the ws hunter.

`accept_tcp_until` and `connect_tcp_until` (`blocking.rs:178, 366`) leave the
socket's timeouts overwritten on the error path. That is harmless when the
stream is dropped along with the error, but surprising for a caller who reuses
it.
