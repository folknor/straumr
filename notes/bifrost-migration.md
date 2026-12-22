# Moving bifrost to the straumr of this tree

bifrost builds against this tree by path (`../straumr/crates/...`), and does not compile
against it as it is now. This has what has to change there, and every public API change
since `e1bf72e`, as the difference between then and now. From reading both sides,
bifrost at `47e7883a`; nothing was built. Nothing it waits for is still open here.

## What has to change, by file

- `crates/net/src/wire.rs`
  - `send_error`: `Unsent` is `error.unprocessed()`, everything else `InFlight`. Keep
    the guard on every conversion that drops the transmission state, as those to
    `InvalidRequest` and `ProxyAuthentication` do. `ProxyCertificate` joins the TLS
    kinds. `PoolFull` and `ConnectionClosed` stay retryable, and `TlsSetup` is not
    invalid input, since loading roots can fail for a moment. `Local` for a broken
    invariant is not retried. `body_error` stays `Acknowledged`.
  - The kinds that it matches: `Refused`, `Redirect` and `Upload` are gone. `Upload` is
    `RequestBody` for a reader that failed or had another length, and `UploadCutShort` for
    a successful answer that was complete before the upload was handed over. `Limit` has a `LimitKind`: `UrlBytes`, `RequestFields`,
    `RequestFieldBytes` and `HeaderMap` before anything was sent are the invalid ones.
    `OriginCertificate` has no payload. `Local(LocalKind)` is new, `Socket` in it for a
    host out of descriptors. `Truncated` comes over TLS too, which was `Transport`.
  - `dispatch()` is an `Option`. `connect_stage()` can be set on a `TotalTimeout`, and after a
    redirect it does not mean that nothing was sent. `ConnectStage::Tcp` is `Dial`, and
    `Pool` is new.
  - A connector that ends an attempt by a limit of its own says so with
    `Error::of_own_limit`, and one that runs TLS sets `Transport::tls_peer`. The one in this
    file ends nothing and runs no TLS itself: it asks for HTTP/1 on `http` and hands the
    rest to `Direct` or to a new `HttpConnector`. So it has to do neither.
  - `timeout` goes, for `is_timeout()`. `tls_message` goes, for `tls()`, with the EMS
    case kept through `redact`.
  - `Forward` goes, for `HttpConnector::refusals_as_responses`, and
    `forward_refusal_keeps_the_response_head` tests that option and the verdict. CONNECT
    stays separate. `RejectingProxy` in the tests implements `ForwardProxy`, whose
    `response` has a third parameter, the `Dispatch` of the request's head.
  - The source of an HTTP error that `HttpConnector` gives is a
    `straumr_proxy::ConnectError`, and the `straumr_proxy::Error` is its `error()`. Nobody
    outside can make a `ConnectError`, so the test that wraps an `Error::OriginTls` has to
    use `Error::from_tls`, or the real adapter. `Socks` holds a version.
    `connect_stage()` can now be `Resolve`, `Dial` or `Tls` through a proxy too, where it
    was always `Connector`.
  - `response_limit_does_not_erase_a_possible_commit` names the interim limit, and
    `ems_refusal_survives_proxy_and_io_wrapping` builds its error with its TLS cause
    and can no longer read progress off an error that no client made.
  - New test: an upload whose reader fails with an unrelated TLS error.
- `crates/net/src/request.rs`: bifrost follows redirects itself, so straumr sees two
  calls and may truthfully call the second one unprocessed. A new test proves that a
  POST that was answered with a 303 is not sent again when the request after it is
  refused. `transport_error_is_replayable` keeps leaving out proxy logins.
- `crates/net-core/src/tls.rs`
  - `AnyPrivateKey::Ed25519` and `SigningKey::Ed25519` are gone, so the arm for them in
    `Identity::from_pem` goes too. The wildcard arm stays, for X25519. This is what
    stops the crate from compiling (bifrost#37).
  - `Error::is_certificate_error` is gone: `source.certificate().is_some()` in
    `protocol`.
  - `Identity::from_pem`: `tls::Identity::new(certs, key)` does the check itself and gives a
    `ConfigError`, so the call of `check_key_matches_leaf` goes. `NativeRoots::source_error`
    is a `RootsError`. `TlsError::config` takes both.
  - `build_with_native_roots`: `ClientConfig::builder(policy)` stands for `Config::builder()`,
    without `os_rng`. `min_version` moves into the policy: `ClientPolicy::public()` for
    TLS 1.2 and up, and `ClientPolicy::public().tls13_only()` for `Tlsv13`.
    `replace_identity(id)` is `identity(id)`. `TlsConnector` holds a `ClientConfig`. The rest
    of the builder is as it was.
  - `TlsError::protocol` has an arm for `tls::Error::Config`, which is gone: `Connection::client`
    cannot fail over the configuration any more, only for `MissingServerName` and `Entropy`.
  - `TlsError::handshake` uses `tls::Error::of`. `protocol` keeps the certificate's
    reason, and an unavailable verifier is not `Certificate`.
  - `ChainOnly` calls `Config::verify_server_path`, which is gone, reads `peer.chain`,
    which is private, and answers with an alert where a `VerifierError` is wanted. It can
    go: `ClientConfigBuilder::dangerously_accept_invalid_hostnames` with the intended roots
    installed does the same and keeps the reason of a refusal. It works with
    `system_trust` as well, so the refusal of `invalid_names` on Windows and macOS is a
    choice now and no necessity.
  - The error of explicit roots is typed. `tls/tests.rs` builds a textual one, and calls
    `Config::verify_server_path` too: the method is on `CertificatePolicy` now and takes a
    time.
- The tests of `crates/net-core`, `crates/imap` and `crates/smtp` that run a TLS server build
  it with `ServerConfig::builder(ServerPolicy::public(), identity)`, where the identity is
  `tls::Identity::new(chain, key)?`. `Connection::server(&config)` returns the connection
  itself, so its `unwrap()` goes. A client that is refused before the server's hello gets
  `Error::OfferRefused` in place of `AlertReceived`: ask `peer_alert()`.
- `crates/net/src/proxy.rs`: `establish_connect` drives `Handshake` itself, whose errors are
  still `straumr_proxy::Error`, and `tunnel_error` translates them. Its arm for
  `AuthenticationRejected` needs `{ .. }`. The loop over `Step` has two more: `Flush`, answered with
  `flushed()` after the stream was flushed and before anything is read, and `Login`,
  answered with `log_in()`. `Send` needs no flush of its own any more. Tests that feed a reply by hand need both, each only when its
  step comes: out of turn `log_in()` is an error. `Error::NotReady`
  comes from `drive` alone, which bifrost does not use. `AuthenticationRejected` has the
  field `remembered`, always false from a handshake, and `LoginDenied` stands beside it
  for a login provider's own refusal. `Timeout` has fields. `OriginTlsSetup` and
  `LoginProvider` are new there, and `Dial` stands for `OriginDial`, `ProxyDial`,
  `ProxyNoRoute` and `LocalSocket`. A login provider returns `LoginError`, and a settings
  program is a `SettingsHelper`. `Dial` has a `step`. A provider or exchange of bifrost's
  own would need `uses_credentials` and `proof`; it has none.
- `crates/net/src/test_support.rs`: a foreign `io::Error` becomes `Io`, no longer
  `Transport`.
- TLS policies: the one factory of bifrost, `TlsPolicy::custom` in `wire.rs`, still
  compiles, with a `ClientConfig` from it. `TlsPolicy::client` returns a `TlsSession`, with `open` for the handshake,
  and `TlsPolicy::handshake` is gone. A factory given to `TlsPolicy::custom` must not offer
  more ALPN protocols than it is asked to. `tls::certificate_rejection` is gone, for
  `tls()`. `Target::origin_session` and `OriginSession::open` stand for `Target::origin`.
- `crates/jmap`: its tests build `straumr_ws::Error::Io` from an `io::Error`, which is in an
  `Arc` now. bifrost does not use `straumr_ws::DialError`, which has `TlsSetup`, an HTTP
  error in `Io`, `tls()` with the peer, and a timeout with stage and source.
  `sync/error.rs` matches the WebSocket errors with wildcards. What a
  lost completion means in `client_ws.rs` does not change.

## What behaves differently for its users

- A server with nothing but an Ed25519 certificate is refused, and a client certificate
  with an Ed25519 key cannot be used.
- No session is resumed any more, so every connection has a full handshake.
- P-384 and the hybrid group come before X25519. Every host surveyed still completes.
- An unreadable or refused stapled OCSP response refuses the server, on any certificate of
  the path. A pin on a leaf that a CA issued belongs in a store of its own: beside CAs, a
  server that staples is refused.
- The rule that refuses P-256 keys of authorities is off by default (straumr#4 has the
  dates). `IssuerPolicy` turns it on, and a private authority with such a key has to be
  named in it by then.
- A server that has nothing but a P-521 key is refused. Over TLS 1.2 a client certificate is
  sent only if the server listed the algorithms its chain is signed with.
- With system trust on Windows and macOS, a path with a key or a signature that the
  built-in check would refuse, such as SHA-1 or RSA below 2048 bits, is refused as well.
- A proxy password that was refused is not sent again. Neither is one whose renewed Digest
  nonce was called stale, unless a Digest answer already under way still succeeds. `ProxyConnector` in `wire.rs` is made anew for each dial and so remembers
  nothing: the memory stays with bifrost's own latch.
- A write to a TLS stream that times out ends the connection. After a failed write an
  asynchronous read still gives what the transport has at that moment, such as an early
  answer, and does not wait for more.

- A client certificate whose key the policy does not permit, such as P-521, fails when the
  configuration is built and no longer in the handshake.

## Every TLS setting that changed, and what stands for it

For all projects. There is one policy for each role, which starts from a profile and can only be
narrowed, but for its rule on issuers, and one configuration for each role. By default a client now
offers the hybrid group, P-384, X25519 and P-256 in that order, with shares for the first two.

`Config` is `ClientConfig` or `ServerConfig`, and `ConfigBuilder` likewise:

| Before | Now |
|---|---|
| `Config::builder()` for a client | `ClientConfig::builder(ClientPolicy::public())` |
| `Config::builder()` for a server | `ServerConfig::builder(ServerPolicy::public(), identity)` |
| the same with both ends ours | `ClientPolicy::private()` and `ServerPolicy::private()` |
| `os_rng()` | nothing: it was the default already |
| `min_version(TLSv1_3)`, `versions(TLSv1_3, TLSv1_3)` | `policy.tls13_only()` |
| `max_version(TLSv1_2)`, `versions(TLSv1_2, TLSv1_2)` | `policy.versions(&[TLSv1_2])` |
| `tls_only()`, `versions(TLSv1_2, TLSv1_3)` | nothing: the public profile has both |
| `cipher_suites(&list)` | `policy.cipher_suites(&list)` |
| `key_exchange_groups(&list)` | `policy.key_exchange_groups(&list)`: a set, in the order of the profile. Also `hybrid_only()` and `no_256_bit_key_exchange()` |
| P-256 for the key exchange of a server | none: not in its profile |
| `key_shares(&list)` | `ClientPolicy::first_shares(&list)`, only less than by default. A share for X25519 or P-256 is possible only if neither the hybrid nor P-384 is permitted. An empty list, which meant the defaults, now sends none and costs a round trip |
| `prefer_server_cipher_order(false)` | `ServerPolicy::follow_client_cipher_order()` |
| `min_rsa_key_bits(n)` | `policy.min_rsa_bits(n)`, from 2048 up. Less is not possible any more |
| `signature_policy(p)` | none. `policy.no_256_bit_authentication()` and `min_rsa_bits` narrow the profile. `SignaturePolicy` stays for `CertificatePolicy` and X.509 checks of one's own |
| nothing, or `issuer_policy(rule)` in between | `issuers(rule)`, on the policy or on the builder |
| `identity(chain, key)`, `try_identity(chain, key)?` | `Identity::new(chain, key)?`, then `identity(id)` for a client, or the second argument of `ServerConfig::builder` |
| `private_key(chain, signer)`, `try_private_key(chain, signer)?` | `Identity::with_signer(chain, signer)?`, likewise |
| `replace_identity(id)` | `config.to_builder().identity(id)`, which drops the staples |
| `Identity { cert_chain, key }`, `check_key_matches_leaf()` | private fields, `chain()` and `is_external()`; `Identity::new` checks |
| `has_handshake_signer()` | `is_external()` of the `Identity`, which `ServerConfig::identity()` gives. It is true for a manual `SigningKey::External` too, and nothing tells the two apart |
| `min_version(TLSv1_3)` for an external key | nothing: TLS 1.2 is off by itself |
| `roots`, `server_name`, `system_trust`, `platform_verifier` and `dangerously_accept_invalid_*` | the same, on the builder of a client alone |
| `client_auth`, `stapled_crl`, `stapled_ocsp_response` | the same, on the builder of a server alone |
| `clock`, `rng`, `crls`, `verification_time`, `alpn`, `record_size_limit`, `require_extended_master_secret`, `key_log`, `certificate_verifier` | the same, on both |
| `Config::default()` | none: a server needs an identity |
| `entropy_source()` as an `Option` | a reference, since `build` fails without one |
| `Connection::server(&config)?` | `Connection::server(&config)`, which cannot fail |
| `TlsPolicy::custom` with a `Config` | with a `ClientConfig` and a policy of its own |
| a TLS setting in straumr-http, short of a factory | `TlsPolicy::with_client_policy(policy)`; not beside `custom` |
| one in the ureq connector | `TlsConnector::with_policy(policy)` |
| `Acceptor::with_config(&config, identity)` | `Acceptor::with_config(&server_config)`, with the identity in it |
| a listener for our own clients | `Acceptor::private(identity)` |

Settings that go together badly are now refused by `build`: `h2` in the ALPN list of a client that
offers TLS 1.2 without P-256 or without `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`; the private
profile with certificates or names unchecked, Extended Master Secret off, `SystemTrust` on
Windows and macOS or a `platform_verifier`; those two with `no_256_bit_authentication()` or a
higher `min_rsa_bits`. A `certificate_verifier` goes with every policy.

What else is different:

- A server never chooses `h2` over TLS 1.2.
- A server that only serves TLS 1.3 tells a TLS 1.2 client `protocol_version`, where it was
  `handshake_failure`.
- What this crate generates, `Certificate::loopback_server` and `Identity::self_signed` of
  straumr-server, has a P-384 key and no longer one on P-256.

## Every public API change since `e1bf72e`

Those marked with * are used by bifrost, by a search for the names. The list was held against a
comparison of what rustdoc says of `e1bf72e` and `3f9adbe` on Linux with every feature: names,
fields, signatures and implemented traits. What changed later, or only in types of Windows and
macOS, is not in that. Variants of a new type are not listed one by one.

### straumr-tls

- Gone: session resumption, tickets, 0-RTT, external PSKs, raw public keys, export and
  import of connections, and Ed25519*, with their types, builder methods, `Connection`
  methods and errors; `Clock::monotonic`; the module `ec::ed25519`.
- Errors: `Error::Certificate(CertificateError)` with a `CertificateReason` in place of
  nine variants*, and `certificate()` in place of `is_certificate_error`* and
  `certificate_rejection`. New: `Error::of`*, `VerifierUnavailable`, `DisallowedSignature`,
  `OcspRefusal`, `NameForm`, `PathLimit`, `RootsError`*,
  `RootSetting`, `SkipReason`, `ExtraRootError`, `ExtraRootFault`, `PlatformError`,
  `CrlError`, `ConfigError::{IdentityChainEmpty, IdentityLeaf, IdentityKeyMismatch,
  SignerKey, NoUsableSignatureSchemes, StapledCrl, StaplesTooLarge, StapledOcspEmpty,
  IdentityChainTooLarge, IdentityNotPermitted, Http2NeedsTls13, Alpn}`,
  `OcspCheckError::{Unsuccessful, ResponderId}`, `RngError::HostUnwritten(rng::Unwritten)`.
- Also gone, with what they were about: `Error::IdentityKeyMismatch`, a `ConfigError` now;
  `HashAlg` and `Secret32`; `Error::Config`* and its `From<ConfigError>`,
  `ConfigError::{UnsupportedVersion, InvertedVersions, MissingIdentity, NoSigningScheme,
  ExternalSigningRequiresTls13}`. `ConfigError` is no longer `Copy`.
- What two ends have in common: `Error::NothingInCommon(Negotiated)` from a server and
  `Error::OfferRefused(OfferRefused)` from a client, where they were `HandshakeFailure` and
  `AlertReceived`; `RetryRequest`; `Error::peer_alert()` for either kind of alert.
- `CertificateVerifier::verify` returns `VerifierError`*. `Connection::verifier_blocks` is true
  for a server as well, if it asks for certificates and its verifier blocks.
- Streams: `transport_error`, `TlsStream::{output_owed, read_past_output}`. `WouldBlock`
  from a write, flush or close can be continued. A write timeout that ends the stream is
  `ConnectionAborted`. `into_parts` refuses a failed stream.
- Key exchange: `HandshakeInfo`, `Connection::handshake_info`, `TlsConnector::on_handshake`,
  `Secured`. Gone: `ConfigBuilder::preferred_key_exchange_group`,
  `ConfigError::UnsupportedGroup`. `NamedGroup::ALL` sets no default, and a suite list for one
  version turns the other off.
- Issuers: `IssuerPolicy`, `issuers` on policies and builders, `TlsConnector::issuer_policy`,
  `CertificatePolicy::with_issuer_policy`, `CertificateReason::P256Issuer`.
- Policies and configurations*, see the table above: `ClientPolicy` with `offer()`,
  `ServerPolicy`, `Offer`, `PolicySetting`, `SignaturePolicy::private`,
  `ConfigError::{NotInProfile, NoUsableVersions}`; `ClientConfig`, `ClientConfigBuilder`,
  `ServerConfig` and `ServerConfigBuilder` in place of `Config` and `ConfigBuilder`;
  `ClientConfig::offer`; `Identity::{with_signer, chain, is_external}`;
  `TlsConnector::with_policy`.
- Stapling: `peer_ocsp_response(index)`, `PeerCertificates::ocsp_response(index)`,
  `PeerCertificates::stapled_crl`, `ClientConfigBuilder::request_stapled_crl`, off by default;
  `AlertDescription::BadCertificateStatusResponse`.
- Signatures: `find_by_tls_scheme(version, usage, scheme)`; `SignaturePolicy::permits` needs a
  key; `SignaturePolicy::{admit_key, key_from_spki}` need a `Use`;
  `SignaturePolicy::{min_ec_bits, with_min_ec_bits}`, `SignatureAlgorithm::tls_schemes` and
  `HashId::registry_id` are gone; key update counts are `u64`. `RngError` is
  `#[non_exhaustive]`.
- `Skipped::reason` is a `SkipReason`. Reading and building a CRL fails with a `CrlError`
  in place of `x509::Error`: `CertificateRevocationList::{from_der, from_pem, entries}`,
  `CrlBuilder::sign`, `PreparedCrl::finish`, and `StoreError::Crl` holds one.
- `RootCertStore::configured()` is `NotFound` with no root feature on.

### straumr-http-core

- `InvalidHead` and `UsageError::InvalidHead`, with 19 variants of `InvalidState` moved there.
- `h2::conn`: `ResponsePlan` from `ServerConn::send_headers`; `Event::Reset { stream, cause,
  unprocessed }`; `ResetCause` in place of `ResetOrigin`; `Violation::GoAwayRaised`;
  `Malformed` is an `Error`.
- `Status::allows_body` is gone, and a 205 with content is refused.
- `HeaderMapError` and `ReservedHeader` are non-exhaustive.
- `Debug` shows no targets, values or payloads.

### straumr-http

- `ErrorKind`*, non-exhaustive. Gone: `NotSent`, `OriginLimit`, `Refused`*, `Redirect`*,
  `RedirectAfterDispatch`, `Upload`*, `Spawn`, `RandomUnavailable`. New: `Limit(LimitKind)`*,
  `Local(LocalKind)`, `PoolFull(PoolLimit)`, `ConnectionClosed`, `GoAway(code)`, `Io`,
  `TlsSetup`, `ProxyCertificate`, `RequestBody`, `UploadCutShort`, and `Socks(SocksReply)` with
  the version. `OriginCertificate` has no payload*. `Reset` is only the peer's.
- `Error`*: `dispatch()` is an `Option`*. New: `unprocessed`, `is_timeout`,
  `connection_reused`, `tls`, `from_tls`, `from_stream`, `from_dial`, `with_tls`,
  `with_plain_source`, `at_stage`, `of_own_limit`, `of_deadline`; `ErrorKind::{of_tls, of_dial}`.
  Gone: `with_connect_source`. `From<io::Error>` gives back an `Error` that it holds, and
  otherwise `Io`. `Display` is a sentence without
  the cause.
- `ConnectStage::Tcp` is `Dial`, and `Pool` is new. A total timeout can have a stage.
- Reasons as sources: `SafeDebug`, `InvalidRequest`, `BodyMismatch`, `DecodeError`,
  `InvalidJson`, `JsonFault`, `ResumeError`, `InvalidSetting::setting`.
- `ErrorKind::origin_tls` is gone. `ConnectStage` and `RedirectRefusal` are non-exhaustive.
  The field of `InvalidSetting` is private. `From<u8>` is on `Socks4Reply` and `Socks5Reply`
  and no longer on `SocksReply`.
- `RedirectRefusal` gains `TooManyRedirects`, `Downgrade`, `InvalidLocation`, `Inadmissible`.
- Connectors: `Transport` gains `tls_peer` and `origin_handshake`; `Target::origin_session` and
  `OriginSession::open` in place of `Target::origin`; `ForwardProxy::response` takes a
  `Dispatch`*; `Resolve` yields `DialError`.
- `SocksReply` is `V4(Socks4Reply)` or `V5(Socks5Reply)`, and its former variants are in those
  two, `RequestRejected` as `Socks4Reply::Rejected`. It has `version()` and `code()`.
- Dialling: `socket::Wait::Peer { all_tried }`; `socket::DialError::{Silent, lookup, io}`; `DialError::source()` is the
  `io::Error`, where there is one.
- TLS: `TlsPolicy::client` returns a `TlsSession` with `open` and `into_connection`; `TlsPeer`; `TlsPolicy::handshake` and
  `tls::certificate_rejection` are gone; `UnofferedProtocol`; `TlsPolicy::{with_issuer_policy, with_client_policy}`; `PolicyBesideFactory`.
- `Response::handshake`. A response as a reader never says `TimedOut`, and one that failed
  stays failed.

### straumr-proxy

- `ConnectError`, `FailedRoute`, `RouteTaken`, `ProxyAddress`, `Proxy::address`, and
  `{route, earlier}` on `Tunnel` and `BlockingTunnel`. `connect`, `connect_blocking`, `connect_tokio` and `check` give a
  `ConnectError`, `on_failure` hears one, and it is the source of the errors of
  `HttpConnector`*.
- `Error`*: `Dial { target, step, source }` in place of `OriginDial`, `ProxyDial`,
  `ProxyNoRoute` and `LocalSocket`; `Timeout { step, limit, shared_out }`;
  `AuthenticationRejected { remembered }`*; `Socks(SocksReply)`; new `OriginTlsSetup`,
  `LoginProvider`, `LoginDenied`, `NotReady`, and `tls()`;
  `SettingsProgram { program }` holds a `SettingsHelper`;
  `UnsupportedFeature::NoWindowsIdentity` is gone. With them
  `DialTarget`, `DialStep`, `ConnectStep`, `TimeLimit`, `SettingsHelper`.
- `Step::{Flush, Login}`*, with `Handshake::{flushed, log_in}`.
- Providers: `LoginProvider::start` and `Exchange::step` fail with a `LoginError`; `LoginProvider::uses_credentials` and `Exchange::proof` are required;
  `Proof`; on Windows `SspiFailure` and `SspiOperation`.
- PAC and settings: `NativePacFailure::{CfNetwork, CfNetworkWait}`, `NativeErrorDomain`,
  `PacFailureCause::Discovery(WpadFailure)`, `SettingsProgramFailure::Exit`,
  `ScriptFailure::{Engine, Limit, WorkerStart}`, `Invariant::LoginPlan`.
- `LoginScheme` is non-exhaustive.
- `HttpConnector::refusals_as_responses`.
- `ResolverBuilder::settings_reader` and `SystemSettings::read` have a `&Cutoff` where they had a
  `Duration`.
- `Clock`, `Cutoff`, `Sleep`, `SystemClock`, `DialError`, `TlsPeer` and the three SOCKS replies
  can be had from here as well.

### straumr-ws

- `Error::Io`* holds an `Arc<io::Error>`, and `DialError::Io` an HTTP error. `is_timeout()` is
  false once a timeout has ended the connection.
- `DialError::{TlsSetup, Timeout { stage, source }}`; `tls()` on both errors; `tls_peer()` and
  `handshake()` on the dialled streams.
- A dialled blocking stream says `WouldBlock` for a write, flush or shutdown whose time is up.
- `CallRefusal` is non-exhaustive.
- Every `Display` leaves the cause to `source()`. `WsUrl` prints no query in `Debug`.

### straumr-time

- `over(io::Error)`.

### straumr-diagnostics

- `CertificateRejection` gains `NameMismatch`, `Missing`, `StapledCrl`, `Verifier`,
  `OcspResponse` and `P256Issuer`; `ProxyRouteFailure::NoRoute`; `SocksRefusal { version, code }`.
  Three events of what straumr-tls lost are gone. `enabled()` sees loggers that take warnings
  only.

### straumr-server, not used by bifrost

- `BodyError`, `Cancelled`, `FailureCause`, `ListenerEvent` and `Phase` are at the root. New:
  `UploadLimit`, `ContentError`, `Format`, `ConnectionError`, `EventSink`.
- `BodyError` is `Clone`, with `Timeout(UploadLimit)`, `Io(Arc<io::Error>)`, `Content`,
  `Unavailable`, `NoThread`. What reads a body or a multipart form returns it.
- `FailureCause` gains `Application`, `Content` and `Tls`, and `ListenerEvent` changed.
  `Cancelled` and `UploadLimit` are non-exhaustive.
- `Reply`: `timed_out`, `upload_failure`, `filter_body` with `BodyFilter`, `without_header`;
  `request_failure` and `web::RequestFailure` are gone. `App::{route, layer, sync_route}` take
  `Into<Reply>`. A `Reply` can be made from a `BodyError`, and from a `Result` of whatever a
  reply can be made from.
- `runtime::Server::with_events`, `AdmissionStats::dropped_events`. All three
  `serve_connection`, of `blocking`, `web` and `web::runtime`, take an `EventSink` as well, before
  the handler or as the last argument, and return a `ConnectionError`, as `App::exchange` does.
- `forwarded::WalkError` is an `Error`, `Copy` and non-exhaustive.
- `tls::{IdentityError, IdentityField}`; `Acceptor::private`; `Acceptor::with_config` takes a
  `ServerConfig`; `From<tls::Identity>` for the identity of straumr-tls;
  `tls::Info::handshake` in place of `version` and `cipher_suite`. Clients with only P-256 key exchange are refused.

### straumr-sftp, not used by bifrost

- `Error` is `Clone`, with `InvalidConfig(InvalidConfig)`, `Spawn { source }`, `Unconfirmed`,
  `PartialWrite`, `Unsettled`, `NotReady`, `Internal`, `TimedOut { limit, failure }`,
  `Protocol(Violation)`, `Local { operation, source }`, `LocalFile`, `UnsafeName` and a
  `Status.message` that is a `ForeignText`. New types: `InvalidConfig`, `Setting`,
  `SettingFault`, `RequiredBy`, `Mutation`, `Outcome`, `DroppedChange`, `DroppedChanges`,
  `Violation`, `LocalOp`, `IoCause`, `ForeignText`.
- `Spawn` no longer has the program, and `WorkerSpawn` holds an `IoCause`.
- `take_dropped_changes`; `close` can fail with `Unsettled`; Tokio's `close_file` closes the
  file even if its future is never polled; `tokio::local_file_at_rest(path)`; `UploadCheckpoint::resume(path, offset, created)`
  and private fields, read with `path()`, `offset()` and `created()`.
- `Failure::message` is a `ForeignText`, and `PipeFailure` has `source: IoCause` in place of
  `kind` and `os_code`. Neither can be compared any more, nor `PipeFailure` copied. `Op`, `PipeOp`, `Timeout`, `Change`, `Limit`, `Capability`, `Failure`,
  `PipeFailure` and `InterruptedUpload` are non-exhaustive. `SessionOptions` has no
  `PartialEq` and `Eq`.
- `SessionOptions::clock` is an `Option<Arc<dyn Clock>>`, and `set_deadline` takes a
  `Duration` where it had an `Option<Instant>`. `Clock` and `Sleep` can be had from here, and
  `tokio::TokioClock`. New `Capability::OpenFileTimes`.
