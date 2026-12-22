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
  - `Identity::check_key_matches_leaf` gives a `ConfigError`, and
    `NativeRoots::source_error` a `RootsError`. `TlsError::config` takes both.
  - `TlsError::handshake` uses `tls::Error::of`. `protocol` keeps the certificate's
    reason, and an unavailable verifier is not `Certificate`.
  - `ChainOnly` calls `Config::verify_server_path`, which is gone, reads `peer.chain`,
    which is private, and answers with an alert where a `VerifierError` is wanted. It can
    go: `ConfigBuilder::dangerously_accept_invalid_hostnames` with the intended roots
    installed does the same and keeps the reason of a refusal. It works with
    `system_trust` as well, so the refusal of `invalid_names` on Windows and macOS is a
    choice now and no necessity.
  - The error of explicit roots is typed. `tls/tests.rs` builds a textual one, and calls
    `Config::verify_server_path` too: the method is on `CertificatePolicy` now and takes a
    time.
- `crates/net/src/proxy.rs`: `establish_connect` drives `Handshake` itself, whose errors are
  still `straumr_proxy::Error`, and `tunnel_error` translates them. Its arm for
  `AuthenticationRejected` needs `{ .. }`. The loop over `Step` has two more: `Flush`, answered with
  `flushed()` after the stream was flushed and before anything is read, and `Login`,
  answered with `log_in()`. `Send` needs no flush of its own any more. Tests that feed a reply by hand need both. `Error::NotReady`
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
  compiles. `TlsPolicy::client` returns a `TlsSession`, with `open` for the handshake,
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

## Every public API change since `e1bf72e`

Those marked with * are used by bifrost, by a search for the names. The list was made from
the ledger of the swarm and compared with the public names in the sources of both states. A
comparison of names does not see every changed field, signature or trait, so the compiler can
still find one that is not here. Variants of a new type are not listed one by one.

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
  SignerKey, KeyShareNotOffered, NoUsableSignatureSchemes, StapledCrl, StaplesTooLarge}`,
  `OcspCheckError::{Unsuccessful, ResponderId}`, `RngError::HostUnwritten(rng::Unwritten)`.
- `CertificateVerifier::verify` returns `VerifierError`*. `try_identity`, `try_private_key`
  and `check_key_matches_leaf`* return `ConfigError`.
- Streams: `transport_error`, `TlsStream::{output_owed, read_past_output}`. `WouldBlock`
  from a write, flush or close can be continued. A write timeout that ends the stream is
  `ConnectionAborted`. `into_parts` refuses a failed stream.
- Key exchange: `HandshakeInfo`, `Connection::handshake_info`, `TlsConnector::on_handshake`,
  `Secured`. Gone: `ConfigBuilder::preferred_key_exchange_group`,
  `ConfigError::UnsupportedGroup`. `NamedGroup::ALL` sets no default, `key_shares(&[])` sends
  none, and a suite list for one version turns the other off.
- Issuers: `IssuerPolicy`, `ConfigBuilder::issuer_policy`, `TlsConnector::issuer_policy`,
  `CertificatePolicy::with_issuer_policy`, `CertificateReason::P256Issuer`.
- Policies: `ClientPolicy` with `offer()`, `Offer`, `PolicySetting`, `SignaturePolicy::private`,
  `ConfigError::{NotInProfile, NoUsableVersions}`. No configuration takes a
  `ClientPolicy` yet.
- Stapling: `peer_ocsp_response(index)`, `PeerCertificates::ocsp_response(index)`,
  `PeerCertificates::stapled_crl`, `ConfigBuilder::request_stapled_crl`, off by default;
  `AlertDescription::BadCertificateStatusResponse`.
- Signatures: `find_by_tls_scheme(version, usage, scheme)`; `SignaturePolicy::permits` needs a
  key; `SignaturePolicy::{admit_key, key_from_spki}` need a `Use`;
  `SignaturePolicy::{min_ec_bits, with_min_ec_bits}`, `SignatureAlgorithm::tls_schemes` and
  `HashId::registry_id` are gone; key update counts are `u64`. `RngError` is
  `#[non_exhaustive]`.
- `Skipped::reason` is a `SkipReason`. Reading and building a CRL fails with a `CrlError`
  in place of `x509::Error`.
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
- Dialling: `socket::DialError::{Silent, lookup, io}`; `DialError::source()` is the
  `io::Error`, where there is one.
- TLS: `TlsPolicy::client` returns a `TlsSession` with `open` and `into_connection`; `TlsPeer`; `TlsPolicy::handshake` and
  `tls::certificate_rejection` are gone; `UnofferedProtocol`; `TlsPolicy::with_issuer_policy`.
- `Response::handshake`. A response as a reader never says `TimedOut`, and one that failed
  stays failed.

### straumr-proxy

- `ConnectError`, `FailedRoute`, `RouteTaken`, `ProxyAddress`, `Proxy::address`, and
  `{route, earlier}` on `Tunnel` and `BlockingTunnel`. `connect` and `check` give a
  `ConnectError`, `on_failure` hears one, and it is the source of the errors of
  `HttpConnector`*.
- `Error`*: `Dial { target, step, source }` in place of `OriginDial`, `ProxyDial`,
  `ProxyNoRoute` and `LocalSocket`; `Timeout { step, limit, shared_out }`;
  `AuthenticationRejected { remembered }`*; `Socks(SocksReply)`; new `OriginTlsSetup`,
  `LoginProvider`, `LoginDenied`, `NotReady`, and `tls()`; `NoWindowsIdentity` is gone. With them
  `DialTarget`, `DialStep`, `ConnectStep`, `TimeLimit`, `SettingsHelper`.
- `Step::{Flush, Login}`*, with `Handshake::{flushed, log_in}`.
- Providers: `LoginError`; `LoginProvider::uses_credentials` and `Exchange::proof` are required;
  `Proof`; on Windows `SspiFailure` and `SspiOperation`.
- PAC and settings: `NativePacFailure::{CfNetwork, CfNetworkWait}`, `NativeErrorDomain`,
  `PacFailureCause::Discovery(WpadFailure)`, `SettingsProgramFailure::Exit`.
- `LoginScheme` is non-exhaustive.
- `HttpConnector::refusals_as_responses`.
- The readers of settings take a `Cutoff`.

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
- `runtime::Server::with_events`. `serve_connection` and `App::exchange` return a
  `ConnectionError`.
- `tls::{IdentityError, IdentityField}`; `tls::Info::handshake` in place of `version` and
  `cipher_suite`. Clients with only P-256 key exchange are refused.

### straumr-sftp, not used by bifrost

- `Error` is `Clone`, with `InvalidConfig(InvalidConfig)`, `Spawn { source }`, `Unconfirmed`,
  `PartialWrite`, `Unsettled`, `NotReady`, `Internal`, `TimedOut { limit, failure }`,
  `Protocol(Violation)`, `Local { operation, source }`, `LocalFile`, `UnsafeName` and a
  `Status.message` that is a `ForeignText`. New types: `InvalidConfig`, `Setting`,
  `SettingFault`, `RequiredBy`, `Mutation`, `Outcome`, `DroppedChange`, `DroppedChanges`,
  `Violation`, `LocalOp`, `IoCause`, `ForeignText`.
- `take_dropped_changes`; `close` can fail with `Unsettled`; Tokio's `close_file` returns a
  future; `tokio::local_file_at_rest(path)`; `UploadCheckpoint::resume(path, offset, created)`
  and private fields.
- `Failure::message` is a `ForeignText`, and `PipeFailure` has `source: IoCause` in place of
  `kind` and `os_code`. `Op`, `PipeOp`, `Timeout`, `Change`, `Limit`, `Capability`, `Failure`,
  `PipeFailure` and `InterruptedUpload` are non-exhaustive. `SessionOptions` has no
  `PartialEq` and `Eq`.
- `SessionOptions::clock` is an `Option<Arc<dyn Clock>>`, and `set_deadline` takes a
  `Duration`.
