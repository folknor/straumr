# Moving bifrost to the straumr of this tree

bifrost builds against this tree by path (`../straumr/crates/...`), and does not compile
against it as it is now. This has what has to change there, and every public API change
since `e1bf72e`, as the difference between then and now. From reading both sides,
bifrost at `47e7883a`; nothing was built. Nothing it waits for before it can build is still
open here; a release of bifrost needs straumr on crates.io (straumr#3). Whoever
has already moved to an earlier state of this tree finds the old names under
[For those who are at `3f9adbe`](#for-those-who-are-at-3f9adbe).

## What has to change, by file

- `Cargo.toml`: the five requirements on straumr are `0.0.1` and no longer `0.1.0`. Before that
  Cargo refuses to build at all (bifrost#38). For 0.0.x every version counts as breaking, so
  they always go up together.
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
    stays separate. `RejectingProxy` in the tests implements `ForwardProxy` and now needs
    two traits: its `authorize(self: Box<Self>, ..)` returns `Ok(PreparedForward { header,
    exchange: self })` with the header that `authorization` gave, and `before_write` and
    `response` go to an `impl ForwardExchange`. `response` takes `self: Box<Self>` and has a
    third parameter, the `Dispatch` of the request's head.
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
    `Identity::from_pem` goes too. The wildcard arm stays, for X25519
    and ML-DSA: the public policy that bifrost has permits no ML-DSA. This is where the
    compiler stops first (bifrost#37). Most of the points below keep the file from compiling
    too.
  - `Error::is_certificate_error` is gone: `source.certificate().is_some()` in
    `protocol`.
  - `Identity::from_pem`: `tls::Identity::new(certs, key)` does the check itself and gives a
    `ConfigError`, so the call of `check_key_matches_leaf` goes. `NativeRoots::source_error`
    is a `RootsError`. `TlsError::config` takes both.
  - `build_with_native_roots`: `ClientConfig::builder(policy)` stands for `Config::builder()`,
    without `os_rng`. `min_version` moves into the policy: `ClientPolicy::public()` for
    TLS 1.2 and up, and `ClientPolicy::public().tls13_only()` for `Tlsv13`.
    `replace_identity(id)` is `identity(id)`. `TlsConnector`, which is bifrost's own type, holds a
    `ClientConfig`, client identity included. The `TlsConnector` of straumr-tls is for ureq,
    refuses identities and has nothing to do with it. The rest of the builder is as it was.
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
  - A key in a device would fail with `Error::SignerFailed`, about this side. Its `source()` can
    hold a TLS error of another connection, so nobody may look for a certificate or an alert in
    there. `tls::Error::of`, `certificate` and `peer_alert` do not.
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
  more ALPN protocols than it is asked to, and its configuration has to name the server it was
  asked for, or the dial fails with `WrongServerName`. That of bifrost does both. `tls::certificate_rejection` is gone, for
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
- An unreadable or refused stapled OCSP response rules out every path with its certificate,
  and the server is refused if no other path holds. A pin on a leaf that a CA issued belongs in
  a store of its own: beside other CAs, a server that staples is refused unless the store also
  has the CA of the leaf.
- The rule that refuses P-256 keys of authorities is off by default (straumr#4 has the
  dates). `IssuerPolicy` turns it on, and a private authority with such a key has to be
  named in it by then.
- A server that has nothing but a P-521 key is refused. Over TLS 1.2 a client certificate is
  sent only if the server listed the algorithms its chain is signed with. Self-signed ones are
  exempt.
- With system trust on Windows and macOS, a path with a key or a signature that the
  built-in check would refuse, such as SHA-1 or RSA below 2048 bits, is refused as well.
- A proxy password that was refused is not sent again. Neither is one whose renewed Digest
  nonce was called stale, unless a Digest answer already under way still succeeds. `ProxyConnector` in `wire.rs` is made anew for each dial and so remembers
  nothing: the memory stays with bifrost's own latch.
- A proxy setting with an `@` behind the authority is refused, and `Net::new` with it. That is
  what a password with a `/`, `?` or `#` looks like that was not percent-encoded.
- A `TRACE` request with a body or with credentials (`Authorization`, `Cookie`,
  `Proxy-Authorization`) is `Invalid`.
- A write to a TLS stream that times out ends the connection. After a failed write an
  asynchronous read still gives what the transport has at that moment, such as an early
  answer, and does not wait for more.

- A client certificate whose key the policy does not permit, such as P-521, fails when the
  configuration is built and no longer in the handshake. So does one whose chain shows issuers
  that the permitted signatures do not cover, and no way around them. A chain with a certificate
  that cannot be read or is signed with SHA-1, but for a self-signed one, and a leaf that may not
  sign, fail in `Identity::new` and `Identity::with_signer`.
- A panic in a certificate verifier that blocks goes on in the task that runs the handshake,
  where that task used to wait for ever. If the handshake was given up, it ends on the
  verifier's thread.

## Versions of other crates

Each requirement of straumr on a crate from the registry is now the version it was tested
with, as the oldest that will do. Newer compatible ones are fine. If a lock file has an older
one, or a manifest pins one, `cargo update` or a new pin is needed. bifrost's manifest permits
them all. Its local lock file has tokio 1.54.1, socket2 0.6.5 and rustix 1.1.6, and needs
1.55.0, 0.6.7 and 1.1.7.

## Every TLS setting that changed, and what stands for it

For all projects. There is one policy for each role, which starts from a profile and can only be
narrowed, but for its rule on issuers, and one configuration for each role. By default a client now
offers X25519MLKEM768, P-384, X25519 and P-256 in that order, with shares for the first two.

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
| `has_handshake_signer()` | `is_external()` of the `Identity`, which `ServerConfig::identity()` gives. It is true for a manual `SigningKey::External` too. For a client, `ClientConfig::check_automatic_signing()` tells the two apart |
| `min_version(TLSv1_3)` for an external key | nothing: TLS 1.2 is off by itself |
| `roots`, `server_name`, `system_trust`, `platform_verifier` and `dangerously_accept_invalid_*` | the same, on the builder of a client alone |
| `client_auth`, `stapled_crl`, `stapled_ocsp_response` | the same, on the builder of a server alone |
| `clock`, `rng`, `crls`, `verification_time`, `alpn`, `record_size_limit`, `require_extended_master_secret`, `key_log`, `certificate_verifier` | the same, on both |
| `Config::default()` | none: a server needs an identity |
| `entropy_source()` as an `Option` | a reference, since `build` fails without one |
| `Connection::server(&config)?` | `Connection::server(&config)`, which cannot fail |
| `TlsPolicy::custom` with a `Config` | with a `ClientConfig` and a policy of its own |
| a TLS setting in straumr-http, short of a factory | `TlsPolicy::with_client_policy(policy)`; not beside `custom` |
| any setting of the ureq connector | `TlsConnector::new(&config)?`, with a built `ClientConfig` |
| `Acceptor::with_config(&config, identity)` | `Acceptor::with_config(&server_config)`, with the identity in it |
| a listener for our own clients | `Acceptor::private(identity)` |

Settings that go together badly are now refused by `build`: `h2` in the ALPN list of a client that
offers TLS 1.2 without P-256 or without `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`; the private
profile with certificates or names unchecked, Extended Master Secret off, `SystemTrust` on
Windows and macOS or a `platform_verifier`; those two with `no_256_bit_authentication()` or a
higher `min_rsa_bits`; an identity whose chain only has ways over issuers that the permitted signatures do not cover.
A `certificate_verifier` is a second judgement and goes with every policy, but not beside a
`platform_verifier` or `SystemTrust` on Windows and macOS.

What else is different:

- A server never chooses `h2` over TLS 1.2.
- A server that only serves TLS 1.3 tells a TLS 1.2 client `protocol_version`, where it was
  `handshake_failure`.
- What this crate generates, `Certificate::loopback_server` and `Identity::self_signed` of
  straumr-server, has a P-384 key and no longer one on P-256.

## Every public API change since `e1bf72e`

Of the nine crates that get published. Those marked with * are used by bifrost, by a search for
the names. Up to `3f9adbe` the list was held against a
comparison of what rustdoc says of it and of `e1bf72e` on Linux with every feature: names,
fields, signatures and implemented traits. What only types of Windows and macOS have is not in
that. From there on it is from reading the changes of the sources, on all platforms. Variants of a new type are not listed one by one.
What changed after `6e395cf`, in the review of defects before the release, has a section of its own
and was not held against rustdoc, so something can be missing there.

### Since `6e395cf`

bifrost needs none of these to compile, but for what changed around `ForwardProxy`, in its tests.

- straumr-tls
  - `x509`, `ec` and `rsa` have `Error::Decryption(pbes2::Error)` for an encrypted key that was not
    opened. A wrong password was `Malformed`. `pbes2::Error` is `Clone` and `Copy` and gains `Entropy`.
  - `Certificate::issue*`, `self_signed*` and `prepare`, and `CertificationRequest::create*`,
    refuse an identity that could not be used.
  - `OcspRequestBuilder::random_nonce` needs a `CryptoRng` and returns a `Result`, and so do
    `serialize_sct_list` and `Sct::{to_bytes, signed_data_for_x509, signed_data_for_precert}`.
    `SctVerification::Malformed`, `DnsSubtree::Invalid`, `HostSubtree::Invalid` and
    `pbkdf2::Error::EmptyOutput` are new.
  - `PssSpec::sign`, `sign_pkcs1v15_with_rng`, `pbes2::{encrypt, encrypt_pem}` and
    `to_pkcs8_{der, pem}_encrypted` of the RSA and EC keys need a `CryptoRng`.
  - `RngCore` has only `try_fill_bytes`, which an implementation has to write. `fill_bytes`,
    `next_u32` and `next_u64` are gone. Likewise `tls::EntropySource` has only `try_fill`, and
    `fill` is gone.
  - `rsa::Ps256Verifier`, `Ps256Signer::{new, public_key}` and its `Debug`, and
    `BoxedRsaPrivateKey::try_generate`.
  - `HandshakeSigner::is_local`, false unless a signer says otherwise. `Identity::is_external` is
    false for a signer that is local.
  - While a signer works, an asynchronous `TlsStream` hears the peer give up, ends the handshake with
    that and drops the `SignOp`. Its methods, its drop and `start_sign` must not wait. For threads there is
    `TlsStream::new_awaiting`, with `SignerWait` and `Awaited`. A client whose Finished waited for a
    signature answers a `KeyUpdate` only with its next data.
  - `TlsStream::end_before_answer`, for asynchronous reads that give the end of a TLS 1.2 stream at
    once. `ServerConfig::check_automatic_signing`.
  - An empty entry in a chain is `ConfigError::IdentityCertificate` with its index, and no longer
    `IdentityChainEmpty`. `ClientConfig::server_name`. The exporter of TLS 1.3 refuses an empty label.
  - `RootCertStore::add_webpki_roots` returns `WebpkiRoots`, with the count in `loaded` and what was
    left out in `skipped`, each a `SkippedRoot`. straumr-diagnostics has `TlsBundledRootsSkipped`.
  - `x509::Error::{LimitExceeded(ParseLimit), UnsupportedName}`, for a certificate or CRL that goes
    beyond what is read, in place of `Malformed`. `Certificate::check_well_formed` checks more, and a
    name can have an `x500UniqueIdentifier` that is a BIT STRING.
  - `x509::Name` is a name exactly as it is encoded. `subject()` and `issuer()` of `Certificate`,
    `CertificationRequest` and `CertificateRevocationList` give it in place of a
    `DistinguishedName`, and `subject_alt_directory_names` and `NameSubtrees::directory` in place of
    the DER. `attributes()` and `rdns()` list all of it, as `NameAttribute` and `NameValue`. Where
    a certificate, a request or a CRL is made, a name is `&dyn ToName`, which is a `Name` or a
    `DistinguishedName`. `CrlBuilder::new` returns a `Result`, `GeneralName::DirectoryName` holds a
    `Name`, and `CertificateRevocationList::issuer_der` is gone: use `issuer()?.to_der()`.
  - A server name can have an underscore, as in `mail_internal.example`, which was
    `ConfigError::InvalidServerName` (straumr#34).
  - ureq: `UreqFailure::{of, of_body}` tell which layer failed under a call. Where TLS or the
    connection under it fails, `TlsConnector` gives a `ureq::Error::Other` in place of an
    `Error::Io`, which only `UreqFailure` reads: `tls::Error::of` and `transport_error` have
    nothing to look at any more (straumr#51).
- straumr-http: `tls::WrongServerName`, `InvalidRequest::{TraceBody, TraceCredentials}`. A key of
  `Config::addresses` that no URL can have is an invalid setting. An empty body with a
  `Content-Encoding` is an empty body and no longer an error. An error of making a request, from
  `Request`, `Multipart` or `resume`, has `dispatch()` `NotSent` and is `unprocessed()`.
  `From<io::Error>` gives an `Error` that is `unprocessed()` back only as the source of an `Io`.
  `ForwardProxy`* has one method, `authorize`, in place of `authorization` and
  `try_authorization`. It consumes the proxy and returns a `Result` with a `PreparedForward`: the
  header and a `ForwardExchange`*, which has `before_write` and `response`.
- straumr-http-core: `PeerError::ConnectBody`, `UsageError::TraceCredential`,
  `ServerConn::progress_with`, `PreparedResponse::close`,
  `Response::upgrade_required`, `fields::trace_credential`, and `InvalidState::UpgradeNeeds101Or426`
  in place of `UpgradeNeeds101`. `ClientConn::send_request` refuses a CONNECT with a body.
- straumr-proxy: `Error::DigestCountExhausted`, `SocksViolation::Reserved`, and
  `ProxySlot::Proxies(Vec<Proxy>)` in place of `Set` and `Unset`.
- straumr-ws: `CallRefusal::PreparedFrameTooLarge`, `WsError::ReplyMaskUnavailable`.
- straumr-server: `Stub::calls` returns a `Vec<Arc<Call>>`. `Request::query` fails with a
  `ContentError`, whose `Format::Query` is new. A name that looks like a short name of Windows
  (`a~1.txt`) is a 404 on every system. `tls::Acceptor::with_config` takes a key in a device, behind
  a `HandshakeSigner`, on every listener.
- straumr-sftp: `PipeOp::ShutdownInput`. As an `io::Error`, a local `Interrupted` or `WouldBlock` is
  `Other`.
- straumr-time: `poll_stream` and `ended_by`, the timeout behind an error that `over` has made.
- straumr-time, feature `socket`: `TimedSocket`, a `TcpStream` or `UnixStream` for blocking code
  whose timeouts hold whatever signals come. A `BlockingTunnel` consists of it: its timeouts are
  set with `set_read_timeout` and `set_write_timeout` of its own, `socket()` gives a `&TimedSocket`
  and `into_tcp()` a `TimedSocket`. `straumr_ws::blocking::accept_until` and `connect_until`
  replace `accept_tcp_until` and `connect_tcp_until`, and take and return one.
- A connection that the system has given up is `ConnectionAborted`, where it was `TimedOut`, from an
  asynchronous `TlsStream`, the sockets of straumr-http, a `Tunnel` and a `BlockingTunnel`, and the
  openings of a WebSocket. `transport_error` and `ended_by` find the timeout.
- `Debug` shows lengths in place of contents for the `Message`, `Event` and `CloseFrame` of
  straumr-ws, for big integers and for SFTP data. A failed `assert_eq!` on them shows no more.
- `InvalidLimit` of straumr-http-core and `SspiFailure` of straumr-proxy are non-exhaustive.
  `NativePacFailure::CfNetworkThread` is new.
- The Tokio servers of straumr-server report what they cut off at the end of `drain_timeout`, as
  `Cancelled::DrainExpired`.

### For those who are at `3f9adbe`

What changed since, by the old name. The entries themselves are below.

| Name | Entry |
|---|---|
| `TlsConnector::{default, with_roots, with_policy, issuer_policy, with_system_trust, with_platform_verifier, require_extended_master_secret, dangerously_accept_invalid_*}` | straumr-tls, ureq |
| `ConfigError::{IdentityLeaf, MissingTrust}`, `Identity::new` | straumr-tls, own certificates and ureq |
| `HandshakeSigner`, `SignOp`, `SigningKey::External`, `InappropriateState` from `drive()` | straumr-tls, signers |
| `UnexpectedMessage` from a server or `ClientHelloPeeker` for an alert | straumr-tls, alert in place of a ClientHello |
| `MlKem768DecapsKey: Clone`, `CurveId::order_bits`, `X25519Error` | straumr-tls, primitives |
| `signature_registry::AlgorithmId`, `NamedGroup::ALL`, a refused key usage | straumr-tls, X.509 and groups |
| `Socket::AsyncIo` | straumr-http, dialling |
| `tls::Identity::{from_pem, from_der}` and `IdentityError::field` of straumr-server | straumr-server |
| tokio, socket2, rustix and others | [versions of other crates](#versions-of-other-crates) |

### straumr-tls

- Gone: session resumption, tickets, 0-RTT, external PSKs, raw public keys, export and
  import of connections, and Ed25519*, with their types, builder methods, `Connection`
  methods and errors; `Clock::monotonic`; the module `ec::ed25519`.
- Errors: `Error::Certificate(CertificateError)` with a `CertificateReason` in place of
  nine variants*, and `certificate()` in place of `is_certificate_error`* and
  `certificate_rejection`. New: `Error::of`*, `VerifierUnavailable`, `DisallowedSignature`,
  `OcspRefusal`, `NameForm`, `PathLimit`, `RootsError`*,
  `RootSetting`, `SkipReason`, `ExtraRootError`, `ExtraRootFault`, `PlatformError`,
  `CrlError`, `ConfigError::{IdentityChainEmpty, IdentityCertificate, IdentityKeyMismatch,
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
- Issuers: `IssuerPolicy`, `issuers` on policies and builders,
  `CertificatePolicy::with_issuer_policy`, `CertificateReason::P256Issuer`.
- Policies and configurations*, see the table above: `ClientPolicy` with `offer()`,
  `ServerPolicy`, `Offer`, `PolicySetting`, `SignaturePolicy::private`,
  `ConfigError::{NotInProfile, NoUsableVersions}`; `ClientConfig`, `ClientConfigBuilder`,
  `ServerConfig` and `ServerConfigBuilder` in place of `Config` and `ConfigBuilder`;
  `ClientConfig::offer`; `Identity::{with_signer, chain, is_external}`.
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
- Own certificates: `Identity::new` and `with_signer` refuse a leaf that cannot be read or may not
  sign, another certificate of which cannot be told how it is signed, and one that is signed with
  SHA-1 or older, unless it is shown to be self-signed:
  `ConfigError::{IdentityCertificate { index, cause }, IdentityWeakSignature { index },
  IdentityKeyUsage}`. `build` holds the issuers in the chain to the permitted signatures, not to the
  `IssuerPolicy`, and one good way through the chain is enough:
  `IdentityIssuerNotPermitted { index }`.
- Signers: `SignerFailure`, `Error::{SignerFailed, OwnSignatureInvalid, ManualSignatureRequired}`.
  `HandshakeSigner` and `SignOp` have the signatures they had, but what they return as an error is
  wrapped in a `SignerFailure`, unless it is one already, and is no longer the connection's own. A signature from
  outside is checked before it is sent, and so is one by an RSA key of ours. A signer that fails
  in `drive()`, or a wrong signature, queues `internal_error` for `pop()`, and a `TlsStream`
  sends that. A client sends its certificate only together with its signature, so a server does
  not see whose it did not get. A signer that a `TlsStream` cannot wait for
  is a `SignerFailed` as well, no longer a bare `io::Error`.
  While a client waits for its signature, the server may already send data, key updates or an
  alert. That was `BadRecordMac`. The data can be read once the handshake is complete.
  `SignerFailure::new(cause)`
  converts into an `Error`, its `source()` is the cause, and two are equal only if they are the
  same failure. `drive()` with
  a `SigningKey::External` asks for the signature with an error that leaves the connection
  usable, and `close()` withdraws the request. `ClientConfig::check_automatic_signing`, with
  `ConfigError::ManualSigner`.
- `close()` during a TLS 1.2 handshake ends it: the peer's next handshake message is
  `InappropriateState`, as in TLS 1.3, and is not answered with a flight.
- ureq: `TlsConnector::new(&ClientConfig)` is the only way to make one. Gone from it: `Default`,
  `with_roots`, `with_platform_verifier`, `with_system_trust`, `with_policy`, `issuer_policy`,
  `require_extended_master_secret`, `dangerously_accept_invalid_{certificates, hostnames}`; and
  `ConfigError::MissingTrust`. It refuses an identity (`ConnectorIdentity`) and ALPN other than
  `http/1.1` (`ConnectorAlpn`). What stands for each: `ClientConfig::builder(policy)` for `with_policy`,
  and on that builder `roots`, `platform_verifier`, `system_trust` and `issuers`; the last three
  names of the list are the same there. The roots have to be named: `Default` took
  `RootCertStore::mozilla()` with `webpki-roots` and failed with `MissingTrust` without. A
  configuration without any can be built and trusts nobody. An agent from `agent()` refuses the
  host of an `https` URL that cannot be verified before it is looked up.
- An alert in place of a ClientHello is `AlertReceived` from a server for both versions,
  `peek_client_hello` and `ClientHelloPeeker`, where it was `UnexpectedMessage`. A
  `user_canceled` at warning level is passed over, and too many of them are `PeerFlood`. A
  client that offers both versions has no `negotiated_version()` if it ends before the server
  chose one, and has it if the hello and a refusal came in one read.
- Before a version is chosen a record with more than 16,384 bytes behind its header is
  `RecordOverflow`, also from `peek_client_hello` and `ClientHelloPeeker`. A server for both
  versions queues an alert for a malformed opening, where it could end with nothing to `pop()`.
  An alert of the client still gets no answer.
- If the transport of an asynchronous `TlsStream` panics, the panic goes on, the stream has failed
  in both directions, and a task that waits on the other side is woken. What was decrypted
  before is still read, but not through a splitter whose lock the panic has poisoned, as those
  of tokio and futures-lite.

#### Primitives

- `mlkem`: `MlKem1024DecapsKey`, `MlKem1024EncapsKey` and `MlKem1024Ciphertext` beside those of
  ML-KEM-768, and `BYTES` on all six. The constants of the module stay and are those of
  ML-KEM-768. `MlKem768DecapsKey` is no longer `Clone`. It is wiped as before, by its field, so
  the type itself has no `Drop`.
- `mldsa`, new: `ParameterSet`, `PublicKey`, `PrivateKey` and `Error`, for ML-DSA-44, -65 and -87.
  Keys are made with `try_generate` or `from_seed`, read and written raw and as DER
  (`from_expanded_bytes`, `from_pkcs8_der`, `from_spki_der` and their opposites), and used with
  `try_sign` and `verify`, always with the empty context.
- `ec`: `CurveId::order_bits` is gone, without a replacement: `order_len` is in bytes, which for
  P-521 is not the same. `x25519::X25519Error` is non-exhaustive.

#### X.509 and keys

- `x509::AnyPrivateKey`, `AnyPublicKey`, `CertSigner` and `SignatureAlgId` gain
  `MlDsa`. The descriptor takes a `mldsa::ParameterSet`. The key loaders accept
  RFC 9881 SPKI and PKCS#8, including PEM and encrypted PKCS#8.
  `x509::oid` adds `ID_ML_DSA_44`, `ID_ML_DSA_65` and `ID_ML_DSA_87`.
- `Certificate::loopback_mldsa` and `loopback_mldsa_with_rng` take the set first.
  The latter uses the supplied RNG throughout. ML-DSA issuance with `CertSigner`
  uses OS randomness and can return `x509::Error::Entropy`.
- `signature_registry::AlgorithmId` adds `MlDsa44`, `MlDsa65` and `MlDsa87`
  (`ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87`). Update exhaustive matches.
  Opt in per set with `SignaturePolicy::permit` for offline chain checking.
  ML-DSA key usage is checked for each
  role, including direct and delegated OCSP signatures.
- A certificate with an ML-DSA key must not have a key usage that is not about signing (RFC
  9881). One that has is `CertificateReason::ForbiddenKeyUsage` as the leaf of a peer and
  unusable as an issuer, where the reason can be `RejectedIssuerCandidate` around that. It is
  `ConfigError::IdentityCertificate` in an identity, and is not added to a `RootCertStore`.

#### Groups and signatures of the handshake

- TLS 1.3 adds `NamedGroup::Secp384r1MlKem1024` (`SecP384r1MLKEM1024`, `0x11ed`).
  `NamedGroup::ALL` has five entries. No default changes. Select this group alone with
  `PrivateExchange::Secp384r1MlKem1024` in `ClientPolicy::private_with` and
  `ServerPolicy::private_with`.
  Both ends must agree on one hybrid. The other choice is `PrivateExchange::X25519MlKem768`.
- A well-framed X25519MLKEM768 share of the wrong length now gives `IllegalParameter`
  and alert 47, previously `Decode` and alert 50.
- The second argument to `private_with` is `PrivateAuthentication::{P384, P384OrMlDsa, MlDsa}`.
  Both enums are non-exhaustive. `private()` still selects X25519MLKEM768 and P-384.
  The ML-DSA modes permit all three sets in TLS 1.3. `find_by_tls_scheme` resolves
  their existing code points for both uses in that version only.
- `tls::SigningKey::MlDsa(mldsa::PrivateKey)` signs locally. External devices receive
  the entire CertificateVerify input and return raw signatures. Check the completed
  `HandshakeInfo::peer_signature_scheme` for the actual peer signature.
  A local chain containing ML-DSA or an unreadable subject algorithm disables TLS 1.2.
  The straumr-server identity loaders and rotation accept ML-DSA keys. Use
  `Acceptor::with_config` with an explicit private policy.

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
  `OriginSession::open` in place of `Target::origin`; `ForwardProxy::response`, since moved to
  `ForwardExchange`, takes a `Dispatch`*; `Resolve` yields `DialError`.
- `SocksReply` is `V4(Socks4Reply)` or `V5(Socks5Reply)`, and its former variants are in those
  two, `RequestRejected` as `Socks4Reply::Rejected`. It has `version()` and `code()`.
- `socket::Socket::AsyncIo`, with `blocking`, holds a `socket::AsyncIoStream` and no
  `async_net::TcpStream`. It reads and writes by the traits of futures-io. Nobody else can make
  one or take the inner stream out, so a `Socket` comes from `socket::dial`, and
  `Socket::into_std` gives the socket back.
- Dialling: `socket::Wait::Peer { all_tried }`; `socket::DialError::{Silent, lookup, io}`; `DialError::source()` is the
  `io::Error`, where there is one.
- TLS: `TlsPolicy::client` returns a `TlsSession` with `open` and `into_connection`; `TlsPeer`; `TlsPolicy::handshake` and
  `tls::certificate_rejection` are gone; `UnofferedProtocol`; `TlsPolicy::{with_issuer_policy, with_client_policy}`; `PolicyBesideFactory`.
  A factory whose identity needs a signature by hand fails before the dial, with
  `ConfigError::ManualSigner`.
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
- `ProxyConnector::with_network`, with `Network`, `Lookup`, `Dial`, `Found`, `NetworkStream` and
  `SystemNetwork`. A `Network` whose `lookup` says `Found::ByName` and whose `connect` hands out
  one end of a duplex stream runs the connector of `proxied` as it is, without a socket, in
  place of the test that reads its `Debug`. `UnsupportedFeature::BlockingStream`.
- `ResolverBuilder::settings_reader` and `SystemSettings::read` have a `&Cutoff` where they had a
  `Duration`.
- `Error::KdeSettings` holds a `SettingsFileFailure` where it held an `io::Error`.
  `SettingsProgramFailure::{WorkerStart, Stopped}`; `PacFetchFailure::ReaderCapacity`;
  `WpadFailure::{LeaseDeadline, DomainDeadline, ReaderCapacity}`, and its `Deadline` is gone.
- `Clock`, `Cutoff`, `Sleep`, `SystemClock`, `DialError`, `TlsPeer` and the three SOCKS replies
  can be had from here as well.

### straumr-ws

- `Error::Io`* holds an `Arc<io::Error>`, and `DialError::Io` an HTTP error. `is_timeout()` is
  false once a timeout has ended the connection.
- `DialError::{TlsSetup, Timeout { stage, source }}`; `tls()` on both errors; `tls_peer()` and
  `handshake()` on the dialled streams.
- A dialled blocking stream says `WouldBlock` for a write, flush or shutdown whose time is up.
- `CallRefusal` is non-exhaustive.
- If the stream or the clock of a WebSocket shared by two tasks panics, the other task gets an
  I/O error, where it used to sleep on or to see a clean end.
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
  `tls::Info::handshake` in place of `version` and `cipher_suite`. Clients with only P-256 key
  exchange are refused.
- `tls::Identity::{from_pem, from_der}` refuse a chain with a certificate that cannot be read, or
  that is signed with SHA-1 and not self-signed. `IdentityError::field` has its position.
- `web::Config::on_disconnect` with `web::OnDisconnect::{Ignore, EndReply, EndRequest}`: a quiet
  source of a reply, and on Tokio a pending handler, can end when the client leaves. `Ignore`,
  the default, is what was before.
- `Reply::chunks` and `Reply::sse_chunks` take a `Stream` of pieces. `web::Config::heartbeat`, 15
  seconds, is how often a quiet stream of `Reply::sse`, `Reply::sse_chunks` or `runtime::sse` gets a
  heartbeat from the server. Such a stream was cut off after `silence`. `Duration::MAX` is what was
  before.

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
- `UploadOptions::mode` is an `UploadMode`: `ServerDefault`, `OnCreate(Mode)` or `Exact(Mode)`
  in place of `None` and `Some(mode)`, which was `Exact`. A new file has `0600` until `Exact` sets
  its bits, now also in a direct upload.
- `Sftp::from_command_with_stderr`, in both drivers, leaves the standard error of the process to a
  file of the caller. The `interrupt` of the blocking `from_io` has a thread from the start, so it is
  called however few threads are left at the end. `PipeOp::StartReaper` is gone.
- `Error::HostKey` and `Error::Authentication` are only about the server asked for, before the
  login. A refusal at a jump host is `Error::Connect`, and so is every refusal with OpenSSH before
  8.7 or through a script that does not `exec` its `ssh`. `HostKeyPolicy::AcceptNew` needs no
  temporary directory any more.
