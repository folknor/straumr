# straumr-tls

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository.

Pure-Rust TLS 1.2 and 1.3 client and server with a sans-I/O core. Both roles
are always available. Certificates, trust roots and path validation are those of
[`straumr-pki`](https://github.com/folknor/straumr/blob/main/crates/straumr-pki/README.md), which
this crate exports whole as `straumr_tls::straumr_pki`. So its types need no dependency of
your own, and the features below are those that it takes.

Every connection performs a full handshake and verifies the peer's certificate
afresh: there is no session resumption, no pre-shared keys, no early data, no
raw public keys, and no Ed25519 certificates.

## Moving away from elliptic curves

**What is on its way out.** On 2026-12-30 ODNI, ONCD, NSA, CISA and NIST urged a move to
post-quantum cryptography on an accelerated timeline for prime-field curves other than P-384
and P-521. NIST deprecates P-256 and Ed25519 now and disallows new protection with
them after 2027-12-31. X25519 is not named. We read NIST's rules as already excluding it
where it stands alone, and as allowing it beside ML-KEM. P-384 is an interim choice:
NIST deprecates it after 2028-12-31 and plans a general ban on quantum-vulnerable
public-key algorithms after 2032-12-31.

**What we do by default.** The public TLS profiles prefer X25519MLKEM768, then
SecP384r1MLKEM1024, then P-384. A server accepts no other key exchange. A client also offers
X25519 and P-256 alone, last, because some public servers still have nothing better.
`ClientPolicy::public().no_256_bit_key_exchange()` turns those two off. In our tests
of 2026-12-31 that cost access to github.com, ghcr.io and directory.peppol.eu.

**What is not protected.** Traffic recorded today can be read later if it went over a
curve without ML-KEM and that curve falls. No update repairs that. `hybrid_only()` requires
ML-KEM. It costs the same three hosts, TLS 1.2, and every other peer without a hybrid.
Neither setting changes signatures: both public profiles still accept
P-256 there. Private authentication defaults to P-384. Choose ML-DSA for new private trust
anchors needed beyond 2028. See [transition dates and primary sources](https://github.com/folknor/straumr/blob/main/docs/crypto-transition.md).

## Quick start

```rust,no_run
use straumr_tls::{TlsStream, tls::{ClientConfig, ClientPolicy, Connection, Trust}};
use straumr_host::socket::TimedSocket;
use std::{io::Write, net::TcpStream, time::Duration};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let trust = Trust::configured()?;
    let target = ClientConfig::builder(ClientPolicy::public(), trust)
        .server_name("example.com").alpn(vec![b"http/1.1".to_vec()]).build()?;
    let mut tcp = TimedSocket::new(TcpStream::connect("example.com:443")?)?;
    tcp.set_read_timeout(straumr_base::time::Timeout::After(Duration::from_secs(30)));
    tcp.set_write_timeout(straumr_base::time::Timeout::After(Duration::from_secs(30)));
    let mut tls = TlsStream::new(tcp, Connection::client(&target)?)?;
    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")?;
    std::io::copy(&mut tls, &mut std::io::stdout())?;
    tls.close()?;
    Ok(())
}
```

`Connection::client` takes a `tls::ClientTarget`. The example binds the
name during the build. To share one policy across hosts, omit `server_name`
and call `config.with_server_name(name)` with a parsed `ReferenceName` of
`straumr-pki` for each host. The reusable `ClientConfig` keeps the compiled policy.
`config.unnamed()` fails if verification requires a name.

`TlsStream` wraps any `Read + Write`. The example uses `straumr-base` for
`Timeout` and the `straumr-host/socket` feature for `TimedSocket`, which keeps
blocking timeouts accurate across signals and on Windows. Call `close()`
explicitly before dropping the stream to send `close_notify`; transport EOF
without `close_notify` is reported as `UnexpectedEof` with
`tls::Error::Truncated`.

For a server, build a `tls::Identity` from a leaf-first DER certificate chain
and a `tls::SigningKey`, pass it to `ServerConfig::builder` with a
`ServerPolicy`, and call `Connection::server`. To staple an OCSP response or a CRL,
make a `tls::ServerIdentity` of it first. For tests,
`Certificate::loopback_server` of `straumr_pki::x509` generates a self-signed P-384 pair (and
`loopback_mldsa` generates an ML-DSA pair).

## Features

| Feature | Default | Purpose |
| --- | --- | --- |
| `webpki-roots` | yes | Bundled Mozilla server roots (`RootCertStore::mozilla()`) via `webpki-root-certs`. |
| `public-suffix` | yes | Embedded ICANN Public Suffix List (MPL-2.0 data) so wildcards cannot match multi-label public suffixes such as `*.co.uk`. Without it, only single-label suffixes (`*.com`) are rejected. |
| `native-roots` | no | Adds installed Unix CA bundles and certificate directories to `RootCertStore::configured()`. Outside Unix (including Windows), only `SSL_CERT_FILE` / `SSL_CERT_DIR` apply. |
| `system-trust` | no | `SystemTrust`: CryptoAPI on Windows, Security.framework on macOS, and the installed root bundle elsewhere. |
| `tokio` | no | `TlsStream::new_async` implementing `tokio::io::AsyncRead` and `AsyncWrite`. |
| `futures-io` | no | `TlsStream::new_futures` implementing `futures_io::AsyncRead` and `AsyncWrite` (for `async-io`, `smol`, etc.). |
| `ureq` | no | `TlsConnector` and `UreqFailure` for `ureq` 3.6. |

## Certificate trust

`ClientConfig::builder` takes a `tls::Trust`, which says whom to trust: `Trust::configured`
for the roots of the enabled features, `Trust::roots` for a store of yours, `Trust::system`,
or `Trust::platform_verifier`. A store without a certificate is refused
(`tls::EmptyRoots`). `tls::RootTrust` is for a store with more beside it: CRLs, a fixed time, or a
`certificate_verifier`, which can only add restrictions.

- `RootCertStore::mozilla()` loads the bundled Mozilla roots.
- With `native-roots` or `system-trust`, `RootPlan::from_env().load(&mut store)?` adds the installed
  Unix roots (or those of `SSL_CERT_FILE` / `SSL_CERT_DIR`) to a store.
- `RootCertStore::configured()?` combines `webpki-roots` and `native-roots`
  as enabled. Selecting `system-trust` alone adds no roots to this store. It fails if
  none yields a usable root, and also if installed roots are asked for and cannot
  be read, even with the Mozilla roots enabled.
- `RootCertStore::new()` starts empty; use `add_pem` / `add_der` for private
  CAs or exact certificate pins, and `add_all_pem` for a PEM text with several.

`RootCertStore` does not consult the Windows certificate store or the macOS
keychain. Enable `system-trust` and use `SystemTrust` to delegate to the
machine's trust store on every platform:

```rust
use straumr_tls::straumr_pki::SystemTrust;
use straumr_tls::tls::{ClientConfig, ClientPolicy, Trust};

fn config() -> Result<ClientConfig, Box<dyn std::error::Error>> {
    let trust = Trust::system(&SystemTrust::new()?); // or with_extra_roots(ders)
    Ok(ClientConfig::builder(ClientPolicy::public(), trust).build()?)
}
```

Key verification rules:

- Server identity requires a matching SAN (DNS name with IDNA normalization, or
  IP address without brackets); the common name is never used.
- Stapled OCSP responses are verified when sent (including for intermediates in
  TLS 1.3). CRLs are opt-in per issuer via `CrlStore`.
- `straumr_pki::IssuerPolicy` can restrict P-256 certificate authorities
  (`IssuerPolicy::refuse_p256()`, `IssuerPolicy::only_private_p256`). It is off
  by default for now.
- `Trust::dangerously_accept_invalid_hostnames`, called on any of these, skips only the
  hostname/IP check while keeping chain, validity, usage, and revocation checks.
  `Trust::dangerously_accept_invalid_certificates` disables peer authentication for
  testing.

## Policies and post-quantum profiles

A policy controls permitted TLS versions, key-exchange groups, cipher suites,
and signature schemes. Start from `public()` for general peers or `private()`
where you control both ends (`private()` requires TLS 1.3, key exchange with
`SecP384r1MLKEM1024`, and P-384 certificates). Both public roles support that
hybrid too. Policies can only be narrowed, never widened:

```rust
use straumr_tls::tls::ClientPolicy;

let policy = ClientPolicy::public().no_256_bit_key_exchange();
println!("{:?}", policy.offer().unwrap());
```

With HTTP/2 over TLS 1.2 this client substitutes P-384 for P-256, a deliberate
departure from RFC 9113 section 9.2.2. The required RSA suite stays.

For private TLS 1.3 deployments with ML-DSA authentication (or `P384OrMlDsa`
during migration), or with a peer that has `X25519MLKEM768` and not
`SecP384r1MLKEM1024`, use `private_with` on both sides:

```rust
use straumr_tls::tls::{ClientPolicy, PrivateAuthentication, PrivateExchange, ServerPolicy};

let exchange = PrivateExchange::X25519MlKem768;
let auth = PrivateAuthentication::MlDsa;
let client = ClientPolicy::private_with(exchange, auth);
let server = ServerPolicy::private_with(exchange, auth);
```

`PrivateAuthentication::MlDsa` relies on ML-DSA alone.

See [HANDSHAKE.md](HANDSHAKE.md) for the exact cipher suites, key-exchange
groups, signature rules, STARTTLS guidance, TLS 1.2 Extended Master Secret
handling, and record-layer limits.

## Sans-I/O core, async drivers, and errors

Drive `Connection` directly with `drive`, `feed`, `pop`/`pop_into`, `send`, and
`recv`/`recv_into`. `pop_into` and `recv_into` trade buffers with the caller: the
engine uses the room of the caller's for the next records, which spares allocations.
A `TlsStream` instead frees each buffer with its last byte, so while no data is under
way it holds none. For virtual hosting,
`tls::peek_client_hello` reads SNI and ALPN from a buffered flight. For
incremental routing, pass each new chunk once to `tls::ClientHelloPeeker::feed`.
Once it returns routing information, call `peeker.accept(&config)`. The
connection inherits the decoded hello and the rest of its record. Feed it
only the unconsumed suffix of the last chunk. On rejection, send any records
in `RejectedHello::outgoing` before dropping the transport.

With `tokio` or `futures-io`, `TlsStream::new_async` and
`TlsStream::new_futures` run blocking verifiers off the executor. A handshake that is
given up leaves such a check behind, which nothing can stop, so the process has limits on
them (`VerifierLimit`, `VerifierStats`). Waits for a signer with a descriptor take threads from the same
supply, and fail with `Error::Worker` if there is none. The blocking
driver and the asynchronous ones all cut off a peer that sends 1 MiB without
application data. If a peer sends non-TLS bytes
(such as plain HTTP), a session of either role fails at the first of them with
`Error::NotTls`.

Stream constructors return `StreamError`. Its `origin()` distinguishes TLS,
truncation, a caller ending a signer wait, and the immediate transport.
Use `try_read`, `try_write`, `try_flush`, `try_request_key_update` and
`try_close` for `Attempt`. A suspension identifies what can make progress.
`Received::End` requires close_notify even when the last data was already read.
An empty destination gives `Received::EmptyBuffer`. The corresponding
`poll_tokio_*` and `poll_futures_*` calls arrange a wake on suspension.
Their shutdown result distinguishes a sent shutdown from a disconnect
confirmed by a successful flush.

Each error describes its own layer and puts the underlying cause in
`std::error::Error::source()`. On `TlsStream`, `tls::Error::of(&e)` extracts a
TLS error and `transport_error(&e)` extracts an underlying transport error.
`Error::Certificate` carries the refusal `reason()`, peer `alert()`, and chain
`position()`, while `Error::VerifierUnavailable` reports that verification
could not run rather than that the certificate was refused.

`OperatorError` prints an error for a log, with every cause behind it on one short line:

```rust
fn report(error: &(dyn std::error::Error + 'static)) {
    eprintln!("{}", straumr_tls::OperatorError::new(error));
}
```

`WithCauses` prints the sentences of the whole chain, for whoever may read all of them: an error of
somebody else in it, such as that of your signer or verifier, prints whatever its author wrote. [Reading errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md#reading-errors)
says more about that.

## Using with `ureq`

Enable `ureq` alongside the default features for this example. Straumr requests
`ureq` with `socks-proxy` and without defaults. Cargo combines that request with
your own, so set `default-features = false` on your direct `ureq` dependency
too and select any extras such as `json` or `gzip`. `TlsConnector::agent`
builds a complete agent:

```rust
use straumr_tls::straumr_pki::RootCertStore;
use straumr_tls::{TlsConnector, tls::{ClientConfig, ClientPolicy, Trust}};
use ureq::Agent;

fn agent() -> Result<Agent, Box<dyn std::error::Error>> {
    let trust = Trust::roots(RootCertStore::mozilla())?;
    let config = ClientConfig::builder(ClientPolicy::public(), trust).build()?;
    let settings = Agent::config_builder()
        // Without a deadline a silent peer can stall the TLS handshake indefinitely.
        .timeout_global(Some(std::time::Duration::from_secs(10)));
    Ok(TlsConnector::new(&config)?.agent(straumr_tls::UreqRouting::Direct, settings)?)
}
```

Choose `UreqRouting::Direct` for no agent proxy, `UreqRouting::Proxy(proxy)`
for a supplied proxy, or `UreqRouting::Builder` to accept the builder's settings,
including ureq's environment discovery by default.
An HTTP or HTTPS proxy is asked to forward a request for an `http` URL, so its refusal is an
ordinary response. For `https` URLs it is asked for a tunnel, and for `http` URLs too if you build
the proxy with `force_tunnel(true)` of `ureq::ProxyBuilder`.

`ureq` reads the proxy variables by a rule of its own, which is not that of `straumr-proxy`.
It uses `HTTP_PROXY` under CGI too, where whoever sends a request can choose it with a `Proxy`
header, and it passes over a value that it cannot read, so it can go to the server directly.
Where that matters, give the configuration a proxy that you made yourself.
[Proxy discovery](https://github.com/folknor/straumr/blob/main/docs/proxy-discovery.md#ureq-reads-the-variables-by-its-own-rule)
compares the two.

Only for a transport of your own is there a need to chain the connectors by hand
with `Agent::with_parts`.

`TlsConnector` speaks HTTP/1.1, ignores `ureq`'s `tls_config`, refuses a
`ClientConfig` with a client identity, and reports handshake metadata via
`on_handshake`. Use `UreqFailure::of` (and `UreqFailure::of_body` for response
body readers) to classify failures across DNS, TCP, TLS, and certificate checks.

## X.509 and keys

The keys that this crate takes are those of `straumr-crypto`, which it exports whole as
`straumr_tls::straumr_crypto`. There `keys::AnyPrivateKey` reads plaintext and
PBES2-encrypted PKCS#8 keys (RSA, ECDSA, ML-DSA, X25519), and `keys::AnyPublicKey` reads and
writes `SubjectPublicKeyInfo`. `straumr_tls::entropy::EntropySource` is the trait for randomness of
your own. Certificates are in `straumr_tls::straumr_pki`:

- `x509::Certificate` supports DER/PEM parsing (`from_der`,
  `from_pem`) and loopback test pairs.
- `issue::Issuer` issues certificates, CRLs and OCSP responses, also for an approved
  request (`Profile::from_request`).
- `x509::CertSigner::try_from` takes an `AnyPrivateKey` to issue with.

## Further reading

- [HANDSHAKE.md](HANDSHAKE.md) - negotiation, key exchange, private profiles,
  limits, and conformance evidence.
- [straumr-pki](https://github.com/folknor/straumr/blob/main/crates/straumr-pki/README.md) -
  certificates, and checking them without a connection.
- [straumr-crypto](https://github.com/folknor/straumr/blob/main/crates/straumr-crypto/README.md) -
  keys, digests, JOSE signatures, and the runtime choice of kernels for the CPU.
- [TLS trust](https://github.com/folknor/straumr/blob/main/docs/tls-trust.md) -
  roots on each platform, path limits, OCSP, CRLs, pins, and name constraints.
- [Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md)
  - why blocking code needs `TimedSocket`, and how to read errors.
- [Security](https://github.com/folknor/straumr/blob/main/docs/security.md) -
  what is tested, what is left out, and known trade-offs.

## Licence and acknowledgements

Dual-licensed under MIT OR Apache-2.0. See [NOTICE](NOTICE) and `LICENSES/` for
provenance and upstream licences: code and test data adapted from `purecrypto`
and `ureq`. `straumr-pki`, which this crate needs, also has data of the Public Suffix
List under MPL-2.0.
