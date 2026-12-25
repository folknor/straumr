# straumr-tls

Pure-Rust TLS 1.2 and 1.3 client and server with X.509 certificate path
validation and a sans-I/O core. Both roles are always available.

Every connection performs a full handshake and verifies the peer's certificate
afresh: there is no session resumption, no pre-shared keys, no early data, no
raw public keys, and no Ed25519 certificates.

## Quick start

```rust,no_run
use straumr_tls::{TlsStream, tls::{ClientConfig, ClientPolicy, Connection, RootCertStore}};
use straumr_time::TimedSocket;
use std::{io::Write, net::TcpStream, time::Duration};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let roots = RootCertStore::configured()?;
    let config = ClientConfig::builder(ClientPolicy::public()).roots(roots)
        .server_name("example.com").alpn(vec![b"http/1.1".to_vec()]).build()?;
    let mut tcp = TimedSocket::new(TcpStream::connect("example.com:443")?)?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)));
    tcp.set_write_timeout(Some(Duration::from_secs(30)));
    let mut tls = TlsStream::new(tcp, Connection::client(&config)?)?;
    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")?;
    std::io::copy(&mut tls, &mut std::io::stdout())?;
    tls.close()?;
    Ok(())
}
```

`TlsStream` wraps any `Read + Write`. `TimedSocket` comes from
`straumr-time = { version = "0.0.1", features = ["socket"] }` and keeps
blocking timeouts accurate across signals and on Windows. Call `close()`
explicitly before dropping the stream to send `close_notify`; transport EOF
without `close_notify` is reported as `UnexpectedEof` with
`tls::Error::Truncated`.

For a server, build a `tls::Identity` from a leaf-first DER certificate chain
and a `tls::SigningKey`, pass it to `ServerConfig::builder` with a
`ServerPolicy`, and call `Connection::server`. For tests,
`x509::Certificate::loopback_server` generates a self-signed P-384 pair (and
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
| `legacy-digests` | no | MD4 and MD5 for legacy protocol interoperability. |

## Certificate trust

A configuration trusts nothing until given `roots`, `system_trust`, or
`platform_verifier`. A `certificate_verifier` can only add restrictions.

- `RootCertStore::mozilla()` loads the bundled Mozilla roots.
- `RootCertStore::native()?` loads the installed Unix root bundle (or
  `SSL_CERT_FILE` / `SSL_CERT_DIR`).
- `RootCertStore::configured()?` takes the union of enabled sources. It fails if
  none yields a usable root, and also if installed roots are asked for and cannot
  be read, even with the Mozilla roots enabled.
- `RootCertStore::new()` starts empty; use `add_pem` / `add_der` for private
  CAs or exact certificate pins.

`RootCertStore` does not consult the Windows certificate store or the macOS
keychain. Enable `system-trust` and use `SystemTrust` to delegate to the
machine's trust store on every platform:

```rust
use straumr_tls::{SystemTrust, tls::{ClientConfig, ClientPolicy}};

fn config() -> Result<ClientConfig, Box<dyn std::error::Error>> {
    let trust = SystemTrust::new()?; // or with_extra_roots(ders)
    Ok(ClientConfig::builder(ClientPolicy::public()).system_trust(&trust).build()?)
}
```

Key verification rules:

- Server identity requires a matching SAN (DNS name with IDNA normalization, or
  IP address without brackets); the common name is never used.
- Stapled OCSP responses are verified when sent (including for intermediates in
  TLS 1.3). CRLs are opt-in per issuer via `CrlStore`.
- `tls::IssuerPolicy` can restrict P-256 certificate authorities
  (`IssuerPolicy::refuse_p256()`, `IssuerPolicy::only_private_p256`). It is off
  by default for now.
- `dangerously_accept_invalid_hostnames()` skips only the hostname/IP check
  while keeping chain, validity, usage, and revocation checks.
  `dangerously_accept_invalid_certificates()` disables peer authentication for
  testing.

## Policies and post-quantum profiles

A policy controls permitted TLS versions, key-exchange groups, cipher suites,
and signature schemes. Start from `public()` for general peers or `private()`
where you control both ends (`private()` requires TLS 1.3, hybrid post-quantum
key exchange, and no 256-bit authentication). Policies can only be narrowed,
never widened:

```rust
use straumr_tls::tls::{ClientConfig, ClientPolicy};

let policy = ClientPolicy::public().tls13_only().no_256_bit_key_exchange();
let config = ClientConfig::builder(policy).build().unwrap();
println!("{:?}", config.offer());
```

For private TLS 1.3 deployments using `SecP384r1MLKEM1024` or ML-DSA
authentication (or `P384OrMlDsa` during migration), use `private_with` on both
sides:

```rust
use straumr_tls::tls::{ClientPolicy, PrivateAuthentication, PrivateExchange, ServerPolicy};

let exchange = PrivateExchange::Secp384r1MlKem1024;
let auth = PrivateAuthentication::MlDsa;
let client = ClientPolicy::private_with(exchange, auth);
let server = ServerPolicy::private_with(exchange, auth);
```

See [HANDSHAKE.md](HANDSHAKE.md) for the exact cipher suites, key-exchange
groups, signature rules, STARTTLS guidance, TLS 1.2 Extended Master Secret
handling, and record-layer limits.

## Sans-I/O core, async drivers, and errors

Drive `Connection` directly with `drive`, `feed`, `pop`/`pop_into`, `send`, and
`recv`/`recv_into` (`pop_into` and `recv_into` reuse caller buffers to avoid
per-record allocation, as `TlsStream` does internally). For virtual hosting,
`tls::ClientHelloPeeker` extracts SNI and ALPN without consuming the initial
bytes.

With `tokio` or `futures-io`, `TlsStream::new_async` and
`TlsStream::new_futures` run blocking verifiers off the executor. The blocking
driver and the asynchronous ones all cut off a peer that sends 1 MiB without
application data. If a peer sends non-TLS bytes
(such as plain HTTP), either role fails immediately with `Error::NotTls`.

Each error describes its own layer and puts the underlying cause in
`std::error::Error::source()`. On `TlsStream`, `tls::Error::of(&e)` extracts a
TLS error and `transport_error(&e)` extracts an underlying transport error.
`Error::Certificate` carries the refusal `reason()`, peer `alert()`, and chain
`position()`, while `Error::VerifierUnavailable` reports that verification
could not run rather than that the certificate was refused.

To print the full chain, walk the sources.

```rust
fn report(error: &dyn std::error::Error) {
    eprintln!("{error}");
    let mut next = error.source();
    while let Some(cause) = next {
        eprintln!("caused by {cause}");
        next = cause.source();
    }
}
```

## Using with `ureq`

Enable the `ureq` feature (which turns off `ureq`'s default features; enable
`json`, `gzip`, etc. on your own `ureq` dependency). `TlsConnector::agent`
builds a complete agent:

```rust
use straumr_tls::{TlsConnector, tls::{ClientConfig, ClientPolicy, ConfigError, RootCertStore}};
use ureq::Agent;

fn agent() -> Result<Agent, ConfigError> {
    let config = ClientConfig::builder(ClientPolicy::public())
        .roots(RootCertStore::mozilla())
        .build()?;
    // Without a deadline a silent peer can stall the TLS handshake indefinitely.
    let settings = Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .build();
    Ok(TlsConnector::new(&config)?.agent(settings))
}
```

The agent uses the HTTP, HTTPS or SOCKS proxy of its `ureq` configuration. By
default `ureq` looks for one in the environment. Set `.proxy(None)` if you never want one.
Only for a transport of your own is there a need to chain the connectors by hand
with `Agent::with_parts`.

`TlsConnector` speaks HTTP/1.1, ignores `ureq`'s `tls_config`, refuses a
`ClientConfig` with a client identity, and reports handshake metadata via
`on_handshake`. Use `UreqFailure::of` (and `UreqFailure::of_body` for response
body readers) to classify failures across DNS, TCP, TLS, and certificate checks.

## X.509 and keys

The crate also exposes the `x509`, `keys` and `jose` helpers around the TLS stack:

- `keys::AnyPrivateKey` reads plaintext and PBES2-encrypted PKCS#8 keys (RSA,
  ECDSA, ML-DSA, X25519), and `keys::AnyPublicKey` reads and writes
  `SubjectPublicKeyInfo`. `x509::CertSigner::try_from` takes a private key to issue with.
- `x509::Certificate` supports DER/PEM parsing (`parse_der`, `from_der`,
  `from_pem`), CSR issuance (`issue_from_csr`), and loopback test pairs.
- `jose::Ps256Signer` and `jose::Ps256Verifier` sign and verify RSASSA-PSS with
  SHA-256. Generating RSA keys (`BoxedRsaPrivateKey::try_generate`) is slow in
  unoptimized builds; if your tests generate keys, set `opt-level = 2` under
  `[profile.dev.package.straumr-tls]`.

## Further reading

- [HANDSHAKE.md](HANDSHAKE.md) - negotiation, key exchange, private profiles,
  limits, and conformance evidence.
- [CPU.md](CPU.md) - runtime CPU dispatch and baseline target notes.
- [TLS trust](https://github.com/folknor/straumr/blob/main/docs/tls-trust.md) -
  roots on each platform, path limits, OCSP, CRLs, pins, and name constraints.
- [Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md)
  - why blocking code needs `TimedSocket`, and how to read errors.
- [Security](https://github.com/folknor/straumr/blob/main/docs/security.md) -
  what is tested, what is left out, and known trade-offs.

## Licence and acknowledgements

Licensed under `(MIT OR Apache-2.0) AND MPL-2.0`. The code is dual-licensed
under MIT OR Apache-2.0; the embedded ICANN Public Suffix List data
(`src/tls/pki/public_suffix_list.rs`) is MPL-2.0 and ships in the published
package even when the `public-suffix` feature is disabled.

See [NOTICE](NOTICE) and `LICENSES/` for provenance and upstream licences
(including code and test vectors adapted from `purecrypto`, PuTTY, `ureq`,
`rustls-platform-verifier`, Wycheproof, NIST ACVP, `x509-limbo`, and the Public
Suffix List).
