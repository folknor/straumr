# straumr-tls

A Rust TLS client and server with a sans-I/O core. The default features are
`client`, `server` and `webpki-roots`. Each role enables its constructor.
With `native-roots`, the configured trust store also loads the Linux system
bundle. An explicit `RootCertStore::new()` starts empty.

```rust,no_run
use straumr_tls::{TlsStream, tls::{Config, Connection, RootCertStore}};
use std::{io::Write, net::TcpStream};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let roots = RootCertStore::configured()?;
    let config = Config::builder().os_rng().roots(roots)
        .server_name("example.com").alpn(vec![b"http/1.1".to_vec()]).build();
    let tcp = TcpStream::connect("example.com:443")?;
    let mut tls = TlsStream::new(tcp, Connection::client(&config)?)?;
    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")?;
    std::io::copy(&mut tls, &mut std::io::stdout())?;
    tls.close()?;
    Ok(())
}
```

Use `RootCertStore::add_der` or `add_pem` for a private CA. For a server,
pass a leaf-first DER chain and a `tls::SigningKey` to `ConfigBuilder::try_identity`
and call `Connection::server`. See `tests/support/mod.rs` for self-signing.
The parser accepts PKCS#8 through `x509::AnyPrivateKey`.

`Connection::drive` reports whether to feed or drain the wire buffers.
After the handshake, call `send` and `recv` for plaintext. Drain `pop`
after every `feed`, including post-handshake messages. Handle transport
EOF without `received_close_notify()` as truncation. The blocking stream
does this automatically and returns `UnexpectedEof`. Call `close()` explicitly
before dropping the stream to send the alert. A failed write invalidates
the stream.

Enable `ureq` and chain `TlsConnector::default()` after your underlying
transport. Use `TlsConnector::with_roots(store)` to supply the entire trust
store. Both connectors and core builders offer
`dangerously_accept_invalid_certificates()` for unauthenticated testing.
This exposes the connection to interception. The ureq integration uses
the public unversioned interface in ureq 3.6 with default features disabled.

```rust,ignore
use straumr_tls::TlsConnector;
use ureq::unversioned::{resolver::DefaultResolver, transport::{Connector, TcpConnector}};
let chain = ().chain(TcpConnector::default()).chain(TlsConnector::default());
let agent = ureq::Agent::with_parts(ureq::Agent::config_builder().build(),
    chain, DefaultResolver::default());
```

The vendored implementation includes shared internal code from a larger
toolkit. Some low-level modules and their upstream documentation refer to
algorithms and transports outside this TLS profile. See NOTICE for provenance.
