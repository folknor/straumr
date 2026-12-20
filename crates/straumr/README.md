# straumr

Straumr is a pure-Rust networking stack with sans-IO protocol cores and
blocking and Tokio drivers. The umbrella crate enables TLS, bundled trust
roots, and the HTTP server core by default. Set `default-features = false` to
select individual parts.

| Feature and module | Purpose | Short example |
| --- | --- | --- |
| `tls` | TLS 1.2 and 1.3, X.509, and trust roots | `straumr::tls::TlsStream::new(socket, connection)?` |
| `server` | HTTP/1.1 server core and blocking driver | `straumr::server::Response::text(200, "hello")` |
| `http` | Pooled HTTP/1.1 and HTTP/2 client | `straumr::http::BlockingClient::new(Default::default()).send(request)?` |
| `ws` | WebSocket framing, handshakes, and drivers | `straumr::ws::blocking::connect(socket, "localhost", "/ws")?` |
| `proxy` | Proxy discovery, HTTP CONNECT and SOCKS tunnels, and HTTP client integration | `straumr::proxy::ProxyConnector::new(straumr::proxy::Resolver::default())` |
| `sftp` | SFTP operations over an OpenSSH subprocess | `straumr::sftp::Sftp::connect(&config)?.upload("/incoming/report", file)?` |

`tokio` forwards runtime support to enabled members; `futures-io` gives the
TLS stream the futures-io traits for other runtimes. `webpki-roots` and
`native-roots` forward trust source selection to enabled TLS consumers.
`ureq` enables the TLS connector and `pac` enables proxy auto-configuration.
`ws-dial` enables URL-based WebSocket dialing. Selecting either trust source
with `ws` also enables dialing, as required by the WebSocket crate.
`system-trust` enables OS certificate verification for TLS and forwards it
to the HTTP client when enabled. `server-tls` enables HTTPS and TLS identities
for the HTTP server.
The server also forwards `web`, `json`, `form`, `multipart`, `files`,
`compression`, and `stub`.

## Runnable examples

From the repository root, run `brokkr run --no-default-features --features FEATURES EXAMPLE -- [ARGS]`.

| Example | Features | What it does |
| --- | --- | --- |
| `https_get` | `ureq,webpki-roots` | Fetches an optional HTTPS URL with ureq and Straumr TLS. |
| `blocking_server` | `web` | Serves GET requests at `http://127.0.0.1:8080/`. |
| `async_server` | `server,ws,tokio` | Echoes WebSocket messages at `ws://127.0.0.1:8081/ws`. |
| `pooled_client` | `http,tokio,webpki-roots` | Fetches an optional URL twice with one client pool. |
| `tls_server` | `server-tls` | Binds to 127.0.0.1:8443 and writes its self-signed certificate to `localhost.pem`. Use `curl --cacert localhost.pem --resolve localhost:8443:127.0.0.1 https://localhost:8443/`. |
| `ws_client` | `ws-dial` | Connects to the running `async_server` and reads an echo. |
| `sftp_upload` | `sftp` | Takes `HOST USER KNOWN_HOSTS LOCAL REMOTE`, checks the host key, and uploads a local file. |

Run the loopback integration suite with
`brokkr check -p straumr --no-default-features --features server-tls,web,http,ws,proxy,ureq,tokio -- --test family`.
