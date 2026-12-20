# straumr

Straumr is a pure-Rust networking stack with sans-IO protocol cores and
blocking and Tokio drivers. The umbrella crate enables TLS, bundled trust
roots, and the HTTP server core by default. Set `default-features = false` to
select individual parts.

| Feature and module | Purpose | Short example |
| --- | --- | --- |
| `tls` | TLS 1.2 and 1.3, X.509, and trust roots | `straumr::tls::TlsStream::new(socket, connection)?` |
| `server` | HTTP/1.1 server core and blocking driver | `straumr::server::Response::text(200, "hello")` |
| `http-core` | HTTP/1.1 grammar, message types, and the sans-IO server and client engines both of those share | `straumr::http_core::grammar::is_token(b"GET")` |
| `http` | Pooled HTTP/1.1 and HTTP/2 client | `straumr::http::BlockingClient::new(Default::default()).send(request)?` |
| `ws` | WebSocket framing, handshakes, and drivers | `straumr::ws::blocking::connect(socket, "localhost:8081", "/ws")?` |
| `proxy` | Proxy discovery, HTTP CONNECT and SOCKS tunnels, and HTTP client integration | `straumr::proxy::ProxyConnector::new(straumr::proxy::Resolver::default())` |
| `sftp` | SFTP operations over an OpenSSH subprocess | `straumr::sftp::Sftp::connect(&config)?.upload("/incoming/report", file)?` |

`tokio` forwards runtime support to enabled members; `futures-io` gives the
TLS stream the futures-io traits for other runtimes. `webpki-roots` and
`native-roots` forward trust source selection to enabled TLS consumers.
`ureq` enables the TLS connector and `pac` enables proxy auto-configuration.
`ws-dial` enables URL-based WebSocket dialing and uses the selected trust sources.
`system-trust` forwards OS certificate verification to enabled TLS consumers. `server-tls` enables HTTPS and TLS identities
for the HTTP server.
With `http`, `http-core` also carries the client engine.
The server also forwards `web`, `json`, `form`, `multipart`, `files`,
`compression`, and `stub`.

## Diagnostics

All members report through `straumr-diagnostics`, also available as
`straumr::diagnostics`. The default build compiles out dispatch.
Add `straumr-diagnostics = { version = "0.1", features = ["observer"] }`
to your application to enable `set_observer`. Register one function before
starting the drivers. It runs synchronously on the emitting thread and may
be called concurrently. Keep it quick and avoid calling into straumr from it.

Enable `log` on `straumr-diagnostics` to send the same events through the
application's logger with target `straumr`. Events contain typed fields such
as connection IDs, stages, counts, and I/O error kinds.

## Memory allocator

Straumr never sets a `#[global_allocator]`; the allocator is the
application's choice. The crates keep allocation off the busy paths by
reusing buffers rather than by needing a particular allocator, so they behave
the same under glibc, jemalloc, mimalloc, or any other:

- The HTTP server parses with buffers kept across keep-alive requests, frees
  them only once a connection has been idle for a second, keeps one gzip and
  zstd encoder per thread for compressed replies, and runs synchronous
  handlers on a pool of threads rather than one new thread per call.
- TLS `Connection::pop_into` and `recv_into`, WebSocket `read_into` and
  `recv_into`, and SFTP `Session::recycle` let a caller hand one buffer back
  and forth with the engine, so records, messages, and read replies cost no
  allocation each. The TLS streams and the SFTP client use them themselves.

Some memory still moves between threads: a request handed to a worker
thread, or a reply built on one Tokio worker and freed on another. Under
glibc's allocator, a service that frees much memory on threads other than
the ones that allocated it can contend on the shared arenas. If a profile
shows `malloc` and `free` high on a busy service, try another allocator in
the application binary (`tikv-jemallocator` or `mimalloc`), or tune glibc,
for example with `GLIBC_TUNABLES=glibc.malloc.tcache_count=...`. That choice
belongs to the application, never to a library.

## Runnable examples

From the repository root, run `brokkr run --no-default-features --features FEATURES EXAMPLE -- [ARGS]`.

| Example | Features | What it does |
| --- | --- | --- |
| `https_get` | `ureq,webpki-roots` | Fetches an optional HTTPS URL with ureq and Straumr TLS. |
| `blocking_server` | `web` | Serves GET requests at `http://127.0.0.1:8080/`. |
| `async_server` | `server,ws,tokio` | Echoes WebSocket messages at `ws://127.0.0.1:8081/ws`. |
| `pooled_client` | `http,tokio,webpki-roots` | Fetches an optional URL twice with one client pool. |
| `tls_server` | `server-tls` | Binds to 127.0.0.1:8443 and prints its self-signed certificate to stdout. Redirect stdout to `localhost.pem` and use `curl --cacert localhost.pem --resolve localhost:8443:127.0.0.1 https://localhost:8443/`. |
| `ws_client` | `ws-dial` | Connects to the running `async_server` and reads an echo. |
| `sftp_upload` | `sftp` | Takes `HOST USER KNOWN_HOSTS LOCAL REMOTE`, checks the host key, and uploads a local file. |

Run the loopback integration suite with
`brokkr check -p straumr --no-default-features --features server-tls,web,http,ws,proxy,ureq,tokio -- --test family`.
