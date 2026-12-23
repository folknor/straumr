# straumr

Straumr is a pure-Rust networking stack with sans-IO protocol cores and
blocking and Tokio drivers. Choose the crates and features your application
needs.

| Crate | Purpose |
| --- | --- |
| [straumr-tls](crates/straumr-tls) | TLS 1.2 and 1.3, X.509 and trust roots, with hybrid key exchange and opt-in ML-DSA authentication for private TLS 1.3 connections |
| [straumr-server](crates/straumr-server) | HTTP/1.1 server and web layer |
| [straumr-http-core](crates/straumr-http-core) | HTTP/1.1 and HTTP/2 grammar and sans-IO engines, shared by the client and the server |
| [straumr-http](crates/straumr-http) | Pooled HTTP/1.1 and HTTP/2 client |
| [straumr-ws](crates/straumr-ws) | WebSocket framing, handshakes, dialing, and drivers |
| [straumr-proxy](crates/straumr-proxy) | Proxy discovery, HTTP CONNECT, and SOCKS tunnels |
| [straumr-sftp](crates/straumr-sftp) | SFTP over an OpenSSH subprocess |
| [straumr-time](crates/straumr-time) | What a timeout and a deadline mean in all of them |
| [straumr-diagnostics](crates/straumr-diagnostics) | Events from the networking crates, for an observer or the `log` crate |

A timeout of `Duration::MAX` is off, in every configuration that takes one.
`straumr-sftp` is the exception: its sessions always have a limit, and it
refuses one longer than a day.

## Platforms

The tests run on Linux with every change. On Windows, on macOS and with the oldest
supported Rust version they run in CI before a release. Code for any other platform
is written but not verified.

## Diagnostics

All networking crates report through `straumr-diagnostics`. The default build
compiles out dispatch.
Add `straumr-diagnostics = { version = "0.0.1", features = ["observer"] }`
to your application to enable `set_observer`. Register one function before
starting the drivers. It runs synchronously on the emitting thread and may
be called concurrently. The callback must be quick and must never panic or
call into straumr.

Enable `log` on `straumr-diagnostics` to send the same events through the
application's logger with target `straumr`. Events contain typed fields such
as connection IDs, stages, counts, and I/O error kinds.

## Memory allocator

Straumr never sets a `#[global_allocator]`; the allocator is the
application's choice. The crates keep allocation off the busy paths by
reusing buffers rather than by needing a particular allocator, so they behave
the same under glibc, jemalloc, mimalloc, or any other:

- By default the web servers reuse buffers across keep-alive requests and
  free them after a second of idle time. Each thread caches up to two gzip
  and two zstd encoders for compressed replies. Synchronous handlers run
  on a pool of threads.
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

From the repository root, run an example with
`brokkr run --no-default-features --features FEATURES EXAMPLE -- [ARGS]`.
Omit `--features FEATURES` when the example has no required features.

| Example | Crate | Required features | What it does |
| --- | --- | --- | --- |
| `https_get` | `straumr-tls` | `ureq,webpki-roots` | Fetches an optional HTTPS URL with ureq and Straumr TLS. |
| `blocking_server` | `straumr-server` | `web` | Serves GET requests at `http://127.0.0.1:8080/`. |
| `async_server` | `straumr-server` | `web,tokio` | Echoes WebSocket messages at `ws://127.0.0.1:8081/ws`. |
| `pooled_client` | `straumr-http` | `high-level-client,tokio,webpki-roots` | Fetches an optional URL twice with one client pool. |
| `tls_server` | `straumr-server` | `tls` | Binds to 127.0.0.1:8443 and prints its self-signed certificate to stdout. Redirect stdout to `localhost.pem` and use `curl --cacert localhost.pem --resolve localhost:8443:127.0.0.1 https://localhost:8443/`. |
| `ws_client` | `straumr-ws` | `dial` | Connects to the running `async_server` and reads an echo. |
| `sftp_upload` | `straumr-sftp` | None | Takes `HOST USER KNOWN_HOSTS LOCAL REMOTE`, checks the host key, and uploads a local file. |

Run the cross-crate loopback suite with `brokkr check -p straumr-family-tests`.

## Contributing

Contributions require agreeing to the short [Contributor License Agreement](CLA.md).

## Acknowledgements

Straumr builds on code and data from these projects. Each crate's `NOTICE`
file says exactly what was taken, from which commit, and what was changed;
the upstream licence texts are in each crate's `LICENSES/`.

| Project | Licence | Used in |
| --- | --- | --- |
| [purecrypto](https://github.com/KarpelesLab/purecrypto), Karpelès Lab Inc. | MIT | straumr-tls: the crypto, TLS and X.509 base |
| [PuTTY](https://www.chiark.greenend.org.uk/~sgtatham/putty/), Simon Tatham | MIT | straumr-tls: SHA-512 with AArch64 instructions |
| [ureq](https://github.com/algesten/ureq), Martin Algesten | MIT | straumr-tls: the ureq connector |
| [rustls-platform-verifier](https://github.com/rustls/rustls-platform-verifier), 1Password | MIT | straumr-tls: Windows certificate verification |
| [http-net](https://github.com/jamesgober/http-net), [parse-net](https://github.com/jamesgober/parse-net), [h2-net](https://github.com/jamesgober/h2-net), [ws-net](https://github.com/jamesgober/ws-net), James Gober | MIT OR Apache-2.0 | straumr-http-core, straumr-http, straumr-ws |
| [serve-net](https://github.com/jamesgober/serve-net), [web-net](https://github.com/jamesgober/web-net), [net-io](https://github.com/jamesgober/net-io), [compress-lib](https://github.com/jamesgober/compress-lib), James Gober | MIT | straumr-server |
| [rama](https://github.com/plabayo/rama), Glen Henri J. De Cauwsemaecker (and hyper, Sean McArthur) | MIT | straumr-http-core, straumr-proxy, straumr-server |
| [coqui-proxy](https://github.com/Boriken-Dev/coqui-proxy), jose-pr | MIT OR Apache-2.0 | straumr-proxy |
| [plainwire](https://github.com/duh-vcs/plainwire), Dan Habot | MIT OR Apache-2.0 | straumr-sftp: wire protocol |

Test data and embedded data, all in straumr-tls:

- [Wycheproof](https://github.com/C2SP/wycheproof) test vectors, Google Inc. and
  Wycheproof contributors (Apache-2.0).
- ACVP vectors for ML-KEM and ML-DSA of the National Institute of Standards and
  Technology ([ACVP-Server](https://github.com/usnistgov/ACVP-Server)).
- [x509-limbo](https://github.com/C2SP/x509-limbo) case identifiers, the
  x509-limbo contributors (Apache-2.0).
- The [Public Suffix List](https://publicsuffix.org/), ICANN section, the
  Public Suffix List contributors (MPL-2.0), behind the `public-suffix`
  feature.
