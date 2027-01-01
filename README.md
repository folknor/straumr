# straumr

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository. They do not cover every crate. Where one has no
fuzzer, its README says so.

Straumr is a pure-Rust networking stack with sans-IO protocol cores and
blocking and Tokio drivers. It has no C/C++ dependencies and no `-sys` crates
wrapping C. Choose the crates and features your application needs.

All crates in the family share one version and are released together. While on
`0.0.x`, any release may change the public API, so update all straumr
dependencies together.

Each crate requires exactly its own version of the others, so an update of one crate alone can
leave it where it was, because another one still requires the old version. As long as the version is `0.0.x`,
raise the versions in your `Cargo.toml` with every release. From `0.1.0` on, `cargo update`
takes the patch releases of a minor version. To change nothing else in the lockfile, name all the straumr
packages in it in one command. After a security fix, look in `Cargo.lock` for the fixed
version of every affected crate.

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
anchors needed beyond 2028. See [transition dates and primary sources](docs/crypto-transition.md).

## Getting started

Pick the crate for your task and add it to `Cargo.toml`. The code in the crate
READMEs and the guides is compiled by the tests. For whole programs see
[Runnable examples](#runnable-examples).

**HTTPS client** - use `straumr-http` (HTTP/1.1 and HTTP/2; add
[straumr-proxy](crates/straumr-proxy/README.md) for proxy discovery and tunnels,
or [straumr-tls](crates/straumr-tls/README.md) for raw TLS or `ureq`). Default
features enable `h2`, `blocking`, `webpki-roots`, and
`public-suffix`:

```toml
# Blocking client (default features)
straumr-http = "0.0.2"

# Tokio client for HTTP/1.1 only (add "h2" for HTTP/2)
straumr-http = { version = "0.0.2", default-features = false, features = ["tokio", "webpki-roots", "public-suffix"] }
```

See the [straumr-http README](crates/straumr-http/README.md),
[straumr-fetch.rs](crates/straumr-http/examples/straumr-fetch.rs), and
[pooled_client.rs](crates/straumr-http/examples/pooled_client.rs).

**HTTP server** - use `straumr-server` (HTTP/1.1, and HTTP/2 with `h2`). All features are off by default (the
default build gives the router and a minimal blocking callback server over plain
HTTP). Enable `web` for routes, streaming, middleware, SSE, and upgrades; add
`tls` for HTTPS and `tokio` for Tokio listeners:

```toml
# Plain HTTP/1.1 web server on threads
straumr-server = { version = "0.0.2", features = ["web"] }

# With TLS and HTTP/2 (add "tokio" for Tokio listeners; "json", "files", "compression", etc. as needed)
straumr-server = { version = "0.0.2", features = ["h2", "tls"] }
```

See the [straumr-server README](crates/straumr-server/README.md),
[blocking_server.rs](crates/straumr-server/examples/blocking_server.rs),
[tls_server.rs](crates/straumr-server/examples/tls_server.rs), and
[async_server.rs](crates/straumr-server/examples/async_server.rs).

**WebSocket client and server** - use `straumr-ws`. Its only default feature is
`public-suffix`; `dial` enables URL dialing without adding trust roots, so a
`wss://` client also needs a root feature:

```toml
# Blocking client for ws:// and wss:// (add "tokio" for `tokio::dial`)
straumr-ws = { version = "0.0.2", features = ["dial", "webpki-roots"] }

# Standalone blocking server (add "tokio" for `straumr_ws::tokio::WebSocket`, or pair with `straumr-server`)
straumr-ws = "0.0.2"
```

See the [straumr-ws README](crates/straumr-ws/README.md),
[ws_client.rs](crates/straumr-ws/examples/ws_client.rs), and
[async_server.rs](crates/straumr-server/examples/async_server.rs).

**SFTP** - use `straumr-sftp` (runs over the system `ssh` binary; requires
OpenSSH 8.5+, or 8.7+ for SSH config files and classified errors):

```toml
# Blocking (default)
straumr-sftp = "0.0.2"

# Tokio
straumr-sftp = { version = "0.0.2", features = ["tokio"] }
```

See the [straumr-sftp README](crates/straumr-sftp/README.md) and
[sftp_upload.rs](crates/straumr-sftp/examples/sftp_upload.rs).

**Diagnostics** - add `straumr-diagnostics` in your application to turn on
events from all networking crates (`observer` for `set_observer`, or `log` to
forward to the `log` crate under target `straumr`):

```toml
straumr-diagnostics = { version = "0.0.2", features = ["observer"] }
# or features = ["log"]
```

See the [straumr-diagnostics README](crates/straumr-diagnostics/README.md).

### Trusted roots

A build with no root source refuses every `https://` and `wss://` connection
before dialing unless you supply roots or a verifier in code. `straumr-http`,
`straumr-tls`, `straumr-pki` and `straumr-proxy` enable `webpki-roots` (bundled Mozilla roots)
and `public-suffix` by default; `straumr-ws` enables only `public-suffix`.
Alternatively, enable `native-roots` for installed Unix CA bundles (outside
Unix, only `SSL_CERT_FILE` / `SSL_CERT_DIR`), or `system-trust` to opt into OS
verification on Windows and macOS. For a `SystemTrust` value named `trust`, use
`TlsPolicy::with_trust(Trust::system(&trust))`.
Cargo combines the features that all crates request of the same version of `straumr-pki`,
and the others forward theirs to it. Another dependency can add roots or enable wildcard checks. When disabling
defaults, explicitly keep `public-suffix` to block wildcards such as `*.co.uk`. See [docs/tls-trust.md](docs/tls-trust.md).

## Crates

| Crate | Purpose |
| --- | --- |
| [straumr-tls](crates/straumr-tls) | TLS 1.2 and 1.3 with hybrid post-quantum key exchange and opt-in ML-DSA authentication for private TLS 1.3 connections |
| [straumr-pki](crates/straumr-pki) | X.509 certificates and requests, names, path validation, revocation, issuer policy and trust roots |
| [straumr-crypto](crates/straumr-crypto) | The cryptography below TLS and X.509: ciphers, digests, key exchange, signatures, deterministic generators and key formats |
| [straumr-dial](crates/straumr-dial) | Connectors, DNS lookup, address racing and TLS for HTTP, WebSocket and proxy clients |
| [straumr-http](crates/straumr-http) | Pooled HTTP/1.1 and HTTP/2 client |
| [straumr-server](crates/straumr-server) | HTTP/1.1 server, and a web layer that speaks HTTP/2 as well with the feature `h2` |
| [straumr-ws](crates/straumr-ws) | WebSocket framing, handshakes, dialing, and drivers |
| [straumr-proxy](crates/straumr-proxy) | Proxy discovery, HTTP CONNECT, and SOCKS tunnels |
| [straumr-sftp](crates/straumr-sftp) | SFTP client over the system `ssh` binary |
| [straumr-http-core](crates/straumr-http-core) | HTTP/1.1 and HTTP/2 grammar and sans-IO engines shared by the client and server |
| [straumr-diagnostics](crates/straumr-diagnostics) | Structured events from the networking crates, for an observer or the `log` crate |
| [straumr-host](crates/straumr-host) | Timers, waits, sockets, DNS, named threads and child supervision |
| [straumr-base](crates/straumr-base) | Timeouts, deadlines, clock traits, OS randomness, wiping memory, printing errors with their causes, and what else the other crates share |

## Guides

- [Security](docs/security.md) - security model, protocol defaults, and boundaries.
- [Moving away from elliptic curves](docs/crypto-transition.md) - dates, sources, and which TLS policy to choose.
- [TLS trust](docs/tls-trust.md) - trusted roots, system trust, and certificate verification.
- [Proxy discovery](docs/proxy-discovery.md) - environment, OS, and PAC proxy discovery and tunneling.
- [Timeouts and errors](docs/timeouts-and-errors.md) - timeout and deadline rules, and inspecting layered errors.

## Shared conventions

**Timeouts.** `Timeout::Off` turns a time limit off, and every
`Timeout::After(duration)` is finite. `straumr-sftp` is the exception: its sessions
always have a limit, and it refuses one longer than a day. See [time in straumr-base](crates/straumr-base#time).

**Diagnostics.** All networking crates report through
[straumr-diagnostics](crates/straumr-diagnostics). By default, dispatch
compiles away; enable `observer` or `log` in your application as shown above.
Register an observer once before starting drivers; it runs synchronously on the
emitting thread, may be called concurrently, and must be quick, never panic, and never have straumr
do any work, such as a request. The same goes for a logger, and
[one kind of lookup](docs/timeouts-and-errors.md#process-wide-diagnostics-straumr-diagnostics) is
excepted. Events carry typed fields (connection IDs, stages,
counts, error kinds) and no peer-provided text, credentials, URLs, paths, or
bodies.

**Errors.** An error describes one layer, and what caused it is in its `source()`. Every
crate with errors exports two printers of the whole chain: `OperatorError::new(&error)` for
a log, which quotes nobody, and `WithCauses(&error)` for whoever may read all that is in it. See
[Reading errors](docs/timeouts-and-errors.md#reading-errors).

## Platforms and Rust version

Requires Rust 1.95.

Tests run on Linux with every change. On Windows, on macOS, and with Rust 1.95
they run in CI before a release. Code for any other platform is written but not
verified.

## Runnable examples

From the repository root, run an example with:

```sh
cargo run -p CRATE --features FEATURES --example EXAMPLE -- [ARGS]
```

Keep defaults enabled for the wildcard checks in the HTTPS examples.
Omit `--features FEATURES` when the example has no required features.

| Example | Crate | Required features | What it does |
| --- | --- | --- | --- |
| `https_get` | `straumr-tls` | `ureq,webpki-roots` | Fetches an optional HTTPS URL with ureq and Straumr TLS. |
| `blocking_server` | `straumr-server` | `web` | Serves GET requests at `http://127.0.0.1:8080/`. |
| `async_server` | `straumr-server` | `web,tokio` | Echoes WebSocket messages at `ws://127.0.0.1:8081/ws`. |
| `straumr-fetch` | `straumr-http` | `blocking` | Streams a URL to stdout. With the default `h2` feature, pass `--h2` before the URL to offer HTTP/2 over TLS. |
| `pooled_client` | `straumr-http` | `tokio,webpki-roots` | Fetches an optional URL twice with one client pool. |
| `tls_server` | `straumr-server` | `tls` | Binds to `127.0.0.1:8443` and prints its self-signed certificate to stdout. Redirect stdout to `localhost.pem` and run `curl --cacert localhost.pem --resolve localhost:8443:127.0.0.1 https://localhost:8443/`. |
| `ws_client` | `straumr-ws` | `dial` | Connects to the running `async_server` and reads an echo. |
| `sftp_upload` | `straumr-sftp` | None | Takes `HOST USER KNOWN_HOSTS LOCAL REMOTE`, checks the host key, and uploads a local file. |

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your
option.

`straumr-pki` also ships generated data from the Public Suffix List under
MPL-2.0 (compiled in only when its `public-suffix` feature is enabled), so its
package license is `(MIT OR Apache-2.0) AND MPL-2.0`.

## Contributing

Contributions require agreeing to the short [Contributor License Agreement](CLA.md).

## Acknowledgements

Straumr builds on code and data from these projects. The `NOTICE` file of each
crate that uses them says what was taken, from which commit, and what was changed; upstream
license texts are in its `LICENSES/`.

| Project | License | Used in |
| --- | --- | --- |
| [purecrypto](https://github.com/KarpelesLab/purecrypto), Karpelès Lab Inc. | MIT | straumr-base: Base64, wiping and entropy, straumr-crypto: base of all of it, straumr-pki: X.509, straumr-tls: TLS |
| [BearSSL](https://www.bearssl.org/), Thomas Pornin | MIT | straumr-crypto: circuit of the constant-time AES S-box |
| [PuTTY](https://www.chiark.greenend.org.uk/~sgtatham/putty/), Simon Tatham | MIT | straumr-crypto: SHA-512 with AArch64 instructions |
| [ureq](https://github.com/algesten/ureq), Martin Algesten | MIT | straumr-tls: ureq connector |
| [rustls-platform-verifier](https://github.com/rustls/rustls-platform-verifier), 1Password | MIT | straumr-pki: Windows certificate verification |
| [Valgrind](https://sourceware.org/git/valgrind.git) headers, Julian Seward | BSD-style | straumr-crypto: constant-time test harness |
| [http-net](https://github.com/jamesgober/http-net), [parse-net](https://github.com/jamesgober/parse-net), [h2-net](https://github.com/jamesgober/h2-net), [ws-net](https://github.com/jamesgober/ws-net), James Gober | MIT OR Apache-2.0 | straumr-http-core, straumr-ws |
| [serve-net](https://github.com/jamesgober/serve-net), [web-net](https://github.com/jamesgober/web-net), [net-io](https://github.com/jamesgober/net-io), [compress-lib](https://github.com/jamesgober/compress-lib), James Gober | MIT | straumr-server |
| [rama](https://github.com/plabayo/rama), Glen Henri J. De Cauwsemaecker (and hyper, Sean McArthur) | MIT | straumr-http-core, straumr-proxy, straumr-server |
| [coqui-proxy](https://github.com/Boriken-Dev/coqui-proxy), jose-pr | MIT OR Apache-2.0 | straumr-proxy |
| [plainwire](https://github.com/duh-vcs/plainwire), Dan Habot | MIT OR Apache-2.0 | straumr-sftp: wire protocol |

Test data in `straumr-crypto`, and test data and embedded data in `straumr-pki`:

- [Wycheproof](https://github.com/C2SP/wycheproof) test vectors, Google Inc. and
  Wycheproof contributors (Apache-2.0), in `straumr-crypto`.
- ACVP vectors for ML-KEM and ML-DSA of the National Institute of Standards and
  Technology ([ACVP-Server](https://github.com/usnistgov/ACVP-Server)), in
  `straumr-crypto`.
- [x509-limbo](https://github.com/C2SP/x509-limbo) case identifiers, the
  x509-limbo contributors (Apache-2.0), in `straumr-pki`.
- The [Public Suffix List](https://publicsuffix.org/), ICANN section, the
  Public Suffix List contributors (MPL-2.0), in `straumr-pki` behind the
  `public-suffix` feature.
