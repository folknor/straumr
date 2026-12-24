# Security

This document is for people deciding whether to adopt the `straumr` crates or
reviewing their security. Version `0.0.1` is the first release.

**There has been no outside security audit** of any crate in this workspace.

Certificate validation rules, trust roots, pinning, revocation, and verifier
opt-outs are covered in [TLS trust and certificates](tls-trust.md) and are not
repeated here.

## Scope: what the stack does and leaves out

All crates in the workspace are pure Rust. No C or C++ compiler runs during the
build, and no crate wraps a C library (`deny.toml` and `scripts/check_deps.py`
enforce this against every lockfile, permitting only pure-Rust OS bindings such
as `windows-sys` and `linux-raw-sys`).

### `straumr-tls`

Implements TLS 1.2 and TLS 1.3 for both clients and servers, X.509 path
validation, and a sans-IO core with blocking, `tokio`, and `futures-io`
drivers.

- **Included:** AEAD cipher suites only (`AES-128-GCM`, `AES-256-GCM`,
  `ChaCha20-Poly1305`), ECDHE (`P-384`, `X25519`, `P-256`) and hybrid
  post-quantum key exchange (`X25519MLKEM768`, `SecP384r1MLKEM1024`),
  RSA (>= 2048 bits) and ECDSA (`P-256`, `P-384`; `P-521` in certificate chains
  only), and opt-in ML-DSA (`ML-DSA-44`, `-65`, `-87`) for private TLS 1.3
  deployments.
- **Deliberately left out:** TLS 1.0 and 1.1, CBC/RC4/3DES/static-RSA/FFDHE
  suites, TLS 1.2 renegotiation, session resumption, pre-shared keys (PSKs),
  0-RTT early data, raw public keys, and Ed25519 certificates. Every connection
  performs a full handshake and verifies the peer's certificate afresh.

See [HANDSHAKE.md](../crates/straumr-tls/HANDSHAKE.md) for the exact
negotiation rules, key exchange behavior, private profiles, and record-layer
limits.

### The rest of the stack

- **`straumr-http-core` and `straumr-http`:** sans-IO HTTP/1.1 and HTTP/2
  engines and a pooled client. Requests are never retried automatically.
  `straumr-http` does not read proxy settings on its own (pair with
  `straumr-proxy` when proxies are needed).
- **`straumr-server`:** HTTP/1.1 server and optional web layer, whose servers
  speak HTTP/2 as well. The web layer supports neither server push nor extended
  `CONNECT`. The standalone HTTP/2 server engine in `straumr-http-core` can
  enable extended `CONNECT` with `Config::new().connect_protocol(true)`.
- **`straumr-ws`:** RFC 6455 WebSocket client and server. WebSocket extensions,
  including compression (`permessage-deflate`), are not implemented.
- **`straumr-proxy`:** proxy discovery, `NO_PROXY` matching, HTTP `CONNECT`,
  SOCKS4/4a/5/5h, TLS to `https` proxies, Basic/Digest/NTLM/SSPI proxy
  authentication, and PAC evaluation (native on Windows/macOS, opt-in Boa
  elsewhere).
- **`straumr-sftp`:** SFTP version 3 client over the system `ssh` binary. There
  is no SSH or cryptography implementation in-process.
- **`straumr-time` and `straumr-diagnostics`:** shared deadline/timeout rules
  and opt-in structured event reporting. Diagnostic events carry typed fields
  only (connection IDs, stages, counts, error kinds) and omit peer-provided
  text, credentials, URLs, paths, bodies, and raw errors.

## Secure defaults and policies

- **TLS policies (`straumr-tls`):** start from `ClientPolicy::public()` /
  `ServerPolicy::public()` for general peers or `private()` / `private_with()`
  when you control both ends (`private()` requires TLS 1.3, hybrid post-quantum
  key exchange, and P-384 or ML-DSA authentication). Policies can only be
  narrowed, never widened. TLS 1.2 Extended Master Secret (EMS) is required by
  default. Failed connections erase their secrets, and transport EOF without
  `close_notify` is reported as truncation (`Error::Truncated`). A
  configuration trusts nothing until given roots or a system verifier (see
  [tls-trust.md](tls-trust.md)).
- **HTTP parsing, redirects, and limits (`straumr-http-core`, `straumr-http`):**
  client and server share the same HTTP/1.1 grammar and framing rules so
  smuggling shapes are rejected identically.
  Redirects default to `Redirect::Manual`.
  `Redirect::Follow` refuses `https` to non-`https` downgrades, refuses
  cross-origin request bodies unless rewritten, and strips credentials and
  custom headers across origins (retaining only `Accept`, `Accept-Language`,
  `Accept-Encoding`, and `User-Agent`). `SchemePolicy` can restrict cleartext
  (`HttpsOnly`, `HttpsOrLoopback`). `wire_limit`, `body_limit`, and
  `ClientLimits::buffered_body` (32 MiB default) bound response memory. Errors
  and `Debug` output omit URLs, header values, and bodies.
- **HTTP server (`straumr-server`):** listeners share `Admission` limits (256
  concurrent connections, 16 queued, 10 s handshake timeout, 5 s admission
  timeout, 2 s head grace, 30 s drain timeout by default), and routes declare a
  `BodyLimit`. CORS is off by default (`permissive_cors` is opt-in).
  Compression is too. Once an app has turned it on with `App::compress`, the
  length of a reply can give away a secret that is in it beside input an
  attacker chooses (BREACH), so such a route has to say
  `cache-control: no-transform`.
  `Acceptor::private` applies the private TLS 1.3 profile. Unix socket binding
  refuses non-socket paths, including symlinks.
- **WebSocket (`straumr-ws`):** `AcceptPolicy` rejects cross-origin requests by
  default when an `Origin` header is present (browser-facing servers should set
  both `with_endpoint` and `with_hosts`). `Limits` default to 16 MiB per frame,
  16 MiB per message, 32 MiB output buffer, and a 60 s timeout on incomplete
  messages. `wss://` fails closed before dialing if no trust roots are
  configured.
- **Proxies (`straumr-proxy`):** malformed proxy environment variables or
  settings fail the targets they cover instead of silently going direct.
  `HTTP_PROXY` is ignored when `REQUEST_METHOD` is set (CGI). `LoginPolicy` for
  Negotiate/NTLM is empty by default and requires explicit opt-in
  (`allow_plain_http`) before authenticating over plain HTTP outside a literal
  loopback address. Refused credentials are remembered until cleared so retries
  do not lock accounts, and credentials are never forwarded to the origin or
  printed in errors or `Debug`.
- **SFTP (`straumr-sftp`):** `SshConfig` runs `ssh` isolated by default (no SSH
  config file, minimal fixed environment, unknown host keys refused, and
  `SSH_ASKPASS_REQUIRE=force` so `ssh` never prompts the terminal). `Secret`
  wipes its allocation with volatile writes on drop. `RemoteName::as_local`
  filters server-supplied filenames before local use. `Error::InvalidConfig`
  omits setting values.

### HTTP/2 negotiation and limits

The web listeners in `straumr-server` enable HTTP/2 by default. Set
`web::Config::http2` to `None` to disable it. The blocking helper
`web::serve_connection` always speaks HTTP/1.1.

- **Built-in TLS listeners** select `h2` by ALPN only on TLS 1.3.
  `Acceptor::new` and `Acceptor::private` prefer `h2` over `http/1.1`.
  `Acceptor::with_config` follows the configured order. An empty list means
  HTTP/1.1 only. A nonempty list must include `http/1.1` and may also include
  `h2`.
- **Cleartext and custom transports** such as streams returned by a `tcp_with`
  hook require `Http2::prior_knowledge` to accept an HTTP/2 preface. This is
  off by default. Enable it only for trusted peers or proxies. If the hook
  handles TLS, the web server cannot check what it negotiated. Prior knowledge
  never overrides the built-in TLS handshake.

Both HTTP/2 engines limit incoming encoded header blocks, decoded header lists
and the number of `CONTINUATION` frames per block. Other limits apply per
connection.

- **Concurrent streams** default to 100 on the web server. The pooled client
  uses the lower of `ClientLimits::h2_streams` (32 by default) and the peer's
  advertised limit.
- **Reset protection** (`reset_budget`) ends the connection by default when
  the count exceeds both 200 and four times the number of completed responses.
  Both engines count resets they send for peer errors, except when the client
  cancels after too many informational responses. Only the server counts
  incoming resets before the response ends. The server engine counts its
  automatic `431` replies as resets instead of completed responses.
- **Output** is subject to a `max_output` budget when queuing body data.
  Headers, control frames and empty end markers can still be queued when that
  budget is full. The web server uses `Http2::limits` with three overrides.
  It sets `max_output` to 128 KiB and disables `auto_release` and
  `connect_protocol`.

On the web server, a cancelled request keeps its stream slot while the server
continues its work, including synchronous code that cannot be interrupted.
Tasks spawned by the application do not reserve slots on their own. If such a
task later calls a synchronous route or layer for the request, the request
counts again while that code runs. This can temporarily put the connection
over its limit. `App::max_workers` separately limits concurrent offloaded
synchronous handlers, layers and body sources across the app.

## Testing and verification

### What exists today

- **Cryptographic test vectors (`straumr-tls`):** Wycheproof vectors (AES-GCM,
  AES-CBC, ChaCha20-Poly1305, ECDH, ECDSA, X25519, RSA PKCS#1/PSS, HKDF, HMAC,
  PBKDF2, PBES2, ML-KEM-768 and ML-KEM-1024), NIST ACVP vectors for ML-KEM and
  ML-DSA, and RFC 8448 TLS 1.3 handshake vectors.
- **Certificate verification comparisons:** comparison tests against OpenSSL
  and against the pinned `x509-limbo` corpus, with every intentional divergence
  recorded in `crates/straumr-tls/tests/limbo-policy.txt` (see
  [test-environment.md](test-environment.md)).
- **Interop suites:** automated tests against external peers -- OpenSSL 3.6+
  (including hybrid key exchange, EMS, client certificates, and whole-chain
  OCSP stapling), `curl`, Node.js, `gzip`, `zstd`, OpenSSH (`ssh`, `sshd`,
  `sftp-server`), and the Autobahn WebSocket test suite (both in-tree derived
  cases and an external runner against pinned upstream cases).
- **Property-based tests:** `proptest` suites in `straumr-http-core` (including
  differential checks against an independent reference HTTP/1.1 parser and
  `httparse`), `straumr-http`, `straumr-ws`, `straumr-proxy`, and
  `straumr-sftp`.
- **Fuzzing:** pure-Rust coverage-guided fuzzers live in `devtools/fuzz` (DER,
  X.509, CRL, OCSP, keys, PEM, TLS ClientHello, ML-DSA, P-384+ML-KEM-1024
  shares, HTTP/1.1, HPACK, HTTP/2, proxy replies/URLs/bypass, and the gzip
  encoder of replies, whose output `zlib-rs` has to decode) and
  `devtools/fuzz-ws` (WebSocket framing, handshakes, drivers, and differential
  fuzzing against `tungstenite`). They are run manually on demand.
- **CPU dispatch and constant-time checks:** `straumr-tls` tests each primitive
  across all CPU capability levels the host can emulate, checks that release
  builds stay within the baseline x86-64 target, and includes an ignored
  Valgrind Memcheck test for ML-DSA signing on Linux x86-64. See
  [CPU.md](../crates/straumr-tls/CPU.md).
- **Static checks:** strict workspace lints (including integer-cast lints in
  protocol parsers) and offline dependency/license checks (see
  [lints.md](lints.md)).

### What does not exist today

- **No outside audit** or independent cryptographic review.
- **No formal verification** or compiler-level constant-time proofs, and no
  comprehensive timing or taint study across all primitives (`CPU.md` documents
  the scope of the source review and disassembly spot checks).
- **No continuous fuzzing** (such as OSS-Fuzz); fuzzers run manually.
- **No CI coverage for other targets** beyond Linux x86-64, Windows x86-64, and
  macOS AArch64, and no live PAC/WPAD or SSPI proxy fixtures in CI on Windows
  and macOS.

## Platforms tested and when

- **Linux (`x86_64`):** tested locally with every change.
- **Windows (`x86_64`, `windows-2022`), macOS (`aarch64`, `macos-15`), and
  Linux on the minimum supported Rust version (`1.95`, `ubuntu-24.04`, baseline
  CPU):** tested in GitHub Actions via manual `workflow_dispatch` runs before a
  release, not on every push. Each workflow verifies a required-tests list
  (`scripts/ci_required_tests.py`) to confirm platform-specific paths (such as
  CryptoAPI, Security.framework, `epoll`/`kqueue`, and Arm SHA-512
  instructions) actually ran.
- **Other platforms** (Linux `aarch64`, `riscv64`, BSDs, WebAssembly,
  big-endian targets): some are type-checked manually with clippy sweeps, but
  none are tested in CI.

## Where `unsafe` code is

Every published crate sets either `#![forbid(unsafe_code)]` or
`#![deny(unsafe_code)]` with narrow, module- or item-scoped
`#[allow(unsafe_code)]` exceptions.

- **No `unsafe` (`#![forbid(unsafe_code)]`):** `straumr-http-core`,
  `straumr-http`, `straumr-ws`, `straumr-time`, `straumr-diagnostics`.
- **`straumr-tls` (`#![deny(unsafe_code)]`):** runtime CPU feature dispatch and
  wide x86 AES/GCM/GHASH vector loads/stores (`src/cpu.rs` and
  `src/cipher/`), volatile memory wiping (`src/zeroize.rs`,
  `src/bignum/uint.rs`), inline-assembly constant-time barrier
  (`src/ct/barrier.rs`), OS entropy calls (`src/rng/`), Windows CryptoAPI and
  macOS Security.framework bindings (`src/system/`), and test-only Valgrind Memcheck requests
  (`src/mldsa/memcheck.rs`). See [CPU.md](../crates/straumr-tls/CPU.md).
- **`straumr-proxy` (`#![deny(unsafe_code)]`):** Windows WinHTTP
  (`src/system/winhttp.rs`), Windows SSPI (`src/auth/sspi.rs`), and macOS
  CFNetwork (`src/system/cfnetwork.rs`).
- **`straumr-server` (`#![deny(unsafe_code)]`):** `kqueue` calls for idle
  connection parking (`src/web/park.rs`) and Windows `NtOpenFile` to open
  static files without traversing symlinks or junctions
  (`src/web/files/disk/windows.rs`).
- **`straumr-sftp` (`#![deny(unsafe_code)]`):** volatile wiping of `Secret` on
  drop (`src/ssh.rs`) and Windows `PeekNamedPipe` on `ssh` stderr
  (`src/windows_pipe.rs`).

Third-party Rust dependencies (such as `rustix`, `socket2`, `tokio`,
`windows-sys`, and `boa_engine`) contain `unsafe` of their own.

## Known trade-offs

- **SFTP password and passphrase handling (`straumr-sftp`):** the built-in
  askpass runs `printenv` as `SSH_ASKPASS` and passes the password or key
  passphrase through `ssh`'s environment variables. On Unix, the same user and
  root can read that environment for as long as the `ssh` process lives. The
  built-in askpass is refused on Windows, when an `SshConfigFile` is used, or
  when `SendEnv` or `Include` options are set. Supply your own
  `SshConfig::askpass` program (or use key/agent authentication) if exposing
  the secret in `ssh`'s environment is unacceptable. Also treat `Error::HostKey`
  and `Error::Authentication` (classified from `ssh` stderr) as diagnostic
  labels, not security decisions.
- **PAC scripts and WPAD (`straumr-proxy`):** on Windows and macOS, system PAC
  scripts are evaluated by WinHTTP and CFNetwork. Elsewhere, enabling the `pac`
  feature runs untrusted JavaScript in-process on Boa; time, recursion, and
  loop iterations are bounded, but memory is not, so a hostile script can
  exhaust process memory. With WPAD auto-discovery enabled, the script URL may
  come from DHCP or unauthenticated `http://wpad.<domain>/wpad.dat`. If a
  system PAC script is unreachable, resolution falls back to manual proxies and
  then direct unless `PacFailure::Error` is configured. Leave `pac` and
  auto-discovery disabled on untrusted networks.
- **Plaintext proxy logins and legacy digests (`straumr-proxy`):** HTTP Basic
  and SOCKS4/5 credentials cross the network in the clear on plain `http://`
  and SOCKS proxies. `straumr-proxy` enables `straumr-tls`'s `legacy-digests`
  feature (MD4 and MD5) for HTTP Digest fallback and NTLMv2; TLS itself never
  uses MD4 or MD5.
- **TLS offer fingerprinting and 256-bit key exchange (`straumr-tls`):**
  without an explicit cipher-suite list, default suite order reflects whether
  the CPU has hardware AES-GCM instructions, which an observer can distinguish.
  `ClientPolicy::public()` prefers `X25519MLKEM768` and `P-384`, but still
  allows 256-bit key exchange (`X25519`, `P-256`) unless narrowed with
  `no_256_bit_key_exchange()` or `hybrid_only()`.
- **RSA blinding without prime factors (`straumr-tls`):** RSA private keys
  built from modulus and exponents alone (without prime factors) do not use
  base blinding; see [CPU.md](../crates/straumr-tls/CPU.md).
- **Cleartext HTTP by default (`straumr-http`):** `Config::scheme_policy`
  defaults to `SchemePolicy::Any`. Set `SchemePolicy::HttpsOnly` or
  `SchemePolicy::HttpsOrLoopback` if cleartext HTTP should be refused.
- **Static file trees (`straumr-server`):** the `files` feature expects a
  trusted publisher directory (replace files atomically and refresh
  precompressed siblings together).
