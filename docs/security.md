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
  speak HTTP/2 as well. There is no server push and no extended `CONNECT`.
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
  smuggling shapes are rejected identically. HTTP/2 enforces default caps on
  concurrent streams, header sizes, continuation frames, output buffering, and
  rapid stream resets (`reset_budget`). Redirects default to `Redirect::Manual`;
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
  HTTP/2 is on by default in the web layer: its TLS listeners offer `h2` with
  `Acceptor::new` and `Acceptor::private`, and with `Acceptor::with_config` only
  if the ALPN list of the configuration names it. They select it on TLS 1.3 only.
  On cleartext connections the server refuses an
  HTTP/2 preface unless `Http2::prior_knowledge` is set, which vouches for
  whoever connects. `Http2::limits` carries the caps named above. Requests whose
  client has cancelled them count against the concurrent streams for as long as
  their work goes on, synchronous code included, so resets cannot pile up work.
  Only a task that the application starts by itself does not count, but for the
  synchronous code of a route or layer that it calls. `App::max_workers` limits
  the threads for that in any case.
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
