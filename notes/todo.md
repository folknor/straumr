# Open items

Written 2026-12-23, from going through what straumr deliberately does not do.
Recommendations, not decisions, unless one is marked as decided. Defects and
dated work are in `bz`, not here.

## To decide

### PAC scripts have no memory limit

**Decided 2026-12-23: the first release ships with Boa and the warning in the
README. Revisit the engine after the release.**

With the `pac` feature, Boa runs the script inside the application. Loops and time
are bounded, memory is not. That matters most with
automatic discovery: the address then comes from the DHCP lease or is
`http://wpad.<domain>/wpad.dat`, so whoever runs the network, or can answer on
it, picks the script. It can use up the memory of the application. The README
says so now, and advises to leave `pac` or discovery off on such networks.

It concerns systems other than Windows and macOS, which run the scripts of the
system natively, and `Resolver::pac_script` on all but macOS.

Engines looked at on 2026-12-23, from their documents only, none of them run:

- [jillclimb](https://github.com/openai/jillclimb) (OpenAI, Apache-2.0), the first
  to try. Made for untrusted scripts inside the process, with budgets for fuel and
  live memory, and no `unsafe`. On crates.io it is only a reserved name, so look
  first whether it has been published. If not, we would have to copy it into a
  crate of ours. It builds with Bazel, generates tables from downloaded data, and
  pins a newer Rust than the oldest we promise.
- [ViperJS](https://github.com/MerlijnW70/viperjs) (MIT or Apache-2.0). On
  crates.io, no dependencies, no `unsafe`, with a time budget and an approximate
  heap budget. No pushes since 2026-11-01, so using it means a fork of our own.
- Boa: no setting for a memory limit was found, but its source was not searched
  thoroughly.

Without another engine: run the script in a process of its own with a memory
limit. Open question: a library has no binary of its own to start, so the
application would have to supply one or let itself be started again.

Bench: PARTLY - `brokkr bench proxy-pac --work load,evaluate --script small,large`, us_per_operation, load_us, load_peak_kib and loaded_rss_kib, and window_allocated_bytes and window_peak_bytes with `--build allocations`: the baseline for another engine. No script there tries to use up memory, and none runs in a process of its own. See straumr#162.

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

The guide explicitly acknowledges Boa has no heap limit. Worker and loop caps do not bound retained JS globals, intermediate strings or the full answer copied by `Program::ask` before the 32-route cap. A hard heap and execution bound requires engine accounting or a supervised isolated process.

### All unsafe code, for review

Everything that uses `unsafe`, listed on 2026-12-23 at the owner's request, also where
it looks unavoidable. The remarks on what could replace it are ideas from reading.
None has been tried or measured. straumr-http, straumr-http-core, straumr-ws,
straumr-time and straumr-diagnostics forbid it in their sources. The other published
crates deny it, with exceptions for the places below. Places found since are added.

straumr-crypto, CPU instructions and constant time:

- [ ] `src/cpu.rs`: entry into functions for CPU features found at run time, some
  intrinsics, unaligned vector loads and stores, zeroed vectors, wiping. The base of
  the kernels below. Look for intrinsics and loads that current Rust has as safe ones.
  Bench: PARTLY - `brokkr bench tls-bulk --suite tls13-aes128-gcm,tls13-chacha20 --mask none,haswell,sandybridge`, `brokkr bench digest --algo sha256,sha512 --mask none,sandybridge` and `brokkr bench mlkem --mask none,sandybridge`, the wall and the kernel_NAME lines. Kernels for AVX-512 need a host that has it.
- [ ] `src/cipher/wide_x86.rs`: loads and stores of 1, 2 or 4 blocks for each vector.
  Bench: PARTLY - `brokkr bench tls-bulk --suite tls13-aes128-gcm --mask none,alderlake,sandybridge --record-bytes 256,16384`, the wall and kernel_gcm. The form with 4 blocks for each vector needs AVX-512.
- [ ] `src/cipher/gcm/fused_x86.rs`: AES-CTR and GHASH in one pass, on raw pointers.
  Bench: PARTLY - `brokkr bench tls-bulk --suite tls13-aes128-gcm --mask none,alderlake,sandybridge --record-bytes 256,16384`, the wall and kernel_gcm. The form with 4 blocks for each vector needs AVX-512.
- [ ] `src/cipher/ghash/clmul_x86.rs`: GHASH with carryless multiplication, on raw
  pointers. For these three: slices or fixed arrays instead of pointers, if the speed
  holds in the benches.
  Bench: PARTLY - `brokkr bench tls-bulk --suite tls13-aes128-gcm --mask none,alderlake,sandybridge --record-bytes 256,16384` (wall), where it runs inside the GCM kernel; by itself it has no bench.
- [ ] `src/ct/barrier.rs`: an empty assembly block, so that the compiler makes no
  branch out of a secret mask. Without it only `black_box` is left, which promises
  nothing.
  Bench: PARTLY - `brokkr bench ct-eq --len 16,48,47` and `brokkr bench signature --key ecdsa-p256` (wall) for the time it costs. Whether a branch comes out of a mask is not a matter of time.

straumr-base, wiping secrets:

- [ ] `straumr-base/src/wipe.rs`: volatile writes, a fill with a barrier of assembly behind it, spare capacity of vectors, strings as bytes.
  The `zeroize` crate would move it into a dependency.
  Bench: PARTLY - `brokkr bench tls-bulk --suite tls13-chacha20 --record-bytes 200,16384` and `brokkr bench key-agreement --group x25519` (wall) for small ranges, and `brokkr bench ws-messages --transport memory --size 1048576 --flow send,recv` for large ones. The wipes of strings are not told apart in any bench.

straumr-tls, calls into the operating system:

- [ ] `src/system/windows.rs`: CryptoAPI, for certificates and the stores of Windows.
  Bench: NONE - needs Windows, and a bench of `SystemTrust`. Related: straumr#195.
- [ ] `src/system/macos.rs`: Security.framework and CoreFoundation, for the same on
  macOS. Without these two there is no `SystemTrust` there.
  Bench: NONE - needs macOS, and a bench of `SystemTrust`. Related: straumr#195.
- [ ] `src/tls/keylog/windows.rs`: the owner and the permissions of a key log file on Windows.
  Bench: N/A

straumr-proxy:

- [ ] `src/pac/script/names/system.rs`: `getaddrinfo` on Unix, for the code that the standard library drops.
  Bench: N/A
- [ ] `src/pac/wpad.rs`: `gethostname` on FreeBSD, OpenBSD, NetBSD and DragonFly BSD, for the name
  that WPAD searches with.
  Bench: N/A
- [ ] `src/system/winhttp.rs`: Internet Options and PAC scripts through WinHTTP, with
  a callback and `Send` and `Sync` for its handle.
  Bench: NONE - needs Windows.
- [ ] `src/system/cfnetwork.rs`: proxy settings and PAC scripts of macOS, with a
  callback on a run loop.
  Bench: NONE - needs macOS.
- [ ] `src/auth/sspi.rs`: Negotiate and NTLM through SSPI on Windows, with `Send` for
  its state. For NTLM there is `Ntlm`, in safe Rust.
  Bench: NONE - needs Windows, and a proxy that asks for a login.

straumr-server:

- [ ] `src/web/park/kqueue.rs`: two calls of `kevent` on macOS and the BSDs. `rustix` marks it
  unsafe because of the lifetime of descriptors. `poll` is the safe alternative, and
  costs more with many idle connections.
  Bench: NONE - needs macOS or a BSD, and server-idle runs on Linux alone.
- [ ] `src/web/files/disk/windows.rs`: `NtOpenFile`, to open a static file without
  following symbolic links or junctions.
  Bench: NONE - needs Windows, and a bench that serves static files, which there is on no system.

straumr-sftp:

- [ ] `src/windows_pipe.rs`: `PeekNamedPipe`, to read what `ssh` says without waiting.
  Overlapped I/O (straumr#33) may replace it, with unsafe code of its own.
  Bench: NONE - needs Windows, where sftp-idle and sftp-transfer over a process would do.
- [ ] `src/driver/tokio/child.rs`: registers the descriptor of a process with Tokio on Linux. `AsyncFd::register_with_interest`
  is unsafe because of the lifetime of descriptors. The safe functions that it replaced are deprecated as unsound.
  Bench: COVERED - `brokkr bench sftp-session --driver tokio --beside 256 --beside_as idle,closing`, window_ms, for what it saves over the signal.

Tests and tools, which are not in the published packages except for the first:

- [ ] `straumr-crypto/src/memcheck.rs`: requests to Valgrind in assembly, for a test.
  Bench: N/A
- [ ] Allocators that count or inspect allocations: `straumr-test-support/src/counting.rs`
  for `tests/alloc.rs` in straumr-tls,
  straumr-http-core and straumr-sftp, `tests/web_alloc.rs` in straumr-server, and
  `tests/{connections,memory,read_into,soak}.rs` in straumr-ws. `src/freed.rs` looks at what is freed, for `tests/wipe.rs` in straumr-ws and straumr-proxy, and reads it with assembly. The trait
  `GlobalAlloc` is unsafe, so there is no other way to write one.
  Bench: N/A
- [ ] `tests/keepalive.rs` in straumr-http and straumr-server: a call into Windows, to
  read a socket option.
  Bench: N/A
- [ ] `straumr-family-tests/tests/signals.rs`: `signal` and `pthread_kill`.
  Bench: N/A
- [ ] `devtools/fuzz-engine/src/coverage.rs`: the coverage counters that the compiler puts
  into the binary.
  Bench: N/A

Dependencies such as `rustix`, `socket2`, `tokio`, `windows-sys` and Boa have unsafe
code of their own, which is not listed here.

### Where we differ from OpenSSH

Looked at on 2026-12-28, with the release of OpenSSH 10.7. All three are deliberate and stay for now. The READMEs of
straumr-tls and straumr-sftp give the reasons. We might want to reconsider each at some point:

- **X25519 on public TLS servers.** The next OpenSSH server drops ECDH below 384 bits by default, and
  `ServerPolicy::public()` keeps X25519 as its last choice. The occasion: an attack or other evidence against curves of
  256 bits, or knowing which groups the clients of our servers offer, if none of them needs X25519.
  Bench: N/A
- **Composite signatures**, ML-DSA with a classical one. OpenSSH has them, and TLS has no code points for them, so
  `PrivateAuthentication::MlDsa` rests on ML-DSA alone. The occasion: a specification for TLS with code points, and
  another implementation to test with.
  Bench: NONE - there is nothing to measure before there is a specification.
- **Automatic updates of host keys** (`UpdateHostKeys`). straumr-sftp turns them off, so a server without a host
  certificate that retires its last recorded key is refused as changed. The occasion: users who have to record new keys by hand because servers rotate them,
  or who are to move to host keys of a new type. It would be a choice of the caller.
  Bench: N/A

## Only if somebody needs it

- **WebSocket compression** (permessage-deflate). It saves bandwidth on JSON
  feeds. It costs memory for every connection, needs a limit against
  decompression bombs, and message sizes can give away secrets. Peers have to
  work without it, so nothing is broken by its absence.
  Bench: NONE - needs a parameter for compression in ws-messages and in the idle benches. Today's baseline is ws-messages by size, and ws-idle for the memory.
- **Kerberos outside Windows.** Matters on company networks with Linux or macOS
  clients. A large piece of work without C libraries.
  Bench: NONE - needs a KDC and a proxy that asks for a login; no bench logs in to a proxy.
- **`FTP_PROXY`** (`ftp_proxy`). It is not read, so an FTP target uses `ALL_PROXY`
  or goes direct although the variable names a proxy; curl reads it. It must not
  become just another proxy variable: any of them keeps the system's settings from
  being read, so `FTP_PROXY` alone would send HTTPS past the system's proxy or
  script. Instead, with none of `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` set, it
  could decide for FTP targets alone and the system for all others. To settle too:
  whether KDE's exceptions still hold when its mode 4 names this variable.
  Bench: N/A
- **Passing over an `https` or SOCKS 5 proxy that is silent after its first answer.** One that opens TLS, or answers
  the greeting, and then never answers the request for the target fails every request, with a working proxy behind it
  in the list, and nothing is remembered. A plain `http` proxy that does the same is passed over. The rule is that a
  later route is tried only if the proxy never sent a byte, and `docs/proxy-discovery.md` says so ("Failover between
  routes"), so this changes the contract.
  Bench: PARTLY - `brokkr bench proxy-down --silence reply` is the plain case.
- **A setting for the time that revocation may take on a system's own verifier.** On Windows it is five seconds,
  `REVOCATION_MILLIS` in `crates/straumr-tls/src/system/`, for `CertGetCertificateChain`, which cannot be interrupted.
  A caller with a shorter handshake limit cannot lower it, and one behind a slow proxy cannot raise it. macOS has no
  such bound: `SecTrustEvaluateWithError` may fetch for as long as it likes.
  Bench: NONE - needs Windows with a slow or dead revocation server, and macOS; no bench runs `SystemTrust`.
- **A largest RSA key that callers choose**, beside `min_rsa_bits`. `SignaturePolicy::MAX_RSA_BITS` in `crates/straumr-tls/src/signature_registry/mod.rs` is a
  constant, so a root with RSA-16384 cannot be admitted and the cost of verification cannot be capped at 4096 bits.
  The minimum can be set above it, which leaves no RSA at all; that is documented and not refused.
  Bench: N/A
- **A certificate check that the TLS engine hands out, as it hands out a signature** (`Step::WantSigner`): it would
  pause at the verifier, hand over an owned check and go on with the verdict. Today the asynchronous driver cannot
  tell which input leads to the verifier, so `take_in_async` in `crates/straumr-tls/src/stream/asynchronous.rs` moves
  the whole session to another thread for every piece of input until the handshake is complete. So a check that hangs
  after its handshake was given up keeps the session with its keys and buffers; while the limits of `VerifierLimit` are
  reached, a handshake can be refused whose peer was verified already, or a server's whose client has no certificate;
  and a session that had failed under another driver and is handed over can report `VerifierUnavailable` in place of
  `InappropriateState`. It is a change of all four engines.
  Bench: COVERED - `brokkr bench tls-connect --side client --verifier blocking --abandoned 64 --concurrent 16 --count 2000`.

  *Design hunt, `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

  A larger architectural opportunity is for the engine to surface a suspended verification request, so only actual verifier calls reserve check capacity. Currently `take_in_async` moves the whole connection and buffer to a worker on every nonempty pre-completion feed for a blocking verifier. Even input that never reaches verification can receive VerifierUnavailable. Moving that boundary requires a real engine continuation that retains the unconsumed input and resumes the same handshake exactly once.

## Settled: leave as it is

- **TLS without resumption, pre-shared keys, early data, raw public keys and
  Ed25519 certificates.** They add state and risk, and connection pools recover
  much of the cost. Public web sites do not use Ed25519 certificates.
  Bench: PARTLY - `brokkr bench http-connect --tls no,yes --driver blocking,tokio` (p50_us, wall) is what a full handshake adds to each new connection, and `brokkr bench http-callers --tls yes` what a pool recovers. What a resumed handshake would cost does not show.
- **ML-DSA only by choice, in private TLS 1.3.** `HANDSHAKE.md` of straumr-tls says when that
  changes ("Private authentication").
  Bench: PARTLY - `brokkr bench tls-negotiation --versions tls13 --identity ecdsa-p256,mldsa65` (kv.us_per_handshake, kv.server_bytes_per_handshake) for the cost. When to require it is not a matter of time.
- **The groups of the profiles.** The private one has SecP384r1MLKEM1024 unless told otherwise, the public client
  keeps X25519 and P-256 without a date, and the public server refuses clients that have only P-256.
  `HANDSHAKE.md` of straumr-tls has the reasons and what would change each ("Key exchange").
  Bench: COVERED - `brokkr bench tls-negotiation --versions tls13 --identity ecdsa-p384 --group x25519mlkem768,secp384r1mlkem1024` for the cost of the two hybrids.
- **The HTTP client neither retries nor looks up proxies unless it is told to.** Only the
  application knows whether a request can be repeated.
  `Error::unprocessed()` tells when one was certainly not processed, and
  `Replay::StaleConnection` repeats a request once whose pooled connection was gone.
  Bench: COVERED - `brokkr bench http-stale --close unanswered,behind --driver blocking,tokio --replay no,yes`, failures, replays and peer_requests.
- **No NTLMv1 or LM, and no `auth-int` in Digest.** The first two are broken, the
  third is hardly used.
  Bench: N/A
- **SFTP version 3 over the system's `ssh`, without repeating anything.** Keys,
  agent, configuration and jump hosts come with `ssh`, and version 3 is what
  OpenSSH speaks.
  Bench: N/A

## To evaluate: the findings round of 2026-12-29

Taken from the closing reports of the agents that worked through the findings, in
the commits after `1ac5fce2`. The claims have not been checked against the code,
and changes that a report did not mention are missing here.

### Decisions for the owner

- [ ] **SHR-051, certificate-expiry warnings** (`hygiene-shared.md`): when should an
  identity that is not in use warn, and should clones with different clocks share
  the suppression of repeated warnings?
- [x] **KIT-068, runtime baseline of the full gate** (`tooling.md`). Raised
  concurrency and accepted a fresh warm baseline on bygg.
- [ ] **Open fuzz tooling and coverage findings** (same files): the agent left them
  alone without saying why. Fix, drop, or give to someone else?

### Behavior changes: keep, adjust or revert?

- [ ] Private-key input is limited by default to 16 MiB encoded and 8 MiB decoded;
  both are configurable.
- [ ] Ordinary X.509 documents are limited to 16 MiB, large CRLs to 256 MiB.
- [ ] Loopback host inputs are limited to 4,096.
- [ ] Filtering the response to a failed upload collects at most 1 MiB.
  Application callbacks can still allocate on their own.
- [ ] Publishing a local file hashes the complete file, also for HEAD and range
  requests. What does that cost for large files?
- [ ] Binding a Tokio filesystem (Unix socket) listener is asynchronous and uses a
  dedicated thread per listener.
- [ ] Crypto: typed cipher, hash and KDF APIs, digest-tagged prehashes, checked
  lengths, consistent PSS restrictions, and separate deterministic and
  entropy-backed generators.
- [ ] SFTP: handles are bound to their session, local files are created
  exclusively, the SSH configuration is validated, and collection of inherited
  stderr is bounded.
- [ ] Server: admission, shutdown and worker deadlines changed (`3a054dba`,
  `4aab0d76`, `fbc2c121`).
- [ ] TLS: server key lifetime after an identity reload changed (`dddf2e26`).
- [ ] WebSocket: strict URL validation that matches the server is available beside
  the general outbound grammar.
- [ ] HTTP client: new `connector` feature. Stream coordination and process
  supervision also sit behind new optional features (`waiting` agent).

### Judgment calls the agents made: agree?

- [ ] WebSocket: double-slash URLs stay valid for outbound connections.
- [ ] WebSocket: blocking shutdown keeps its final attempt, reachable through
  `shutdown_with`.
- [ ] TLS: constructor failure semantics kept as intentional, and documented.
- [ ] Certificates: raw extension issuance kept as deliberate; no further module
  splitting.
- [ ] Crypto: ALG-028, ALG-029, ALG-034 and CRY-068 closed without change; the
  independent P-256 formulas stay for differential testing (`448109ee`).
- [ ] HTTP client: no separate transport crate; the `connector` feature instead.
- [ ] HTTP client: default ports and offload settlement were tightened without a
  demonstrated defect. Worth keeping?
- [ ] Diagnostics: no separate diagnostics package (`15d4f019`).
- [ ] Tooling: no universal timing framework (KIT-006), no more crate splitting
  (KIT-023).
- [ ] Server: the last proposals closed as structural preferences or already
  covered (`5d566dd0`).
- [ ] Test suite: broader reorganizations left out where tests already covered the
  behavior.
- [ ] Waiting: socket low-water behavior and Apple error classification are
  documented assumptions, not checked in code.
- [ ] SFTP: the limits of inherited stderr and of SSH's diagnostic wording are
  documented, not solved.

## To evaluate: the round on `bugs.md` of 2026-12-29

From the closing reports of the agents, who were asked for every change of behavior
or public API. Not checked against the code.

### Decisions for the owner

- [ ] **TCP keepalive on OpenBSD, Haiku and Vita**: the default of 60 s now fails
  there with `Unsupported`, where it was silently not set before. Turn it off by
  default on those three?
- [ ] **KIT-032** (`tooling.md`): a fuzz target that never returns needs a watchdog
  from outside. The agent recommends a separate supervisor process, since a thread
  would disturb the coverage counters.

### Policy choices the agents made: agree?

- [ ] Server: a failure to turn off linger is a setup failure, and is not counted in
  `ServerStats::rejected()`.
- [ ] SFTP: an invalid REALPATH or READLINK reply ends the session.
- [ ] SFTP: the server's limit on handles is reported and not enforced.
- [ ] SFTP: `Auth::Key` still lets more identities be added; now documented.
- [ ] HTTP: port zero is refused in every `OriginHost`, also in a logical origin
  used with a Unix socket.
- [ ] HTTP: one dedicated thread per active blocking body reader, within the
  existing admission limits.
- [ ] Proxies: an ambiguous failed write of a password backs off, for forwarding and
  CONNECT alike.
- [ ] Proxies: if the clock panics while a back-off is set, the next login is
  admitted at once.
- [ ] TLS key log: 64 more records per batch, eight retries of an interrupted write,
  the overflow is dropped. Appending needs read access; Unix locking is advisory.

### Changes of public API

- [ ] TLS: `TlsConnector::agent` returns `Result`. New `TlsStream::try_map_transport`,
  `TlsCause::Closed` and `Time::unix_seconds`. `ServerIdentityAges` holds `i128`.
- [ ] Crypto: `Pkcs1Capacity` and `PssCapacity` in place of misleading length errors.
- [ ] Time: `deferred()`, `is_deferred()` and `Exchanged::Deferred`.
- [ ] Diagnostics: `ProcessReportsDropped` and `ProxyPasswordBackoffSkipped`.
- [ ] HTTP: `ErrorKind::ProxyDigestRenewalExhausted`. HTTP core:
  `ClientConn::send_request_with_proxy_authorization`, and streamed body writers
  accept `impl Output`.
- [ ] Proxies: `Found::Endpoints`, `BlockingSetup` and `DigestRenewalExhausted`.
- [ ] Server: `Cancelled::ProbeFailed`.
- [ ] SFTP: typed calls return `RemotePath` and `SymlinkTarget` in place of
  `Answer::OneName`. New `Violation::EarlyVersion`. `TransferLimits::write_bytes`
  is an upper bound that can be zero.

### Other changes of behavior

- [ ] HTTP/2: the header-list setting accepts up to 54,526,208 bytes, before 16 MiB.
- [ ] HTTP: a port that a resolver chose is kept on direct dials through either
  connector. SOCKS keeps the requested port.
- [ ] HTTP: a retired HTTP/1 connection no longer stops callers from sharing a dial.
- [ ] Server: `worth_compressing` is not called when the client refuses identity.
- [ ] Server: in-memory HTTP/2 exchanges no longer time out a source.
- [ ] Server: `Vary` is merged, and keeps a wildcard as it is.
- [ ] WebSocket: a direct authority with an empty port is refused, and the server
  names `Host` as the reason.
- [ ] WebSocket: a failed shutdown reports `WsCloseTimeout` exactly once.
- [ ] SFTP: a listing may hold at most two dot entries; negotiated request-body
  limits are enforced.
- [ ] Bench: `ws-idle` is version 3 and rejects idle samples that may be mixed, so
  older results do not compare.
