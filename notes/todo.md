# Standing lists

What straumr deliberately does not do, and what might change that. Work, defects and open
decisions are in `bz`, not here. Gone through against the code on 2027-01-01, by reading.

## Only if somebody needs it

- **WebSocket compression** (permessage-deflate). It saves bandwidth on JSON feeds. It costs memory for every
  connection, needs a limit against decompression bombs, and message sizes can give away secrets. Peers normally work
  without it.
- **Kerberos outside Windows.** Matters on company networks with Linux or macOS clients. A large piece of work without
  C libraries. Windows has SSPI, and NTLMv2 works everywhere.
- **`FTP_PROXY`** (`ftp_proxy`). It is read only where KDE's mode 4 names it, so an FTP target otherwise uses
  `ALL_PROXY`, the system's settings or goes direct. curl reads it. It must not become just another proxy variable: any
  of them keeps the system's settings from being read, so `FTP_PROXY` alone would send HTTPS past the system's proxy or
  script. Instead, with none of `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` set, it could decide for FTP targets alone
  and the system for all others. To settle too: which bypass list then holds.
- **Passing over an `https` or SOCKS 5 proxy that is silent after its first answer.** One that opens TLS, or answers
  the greeting, and then never answers the request for the target fails every request, with a working proxy behind it
  in the list, and nothing is remembered. A plain `http` proxy that is silent from the start is passed over. The rule is
  that a later route is tried only if the proxy never sent a byte, and `docs/proxy-discovery.md` says so ("Failover
  between routes"), so this changes the contract.
- **A setting for the time that revocation may take on a system's own verifier.** On Windows retrieval has five seconds
  (`REVOCATION_FETCH` in `crates/straumr-pki/src/system/limits.rs`), in a call that cannot be interrupted. A caller with
  a shorter handshake limit cannot lower it, and one behind a slow proxy cannot raise it. macOS has no such bound:
  `SecTrustEvaluateWithError` may fetch for as long as it likes.
- **A largest RSA key that callers choose**, beside `min_rsa_bits`. `SignaturePolicy::MAX_RSA_BITS` in
  `crates/straumr-pki/src/signature_registry/limits.rs` is a constant, 8192, so the cost of verification cannot be
  capped at 4096 bits. Admitting a root with RSA-16384 would also need larger sizes in straumr-crypto.
- **Reading a private key for RSA-PSS.** `crates/straumr-crypto/src/keys/private.rs` refuses `id-RSASSA-PSS`. RFC 4055
  allows it in PKCS#8, and `openssl genpkey -algorithm RSA-PSS` writes it, so people have to convert the key file.
  `AnyPrivateKey` has nowhere to keep the restriction that the key carries.
- **A policy for the signature of a CSR on itself.** Certificates, CRLs and OCSP responses have
  `verify_signature_with_policy`. `CertificationRequest` has only `verify_self_signed`, which takes RSA with SHA-1, and
  `RequestReview` does not show the algorithm. The comment at the method tells callers to look.
- **The debug data of a peer's `GOAWAY`.** The HTTP/2 engine drops it, and `PeerGoAway` has the code and the last stream
  alone. An operator who is cut off with `ENHANCE_YOUR_CALM` cannot see the peer's reason. It would be a bounded copy
  behind an accessor, shown as untrusted text.
- **Following a client that lists ChaCha20 first**, as OpenSSL's `SSL_OP_PRIORITIZE_CHACHA` does, which spares a phone
  without AES instructions. `ServerPolicy::follow_client_cipher_order` follows the whole order of every client. A mode
  for ChaCha20 alone does not exist.
- **Composite signatures**, ML-DSA with a classical one. OpenSSH has them. `docs/crypto-transition.md` says what has to
  happen first in TLS ("Private authentication").

## Settled: leave as it is

- **TLS without resumption, pre-shared keys, early data, raw public keys and Ed25519 certificates.** They add state and
  risk, and connection pools recover much of the cost. `HANDSHAKE.md` of straumr-tls has the list.
- **ML-DSA only by choice, in private TLS 1.3**, and **the groups of the profiles**. `HANDSHAKE.md` and
  `docs/crypto-transition.md` have the reasons and say what would change them.
- **The HTTP client neither retries nor looks up proxies unless it is told to.** Only the application knows whether a
  request can be repeated. The README of straumr-http has the conditions.
- **No NTLMv1 or LM, and no `auth-int` in Digest.** The first two are broken, the third is hardly used.
- **SFTP version 3, without repeating anything.** Version 3 is what OpenSSH speaks. That it runs over the system's `ssh`
  is not settled any more: it is a fault, and straumr#251 replaces it.

## All unsafe code, for review

Everything that uses `unsafe`, listed at the owner's request, also where it looks unavoidable. Ideas for replacing it are
from reading, none was tried. Paths are relative to the crate. Dependencies such as `rustix`, `socket2`, `tokio`,
`windows-sys` and Boa have unsafe code of their own, which is not listed.

straumr-crypto:

- [ ] `src/cpu.rs`: entry into functions for CPU features found at run time, and some intrinsics. The base of the kernels.
- [ ] `src/cpu/memory.rs`: the unsafe traits `Vector` and `Word` with their implementations, unaligned loads and stores,
  zeroed vectors and access to lanes.
- [ ] `src/ct/barrier.rs`: an empty assembly block, so that the compiler makes no branch out of a secret mask. Without it
  only `black_box` is left, which promises nothing.
- [ ] `src/memcheck.rs`: requests to Valgrind in assembly, for a test.

straumr-base:

- [ ] `src/cf.rs`: the declarations of Core Foundation and the typed references to its objects, on macOS.
- [ ] `src/wipe.rs` and `src/wipe/zeroize.rs`: volatile writes, a fill with a barrier of assembly behind it, spare
  capacity of vectors, strings as bytes. The `zeroize` crate would move it into a dependency.

straumr-pki:

- [ ] `src/system/windows/binding.rs`: CryptoAPI, for certificates and the stores of Windows.
- [ ] `src/system/macos/binding.rs`: Security.framework and Core Foundation, for the same on macOS. Without these two
  there is no `SystemTrust` there.

straumr-tls:

- [ ] `src/tls/keylog/windows.rs`: creating a key log file, its handle, its owner and its permissions on Windows.

straumr-proxy:

- [ ] `src/pac/wpad.rs`: `gethostname` on the BSDs, for the name that WPAD searches with.
- [ ] `src/pac/engine/winhttp.rs`, `src/system/windows.rs` and `src/windows_text.rs`: Internet Options and PAC scripts
  through WinHTTP, and its strings.
- [ ] `src/pac/engine/cfnetwork.rs`, `src/system/core_foundation.rs` and `src/system/macos/store.rs`: proxy settings and
  PAC scripts of macOS, with a callback on a run loop.
- [ ] `src/auth/sspi.rs`: Negotiate and NTLM through SSPI on Windows, with `Send` for its state.

straumr-server:

- [ ] `src/blocking/endpoint.rs`: one `ioctl`, to ask how much of the output of a socket has not been sent.
- [ ] `src/blocking/park/kqueue.rs`: two calls of `kevent` on macOS and the BSDs. `poll` is the safe alternative, and
  costs more with many idle connections.
- [ ] `src/web/files/disk/windows.rs`: `NtOpenFile`, to open a static file without following links or junctions.

straumr-host:

- [ ] `src/dns.rs`: `getaddrinfo`, for lookups that the standard library cannot express.
- [ ] `src/process/supervision/windows_pipe.rs`: `PeekNamedPipe`, to read what `ssh` says without waiting. Overlapped
  I/O (straumr#33) may replace it, with unsafe code of its own.
- [ ] `src/process/supervision/watch.rs`: registers the descriptor of a process with Tokio on Linux.
  `AsyncFd::register_with_interest` is unsafe because of the lifetime of descriptors. The safe functions that it
  replaced are deprecated as unsound.

Tests and tools:

- [ ] `straumr-test-base/src/counting.rs`, `straumr-test-base/src/freed.rs` and `devtools/bench/src/alloc.rs`: allocators
  that count, or look at what is freed. The trait `GlobalAlloc` is unsafe.
- [ ] `tests/keepalive.rs` in straumr-dial and straumr-server: reads a socket option on Windows.
- [ ] `straumr-family-tests/tests/signals.rs`: `signal` and `pthread_kill`.
- [ ] `straumr-proxy/tests/diagnostics.rs`: `signal`. `straumr-tls/src/stream/tests/sides/wakers.rs`: a waker whose clone
  panics.
- [ ] `devtools/fuzz-engine/src/coverage.rs` and `watchdog.rs`: the coverage counters that the compiler puts into the
  binary, and `prctl` with `getppid`.
