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

## Structural findings

What was left in `structural.md`, from the design hunt. Hunter readings, which may be wrong. A finding
that is refuted or dropped leaves a comment at the code it names, and in `reference/` or `docs/` where it touches a
documented contract, so that it is not hunted again. Never cite the IDs in code or durable documents.

### STR-914 - An extra root that the system cannot read fails handshakes and not the constructor

`SystemTrust::with_extra_roots` reads a root with this crate's parser only. On Windows, `check` in
`straumr-tls/src/system/windows.rs` adds every extra root to a store on each handshake, and one that CryptoAPI calls
malformed is a `PlatformError`, so no server can be reached, those that Windows trusts by itself included. On macOS
`extra_certificate` (`macos.rs`) does the same for the roots that can matter to the server. It fails closed. It takes a
certificate on which the two parsers disagree, and none is known. Move: have the system read each root once in the
constructor, and report it as an `ExtraRootError`. From reading, not run.

Bench: NONE - needs Windows and macOS, and a root on which the two parsers disagree.

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

A certificate accepted by the common parser can first fail native conversion during a request. The extra-root operation then loses the input index that `ExtraRootError` carries at construction. Windows also discards the malformed status in `Store::add` before converting that case to a platform error.

Validate platform representability at construction where possible, retaining the first original index and operation code.

### STR-795 - Require the event-listener that wakes outside its lock, once there is one

`event-listener`, under async-channel and async-lock, calls `wake()` with the `std::sync::Mutex`
of its list locked (`with_inner` around `notify` in its `intrusive.rs`, 5.4.2), and `register`
drops a replaced waker there. An executor that polls right inside `wake` locks up even if the
poll gets its message, since dropping the listener takes that lock. A waker that panics there
also leaves the count of notified listeners wrong, but not one that is wrapped by `quietly` or `QuietWaker` of
`straumr_base::panics`. A payload of such a panic that owns a listener of the same event locks up all the same as
it is dropped. Tasks of a caller wait on such an event in: straumr-server, for a synchronous handler under `App::call` and for
`Reply::into_reader` (`web/sync.rs`), and for the `Body` of a request that was moved to another
executor (`web/body.rs`, `web/blocking.rs`); straumr-proxy, for logins and shared lookups (`logins.rs`,
`work.rs`). Tokio's scheduler and `block_on` never poll inside `wake`, so it takes another
executor, such as one inside an entered Tokio runtime. Locks and channels of our own are not
worth it for that. It is reported there (smol-rs/event-listener issue 168), with a fix in pull
request 172 that was not merged in December 2026. Once a release has it: check that it finishes
its list before any wake, also where a listener that is dropped passes its notification on, and
require that version in the manifests of straumr-server and straumr-proxy, for
`Cargo.lock` binds nobody else. From reading.

Bench: PARTLY - `brokkr bench server-reply --driver tokio,tokio-multi --handler sync` (server_cpu_us_per_request) for synchronous handlers: what a new version costs. The lock-up needs an executor that polls inside `wake`, which no bench has.

### STR-800 - The wake for the async-io reactor on Windows can go one day

`crates/straumr-http/src/socket/reactor.rs` follows every pending wait with a timer,
because `polling` 3.12.0 can miss that a socket is waited for (smol-rs/polling issue
271, with a fix in pull request 272 that was not merged in December 2026). Once a
release has the fix: require that version in the manifest of straumr-http, for
`Cargo.lock` binds nobody else, then remove `Rearm`. `AsyncIoStream` and
`tests/reactor.rs` can stay. An update of async-io or polling before that needs a look
at whether a new timer still notifies the reactor.

Bench: NONE - needs Windows; http-callers with TCP there would show it.

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`Rearm::after` uses system time on Windows intentionally. A paused request clock cannot drive a reactor repair. It depends on async-io timer registration behavior, as the source explains. Cargo.lock still selects async-io 2.7.0 and polling 3.12.0. There is no evidence this workaround is dead. Keep a dependency review check on updates, the isolated Windows reactor test and the real-time exception. Removal needs a dependency floor for downstream builds.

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

  *Second design hunt, scope `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

  Signing is modelled properly: `Connection::drive` returns `Step::WantSigner`, the operation is an
  object, and the session stays with the driver. Verification is modelled as "`feed` may block":
  `CertificateVerifier::verify` is called synchronously deep in the engine
  (`run_certificate_verifier` in `tls/conn/peer/evaluate.rs`), and `Connection::verifier_blocks` is a
  bool fixed at construction.

  Since nobody outside can tell which input leads to the verifier, `take_in_async` in
  `stream/asynchronous/handshake.rs` moves the whole `Connection` to another thread for every non-empty
  input until the handshake is complete. The comment on `Checks` says this openly. The results:

  - One thread round trip for each read during the handshake. A peer that sends a byte at a time costs
    a handoff for each byte. The step budget limits these per poll, not in total.
  - Admission is charged for input that never reaches a verifier, so an unrelated ServerHello can be
    refused with `VerifierUnavailable`.
  - An abandoned handshake leaves its complete session, with its handshake secrets, on a hung thread
    for as long as the verifier hangs. The job closure owns the `Connection`.
  - While a check runs the driver cannot hear the peer leave, send anything or tell the peer anything.
  - The blocking driver has none of this. A blocking verifier there runs in place, past any deadline,
    while a signer has `new_awaiting` to end the wait.

  **Move.** Add a verification step. The engine stops when the evidence is complete and hands out an owned
  `VerificationJob` (chain, staples, name, time, judgement id). The driver runs it wherever it wants
  and returns a sealed `Verdict` that only the job can create, bound to this session:

  ```rust
  Step::WantVerifier(VerificationJob)          // Send + 'static, no traffic secrets
  conn.provide_verdict(verdict)                // Verdict is minted only by VerificationJob::run
  ```

  What must hold for safety: the engine opens no further epoch and reports no completion before the
  verdict is there; a job dropped or panicked is `VerifierUnavailable`, never acceptance; a verdict of
  another session is refused; `judge_server` and `judge_client` stay the only place where the built-in
  checks and the callback are combined; both keep one clock reading. The type of `Verdict` carries most
  of that.

  With it `take_in_async`, the `Completed` struct, `Connection::verifier_blocks`, the `blocks` field,
  and the "any such piece can be refused" caveat go away. The limit counts checks and nothing else.
  Blocking and async drivers share one concept, "external work is outstanding", with
  `signer | verifier` as its two kinds, and `new_awaiting` can bound both. The engine side belongs to the
  reader of `src/tls/`; the need for it is visible only from here.
- **Reading a private key for RSA-PSS.** `PrivateCodec` in `crates/straumr-crypto` calls `id-RSASSA-PSS` public-only.
  RFC 4055 allows it in PKCS#8, and `openssl genpkey -algorithm RSA-PSS` writes it. The crates verify, certify and
  serve such leaves, so people have to convert the key file. `AnyPrivateKey` has nowhere to keep the restriction that
  the key carries.
  Bench: N/A
- **A policy for the signature of a CSR on itself.** Certificates, CRLs and OCSP responses have
  `verify_signature_with_policy`. `CertificationRequest` has only `verify_self_signed`, which takes RSA with SHA-1, and
  `RequestReview` does not show the algorithm, so a CA has to know to look.
  Bench: N/A
- **The debug data of a peer's `GOAWAY`.** The HTTP/2 engine drops it, and `PeerGoAway` has the code and the last
  stream alone. An operator who is cut off with `ENHANCE_YOUR_CALM` cannot see the peer's reason. It would be a bounded
  copy behind an accessor, shown as untrusted text.
  Bench: N/A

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

## To review: left over from the handoff of 2026-12-29

What still held when `pick-up.md` was retired. Compared with git, `bz`, the bench store and
the CI runs, not with the code. Decide for each: do, file in `bz`, or drop.

### Reviews and changelog

- [ ] **The sweep of 29 December** (`fbef8cc6..4d88902d`) has no second reader, and 15 of its scopes were refused or
  covered in part. straumr#212 has the list, and in its last comment the x509-limbo comparison with 0009f313 in
  the tree. Much has landed on top, so compare each point with main first.
  The reports are in `briefs/sweep-1229/`, gitignored, on bygg only.
- [ ] **The round on `bugs.md`** (`a252f19c`) has no independent review. The original list:
  `git show 35012e47:notes/bugs.md`. What the agents changed is in the last section of this file.
- [ ] **Older commits without a recorded second reader**: c276dd9e, c6ab1ade, 6f057a63 (all in 0.0.2) and 08a0dff6
  (not in it). Still worth a review, after all that has changed since?
- [ ] **`CHANGELOG.md`** has not been touched since 6a3ad770, so the findings round after it and the `bugs.md` round
  are missing. So are the public changes of the sweep, listed in straumr#212. Check both evaluation lists below
  against the code before writing the entries.

### Checks before the next release

- [ ] **The three workflows** last ran on b827e246, the release 0.0.2. Look above all at 0e7b60ab (the server's
  wake-up socket, of another kind on macOS and over TCP on Windows) and dddfe94d (the poller of the blocking server).
  No workflow covers a BSD. Related: straumr#26, straumr#95.
- [ ] **Fuzzing**: the rules of the runner have changed since the last logged runs, so every target of both packages
  needs a new pass. The commands are in `reference/releasing.md`.
- [ ] **OpenSSH 10.7**: nothing has run against it; bygg has 10.6p2. On the first Linux machine that has it, run
  `brokkr test --debug -p straumr-sftp FILTER` with each of these. On an older version they pass without having shown it:
  - `a_port_without_a_host_key_goes_by_the_bare_host`: a key that is `@revoked` for the bare host is refused on every port;
  - `files_without_a_meaningful_size_can_be_read`: `sftp-server` opens `/proc` only with `-O allow-procfs`.

  Run the rest of the crate's tests there too, since `sshd` has new rules for locked and expired accounts. No test makes
  a real `ssh` write a log line of over 1,024 bytes, as 10.7 can by escaping. Do not compare `sftp-*` benches over
  `sftp-server` across the upgrade.

### Benches that never ran

The bench store has no runs that compare the revisions around these changes. Is each still worth it? Runs from
plantasjen do not compare with runs from bygg.

- [ ] The clock that all crates share: `brokkr bench --rounds 6 --commit a74eea2 --commit a755975 http-callers
  --protocol h1 --callers 64 --idle 64 --driver blocking`.
- [ ] P-384, around 2d97ee0f: `signature --key ecdsa-p384 --op sign,verify,keygen` and `key-agreement --group p384`.
- [ ] RSA verification, around 162053d4: `signature --key rsa2048 --op verify`.
- [ ] Split WebSockets on Tokio, around fe105432: `ws-messages --transport memory --driver tokio,tokio-split
  --keepalive off,armed` and `ws-messages --content ping --size 8 --driver tokio,tokio-split`.
- [ ] Blocking certificate checks, around 344a6fbc: `tls-connect --side client --verifier blocking --abandoned 64
  --concurrent 16 --count 2000`.

### Records and tickets

- [ ] Decisions of the sessions of 26 to 28 December, the last of which is not in 0.0.2: `notes/swarm-1226/rulings.md`
  in git at a7e91043, and `briefs/swarm-1227/ledger.md` and `briefs/swarm-1228/ledger.md`, gitignored, on bygg only.
  `review-TLS-027.md`, the review of f790a1d that lay beside the first, is not in this checkout. Still needed?
- [ ] Open in `bz` besides: a write timeout per reply (straumr#213) and locking of the checks before the tests
  (straumr#211).

### Lessons for running a swarm: keep them somewhere durable, or drop?

- [ ] `orchestrate resolve swarm` prints the procedure, on top of `orchestrate resolve spar`.
  Six to ten agents at once on separate files worked well. Give each item a footprint of real files, not folders.
  Land finished work before launching more. Put shared files (`CHANGELOG.md`, `docs/`, `reference/`, `notes/`) into one
  commit at the end of a batch. Have another model that has not seen the discussion read the work before it lands.

## To evaluate: the findings round of 2026-12-29

Taken from the closing reports of the agents that worked through the findings, in
the commits after `1ac5fce2`. The claims have not been checked against the code,
and changes that a report did not mention are missing here.

### Decisions for the owner

- [ ] **SHR-051, nobody hears that a certificate ages unless a server's `Acceptor` serves
  it.** `Identity::validity()` exposes the checked leaf dates for either role, and the
  acceptor reports each stage once for as long as it keeps the leaf. Client certificates
  and bare TLS configurations report nothing. When should a warning be due for a
  configured certificate that may never be requested, and should clones using different
  clocks suppress each other's warnings? A check at configuration time would need a clock
  and observer side effects outside the sans-IO handshake. The alternative is no automatic
  warning: say at `Identity::validity()` and in `docs/timeouts-and-errors.md` that only
  `Acceptor` warns, and that others compare the dates on a timer of their own.
- [x] **KIT-068, runtime baseline of the full gate** (`tooling.md`). Raised
  concurrency and accepted a fresh warm baseline on bygg.
- [x] **Open fuzz tooling and coverage findings**: resolved in the fuzz targets, which say
  themselves what they leave to the tests of the drivers.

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
