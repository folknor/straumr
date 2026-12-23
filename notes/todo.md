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
system natively, and `Resolver::pac_script` on all of them.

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

### HTTP/2 in the server

`straumr-http-core` has the server side of HTTP/2, and `straumr-server` does not
use it. So we maintain code that is exposed to attack, and publish it, without a
driver of ours that exercises it.

- Recommended: give the server HTTP/2, after the first release. gRPC cannot do
  without it. Behind a reverse proxy that speaks HTTP/1.1 to the server its
  absence is hardly noticed.
- Otherwise: remove the server side until something needs it.
- A server that offers `h2` should select it only on TLS 1.3.

### All unsafe code, for review

Everything that uses `unsafe`, listed on 2026-12-23 at the owner's request, also where
it looks unavoidable. The remarks on what could replace it are ideas from reading.
None has been tried or measured. straumr-http, straumr-http-core, straumr-ws,
straumr-time and straumr-diagnostics forbid it in their sources. The other published
crates deny it, with exceptions for the places below.

straumr-tls, CPU instructions and constant time:

- [ ] `src/cpu.rs`: entry into functions for CPU features found at run time, some
  intrinsics, unaligned vector loads and stores, zeroed vectors, wiping. The base of
  the kernels below. Look for intrinsics and loads that current Rust has as safe ones.
- [ ] `src/cipher/wide_x86.rs`: loads and stores of 1, 2 or 4 blocks for each vector.
- [ ] `src/cipher/aes/x86_wide.rs`: AES in ECB and CBC on raw pointers.
- [ ] `src/cipher/gcm/fused_x86.rs`: AES-CTR and GHASH in one pass, on raw pointers.
- [ ] `src/cipher/ghash/clmul_x86.rs`: GHASH with carryless multiplication, on raw
  pointers. For these three: slices or fixed arrays instead of pointers, if the speed
  holds in the benches.
- [ ] `src/ct/barrier.rs`: an empty assembly block, so that the compiler makes no
  branch out of a secret mask. Without it only `black_box` is left, which promises
  nothing.

straumr-tls, wiping secrets:

- [ ] `src/zeroize.rs`: volatile writes, spare capacity of vectors, strings as bytes.
- [ ] `src/bignum/uint.rs`: calls the same for its limbs. The `zeroize` crate would
  move both into a dependency.

straumr-tls, calls into the operating system:

- [ ] `src/rng/linux_getrandom.rs`: the system call in assembly, for each architecture,
  and two writes in its tests. `rustix` or `getrandom` would move it into a dependency.
- [ ] `src/rng/mod.rs`: `getentropy` on other Unix systems, `ProcessPrng` on Windows,
  and `fcntl`. `getrandom` would do for the first two.
- [ ] `src/rng/wasm.rs`: `random_get` of the host.
- [ ] `src/tls/signer.rs`: `poll` while waiting for an external signer. `rustix` has a
  safe one, and other crates here use it already. The easiest to remove.
- [ ] `src/system/windows.rs`: CryptoAPI, for certificates and the stores of Windows.
- [ ] `src/system/macos.rs`: Security.framework and CoreFoundation, for the same on
  macOS. Without these two there is no `SystemTrust` there.

straumr-proxy:

- [ ] `src/system/winhttp.rs`: Internet Options and PAC scripts through WinHTTP, with
  a callback and `Send` and `Sync` for its handle.
- [ ] `src/system/cfnetwork.rs`: proxy settings and PAC scripts of macOS, with a
  callback on a run loop.
- [ ] `src/auth/sspi.rs`: Negotiate and NTLM through SSPI on Windows, with `Send` for
  its state. For NTLM there is `Ntlm`, in safe Rust.

straumr-server:

- [ ] `src/web/park.rs`: two calls of `kevent` on macOS and the BSDs. `rustix` marks it
  unsafe because of the lifetime of descriptors. `poll` is the safe alternative, and
  costs more with many idle connections.
- [ ] `src/web/files/disk/windows.rs`: `NtOpenFile`, to open a static file without
  following symbolic links or junctions.

straumr-sftp:

- [ ] `src/ssh.rs`: wipes a `Secret` when it is dropped. The code in straumr-tls does
  the same, but straumr-sftp does not depend on that crate.
- [ ] `src/windows_pipe.rs`: `PeekNamedPipe`, to read what `ssh` says without waiting.
  Overlapped I/O (straumr#33) may replace it, with unsafe code of its own.

Tests and tools, which are not in the published packages except for the first:

- [ ] `straumr-tls/src/mldsa/memcheck.rs`: requests to Valgrind in assembly, for a test.
- [ ] Allocators that count or inspect allocations: `tests/alloc.rs` in straumr-tls,
  straumr-http-core and straumr-sftp, `tests/web_alloc.rs` in straumr-server, and
  `tests/{connections,memory,read_into,soak,wipe}.rs` in straumr-ws. The trait
  `GlobalAlloc` is unsafe, so there is no other way to write one.
- [ ] `tests/keepalive.rs` in straumr-http and straumr-server: a call into Windows, to
  read a socket option.
- [ ] `straumr-family-tests/tests/signals.rs`: `signal` and `pthread_kill`.
- [ ] `devtools/fuzz/engine/src/lib.rs`: the coverage counters that the compiler puts
  into the binary.

Dependencies such as `rustix`, `socket2`, `tokio`, `windows-sys` and Boa have unsafe
code of their own, which is not listed here.

### No test may set a socket option while the peer can already be gone

**Decided 2026-12-23: this race is to go systematically, not test by test.**

macOS answers EINVAL to every `setsockopt` on a socket that is shut in both
directions, and closing one end of a `UnixStream` does that to the other. So
`set_read_timeout(..).unwrap()` on one end fails if a thread or a client has closed
the other end by then. Linux does not mind, so nothing here shows it: it fails now
and then in the macOS workflow. It made a run for 0.0.1 fail in straumr-tls
(`cancelled_wait_releases_the_descriptor`), and a test of straumr-http
(`unix_socket_carries_host_and_keeps_deadlines`) had it too. Both are fixed in
efe4ad1. The other tests were searched by reading only.

- [ ] One way for tests to get a socket: a function in `straumr-test-support` that
  gives a connected pair, or an accepted connection, with its timeouts set before
  anybody else has the other end.
- [ ] Move the tests of all crates to it, those over TCP included.
- [ ] A text rule in `brokkr.toml` that refuses `set_read_timeout`,
  `set_write_timeout` and the like in tests outside that function, so that it cannot
  come back.
- [ ] Look at the published code for the same: wherever it sets an option on a socket
  that is already connected, a peer that has gone must not turn into a wrong error.
  The blocking server is said to handle it already.
- [ ] Rejected already: ignoring EINVAL in the tests, which would hide real faults.

### In `bz`

- straumr#16: proxies for FTP alone in desktop settings, which would be a new feature.
- straumr#25: the post-quantum profiles.

## Before the release

- The README says that the tests run on Windows, on macOS and with the oldest
  supported Rust version before a release. That has not happened for the current
  code: straumr#26.

## Only if somebody needs it

- **WebSocket compression** (permessage-deflate). It saves bandwidth on JSON
  feeds. It costs memory for every connection, needs a limit against
  decompression bombs, and message sizes can give away secrets. Peers have to
  work without it, so nothing is broken by its absence.
- **Kerberos outside Windows.** Matters on company networks with Linux or macOS
  clients. A large piece of work without C libraries.

## Settled: leave as it is

- **TLS without resumption, pre-shared keys, early data, raw public keys and
  Ed25519 certificates.** They add state and risk, and connection pools recover
  much of the cost. Public web sites do not use Ed25519 certificates.
- **ML-DSA only by choice, in private TLS 1.3.** When it should be required is in
  straumr#25.
- **The HTTP client neither retries nor looks up proxies by itself.** Only the
  application knows whether a request can be repeated.
  `Error::unprocessed()` tells when one was certainly not processed.
- **No NTLMv1 or LM, and no `auth-int` in Digest.** The first two are broken, the
  third is hardly used.
- **SFTP version 3 over the system's `ssh`, without repeating anything.** Keys,
  agent, configuration and jump hosts come with `ssh`, and version 3 is what
  OpenSSH speaks.
