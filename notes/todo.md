# Open items

Written 2026-12-23, from going through what straumr deliberately does not do.
Recommendations, not decisions, unless one is marked as decided. Defects and
dated work are in `bz`, not here.

## To decide

### PAC scripts have no memory limit

The only item here where somebody else can do harm, so the first to settle.

With the `pac` feature, Boa runs the script inside the application. Loops and time
are bounded, memory is not. That matters most with
automatic discovery: the address then comes from the DHCP lease or is
`http://wpad.<domain>/wpad.dat`, so whoever runs the network, or can answer on
it, picks the script. It can use up the memory of the application. The README
says so now, and advises to leave `pac` or discovery off on such networks.

It concerns systems other than Windows and macOS, which run the scripts of the
system natively, and `Resolver::pac_script` on all of them.

- Recommended: run the script in a process of its own with a memory limit. Open
  question: a library has no binary of its own to start, so the application would
  have to supply one or let itself be started again.
- To look at first: whether Boa can be given a limit, or its allocations counted.

### Encrypted private keys with few iterations are refused

An encrypted PKCS#8 key with fewer than 10,000 PBKDF2 iterations is not read, and
`openssl pkcs8 -topk8` writes 2,048 unless told otherwise. So a key made the
usual way fails, with an error that says why, and the README of straumr-tls says how
to make one that works. The minimum protects nobody at that point: the file
exists already, and reading it makes it no weaker.

- Recommended: read them, from 1,000 up or so, and keep writing 600,000. The
  maximum has to stay, since a huge count would hold up whoever reads the key.
- Otherwise: leave it, as a deliberate push to better files.

### A revocation list without `nextUpdate` never expires

RFC 5280 requires the field of authorities and does not say what a client does
without it. Such a list counts as current for good, so whoever holds back newer
ones can hide a revocation. The README of straumr-tls says so.

- Recommended: refuse them. A public authority always has the field, and an OCSP
  response without one already counts for a day only.
- It is a small change in `check_revocation`, and many tests have such lists.

### Silent clients hold a slot of the server

A client that connects and says nothing keeps one of the 256 places until the
head timeout, 30 seconds by default. A few hundred of them keep others out.
Idle keep-alive connections make room for new peers, these do not.

- Recommended: let a connection that has not sent a byte make room as well when
  the limit is reached. A shorter default would hurt slow clients instead.
- Behind a reverse proxy it does not matter.

### HTTP/2 in the server

`straumr-http-core` has the server side of HTTP/2, and `straumr-server` does not
use it. So we maintain code that is exposed to attack, and publish it, without a
driver of ours that exercises it.

- Recommended: give the server HTTP/2, after the first release. gRPC cannot do
  without it. Behind a reverse proxy that speaks HTTP/1.1 to the server its
  absence is hardly noticed.
- Otherwise: remove the server side until something needs it.
- A server that offers `h2` should select it only on TLS 1.3.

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
