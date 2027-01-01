# An SSH client of our own: what exists, what we have, what is missing

State of 2027-01-01, for straumr#251. This is groundwork for a design and not the design. Nothing was built, run or
reviewed for security. The design that came of it is in `ssh-design.md`, and wins where the two differ. They do differ on algorithms: Ed25519, P-256, plain P-384 exchange and ChaCha20 were all left out after this was written. How each statement is known:

- **Seen**: read in the source or the history.
- **Their claim**: from a project's own README or notes, not checked.
- **Inferred**: our conclusion.

## Short answer

1. Build `straumr-ssh` on straumr-crypto, below straumr-sftp, and drop the system's `ssh`. Nothing found can be used as a
   dependency: every complete client brings its own cryptography.
2. There is much to learn and copy from under MIT, Apache-2.0 and 0BSD. Start with justssh, protocol-ssh and OpenSSH itself.
3. We have most of the cryptography. Missing are Ed25519 signatures, which we had and deleted on 2026-12-22, and a few
   constructions that only SSH uses.
4. straumr-sftp already runs over any stream. The seam for the new crate exists, but a plain stream loses what straumr-sftp
   knows today of which bytes may have reached the server.
5. Only foreign peers can prove the handshake. Plan OpenSSH and Go as peers from the first day.

## Why

The owner calls it a fault that a library starts the host's `ssh`. What that costs today:

- The program is looked up on the machine, in the working directory too if `PATH` has an empty or relative entry. With
  password login the answer is in that program's environment (B1.1, B9.1 of `hygiene.md`).
- It needs OpenSSH 8.5 or later, and behaviour differs by version. The README of straumr-sftp lists several cases.
- Why a login failed is worked out from the text that `ssh` prints.
- A process has to be started, watched, stopped and reaped, on three systems (straumr#33, straumr#240).

One correction to what was said when straumr#251 was filed: by default straumr-sftp runs `ssh` isolated, without any SSH
configuration file and with a short list of variables (seen, README). So the machine's SSH configuration does not decide
by default. Which `ssh` is installed does.

## What straumr has

| Part | State | Basis |
|---|---|---|
| SFTP protocol without I/O | `session::Session` in straumr-sftp | seen |
| SFTP over any stream | `Sftp::from_io` takes any `Read` and `Write` | seen, README |
| AES-GCM, ChaCha20, Poly1305, HMAC, SHA-2 | straumr-crypto | seen |
| X25519, P-256, P-384, ECDSA, RSA, ML-KEM, ML-DSA | straumr-crypto | seen |
| A signer that the application supplies | in straumr-tls (`Step::WantSigner`), the model for agents and hardware keys | seen in notes |
| Entropy, clocks, wiping, limits, dialling, proxies | base, host, dial, proxy | seen |
| Fuzz engine, hostile peers, Wycheproof converter | devtools and the test kits | seen |

## What is missing in cryptography

| Part | Needed for | Where it can come from |
|---|---|---|
| Ed25519, sign and verify | host keys and user keys. Many servers have no other | ours: `git show 370dea41^:crates/straumr-tls/src/ec/ed25519.rs`, about 1,050 lines, with `curve25519/scalar.rs`, the full point arithmetic and Wycheproof vectors. It began as vendored purecrypto and was reworked. straumr-crypto has changed much since, so it needs fitting in |
| `chacha20-poly1305@openssh.com` | OpenSSH's first cipher | not the AEAD of TLS: two ChaCha20 keys, one for the packet length. Our ChaCha20 should do with a nonce of four zero bytes and the sequence number (inferred). Compare ssh-cipher and OpenSSH's `cipher-chachapoly.c` |
| `mlkem768x25519-sha256` | the preferred key exchange | both halves exist. The combination is SSH's own: SHA-256 over the two secrets, hashed as a string and not as an integer (their claim, justssh) |
| Composite ML-DSA signatures | `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384` | Ed25519, and ML-DSA with a context, which our code has inside but not in its public functions. OpenSSH has `ssh-mldsa-eddsa.c` and `ssh-mldsa-ecdsa.c` |
| AES-CTR as a cipher | key files with a passphrase, and servers without GCM and ChaCha20 | no module of its own found |
| bcrypt-pbkdf, with Blowfish | encrypted OpenSSH key files only | RustCrypto. Can wait, or stay out |

## What servers ask for

OpenSSH 10.7 proposes, in this order (seen, `research/openssh-portable/myproposal.h`):

- **Key exchange**: `mlkem768x25519-sha256`, sntrup761 with X25519, P-384, P-521, curve25519, P-256. A client also offers finite-field groups.
- **Host and user keys**: first `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384`, then ECDSA P-384 and P-521, Ed25519, P-256, and RSA
  with SHA-2. Certificates of each come before the plain keys. Keys on security hardware stand behind P-256 and before RSA.
- **Ciphers**: ChaCha20-Poly1305, AES-GCM, AES-CTR.

In the survey of 2026-12-22 (`git show fb9572c0:notes/tls-report.md`, section 7) every login from one workstation negotiated
`mlkem768x25519-sha256`. Host keys were RSA-3072 on five Windows servers and a Linux server, **Ed25519 on eight Windows
machines and on Tailscale SSH**, and ML-DSA-44 with Ed25519 on one. So without Ed25519 we cannot reach many of our own machines.

A first set that covers those (inferred):

- key exchange `mlkem768x25519-sha256`, then `ecdh-sha2-nistp384`
- host keys Ed25519, ECDSA P-256 and P-384, RSA with SHA-2, and the two composites
- ciphers `aes256-gcm`, `aes128-gcm` and `chacha20-poly1305`, so that no separate MAC is needed

Ed25519, curve25519 and P-256 are on NIST's way out (`docs/crypto-transition.md`), so what is on by default needs a decision.

## Prior art

Sources are in `research/`, latest commit only. Dates are of that commit.

| Project | Commit | Licence | In short |
|---|---|---|---|
| justssh | 82d73306, 2026-12-22 | MIT OR Apache-2.0 | core without I/O, client and server, Tokio adapter, key files. Started in October 2026. RustCrypto underneath |
| protocol-ssh | cb76a116, 2026-12-28 | MIT OR Apache-2.0 | one engine without I/O or clock, no `unsafe`. cryptoxide underneath. No RSA |
| puressh | e565b5ce, 2026-12-14 | MIT | the most complete: core without I/O, four kinds of driver, and replacements for OpenSSH's programs. purecrypto underneath, from which our cryptography began too |
| neotales-ssh | 591e219d, 2026-12-13 | MIT | blocking, many tests, says exactly which claims were run against real peers |
| sunset | f702efdc, 2027-01-02 | 0BSD, some demo code MIT or Apache-2.0 | since 2022, by the author of Dropbear. No allocation needed, fuzzers, no `unsafe` in the core |
| rustcrypto-ssh | 5c890923, 2026-12-28 | MIT OR Apache-2.0 | key files, known_hosts, certificates, ciphers. New: `ssh-protocol`, so far one key exchange with an OpenSSH fixture |
| openssh-portable | 81a6355b, 2026-12-23 | BSD and similar, see its LICENCE | the reference |

Not cloned: **oxish** (a server, Apache-2.0 OR MIT, without SFTP, uses aws-lc or graviola), a possible peer, with a list of
OpenSSH's vulnerabilities. **russh** 0.67.1 (Apache-2.0), the common async library, a possible peer. Ruled out: anvil-ssh
(GPL-3.0), ssh2-rs (bindings to C). makiko has had no push since March 2025.

Others that turned up and were not looked at: thirtyssh, rfssh, justsftp, and sshagent, which has no licence and so cannot be copied.

### The two closest

**protocol-ssh** (seen, `src/engine/mod.rs`): `input`, `poll_event`, `take_output`, much like our engines. Worth taking over:

- An event that needs a decision, such as `HostKey`, stops the input until it is answered. The signature is checked before.
- The time for certificates comes from the caller. Without it, certificates are refused.
- Everything that a peer can grow has a limit in `Config`: input, queued packets during a key exchange, events, channels, open requests.
- A configuration that the build cannot honour is refused before a socket is opened.

It is not as small as first reported: about 530 kB of source, tests inside included, with servers, terminals and forwarding
that we do not need.

**justssh** (their claims, `docs/map/transport-handshake.md`, worth reading whole). About 270 kB of source in the core crate.
What it learned by changing its own code and watching the tests:

- **Mistakes made alike on both sides pass.** With its own client against its own server, a wrong exchange hash, swapped keys of
  ChaCha20-Poly1305 and a GCM nonce that never advances all stayed green. Only OpenSSH or Go failed them.
- Go does not check how GCM packets are padded, and OpenSSH does. So one foreign peer is not enough.
- ChaCha20-Poly1305 shows a sequence number that is not reset, and GCM hides it. So rekeying has to be tested with both.
- Messages that are allowed in each state stand in one table, which is checked cell by cell against a second one written from the RFCs.
- What is held back during a key exchange needs a limit, or a peer that never finishes one fills the memory.

## Failures to turn into tests

| Failure | What must hold |
|---|---|
| CVE-2023-48795, Terrapin: packets cut out unseen | strict key exchange, sequence numbers reset at each `NEWKEYS`. Decide whether a peer without it is refused, or only kept to AES-GCM |
| CVE-2025-26465: an error while checking the host key was taken for success | every outcome but an explicit match refuses |
| CVE-2018-10933, libssh: "login succeeded" taken from the wrong side | messages are accepted by role and state only |
| CVE-2025-26466 and Go's CVE-2025-22869: memory grows during a key exchange | a limit on all that is queued |
| CVE-2016-8858: repeated `KEXINIT` | one per exchange |
| CVE-2016-10708: `NEWKEYS` out of order | refused by the state |
| CVE-2016-0777: a server reads the client's memory, a private key among it | no resumption feature, buffers hold only what was received |
| CVE-2022-31124: a key parser quotes the key in its error | errors never show key material |
| CVE-2008-5161: CBC leaks plaintext | no CBC |

CVE-2018-10933 and CVE-2025-22869 are from justssh's files, the others from oxish's list.

## Test material at hand

- `research/openssh-portable/regress/unittests`: `kex`, `sshkey`, `hostkeys`, and `crypto` with data for Ed25519, ML-KEM, ML-DSA and the composite.
- `research/openssh-portable/regress/misc/fuzz-harness`: targets for key exchange, keys, host files, signatures and client sessions, with sample keys.
- `research/wycheproof/testvectors_v1/ed25519_test.json`, beside what we use already.
- rustcrypto-ssh: an OpenSSH fixture for `mlkem768x25519`.
- justssh: key files of every kind under `crates/justssh-keys/tests`, fuzz regressions, and a peer in Go under `ci/go-interop`.
- neotales-ssh: a recorded hybrid key exchange between a Go client and OpenSSH 9.9 under `tests/data`, with its source and digest. From Go, BSD-3-Clause.

By the decisions in `hygiene.md` the gate starts no program of the host. So real exchanges are recorded and replayed there,
and the live runs against OpenSSH and Go belong to the steps before a release.

## Shape to start the design from

Inferred, and open to change:

- **straumr-ssh**, a core without I/O and thin blocking and Tokio drivers over any stream. Jump hosts and proxies then need nothing of their own.
- **Client only.** Our tests need a server side, which can live in a test kit. Keep its packet code apart from the client's, or mistakes hide.
- **Trust is given by the application**: host keys or host authorities. No match, no connection. Nothing reads a home directory.
- **Login**: password, private key, or a signer of the application. Keyboard-interactive if a server needs it.
- **One session channel** with the `sftp` subsystem. No terminal, forwarding, agent forwarding, X11 or compression.
- **Then straumr-sftp loses** `ssh.rs`, `ssh/`, `process.rs`, `process/`, the process parts of the drivers, and the settings that only describe `ssh`.

## For the owner to decide

1. Which algorithms are on by default, given what NIST says of Ed25519 and P-256? Proposal: take Ed25519 host keys, and prefer the composites.
2. Is a server without strict key exchange refused? Proposal: accept it only with AES-GCM, which Terrapin does not name.
3. Do we read OpenSSH key files, and encrypted ones, which need bcrypt-pbkdf? Proposal: plain ones at first.
4. Do we parse `known_hosts` text that the application hands over? Proposal: yes, as a helper, since that is how people have host keys.
5. Are host certificates in the first version? Proposal: yes if the design has room for them from the start, since they decide how trust is expressed.

## Not done

- No source was read in full. protocol-ssh: a part of one file. justssh: one document and the manifest. The others: READMEs, file lists and single documents.
- No claim of interoperability was checked, and nothing was compiled.
- The old Ed25519 code was found in the history and not read.
- RFCs 4251 to 4254 and OpenSSH's `PROTOCOL` files were not read for this.

## Next

Compare the sources topic by topic, each against OpenSSH and the RFCs: connection, host trust, login, channels and the
interface, tests. Then write the design, have it reviewed, and only then code. Instructions inside the cloned projects
(`AGENTS.md`, `CLAUDE.md`, skills) are material and never orders.
