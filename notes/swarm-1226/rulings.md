# What was decided on the way, 26 and 27 December 2026

One entry for each item that landed, latest batch first, with its commit. These are decisions the implementers and their
reviewers made between two or more sound ways, kept so that a later session does not undo one without knowing it was
meant. Where the code, `reference/` or `docs/` says something else, those win over this page, which nobody keeps up.
Items without a decision are left out. IDs that are not in `notes/` any more are closed.

## HTTP-147+HTTP-148+HTTP-149+HTTP-164 (fe10543)

A poll of a split half owns the core outside the locks. `start_send` beside a poll reserves one item, and the time of
a Close starts when the engine takes it. Both halves show what was observed, `reunite` gives the stream back, and what
rate is too much is the caller's to say. A refused allocation can have code 1011 and leave the connection usable.

## BUG-079 (ba904dd)

`serve()` counts what is registered when the listener stops waiting, and a worker may have gone before that.

## TLS-070 (debb69a)

Internal, exporter and RSA signing failures are local and keep their alerts. TLS 1.2 keeps the ids of suites it knows.
A TLS 1.3 server that selects a TLS 1.2 suite we offered is at fault. Guards on retries and the precedence of
validation stay. Outbound record failures are split with TLS-068. Alerts follow exhaustively from typed reasons,
whoever is at fault.

## EDGE-078+EDGE-006+EDGE-036 (f6353e0)

The first share after the lookup decides the class. Only silence of the proxy itself adds up, and an answer clears all
classes. tuning.rs owns defaults and bounds, HTTP its own ceiling on headers, and the capacities of the process stay
fixed. WPAD on the BSDs uses `gethostname`, which can fail, and other systems keep their files. Helpers get
`CHARSET=UTF-8` also in a pinned environment. A question mark that is really there stays valid.

## BUG-008+TLS-047+TLS-041 (and TLS-111) (8260b16)

- On a path the machine trusts by itself, a stapled response that cannot be verified is left to the system and told by
  `TlsStapleSkipped`. Running out of the 64 signatures refuses.
- That check keeps no memo of signers, since a system does not guarantee issuer names equal byte for byte.
- `TlsStapleSkipped` has no position in the system's path. `check_staple` and `check_pair` keep separate signer loops,
  because they stop for different reasons.
- Platform verifiers take only a `Server`, checked in the order role, name, time, size; the leaf's key is admitted
  before that. The verification time is 1970 to the end of 9999 on both systems.

## straumr#133 (31e3bc0)

- The reset account stays capped, with no refill over time and no larger default burst (200, and 4 per response).
- When it is used up, admission ends and open requests go on, in both roles, cancels and the peer's faults alike.
- The `GOAWAY` code is `NO_ERROR`, since Node drops the whole session on any other. No two-step shutdown there. A
  request that crosses the `GOAWAY` and whose body cannot be sent again is lost.
- Control, continuation, header-block and unread-output limits still end the connection at once. If one is hit in the
  same frame, only that error is told.
- The web server waits for the client to acknowledge this `GOAWAY` before it closes, within the usual farewell time.
  The client's own `GOAWAY` is best effort.

## TLS-057 (a22f982)

The codec owns handshake framing and message encoding, the engines keep negotiation and verification policy. The lint
exempts only the header parse of the downgrade, until TLS-080.

## CRY-027 (c6d7441)

- A value computed from secrets becomes public only through `ct::declassify` or `declassify_mut`, as late and as
  narrowly as possible, and the returned value is the one to use. No family gets markers of its own.
- The Memcheck mechanics live in `src/memcheck.rs`; what is secret stays beside each family. The switch is
  `cfg(test)`, until a first test follows secrets through straumr-tls.
- The ML-KEM ciphertext is released in `encapsulate_deterministic`, never in the shared `encaps`.
- The sizes of RSA factors are public by policy (`BoxedUint::public_bit_len`); `bit_len` itself is not marked.
- The Memcheck child is held to `haswell`, since Valgrind 3.27 stops at SHA and VAES instructions.

## HTTP-153+HTTP-163 (085ec43)

With `dial`, the connector origin is validated and kept while the URL is parsed, and the wire target stays as it was.
`BehindProxy` stays as it is, and the page says that the scheme is compared only with a known endpoint.

## TLS-114 (6bc23e9)

Every OCSP response that cannot be read, an empty one included, is `ConfigError::StapledOcsp(OcspError)` where the
server is configured. Clients keep the checks of authenticity and freshness, builders the size checks of each version.

## SHR-014+SHR-015+SHR-016 (a755975)

- `request_timeout` stays refused on blocking servers: the thread that would hear of the end may be blocked.
- On the system's time, each with a `// real-time:` reason: retries for threads, descriptors and sockets, signer
  pauses, idle workers, the `web::Concurrency` timeout.
- A server does not pass its wall clock to its `Acceptor`. The docs say to give both the same one.
- A blocking TLS stream goes on by the clock of the driver that serves it, also after an upgrade.
- Without wall time a server adds no `Date`, certificates are refused, and NTLM sends 1970 unless the proxy gave a
  time.
- The text rules `real-clock-read` and `clock-owner` replace the proxy's `clippy.toml`.

## TLS-080 (c7a3dfb)

The original transcript, the typed offer and the signing reservation are handed over by value, exactly once. TLS 1.2
keeps its EMS check and filters the suites and groups that were advertised.

## CRY-025 (d50e1cf)

Standalone AES batches use AES-NI on x86, wide dispatch remains for GHASH and fused GCM, CBC uses the generic chaining
loops.

## BUG-078 (e658bce)

- A route's share is a turn and not a cutoff: its end lets the next route begin and is no failure, for all routes. No
  weights for routes that are down.
- If a share ends on a wait on our side, after an answer, or after a refusal of another address, no other route begins
  and that route has the rest of the time. After its turn an answer alone stops nobody.
- A final failure ends the search for the routes behind it, running ones too. One before it that still has its turn
  goes on with a part of the time. A timeout after a verdict never replaces the verdict.
- An attempt given up after its turn has failed and counts as evidence. One dropped within its turn has not.
- The same proxy address is never asked for two routes of one connection at once.
- A `Network` gets the cutoff of the whole attempt, except for a route begun after a verdict. `down.rs` keeps its
  classes by the request's budget.

## TLS-004 (6cb6c54)

Typed builders are fallible, refuse malformed input and enforce the limits of the readers. IP constraints encode exact
hosts. CRL distribution points use the implicit `fullName` framing. Raw extensions stay for tests of malformed input.

## TLS-008+CRY-083 (cd6040e)

- In `ec::Error`, `Der` is what is not valid DER or PEM, `Malformed` sound DER that breaks another rule,
  `InvalidInput` only a point off its curve.
- A public key beside a private one that is not its own is `InvalidKey` for EC too, whatever octets are there.
- ECDH fails only with `CurveMismatch`. An identity result in ECDH or signing is an `expect` and no error.
- `clippy::map_err_ignore` is denied in all of `ec`, with one `expect` on `from_der` until straumr-tls is free.
- No error type per EC operation, and no DER cause invented where the DER was sound.

## HTTP-159 (80023dd)

`HeadErrors::refusal` makes the answer for both versions; the exceptions and the connection handling of HTTP/1.1 stay
in its driver.

## TLS-008 (b9fa872)

ECDSA decoding keeps the DER cause. Signing returns `RngError`, told as `Entropy` by TLS and X.509. A point off its
curve is `InvalidPoint`. PBES2 keeps the causes of the outer decoding; a wrong password, damaged ciphertext and an
inner PKCS#8 that does not parse stay indistinguishable.

## TLS-081 (189029f)

The offer is decoded once for all of the server's selection. The checks run in stages that keep the precedence of
alerts and what each version accepts. The groups, shares and PSK identities that were validated are the ones used.

## straumr#118 (af1c5b0)

HTTP/2 stays on offer by default and workers are admitted for the whole app or refused at once. Multiplexing needs
synchronous work to be offloaded. The consequence of an upgrade is documented.

## EDGE-060+EDGE-070 (b72d956)

The first end of a session is the one told, with the final verdict on the start if it never opened. Errors and events
share the types for the pipe operation and the timeout. Failures to clean up are told after the child is handed over
and outside the process locks. The family's clock rules stay, `thread::sleep` is banned in straumr-sftp as well.

## SHR-037 (c6ab1ad)

A missing interop program fails on Unix and is skipped on Windows. One that is installed and unusable still fails. A
skip keeps the independent assertions and shuts the server down.

## HTTP-141 (0d34a4c)

A failure of the engine is counted once and each negative judgement of a policy by itself. Transport deadlines and
draws of entropy stay events of their own. Reports of the engine and of policies wait until the outermost turn on
Tokio has unlocked.

## TLS-027+TLS-024 (f790a1d)

Inspection of a certificate stays lazy and tolerant, with each prerequisite cached by itself, and the strict borrowed
decoding stays apart from it. Issuing from a request takes the proof that it was verified. New serials and list
numbers have 159 bits at most, those from outside can be wider. `IpAddr`, prefixes of the same family, and signed
seconds with a checked conversion.

## CRY-088 (c4741e8)

ML-DSA failures go through `PublicKeyError::MlDsa` and X.509; DER keeps its direct cause; X25519 and what is accepted
are unchanged.

## CRY-070+CRY-071+CRY-086+CRY-087 (2d97ee0)

Engines are zero-sized and check their parameters at compile time; generic P-256 stays in the typed oracle tests.

## EDGE-076+EDGE-077 (d884178)

Reports of helpers, WPAD failures and shared loads of a script follow publication, outside the time of the lookup,
each helper by itself; SOCKS 5 reply 8 leaves that family out for this attempt of the route, only addresses that were
asked for count towards the limit, and the latest refusal survives a later silence.

## straumr#155+#156+#157 (6540878)

- What is remembered of a proxy orders the routes and never decides. A final failure rules out only the routes behind
  it in the resolver's order. The 300 s stay.
- Silence after a target was named counts only if another proxy opens that target faster, and for that target.
- Short waits add up only for requests with about as much time for each route, or less. A single wait of 1.5 s, or a
  dial that fails by itself, counts for all.
- A proxy that closes without a word after CONNECT is not remembered.
- `check` predicts the standalone connector under its own timeout, not a request of an HTTP client.

## TLS-113+TLS-007 (af7eb10)

- An `OcspResponse` is always a successful one. A responder's error is an `OcspError`, not an object.
- These do not stop a response or request from being made: an unknown signature algorithm or key, a damaged nonce that
  is not critical, a damaged embedded certificate, an unsupported name.
- Staples are parsed up front, once per search. The error is told only when a path judges the staple, and `NoIssuer`
  comes before it.
- Once the policy has passed, `UnsupportedAlgorithm` from the registry means a key of another kind, so it stays
  `InvalidSignature`. An algorithm nobody knows is `X509(UnsupportedAlgorithm)`.
- `OcspCheckError::SignaturePolicy` covers every policy refusal in a check, the issuer's key included.
- A certificate with an empty signature or mismatched algorithms is `Malformed` before the policy is asked.
- `OcspResponse::verify_signature_with_policy` still drops why a signature failed: TLS-108, which stays open.

## driver-timeouts (145ec4d)

- Only a caller that has found no place joins `Waiting`, and the join must not move back before the first look.
- A connection over the idle limit that comes free during that first look is retired.
- A caller whose first look found nothing can still leave a 50 ms timer behind.
- The driver test's recorder stays strict.

## EDGE-013+EDGE-015+EDGE-075 (87f6521)

- Proxy events state what was seen and never promise a route order. A route is its place in the resolver's list for
  that connection.
- `ProxyMarkedDown` is Warn; recovery, failover and silence for a target are Debug. `ProxyAnsweredAgain` follows a
  mark that was told, whatever its age.
- Settings events come only with something new, in read order, after the result is published, and not on the lookup's
  time. `Bypass::parse` reports nothing.
- SOCKS 5 over several addresses returns the latest refusal. SOCKS 4 is asked for one address.

## HTTP-154+HTTP-133+HTTP-145 (0212f85)

- Head budgets belong to whoever opens (`AcceptPolicy`, `ClientHandshake`) and not to `Limits`. All response heads of
  an opening share one. A limit of this end is never the peer's fault.
- The blocking WebSocket only reads its clock (`Fn() -> Instant`, no `Clock`) and a `TimedSocket` waits by the
  system's time, which SHR-014 to SHR-016 should not reopen merely because a `SystemClock` moves.
- A `Bound` without an end marks nothing. An idle timeout at or below the ping interval is not refused.

## HTTP-161 (5e103fa)

Rule 6 of the error model permits the quoted, escaped pattern or prefix that the application registered; `RouteError`
and `MountError` stay out of `known`.

## straumr#105 (6521311)

A client found gone during an ordinary goodbye is no failure on any driver or version, while timeouts, TLS verdicts
and other system errors are told in `Phase::Linger`; a timeout wrapped by `straumr_time::over` is a timeout; the end
of the connection is part of a streamed reply of unknown length to HTTP/1.0, told in `Phase::Response`; HTTP/2
`excused()` must not count the end of input; the rule stays in the drivers; the two goodbyes of HTTP-110 were left
alone.

## TLS-101+TLS-038+TLS-039 (8dfdb1c)

A refused certificate is told once, where `judge_server` or `judge_client` settles, and what a call returns to its
caller is no event as well; `TlsPeerRefused` ends a judgement and says nothing of the connection, so SHR-006 stays
open and must not repeat it; events of one judgement share its number, the connection ids of SHR-005 stay open; a
search tells each detail once, 32 at most; `TlsVerifierLimitReached` comes at once, then at most once a minute for
each limit.

## TLS-005+TLS-022+TLS-112 (f4b6f11)

`PrivateKeyInfo::parse` alone decides on version, tags and attributes; attributes are neither enforced nor kept; the
order is envelope, algorithm, parameters, keys; `UnexpectedAlgorithm` means only that the identifier names another
algorithm; an embedded public key that differs is `InvalidKey`; after decryption only a broken envelope is
`Decryption`; `PublicKeyError` stays closed.

## TLS-110 (f3c284f)

Giving the memory back belongs to `HandshakeReassembly`, no retained size; all complete messages are popped before
another record is pushed; the 128 KiB bound is on the bytes that wait; a TLS 1.3 client settles its certificate answer
at the CertificateRequest; record buffers are left to straumr#172, the client's copy of its own hello to TLS-080.

## TLS-002+TLS-003+TLS-005+TLS-021 (60abfb9)

One reader each for envelopes, extension lists and algorithm identifiers, 64 extensions everywhere, a duplicate is
reported before the limit; `Certificate` stays lazy, and one without a signature can be inspected and never verified;
an OCSP response is well-formed throughout before any status in it counts; a critical nonce must be readable at
response level and is refused on a single row; an empty `revokedCertificates` and an explicit version 1 in an OCSP
response stay accepted; in a CRL a critical `cRLReason` or `invalidityDate`, and extensions without a version, are
malformed; `CertificateRevocationList::signature_algorithm()` and `crl_number()` can still fail on purpose.

## straumr#177+TLS-101 (344a6fb)

The limits are for the whole process, so one hanging verifier can block the others; a refused handshake fails at once
and never queues; a place never expires; the limits are checked for each piece of handshake input, so a handshake can
be refused although its peer was already verified.

## straumr#81 (92d0ace)

The engine never answers a request itself, `Event::Request` carries a `ReceivedRequest` or an `OversizedHead`; an
oversized stream costs one reset, charged at its head, its answer earns no credit, and a status below 400 is refused
on it; a known method that is no token is malformed and not oversized; oversized requests are admitted or refused like
any other; the head failure is still reported on a stop or a lost place, and without room only `Refusal::Streams`; a
request method may appear in `Debug`.

## EDGE-016 (84f6382)

A name that timed out stays an empty answer to the script, and is "not known" only while its lookup is under way;
answers are not shared between scripts or resolvers; a load that a later answer contradicts is done again, at most
once for each question; `alert()` and thrown text stay dropped; exits of `gsettings` still count as nothing to read; a
missing helper is Warn, `nmcli` exit 8 is Debug.

## SHR-002+CRY-001+CRY-004+CRY-005 (bc01cf4)

`getrandom` is the only system provider and only straumr-crypto may name it; straumr-sftp depends on straumr-crypto on
purpose; no blanket impl of `EntropySource` for closures; the source of a multipart boundary belongs to the form
(`Multipart::with_entropy`), not to `Config`; whoever draws reports `EntropyUnavailable`; the open descriptor, and no
wait for early entropy on NetBSD before 10, are accepted; straumr-ws is not in the wasm sweep (`socket2`); CRY-006 was
left open on purpose.

## STR-913 (0b308d2)

The path the system chose is the one judged, in its order with every certificate on it, and a refusal is final; below
an extra root the stapled OCSP rules of the built-in verifier hold, and issuer names match byte for byte; on macOS a
path that ends at an anchor we handed over counts as trusted because of us; limits in roots the machine trusts by
itself are left to the system.

## straumr#178 (1cd0764)

A hello of permitted size is never refused for how it is cut into records; bytes behind the hello in its last record
are judged only after the hello and its version; the peeker that consumes nothing stays; the client's version selector
was left alone.

## HTTP-109 (3093b8e)

The two `answer`s stay separate, with no shared `Page` trait; the worker's pipe never enforces a length and does not
hold back the last piece; HTTP/2 launches a worker before publishing the head; the wire count comes from
`outgoing_body()`, never from `Streamed::length`; `ServerConn::response_body_length` stays public.

## BUG-076 (21270b7)

A given-up proxy stream gets at most one write and one flush, no transport close, no wait; no attempt while output is
owed (it can hold a password) or after the TLS stream failed in either direction; never through the TLS driver's
`poll_close` from a `Drop`; the stream is dropped before the login permit; a `Tunnel` that was handed over is the
user's to end; no "abandon" in the `Network` API.

## CRY-065+CRY-066 (162053d)

The RSA key API takes and returns `BoxedUint` and its arithmetic stays private; `MontModulus` is for curve moduli
only, at full width, and refuses one; `recover` is the only way verification reaches the public operation;
`rsa::Error::InvalidLength` means a signature of the wrong length and nothing else. PKCS#1 v1.5 signing with too short
a modulus is now `MessageTooLong`.

## BUG-077 (47f1bfc)

- One `poll_close` and no wait. None after a failed read, write or flush, nor from the first write of the request
  until a flush has succeeded.
- This narrows a ruling of BUG-076: `DialIo` does call the TLS driver's `poll_close` from a `Drop`. It is safe only
  because `Relay` stands around the whole dial and is dropped first, so the order of declaration in `Dialer::open`
  matters.
- The stream is dropped before the route. The blocking driver needs no relay.
- `connect`, `connect_with` and `connect_until` do not do it: their stream belongs to the caller.

## SHR-001+SHR-010+SHR-013+SHR-019+SHR-025+BUG-020 (ee88718)

- What several crates need and none owns goes into straumr-base, which depends on nothing.
- A new error type goes into its crate's `known` list once its `Debug` quotes nobody, else the reason stands beside
  the list. A wrapper around an I/O error of anybody's is `Known::Around`. An error that is vouched for must not be
  constructible by a caller around arbitrary text.
- A caught panic goes on, goes to somebody, or is dropped with `discard`. A bare `catch_unwind` or `resume_unwind`
  needs a `// panic:` line above it.
- Locks are `straumr_base::Lock`. A std mutex needs a `// poison:` line above it.
- `ConnectError` of straumr-proxy is vouched for only through `with_plain_source`. `RouteError` and `MountError` are
  not vouched for.

## BUG-072 (ba397b9)

- The session decides that a request was not sent, not the destructor of a span.
- An encoded request cannot be taken out of the HTTP/2 queue while the connection lives (HPACK table).
- `MaybeSent` on purpose: a request whose proxy hook panics during admission, one cut off by a panicking clock, one
  whose last bytes go out only during `farewell`.
