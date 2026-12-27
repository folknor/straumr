# HTTP-077 + HTTP-119 at d884178

Best effort inventory. Source references below use the pinned commit. Both entries remain open. No implementation ruling here.

## Record

a22706d notes/hunt-server-core.md §18 and hunt-server-web.md §33, filed b8f9701 in notes/hygiene-http.md. Core speaks of the first full-channel loss, recovery after a streak, startup mapping and local certificate lifetime. Web labels collision a fact and offers alternatives, process IDs or a server dimension plus listener offsets. These are hunter claims. The first filing already names ServerAccepted and Whose. The only subsequent entry edit found by git log -G on the IDs is 458edfa adding bench metadata. The separate shared-loop argument now names only 077. Raw core §19 concerns the explicit single-connection path, since superseded by ConnectionInfo.

## Source and contracts

* blocking/listener.rs accept loop enumerates sources from zero, initializes id locally at 1015 and wraps at 1097. Waiting carries it through admission into the places table and ServerAccepted at 1198, then Whose with origin.source. Separate paths include literal 1 at 760 and default Whose at 909. web/runtime.rs multi-listener loop starts at 1230, adds Server.listener to index, wraps at 1289 before queue or rejection and reports ServerAccepted at 1325 on dispatch. ContextInfo and Whose carry the pair. Thus admission and socket acceptance are distinct points. HTTP-119 also cites shared App use. docs/timeouts-and-errors.md server events explicitly reserves the default zero pair for in-process use.
* Both loops reset per-source retry state on success and report retry on fail's first indication. Terminal failure retires one source with the rest continuing until the last dies (83fd261 wave 8 context). events.rs ListenerEvent::AcceptRetry promises once per streak. events.rs maps rich events to process diagnostics, with ServerAcceptRetry carrying kind only. docs/timeouts-and-errors.md server events lists the mirror contract, NoThread exception and direct poll events. docs/security.md diagnostics and docs/timeouts-and-errors.md Event fields constrain payloads to typed metadata. Diagnostics lib.rs level match puts ServerAcceptRetry and ServerAccepted in separate groups.
* Server tls.rs Identity::self_signed_with_sources uses WallClock, yesterday through 365 days ahead, with renewal via Acceptor::set_identity per self_signed rustdoc. TLS tls/identity.rs checked and chain are distinct from server generation. The expired-identity observation belongs to the hunter. 8dfdb1c and 8260b16 concern peer verification. Ledger TLS-101+038+039 says "connection ids of SHR-005 stay open" (ASCII source text inside typographic delimiters). Judgement numbers correlate one judgement only. Its immediate then once per minute rule concerns TlsVerifierLimitReached. Account 3 and ledger accountant section remove only the settled ProxyMarkedDown point from SHR-005 (EDGE-013). SHR-005 still records missing listener fields and connection correlation. SHR-006 concerns connection outcome. 82c2863 added refusal reporting and 0d34a4c changed the shared event inventory for WS. Ledger #105 rules ordinary peer departure during goodbye out of failures and retains Linger system errors and Response for unknown length HTTP/1.0. Account 6 records af1c5b0 Workers wording and shared limit context. Account 5 covers clock imports.
* Tests blocking.rs panic_and_invalid_output_are_observable_and_release_capacity (82f36cf) and failures.rs what_finds_no_room_is_counted_on_tokio_too (30b9d10) assert two drops. failures.rs a_broken_listener_leaves_the_others_serving (83fd261) covers terminal failure. refusals.rs refusals_are_counted_without_a_channel_and_beyond_its_room (82c2863) covers independent counters. Additional matching test sites and origins below. Exact numeric assertions and exhaustive event patterns depend on representation.

## L1 - Disconnection contributes to the drop counter

events.rs send uses try_send(event).is_err() with optional Counts. A gone receiver and a full channel both reach the increment when counts exist. Server README describes full-channel losses. No distinct reason survives in this counter.

## bz

bz search --closed including comments for listener, diagnostic, connection id, self_signed, AcceptRetry, dropped_events and server events. Last five returned none. #123 open descriptor list concerns blocking enumeration, #43 closed clock under poller lock, #95 open Mac server coverage, #30 closed phase differences, #82 and #84 closed HTTP/2 error attribution, #86 closed App composition, #197 open diagnostics bench cost and #148 closed WS deferred reporting. #105 from ledger above. Other title hits #202 bench coverage, #89 causes, #8 signer docs, #99 bytes, #61 layout, #33 SFTP, #50 roots, #87 WS dependencies, #67 changelog and #3 release.

## Generated evidence (best effort)

### server-core

~~~
 things that nobody reports.**
  - The first event that is dropped because the channel is full. There is a counter, but
    whoever does not poll it never learns that the log has gaps.
  - The end of a streak of accept failures. `AcceptRetry` is told once per streak, so
    after it an operator cannot tell a server that has recovered from one that has been
    deaf for an hour.
  - The start: which listeners, plain or TLS. `ServerAccepted` numbers a listener that no
    event has introduced.
  - An identity that has expired or is about to. `Identity::self_signed` lasts a year, its
    doc says that a process that lives longer has to renew it, and neither `Acceptor::new`
    nor a handshake says anything once that is overdue. As far as I read,
    `tls::Identity::new` does not look at the validity either. The clients see it, the server
    does not.


~~~

### server-web

~~~
 of two servers collide (fact)

Every server counts its connections from one, and the blocking server its listeners from
zero with no counterpart to `runtime::Server::listener`. Sharing one `App` between
servers is supported and in the README. Their `ServerFailed { id, listener }` cannot be
told apart in the process-wide diagnostics, and neither can `req.info.id` in the app's own
log.

Direction: one process-wide counter for ids, or a server number in `Whose`. The offset
for listeners on both servers.

---

## Tests


~~~

### Document and neighbour matches

~~~
d884178:CHANGELOG.md:45:    take one. A server whose clock knows no time adds no `Date`. `Acceptor::accept_with_clock` takes an
d884178:CHANGELOG.md:46:    `Arc<dyn Clock>`, and `Identity::self_signed_with_sources` a `&dyn WallClock`.
d884178:CHANGELOG.md:56:  So it is there on every target that this crate compiles for, and an Android or BSD whose `/dev`
d884178:CHANGELOG.md:80:  longer all fail. The connection whose own task has panicked is over, as before.
d884178:CHANGELOG.md:95:- **straumr-ws**: With the feature `dial`, a URL whose host name the HTTP connector cannot take, such as `xn--a`,
d884178:CHANGELOG.md:133:  having no settings. In Boa a name whose lookup was too slow is no longer missing to the script for
d884178:CHANGELOG.md:193:  program whose settings offer both has to choose.
d884178:CHANGELOG.md:248:- **straumr-tls**: A CRL whose `nextUpdate` is before its `thisUpdate`, or with an empty signature, is
d884178:CHANGELOG.md:250:- **straumr-tls**: **Breaking changes**: a peer whose handshake signature does not verify is
d884178:CHANGELOG.md:251:  `tls::Error::PeerSignatureInvalid`, with the reason as its source, and one whose Finished is wrong
d884178:CHANGELOG.md:354:- **straumr-server**: The `431` or `414` to a request over HTTP/2 whose head is too large is an
d884178:CHANGELOG.md:362:  `OversizedHead::error`, or reset it. `ResponseHead::without_content` is for one whose `method` is
d884178:CHANGELOG.md:415:  all upgrades. The closure gets a `runtime::Stream`, whose `downcast` gives the stream itself, and is
d884178:CHANGELOG.md:473:  was only checked, and for no other fault of a head. Look at `ServerFailed` and
d884178:CHANGELOG.md:644:  `IdlePool::timeout` is never used again. An HTTP/2 connection whose server takes no
d884178:CHANGELOG.md:657:  A connection whose `reset_budget` is used up no longer ends with the requests that are open
d884178:CHANGELOG.md:701:- **straumr-tls**: A blocking `TlsStream` whose transport panics has failed in both directions,
d884178:CHANGELOG.md:715:  system reads them. A private CA whose certificates only the system tolerates is now refused
d884178:CHANGELOG.md:755:  whose source is the new `VerifierLimit`. The limits are for the whole process. These threads are
d884178:CHANGELOG.md:772:- **straumr-http-core** and **straumr-http**: A TRACE is refused if it has any field whose
d884178:CHANGELOG.md:813:  `random_nonce` draws 32, and `OcspResponseBuilder` takes up to 128. A response whose check
d884178:CHANGELOG.md:815:  `InvalidSignature`. Certificates whose `pathLenConstraint` or policy constraints count
d884178:CHANGELOG.md:841:- **straumr-http-core**: `ServerConn::persistence` names `CloseReason::UntilClose` for every reply whose
d884178:CHANGELOG.md:852:  subprotocols, or whose request exceeds 16 KiB, gets a `ConfigError` before it dials, the
d884178:CHANGELOG.md:910:  extension, `BoxedRsaPrivateKey::num_primes` tells a key of more than two primes, whose
d884178:CHANGELOG.md:943:  `DownloadCheckpoint::resume` makes one from saved numbers. A process that started and whose
d884178:CHANGELOG.md:983:  whose failures come as `Error::PacLookup` with `PacFailureCause::Native`, and
d884178:CHANGELOG.md:986:- **straumr-sftp**: Added `Sftp::transfer_limits`, whose `TransferLimits` say what holds after
d884178:CHANGELOG.md:998:  `next_update` an `Option<Time>`, since a list whose dates cannot be read is never made.
d884178:CHANGELOG.md:1011:- **straumr-http**: A `TlsPolicy` whose configured roots could not be loaded tries again with
d884178:CHANGELOG.md:1016:  `HttpOriginsEvicted`, whose count was always one. `HttpRetirement` tells `IdleLimit`,
d884178:CHANGELOG.md:1041:  could look every 50 milliseconds. A Unix socket that is bound without its lock, or whose file
d884178:CHANGELOG.md:1062:  `Malformed`. An OCSP response whose responder is not found among its certificates, of which
d884178:CHANGELOG.md:1096:  `ConnectError::others`, since such a proxy is tried after the one whose refusal is the error.
d884178:CHANGELOG.md:1131:  connection and the `code` of the last GOAWAY. `ServerFailed` has a `cause`, and is a warning if
d884178:CHANGELOG.md:1161:  code whose timeouts hold.
d884178:crates/straumr-diagnostics/README.md:5:The straumr crates emit typed `Event` values carrying connection IDs, stages,
d884178:crates/straumr-server/README.md:225:With the `extract` feature, `typed` makes a handler out of an async function whose arguments
d884178:crates/straumr-server/README.md:259:  takes the body. (The names are those of axum. `FromRequestParts` gets a `Parts`, whose
d884178:crates/straumr-server/README.md:327:let identity = Identity::self_signed(&["localhost"])?;
d884178:crates/straumr-server/README.md:460:`rejected`, `refused`, and `dropped_events` for those that found the channel full. Settings that
d884178:docs/lints.md:94:`clock-owner` keeps the clocks themselves in `straumr-time`: `SystemClock`, whose one timer thread
d884178:docs/lints.md:113:module whose whole job is what the lint objects to: the cast lints in the
d884178:docs/lints.md:138:  licences whose removal would reject a locked package, plus one per-crate exception each for `MPL-2.0` (the
d884178:docs/lints.md:216:- A rule against `elapsed() <` in `tests/hostile.rs` of `straumr-sftp`, whose time limits run
d884178:docs/proxy-discovery.md:98:- `ProxySettingsReadFailed`, at `Warn`: whose settings could not be read, and the kind of failure.
d884178:docs/proxy-discovery.md:267:  off, an enabled script whose location or text is missing or blank fails every
d884178:docs/proxy-discovery.md:406:- A script whose top level was told so is loaded again, without another fetch, before the
d884178:docs/proxy-discovery.md:468:  `PacFetchFailure::Http` whose error says `redirected()`, and never permits fallback.
d884178:docs/proxy-discovery.md:824:  `connect` would end with a proxy whose credentials are remembered as refused (unless a
d884178:docs/security.md:51:- **`straumr-server`:** HTTP/1.1 server and optional web layer, whose servers
d884178:docs/security.md:67:  only (connection IDs, stages, counts, error kinds) and omit peer-provided
d884178:docs/security.md:193:  answered with `431`, or `414` for its target, and one whose response headers
d884178:docs/security.md:239:  that is malformed, whose head is too large, or more than may be open at once.
d884178:docs/security.md:312:  encoder of replies, whose output `zlib-rs` has to decode) and
d884178:docs/test-environment.md:5:the first whose `s_server` staples for a whole chain (`-status_all`). The test support
d884178:docs/test-environment.md:26:some `SystemTrust` run again in a process of their own, whose installed root is checked in.
d884178:docs/test-environment.md:87:Node.js, whose `WebSocket` sends messages of several sizes to an echo server on the
d884178:docs/timeouts-and-errors.md:76:serving can tell. `validate` returns an `InvalidSetting`, whose variants are the reasons.
d884178:docs/timeouts-and-errors.md:264:  blocking driver needs a clock whose timers advance while its thread is
d884178:docs/timeouts-and-errors.md:530:  socket whose timeout ended the stream is `Error::Io` with
d884178:docs/timeouts-and-errors.md:641:`Event` values carry typed fields only (connection IDs, stages, counts, numeric
d884178:docs/timeouts-and-errors.md:650:`ServerFailed`, with the phase and a `cause` such as `Malformed` or `Http2`, and has the exact
d884178:docs/timeouts-and-errors.md:761:without blocking the server, and `dropped_events()` (on `ShutdownHandle`,
d884178:docs/timeouts-and-errors.md:797:Every `ListenerEvent` emitted by `straumr-server` (`Rejected`, `AcceptFailed`, `AcceptRetry`,
d884178:docs/timeouts-and-errors.md:799:`straumr-diagnostics` (`ServerRejected`, `ServerAcceptFailed`, `ServerAcceptRetry`, `ServerFailed`,
d884178:docs/timeouts-and-errors.md:805:Pass the connection ID, listener index and peer in `blocking::ConnectionInfo`
d884178:docs/timeouts-and-errors.md:814:`ServerFailed.cause` preserves the failure category without payloads.
d884178:docs/timeouts-and-errors.md:833:  within a handler whose reply it does not use
d884178:docs/tls-trust.md:113:pin of a leaf whose issuer has another name. On every platform it refuses a root that
d884178:docs/tls-trust.md:296:provides the trust. A root whose `nameConstraints` cannot be
d884178:docs/tls-trust.md:344:whose `RootCertStore` holds no certificate that may issue others (only
d884178:docs/tls-trust.md:375:  active policy, current, carrying `cRLNumber`, from an issuer whose key usage
d884178:docs/tls-trust.md:453:  A server whose responses need more is refused with `PathLimit::Signatures`, unless a
d884178:docs/tls-trust.md:455:  configuration's signature policy (whose rules for chains are always the public
d884178:docs/tls-trust.md:497:`Error::VerifierUnavailable`, whose `source()` is a `straumr_tls::VerifierLimit`.
d884178:notes/bugs.md:17:3. An entry adjudicated against, verified incorrect, or whose outcome is that no
d884178:notes/crypto-split.md:90:- PSS with a given salt, for issuing certificates, whose blinding still takes fresh randomness.
d884178:notes/crypto-split.md:200:The hygiene entries whose code moves are not solved by this, and are easier in the new crate:
d884178:notes/crypto-split.md:471:  The small ones are read under the default policy, whose floor is 1024, and not under `LEGACY`.
d884178:notes/crypto-split.md:482:| `tls::conn` `a_client_whose_own_key_fails_shows_no_certificate` | The same name in `tests/probe.rs`, with the key of a composite factor. The case of before, a key without primes: `a_client_with_a_wrong_key_without_primes_sends_the_alert_alone` under the probe |
d884178:notes/crypto-split.md:518:- Slice 7: `scripts/ci_required_tests.py`, the three `tls-probe` lanes and the workflows name `straumr-tls`, whose target `probe` stays. `rustflags`
d884178:notes/crypto-split.md:533:crate of helpers was turned down: the unit tests of straumr-crypto are another compilation of it, whose types such a crate would not have.
d884178:notes/hygiene-crypto.md:3:Everything whose fix lands in `straumr-crypto`: ciphers, hashes,
d884178:notes/hygiene-crypto.md:18:3. An entry adjudicated against, verified incorrect, or whose outcome is that no
d884178:notes/hygiene-crypto.md:96:the ClientHello. A guest whose hypervisor hides one CPUID bit drops to software in
d884178:notes/hygiene-crypto.md:113:`NOTICE` credits purecrypto, and BearSSL for the AES circuit whose gate order it follows. The Poly1305 arithmetic and the
d884178:notes/hygiene-crypto.md:183:  including `core::mem::swap` dances whose only purpose is to wipe the old value.
d884178:notes/hygiene-crypto.md:331:## CRY-084 - A set whose element has a high tag number is refused, also where nobody looks at it
d884178:notes/hygiene-crypto.md:337:`read_unknown` is there for such places. So a PKCS#8 private key with a sound attribute whose value is, say,
d884178:notes/hygiene-edge.md:3:Everything whose fix lands in `straumr-proxy` or `straumr-sftp`, the two crates
d884178:notes/hygiene-edge.md:14:3. An entry adjudicated against, verified incorrect, or whose outcome is that no
d884178:notes/hygiene-edge.md:31:connector for and whose default configuration reads the environment
d884178:notes/hygiene-edge.md:133:  (whose input `pair` is wiped), `HA1` as a hex `String` in `digest.rs`.
d884178:notes/hygiene-edge.md:194:had answered and what was waited for, whose whole table could be one file, with the doc's lists
d884178:notes/hygiene-edge.md:246:`orphans::ORPHANS` is a static list without a bound, whose thread asks each process again at
d884178:notes/hygiene-edge.md:261:## EDGE-074 - A PAC worker whose thread is gone is reported as one that was too slow
d884178:notes/hygiene-edge.md:296:`socks5://` proxy without IPv6 that answers with 8, and an origin whose first address is an IPv6 one.
d884178:notes/hygiene-http.md:3:Everything whose fix lands in `straumr-http-core`, `straumr-http`,
d884178:notes/hygiene-http.md:14:3. An entry adjudicated against, verified incorrect, or whose outcome is that no
d884178:notes/hygiene-http.md:117:A connection whose reset budget is used up is no such error: `Event::ResetsSpent`
d884178:notes/hygiene-http.md:361:Repair: one `Limit` type for times in `straumr-time` whose only "off" is a variant. `Config::body_limit:
d884178:notes/hygiene-http.md:469:Enforcement: yes, and the precedent is `tls-limits-owner` in `brokkr.toml`, whose pattern
d884178:notes/hygiene-http.md:496:  - The end of a streak of accept failures. `AcceptRetry` is told once per streak, so
d884178:notes/hygiene-http.md:499:  - The start: which listeners, plain or TLS. `ServerAccepted` numbers a listener that no
d884178:notes/hygiene-http.md:501:  - An identity that has expired or is about to. `Identity::self_signed` lasts a year, its
d884178:notes/hygiene-http.md:528:    invariants whose text is all there is.
d884178:notes/hygiene-http.md:548:parked session whose output failed. So the event for "a peer took nothing for the write
d884178:notes/hygiene-http.md:579:## HTTP-099 - A certificate whose key is in a device cannot be rotated
d884178:notes/hygiene-http.md:746:servers is supported and in the README. Their `ServerFailed { id, listener }` cannot be
d884178:notes/hygiene-http.md:750:Direction: one process-wide counter for ids, or a server number in `Whose`. The offset
d884178:notes/hygiene-http.md:763:- the blocking `Stream` of an upgrade in `straumr-server/src/web/blocking.rs`, whose reads and writes keep their time by
d884178:notes/hygiene-http.md:839:  within its `abort_on_panic`, so one whose drop panics ends the process.
d884178:notes/hygiene-shared.md:3:Everything whose fix touches more than one group of crates, or lands in
d884178:notes/hygiene-shared.md:20:3. An entry adjudicated against, verified incorrect, or whose outcome is that no
d884178:notes/hygiene-shared.md:32:## SHR-005 - Events leave out whose they are and what one would need
d884178:notes/hygiene-shared.md:47:  events carry "connection IDs", without that restriction.
d884178:notes/hygiene-shared.md:48:- `ServerAcceptRetry` drops the `listener` that `ListenerEvent::AcceptRetry` has;
d884178:notes/hygiene-shared.md:49:  `ServerLingerLimit` and `ServerRejected` too have no listener, `ServerFailed` has one.
d884178:notes/hygiene-shared.md:60:- `straumr-diagnostics/README.md`: "connection IDs", which only server events have.
d884178:notes/hygiene-shared.md:81:  - `Event::ServerAcceptRetry`: no `listener`, although the `ListenerEvent` it is made
d884178:notes/hygiene-shared.md:85:    siblings, although `Whose::linger_limit` has both in `self`.
d884178:notes/hygiene-shared.md:88:  Fix: one `Whose`-like struct as a field of all events of a connection. Then a new variant
d884178:notes/hygiene-shared.md:102:  from a `JoinSet`, whose task id could be mapped to a connection.
d884178:notes/hygiene-shared.md:103:- `ServerAcceptRetry { kind }` and `ServerRejected { id }` drop the `listener` that the
d884178:notes/hygiene-shared.md:149:- straumr-server: `ServerFailed { phase: Handshake, kind }`, with the same `kind`.
d884178:notes/hygiene-shared.md:238:stream given to `tokio::Sftp::from_io` whose connection the system gave up on ends there
d884178:notes/hygiene-shared.md:300:straumr-time, whose job is "what a timeout means". So for the calendar there is either a small home in straumr-time, or two copies with a reason.
d884178:notes/hygiene-shared.md:343:although it depends on `straumr-crypto`, whose `Zeroizing` is public. In
d884178:notes/hygiene-shared.md:568:with 2034 begin to fail then, all at once, and on any machine whose clock is before 2024 today. Some tests are
d884178:notes/hygiene-shared.md:625:Nobody joins a thread whose handle is let go, so the standard library drops what it returned or panicked with, and
d884178:notes/hygiene-shared.md:629:The Tokio driver of the server and whatever catches a panic itself are right. It takes a panic whose payload is the
d884178:notes/hygiene-shared.md:635:own, whose survival is what it asserts.
d884178:notes/hygiene-tls.md:3:Everything whose fix lands in `straumr-tls`, or in the DER of `straumr-crypto`: X.509,
d884178:notes/hygiene-tls.md:19:3. An entry adjudicated against, verified incorrect, or whose outcome is that no
d884178:notes/hygiene-tls.md:166:Inside, two spellings of the same care exist: `Zeroizing::der_tlv` and `der_concat` (RSA, ML-DSA), whose comment says why, and the older
d884178:notes/hygiene-tls.md:242:The CRL has shown the better shape: "a CRL whose entries cannot be read ... never exists". Move: `Certificate` is always
d884178:notes/hygiene-tls.md:245:gets a type of its own with little on it. The same for the CSR: today `subject()` works on one whose signature nobody has checked, and only
d884178:notes/hygiene-tls.md:258:- A TLS 1.2 server whose list of certificates is empty: `on_certificate` in `conn/client12.rs` makes
d884178:notes/hygiene-tls.md:264:decoder says that there are too many without calling that a refused certificate, or it goes with SHR-006, whose event for
d884178:notes/hygiene-tls.md:336:The error model asks that a kind name one event and whose it was, and that a limit be named. The
d884178:notes/hygiene-tls.md:538:has to be put in twice all the same. Move: write the loops once against `Wire`, whose `Poll` a blocking transport gives by
d884178:notes/hygiene-tls.md:555:CA whose signer writes a bad encoding, learns less than we knew.
d884178:notes/hygiene-tooling.md:3:Everything whose fix lands in what builds, checks, measures, fuzzes and
d884178:notes/hygiene-tooling.md:14:3. An entry adjudicated against, verified incorrect, or whose outcome is that no
d884178:notes/performance.md:12:3. An entry adjudicated against, verified incorrect, or whose outcome is that no
d884178:notes/structural.md:9:3. An entry adjudicated against, verified incorrect, or whose outcome is that no
d884178:notes/todo.md:192:  reached, a handshake can be refused whose peer was verified already, or a server's whose client has no certificate;
d884178:notes/todo.md:209:  `Replay::StaleConnection` repeats a request once whose pooled connection was gone.
d884178:reference/error-model.md:13:1. **A kind or variant names one event and whose it was.** Where two events ask for
d884178:reference/error-model.md:72:| Whose TLS an error is about | whoever runs that TLS, or declares it as `Transport::tls_peer`. Nobody finds it by searching a chain. |
d884178:reference/error-model.md:74:| Whose limit ended an attempt | whoever ended it. No look at a clock afterwards can tell. |
d884178:reference/error-model.md:75:| Whose failure a dial was | the dial, as a `DialError`. For a connector of straumr-proxy with a `Network` of the caller, that network, which also says what was waited for when the time ran out. As long as it has said nothing, that is this side. |
d884178:reference/error-model.md:77:| Whose failure ended a connection of the server | the operation that failed (`FailureCause`) |
d884178:reference/error-model.md:108:that was made, or of a `write_until` whose time had passed before. A stream that passes that error on promises that its
d884178:reference/error-model.md:114:That one look is all that a read of TLS does, whose caller hears of the timeout and calls again. The
d884178:reference/error-model.md:125:return for them. It makes the call within a `straumr_time::Operation`, whose `Bound` holds for this
d884178:reference/error-model.md:142:WebSocket message whose sending timed out may have been accepted. `flush` goes on with it,
d884178:reference/error-model.md:192:answers for both, and is what to ask whose doing the end was. An alert that came in
d884178:reference/error-model.md:196:A driver over a stream of the caller's may have to ask that too without knowing whose TLS it is.
d884178:reference/error-model.md:222:A timeout of straumr-proxy names the last step that began in time, whose limit it was, and
d884178:reference/error-model.md:257:Under `Replay::StaleConnection` the client makes a request again, once, whose pooled connection
d884178:reference/error-model.md:284:whose error is typed, and writes by itself.
d884178:reference/error-model.md:395:connection whose time is up, to work that had lost its stream before.
d884178:reference/error-model.md:399:settled with that: a worker whose reader the application had dropped before has lost nothing
d884178:reference/error-model.md:489:factory whose own words may be nowhere but in its error, and in a chain that is printed whole. It also lists the public error types

~~~

### Busy paths by commit count

~~~
[('crates/straumr-tls/src/tls/conn/client.rs', 68), ('crates/straumr-tls/src/tls/config.rs', 61), ('notes/structural.md', 61), ('crates/straumr-tls/src/tls/conn/client12.rs', 59), ('crates/straumr-tls/src/tls/conn/server.rs', 58), ('crates/straumr-server/src/web/drive.rs', 58), ('crates/straumr-proxy/src/connector.rs', 57), ('crates/straumr-http/src/session.rs', 57), ('crates/straumr-server/README.md', 57), ('crates/straumr-tls/README.md', 56)]
~~~

### crates/straumr-server/src/blocking/listener.rs • 47 touches • 2 fix-word matches in subjects

~~~
a755975 time, server, tls, proxy: one clock for all crates, and nobody reads past it
ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
82c2863 server: requests without room are told with the reason, and setup errors are typed
488b620 server: configurations can be checked before serving, and a stop before the start is kept
4715896 Hygiene wave 9: rules that several crates had, in one place each
83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
34d4370 Hygiene wave 3: floods, reasons that were lost, and checks that share one inventory
de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
065c604 Hygiene wave 1: small defects and duplicated rules across the family
32e9c22 straumr-server: a timeout of another connection is no budget of this one, and one set of socket waits
c15048b straumr-server: a worker hears what ended its reply, and a failed upload is told without its handler
90b1480 straumr-server: a stop removes the path of a Unix socket before the drain
2b0c41d straumr-server: repairs from a review of HTTP/2
701317a straumr-server: HTTP/2 on both web servers, and trailers on replies
0e533a7 No test sets an option of a socket whose peer can be gone
26f5981 straumr-server: everybody a blocking server cuts off hears the same reason
a6ea75a straumr-server: what the server ends itself is no failure of the client
eaa344a straumr-server: peers that send no request make room for those that wait
cffe3d5 Enforce web driver deadlines and coordinate shutdown and socket cleanup
4df1b75 Enforce server admission, upload and close deadlines and reject ambiguous PEM keys
30b9d10 straumr-server: a body error has a type and a status, a failure says whose it was, and every driver reports to one channel
9682b60 straumr-tls, straumr-ws, straumr-server: a stream that is over says so and why, and one that is not goes on
1c01bab straumr-server: the poller starts on macOS and waits for room on Windows; a write out of time ends a parked session
e1bf72e Design rulings live in the code; a manual Rust 1.95 workflow
ecf4be5 straumr-server: a parked session holds no thread for a peer that takes no output
a19d9cc straumr-server: a stray empty line leaves a connection idle; an upload's end wakes whoever waits; a panic in a body arrives as one
ac120ab straumr-server: straumr-time says what a timeout means; sockets wait for readiness and never time out
200c4b4 straumr-server: connection_timeout ends every wait for the peer; leave to block stays on its thread; a body has its thread before its head
e25f99c straumr-server: validate a reply before acting on it, one runtime rule, one start for each budget
9a87e54 straumr-server: one conformance table for every driver, and the drift it exposed
521f963 Share HTTP/2 in straumr-http-core and separate peer failures from caller errors
2a34830 straumr-server: shared transport and exchange engine; typed outcomes; x-gzip
d563efc straumr-server: clock and wait modules; shared Tokio admission across listeners
bd7a913 straumr-server: typed route params and peers; web.rs split by job
a0921f1 straumr-server: one sans-IO admission queue for both accept loops
2a861a1 CI-FIX: what the first Windows and macOS runs found
a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
d878684 server: align listener limits, time handling and diagnostics
77e90bb GREEN: reconcile workspace lints and restore the full gate
611397b PSL through AMBIENT: integrate the networking workspace changes
39f46f5 SRV-SCALE: idle connections on a readiness poller; a reset in the stub
fa06eed straumr-server: serve web::App on plain threads
37472d4 SRV-FULL, SRV-REV, SRV-TLS: application layer, Tokio listener and HTTPS in straumr-server
82f36cf SRV-ENG, SRV-DRV: fix server engine and blocking driver review findings

~~~

### crates/straumr-server/src/web/runtime.rs • 55 touches • 0 fix-word matches in subjects

~~~
a755975 time, server, tls, proxy: one clock for all crates, and nobody reads past it
6521311 server: a client that is gone when the server says goodbye has not failed
ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
82c2863 server: requests without room are told with the reason, and setup errors are typed
c1dea5f server: a path can be rewritten before the match, a layer can watch an upload, and each route says who takes its connection on Tokio
488b620 server: configurations can be checked before serving, and a stop before the start is kept
4715896 Hygiene wave 9: rules that several crates had, in one place each
83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
065c604 Hygiene wave 1: small defects and duplicated rules across the family
32e9c22 straumr-server: a timeout of another connection is no budget of this one, and one set of socket waits
753823e straumr-server: whoever reads a body hears what has ended the connection
d46e415 straumr-server: the time of a connection hides no reason for its end
90b1480 straumr-server: a stop removes the path of a Unix socket before the drain
94ff117 Enforce Tokio idle buffer retention before reading more empty lines
52c394a Count queued rejections when a Tokio server is cancelled
2b0c41d straumr-server: repairs from a review of HTTP/2
701317a straumr-server: HTTP/2 on both web servers, and trailers on replies
6b66ade straumr-tls, straumr-server: a handshake that waits for a signer hears its peer
a6ea75a straumr-server: what the server ends itself is no failure of the client
b26894e straumr-server: quiet event streams get heartbeats, and a reply can be a stream of pieces
f84ed7b straumr-server: a client that leaves can end the work on its request
eaa344a straumr-server: peers that send no request make room for those that wait
f4b3c3c straumr-server: all drivers report the same of a stop
791f4c6 Align deadline, stream failure and diagnostic contracts across straumr
2568908 straumr-server: a socket path has a lock of its own, and a stopped Tokio server closes its listeners
cffe3d5 Enforce web driver deadlines and coordinate shutdown and socket cleanup
2ce0dce straumr-server: a long keepalive no longer fails every connection, and a dropped shutdown sender is no stop
4df1b75 Enforce server admission, upload and close deadlines and reject ambiguous PEM keys
bc0f11d Release readiness: every package can be made and built from its contents, and the procedure is written down
30b9d10 straumr-server: a body error has a type and a status, a failure says whose it was, and every driver reports to one channel
1c01bab straumr-server: the poller starts on macOS and waits for room on Windows; a write out of time ends a parked session
279100e straumr-server: empty lines cannot prolong idle buffer retention
a19d9cc straumr-server: a stray empty line leaves a connection idle; an upload's end wakes whoever waits; a panic in a body arrives as one
ac120ab straumr-server: straumr-time says what a timeout means; sockets wait for readiness and never time out
200c4b4 straumr-server: connection_timeout ends every wait for the peer; leave to block stays on its thread; a body has its thread before its head
e25f99c straumr-server: validate a reply before acting on it, one runtime rule, one start for each budget
9a87e54 straumr-server: one conformance table for every driver, and the drift it exposed
349c617 straumr-http-core: typed statuses, methods, schemes and authorities across the HTTP family
521f963 Share HTTP/2 in straumr-http-core and separate peer failures from caller errors
2a34830 straumr-server: shared transport and exchange engine; typed outcomes; x-gzip
d563efc straumr-server: clock and wait modules; shared Tokio admission across listeners
f5271a6 straumr-server: one sans-IO exchange engine; typed reply bodies
f35f613 straumr-http-core: body calls need a token scoped to their exchange
60494f7 straumr-server: one Threads pool per server
a0921f1 straumr-server: one sans-IO admission queue for both accept loops
a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
d878684 server: align listener limits, time handling and diagnostics
77e90bb GREEN: reconcile workspace lints and restore the full gate
611397b PSL through AMBIENT: integrate the networking workspace changes
c168095 GAPS 4: ContextInfo::listener tells a request's listener apart
fa06eed straumr-server: serve web::App on plain threads
37472d4 SRV-FULL, SRV-REV, SRV-TLS: application layer, Tokio listener and HTTPS in straumr-server

~~~

### crates/straumr-server/src/events.rs • 8 touches • 0 fix-word matches in subjects

~~~
ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
82c2863 server: requests without room are told with the reason, and setup errors are typed
83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
c15048b straumr-server: a worker hears what ended its reply, and a failed upload is told without its handler
2b0c41d straumr-server: repairs from a review of HTTP/2
30b9d10 straumr-server: a body error has a type and a status, a failure says whose it was, and every driver reports to one channel

~~~

### crates/straumr-server/src/tls.rs • 32 touches • 0 fix-word matches in subjects

~~~
a755975 time, server, tls, proxy: one clock for all crates, and nobody reads past it
ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
a8a9da2 tls, ws: a client's trust is one value that cannot be empty, and straumr-ws needs no straumr-tls
7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
b95c5b5 tls: the cryptography names nothing of the certificates or the protocol
4a2e9c5 tls: keys have a module and errors of their own, and jose stands on it
34d4370 Hygiene wave 3: floods, reasons that were lost, and checks that share one inventory
32adef5 straumr-server: say when a custom TLS configuration offers HTTP/2
3ffda37 straumr-server: honor omitted h2 in custom ALPN configurations
2b0c41d straumr-server: repairs from a review of HTTP/2
701317a straumr-server: HTTP/2 on both web servers, and trailers on replies
6b66ade straumr-tls, straumr-server: a handshake that waits for a signer hears its peer
2ce0dce straumr-server: a long keepalive no longer fails every connection, and a dropped shutdown sender is no stop
4df1b75 Enforce server admission, upload and close deadlines and reject ambiguous PEM keys
d6a595f straumr-tls: opt into ML-DSA authentication in private TLS 1.3
1c9ddfc straumr-tls: what we sign with and show is checked here first; the ureq connector takes a built configuration
bc0f11d Release readiness: every package can be made and built from its contents, and the procedure is written down
3f9adbe A client and a server have a configuration each, made from a policy, and nothing in it can fail for a peer
d0c0a5b straumr-tls: P-384 before the 256-bit curves; a server asks for its best group; the application sees which group was used
30b9d10 straumr-server: a body error has a type and a status, a failure says whose it was, and every driver reports to one channel
370dea4 straumr-tls: every handshake authenticates with a certificate; resumption, PSKs, 0-RTT, raw keys, handover and Ed25519 are gone
ac120ab straumr-server: straumr-time says what a timeout means; sockets wait for readiness and never time out
349c617 straumr-http-core: typed statuses, methods, schemes and authorities across the HTTP family
8445099 Use verified TLS leaves, guard transient keys and enforce 0-RTT limits
521f963 Share HTTP/2 in straumr-http-core and separate peer failures from caller errors
d563efc straumr-server: clock and wait modules; shared Tokio admission across listeners
a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
d878684 server: align listener limits, time handling and diagnostics
77e90bb GREEN: reconcile workspace lints and restore the full gate
611397b PSL through AMBIENT: integrate the networking workspace changes
fa06eed straumr-server: serve web::App on plain threads
37472d4 SRV-FULL, SRV-REV, SRV-TLS: application layer, Tokio listener and HTTPS in straumr-server

~~~

### crates/straumr-server/src/web/blocking.rs • 54 touches • 1 fix-word matches in subjects

~~~
a755975 time, server, tls, proxy: one clock for all crates, and nobody reads past it
6521311 server: a client that is gone when the server says goodbye has not failed
ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
82c2863 server: requests without room are told with the reason, and setup errors are typed
c1dea5f server: a path can be rewritten before the match, a layer can watch an upload, and each route says who takes its connection on Tokio
488b620 server: configurations can be checked before serving, and a stop before the start is kept
4715896 Hygiene wave 9: rules that several crates had, in one place each
83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
065c604 Hygiene wave 1: small defects and duplicated rules across the family
c15048b straumr-server: a worker hears what ended its reply, and a failed upload is told without its handler
2a0dc9b straumr-server: the end of the poller drops nobody, and the outbox asks no clock under its lock
753823e straumr-server: whoever reads a body hears what has ended the connection
d46e415 straumr-server: the time of a connection hides no reason for its end
90b1480 straumr-server: a stop removes the path of a Unix socket before the drain
47920ef straumr-server: a pending handler ends with its client on every driver
2b0c41d straumr-server: repairs from a review of HTTP/2
701317a straumr-server: HTTP/2 on both web servers, and trailers on replies
bdaf7b5 straumr-server: a concurrency limit whose callers wait, without a thread
26f5981 straumr-server: everybody a blocking server cuts off hears the same reason
a6ea75a straumr-server: what the server ends itself is no failure of the client
b26894e straumr-server: quiet event streams get heartbeats, and a reply can be a stream of pieces
f84ed7b straumr-server: a client that leaves can end the work on its request
eaa344a straumr-server: peers that send no request make room for those that wait
2568908 straumr-server: a socket path has a lock of its own, and a stopped Tokio server closes its listeners
cffe3d5 Enforce web driver deadlines and coordinate shutdown and socket cleanup
30b9d10 straumr-server: a body error has a type and a status, a failure says whose it was, and every driver reports to one channel
9682b60 straumr-tls, straumr-ws, straumr-server: a stream that is over says so and why, and one that is not goes on
c41c563 straumr-server: a layer filters a reply's body without starting it
1c01bab straumr-server: the poller starts on macOS and waits for room on Windows; a write out of time ends a parked session
279100e straumr-server: empty lines cannot prolong idle buffer retention
ecf4be5 straumr-server: a parked session holds no thread for a peer that takes no output
a19d9cc straumr-server: a stray empty line leaves a connection idle; an upload's end wakes whoever waits; a panic in a body arrives as one
d9136fc straumr-server: polling a body never blocks; a reply's body stays under its app's limit; a panic reports itself
ac120ab straumr-server: straumr-time says what a timeout means; sockets wait for readiness and never time out
200c4b4 straumr-server: connection_timeout ends every wait for the peer; leave to block stays on its thread; a body has its thread before its head
9a87e54 straumr-server: one conformance table for every driver, and the drift it exposed
349c617 straumr-http-core: typed statuses, methods, schemes and authorities across the HTTP family
2a34830 straumr-server: shared transport and exchange engine; typed outcomes; x-gzip
d563efc straumr-server: clock and wait modules; shared Tokio admission across listeners
bd7a913 straumr-server: typed route params and peers; web.rs split by job
f5271a6 straumr-server: one sans-IO exchange engine; typed reply bodies
48a40a1 straumr-server: offload before the head, bounded piped reads, app permits for sync routes
60494f7 straumr-server: one Threads pool per server
2a861a1 CI-FIX: what the first Windows and macOS runs found
a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
d878684 server: align listener limits, time handling and diagnostics
77e90bb GREEN: reconcile workspace lints and restore the full gate
611397b PSL through AMBIENT: integrate the networking workspace changes
39f46f5 SRV-SCALE: idle connections on a readiness poller; a reset in the stub
c168095 GAPS 4: ContextInfo::listener tells a request's listener apart
4f6a14d SRV-FEAT: build every straumr-server feature on its own
fa06eed straumr-server: serve web::App on plain threads

~~~

### crates/straumr-server/src/admission.rs • 10 touches • 0 fix-word matches in subjects

~~~
a755975 time, server, tls, proxy: one clock for all crates, and nobody reads past it
82c2863 server: requests without room are told with the reason, and setup errors are typed
488b620 server: configurations can be checked before serving, and a stop before the start is kept
4715896 Hygiene wave 9: rules that several crates had, in one place each
eaa344a straumr-server: peers that send no request make room for those that wait
4df1b75 Enforce server admission, upload and close deadlines and reject ambiguous PEM keys
ac120ab straumr-server: straumr-time says what a timeout means; sockets wait for readiness and never time out
200c4b4 straumr-server: connection_timeout ends every wait for the peer; leave to block stays on its thread; a body has its thread before its head
d563efc straumr-server: clock and wait modules; shared Tokio admission across listeners
a0921f1 straumr-server: one sans-IO admission queue for both accept loops

~~~

### crates/straumr-diagnostics/src/lib.rs • 43 touches • 0 fix-word matches in subjects

~~~
0d34a4c ws: report engine failures and opening policy refusals at their source
b72d956 sftp: a session says that it began and why it ended, and every pipe that fails is told
8260b16 tls: what a system accepted is checked with one allowance, and what a staple could not say is told
87f6521 proxy: an event says which route, list or source it is about, and comes when there is news
8dfdb1c tls: a refused peer is told once, whoever refuses it, and so are checks that run out of threads
ee88718 all crates: one crate owns how a foreign error is shown, a panic is stopped and a lock is taken
84f6382 proxy: discovery says when it goes on with less, and a slow name is not a missing one
72fc795 all crates: WithCauses prints an error with every cause behind it
a8a9da2 tls, ws: a client's trust is one value that cannot be empty, and straumr-ws needs no straumr-tls
82c2863 server: requests without room are told with the reason, and setup errors are typed
95d63d2 tls: the rest of what crosses from the cryptography to TLS is designed and listed, and two events say RSA
84bd618 http: a request lost with a pooled connection can be made again, and a builder reports its first mistake when it is sent
ccbb953 proxy: configurations can be checked, one refusal can be cleared, and a PAC script can be given its date and time zone
c016578 ws, time: timers that run while a blocking call waits, a write timeout, a keepalive that can be changed, and a limit on every opening
4715896 Hygiene wave 9: rules that several crates had, in one place each
83fd261 Hygiene wave 8: one dead listener is not the end, and degradations that are reported
182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
d71c52b Hygiene wave 5: prose that is true again, reasons that arrive, and checks that keep both
9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
34d4370 Hygiene wave 3: floods, reasons that were lost, and checks that share one inventory
d88b517 straumr-proxy: MATE's proxy is read from the schema it shares with GNOME
bdaf7b5 straumr-server: a concurrency limit whose callers wait, without a thread
18dd6ff straumr-server: an app compresses its replies, with a gzip encoder of its own
2d62662 straumr-tls: one reader judges a certificate's structure, lost roots are named, and a host name can have an underscore
eaa344a straumr-server: peers that send no request make room for those that wait
0829b1e straumr-tls: a CRL without a nextUpdate revokes and never vouches
791f4c6 Align deadline, stream failure and diagnostic contracts across straumr
bc0f11d Release readiness: every package can be made and built from its contents, and the procedure is written down
a0ebbae straumr-proxy: an error names its route, step and limit, and a refused password is known to be refused
ead41d9 straumr-http, straumr-proxy, straumr-ws: a failed dial says whose failure it was, and a timeout whose limit
10ed6b1 straumr-tls: a rule for the keys of certificate authorities; P-256 issuers can be refused
370dea4 straumr-tls: every handshake authenticates with a certificate; resumption, PSKs, 0-RTT, raw keys, handover and Ed25519 are gone
e6e83a6 straumr-tls: a refused certificate says why and which one, and a check that could not be made refuses nobody
c9bc9a7 straumr-diagnostics: let any emitted log level enable diagnostics
d47f8c3 straumr-tls: a stapled OCSP response is judged on every certificate of the path; a client certificate type is named only on request
1b1f195 straumr-http: an abandoned exchange makes room at once; a slot waits for its caller
7893a56 Dial, HTTP sessions: local socket failures are final, idle expiry respects reservations
b42f97b straumr-http: one connect stack; typed body budgets; public dispatch progress
e758a60 straumr-tls: separate PKI checks and retain typed verification failures
37b94bd straumr-proxy: a typed Error with closed reasons; exhaustive adapters
a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
611397b PSL through AMBIENT: integrate the networking workspace changes

~~~

### crates/straumr-tls/src/tls/identity.rs • 17 touches • 0 fix-word matches in subjects

~~~
6bc23e9 Reject unreadable and unsuccessful OCSP staples at server configuration
60abfb9 tls, crypto: one reader each for signed objects, extensions and algorithm identifiers
a8a9da2 tls, ws: a client's trust is one value that cannot be empty, and straumr-ws needs no straumr-tls
7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
ada0757 tls: tests look into the cryptography from one target, through a probe behind a cfg
95d63d2 tls: the rest of what crosses from the cryptography to TLS is designed and listed, and two events say RSA
b95c5b5 tls: the cryptography names nothing of the certificates or the protocol
4a2e9c5 tls: keys have a module and errors of their own, and jose stands on it
d71c52b Hygiene wave 5: prose that is true again, reasons that arrive, and checks that keep both
de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
6b66ade straumr-tls, straumr-server: a handshake that waits for a signer hears its peer
bb6f791 Report TLS negotiation, shutdown and signer state accurately
d6a595f straumr-tls: opt into ML-DSA authentication in private TLS 1.3
5538000 straumr-tls: ML-DSA in keys, certificates, CRLs and OCSP
1c9ddfc straumr-tls: what we sign with and show is checked here first; the ureq connector takes a built configuration
c149be2 straumr-tls: what a profile forbids is refused at every place, also from a peer that ignores the offer
3f9adbe A client and a server have a configuration each, made from a policy, and nothing in it can fail for a peer

~~~

### Post filing expression changes

~~~
a755975 2026-12-26 time, server, tls, proxy: one clock for all crates, and nobody reads past it
87f6521 2026-12-26 proxy: an event says which route, list or source it is about, and comes when there is news
6521311 2026-12-26 server: a client that is gone when the server says goodbye has not failed
3093b8e 2026-12-26 server: the last block of a reply waits for its source in one place
bc01cf4 2026-12-26 all crates: one source of randomness, OsRng over getrandom, and one trait to hand one in
7dbfc6b 2026-12-26 crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
82c2863 2026-12-26 server: requests without room are told with the reason, and setup errors are typed
4d4edc8 2026-12-26 server: handlers can have typed arguments, content says whether it is malformed, and unknown parameters of a multipart part are passed over
c1dea5f 2026-12-25 server: a path can be rewritten before the match, a layer can watch an upload, and each route says who takes its connection on Tokio
c016578 2026-12-25 ws, time: timers that run while a blocking call waits, a write timeout, a keepalive that can be changed, and a limit on every opening
37ad965 2026-12-25 server: layers on a set of routes and on one route, sets mounted in each other, values between layers and handlers
17459db 2026-12-25 server: one set of head limits for both HTTP versions, and uploads bounded by their limit
8e2577e 2026-12-25 http, proxy, ws: every connector goes by the client's resolver, DNS pool and attempt delay
182c337 2026-12-25 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
9e7ebdd 2026-12-25 Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place

~~~

### Notes removals matching expressions

~~~
@0d2e90f tls, crypto: nothing is signed that its reader refuses, and a refused signature says why
@@ -63,2 +63,2 @@ the first. `nonce()` calls neither `ext.finish()` nor `outer_ext.finish()`. `che
@@ -94,2 +94,2 @@ Read separately in `SignatureAlgorithmIdentifier::from_der`, `sigalg::algid_oid`
@@ -124 +124 @@ Add `ec::Error::UnsupportedCurve`, return it from all three, and map it to
@@ -159,7 +159 @@ Bench: N/A
-have lost their event. `straumr_server::tls::Identity::self_signed` passes them on to whoever types a wrong name.
@@ -171 +165 @@ no such method and its rustdoc sends callers off to write their own rules. Rule
@@ -183 +177 @@ cause are still:
@@ -186,2 +180,2 @@ cause are still:
@@ -189 +183 @@ cause are still:
@@ -302 +296 @@ that links them. Enforce: `tls-limits-owner` in `brokkr.toml` does this for the
@@ -352 +346 @@ table-driven test over all key types.
@@ -365 +359 @@ public key had, each type could state its rule in one line and the second walk
@@ -383 +377 @@ Inside, two spellings of the same care exist: `Zeroizing::der_tlv` and `der_conc
@@ -393 +387 @@ The envelope (version, algorithm, OCTET STRING) is assembled in
@@ -395 +389 @@ The envelope (version, algorithm, OCTET STRING) is assembled in
@@ -398 +392 @@ size a `Vec` by hand and `extend_from_slice`. All four need the same care, and t
@82c2863 server: requests without room are told with the reason, and setup errors are typed
@@ -469,15 +468,0 @@ Bench: N/A
@@ -491,2 +476,2 @@ an application that uses `with_events` never hears of `ServerPollWaitFailed`,
@@ -528 +513 @@ Bench: N/A
@@ -643,69 +627,0 @@ Bench: N/A
-Enforcement: yes, by type. Make `unavailable()` take the reason and the `Whose`, and
-it a `Whose` (or a "none") and let it emit one event. The response policy can stay
@@ -1012,15 +927,0 @@ Bench: N/A
@5c5bb9e brokkr: the gate checks the links of the documentation and covers the feature extract
@@ -173,38 +172,0 @@ Bench: N/A
-a small enum as `ServerFailed` and the TLS events have; `Event` may carry protocol
-driver, and `straumr-server` reports `ServerFailed` with the phase. As it is, the
@@ -227,35 +188,0 @@ Bench: N/A
@182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
@@ -126,21 +125,0 @@ engines, these belong to it.
@@ -374,12 +353 @@ Enforce: by the signature.
@@ -387,3 +355 @@ mostly speaks to a loopback service. `TlsPolicy::configured()` loads early for o
@@ -391 +357,3 @@ Make the first case unrepresentable: `with_client_policy` belongs to a builder t
@@ -438,36 +405,0 @@ Enforce: by the types.
@@ -647,51 +578,0 @@ Enforcement: by type for the zeros, by one table-driven test for the rest.
-## HTTP-074 - `ServerFailed` omits whose failure it was
@@ -711,8 +591,0 @@ Fix: everything goes through `EventSink::emit`. Enforce: textlint, `report!` in
@@ -736,10 +608,0 @@ that is retried. From `Listen::accept_loop` it is one that ends the server. The
@@ -981,14 +843,0 @@ Enforcement: the same as in HTTP-102.
@@ -1075,12 +923,0 @@ that every `serve_connection` takes.
@@ -1114,12 +950,0 @@ Direction: a policy per route or app, `identity` let through, and routing first.
@@ -1174,19 +998,0 @@ The observers in
@@ -1279,10 +1084,0 @@ Enforced by: an exhaustive match from `WsError` and `RequestRefusal` to that enu
@@ -1344,24 +1139,0 @@ peer that sends whole empty fragments is stopped by the message timeout alone, a
@9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
@@ -196,120 +195,0 @@ went on with a zero salt. That deserves its own event, since the other uses mean
-  `ServerPollRegistrationFailed` and `ServerAcceptRetry` (out of descriptors) are Debug.
-  which any stranger can cause at will. `ServerFailed` for the same thing is Debug.
-  - `ServerAcceptRetry`: no file descriptors left, the server takes nobody.
-  - `ServerPollWorkerSpawnFailed`, and `ServerFailed` with phase `Spawn`: the host gives no
-covers `ServerFailed` (a handler that returned an error, an internal failure and a
-are `Warn`. `ServerFailed` carries no `cause`, so neither a level nor a log filter can
-Direction: put a small cause enum into `ServerFailed` and derive the level from it.
@@ -453,19 +332,0 @@ is emitted at all needs a test per driver.
@@ -492,20 +352,0 @@ behind the `observer` feature, and an `Arc<dyn Fn(Event)>` for the global one.
@@ -1784,15 +1624,0 @@ the crate would not.
@b8f9701 notes: file the hygiene hunt by where the fixes land
@@ -0,0 +1,1246 @@
@@ -1,743 +0,0 @@
-  `ServerPollRegistrationFailed` and `ServerAcceptRetry` (out of descriptors) are Debug.
-  which any stranger can cause at will. `ServerFailed` for the same thing is Debug.
-- `ServerAcceptRetry` drops the `listener` that `ListenerEvent::AcceptRetry` has;
-  `ServerLingerLimit` and `ServerRejected` too have no listener, `ServerFailed` has one.
@@ -1,868 +0,0 @@
-a small enum as `ServerFailed` and the TLS events have; `Event` may carry protocol
-driver, and `straumr-server` reports `ServerFailed` with the phase. As it is, the
@@ -1,505 +0,0 @@
-  - `ServerAcceptRetry`: no file descriptors left, the server takes nobody.
-  - `ServerPollWorkerSpawnFailed`, and `ServerFailed` with phase `Spawn`: the host gives no
-**14. `ServerFailed` omits whose failure it was.** `ListenerEvent::Failure` has a
-  - `Event::ServerAcceptRetry`: no `listener`, although the `ListenerEvent` it is made
-    siblings, although `Whose::linger_limit` has both in `self`.
-  Fix: one `Whose`-like struct as a field of all events of a connection. Then a new variant
-  - The end of a streak of accept failures. `AcceptRetry` is told once per streak, so
-  - The start: which listeners, plain or TLS. `ServerAccepted` numbers a listener that no
-  - An identity that has expired or is about to. `Identity::self_signed` lasts a year, its
@@ -1,717 +0,0 @@
-Enforcement: yes, by type. Make `unavailable()` take the reason and the `Whose`, and
-it a `Whose` (or a "none") and let it emit one event. The response policy can stay
-- `ServerAcceptRetry { kind }` and `ServerRejected { id }` drop the `listener` that the
-covers `ServerFailed` (a handler that returned an error, an internal failure and a
-are `Warn`. `ServerFailed` carries no `cause`, so neither a level nor a log filter can
-Direction: put a small cause enum into `ServerFailed` and derive the level from it.
-servers is supported and in the README. Their `ServerFailed { id, listener }` cannot be
-Direction: one process-wide counter for ids, or a server number in `Whose`. The offset
@@ -1,531 +0,0 @@
-- straumr-server: `ServerFailed { phase: Handshake, kind }`, with the same `kind`.
@@ -1,658 +0,0 @@
-have lost their event. `straumr_server::tls::Identity::self_signed` passes them on to whoever types a wrong name.
@@ -0,0 +1,2704 @@
@@ -0,0 +1,1828 @@
@@ -0,0 +1,2150 @@
@a22706d notes: the raw reports of the hygiene hunt
@@ -0,0 +1,743 @@
@@ -0,0 +1,868 @@
@@ -0,0 +1,505 @@
@@ -0,0 +1,717 @@
@@ -0,0 +1,531 @@
@@ -0,0 +1,658 @@
@687d42c Say what the last round of fixes changed in the shared documents
@@ -1,652 +0,0 @@
-- What this crate generates, `Certificate::loopback_server` and `Identity::self_signed` of
-- `runtime::Server::with_events`, `AdmissionStats::dropped_events`. All three
@bc0f11d Release readiness: every package can be made and built from its contents, and the procedure is written down
@@ -86 +86,2 @@ bifrost at `47e7883a`; nothing was built. Nothing it waits for is still open her
@@ -136 +137,2 @@ For all projects. There is one policy for each role, which starts from a profile
@@ -152 +154 @@ narrowed, and one configuration for each role. The default offer of a client is
@@ -156 +158 @@ narrowed, and one configuration for each role. The default offer of a client is
@@ -163 +165 @@ narrowed, and one configuration for each role. The default offer of a client is
@@ -191,4 +193,4 @@ What else is different:
@@ -210 +212,2 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -212 +215 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -242 +245,2 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -278 +282,3 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -288 +294 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -294 +300,3 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -297 +305 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -300 +308,2 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -303 +312,4 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -338,2 +350,4 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -352,3 +366,4 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -356 +371 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -360 +375,2 @@ still find one that is not here. Variants of a new type are not listed one by on
@3f9adbe A client and a server have a configuration each, made from a policy, and nothing in it can fail for a peer
@@ -56,2 +56,10 @@ bifrost at `47e7883a`; nothing was built. Nothing it waits for is still open her
@@ -62 +70 @@ bifrost at `47e7883a`; nothing was built. Nothing it waits for is still open her
@@ -68,0 +77,5 @@ bifrost at `47e7883a`; nothing was built. Nothing it waits for is still open her
@@ -84 +97 @@ bifrost at `47e7883a`; nothing was built. Nothing it waits for is still open her
@@ -116,0 +130,59 @@ bifrost at `47e7883a`; nothing was built. Nothing it waits for is still open her
@@ -135 +207,2 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -137,2 +210,8 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -144,3 +223,3 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -148,3 +227,6 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -152 +234 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -199 +281 @@ still find one that is not here. Variants of a new type are not listed one by on
@@ -258,2 +340,3 @@ still find one that is not here. Variants of a new type are not listed one by on
@1e3e2b5 The error model is written down in reference/, one test holds it across the crates, and each crate has to build alone
@@ -1,686 +0,0 @@
-| Whose TLS an error is about | whoever runs the TLS, or declares it on the `Transport` | no search through a chain decides it |
-(`Whose`). It is not a field of `ContextInfo`, where one connection's handle could be
@ead41d9 straumr-http, straumr-proxy, straumr-ws: a failed dial says whose failure it was, and a timeout whose limit
@@ -50 +50 @@ Most counterexamples of the design discussion broke one of these.
@@ -196 +196,2 @@ recorded at admission and not at reservation.
@@ -202 +203,2 @@ flag says that a route's share of it ended the step. `judge`, `fallback` and
@@ -239,7 +241,15 @@ accessor. Nothing is repeated automatically.
@@ -308,5 +318,7 @@ should use the stream of `dial`, whose deadline only abandons a poll.
@@ -315,2 +327,2 @@ out, a 500 and no fault of the client.
@@ -319,10 +331,17 @@ error says nothing about reuse: `drive` decides that by what was read.
@@ -389,35 +408,61 @@ it. For the landings after it:
@@ -426 +471 @@ it. For the landings after it:
@@ -445,0 +491,10 @@ it. For the landings after it:
@@ -448,12 +503,6 @@ it. For the landings after it:
@@ -483 +532 @@ from the plan:
@@ -485 +534 @@ logger for each level that `emit` uses), ERR-45 (a type for stored heads beside
@@ -511,5 +560,5 @@ names and lengths, and no value, target, reason phrase, payload or buffer.
@@ -517,10 +566,10 @@ names and lengths, and no value, target, reason phrase, payload or buffer.
@@ -528,4 +577,4 @@ names and lengths, and no value, target, reason phrase, payload or buffer.
@@ -557,0 +607,12 @@ compile against this tree today: see `ChainOnly` below.
@@ -581 +642,4 @@ compile against this tree today: see `ChainOnly` below.
@@ -584 +648,8 @@ compile against this tree today: see `ChainOnly` below.
@0ac88c0 straumr-sftp, straumr-http: a refused setting is never quoted, Debug shows no header values, and a failed body stays failed
@@ -0,0 +1,600 @@
@7893a56 Dial, HTTP sessions: local socket failures are final, idle expiry respects reservations
@@ -3,23 +2,0 @@
-  and the connection idles until the pool drops its entry.
@@ -46,0 +24,5 @@ run passes. The other two, below, are open.
@bdae6bc HTTP session: no timer when no deadline is pending
@@ -12,0 +13,13 @@ only proxied ones.
@598912f notes: close the ninth swarm batch, file what it surfaced
@@ -28 +28 @@ Paths are relative to the crate's `src/` unless they name the crate.
@@ -30 +30,18 @@ Paths are relative to the crate's `src/` unless they name the crate.
@@ -32,30 +48,0 @@ Reported by both the tls-handshake and tls-session hunters.
@@ -63,53 +49,0 @@ belongs to, its hash and AEAD, its key length, and its name.
@@ -126,12 +60 @@ handshake advertisement.
@@ -139,20 +62,6 @@ Reported by the tls-crypto-asym hunter.
@@ -238,11 +147 @@ preserving the fixed-width P-256 path and the differential tests.
@@ -250,4 +149,4 @@ specification" marker covers only part of the crate, and nothing enforces it.
@@ -255 +154 @@ one already guarding `asm!` (`barrier.rs:11`), would hold the line.
@@ -257,17 +156,4 @@ one already guarding `asm!` (`barrier.rs:11`), would hold the line.
@@ -279 +165 @@ the `HashId` entry in `types.md`.
@@ -281,7 +167,4 @@ the `HashId` entry in `types.md`.
@@ -304,106 +187 @@ grammar, so it should be fuzzed differentially, not only property-tested.
@@ -411,34 +189,3 @@ Reported by the server hunter.
-  `discarded` probe state), and a linger error goes through `ServerFailed`.
@@ -446 +193,3 @@ io::Result<Option<usize>>)` that takes the transport's try-read.
@@ -448 +197 @@ io::Result<Option<usize>>)` that takes the transport's try-read.
@@ -450 +199,6 @@ io::Result<Option<usize>>)` that takes the transport's try-read.
@@ -452,13 +206 @@ io::Result<Option<usize>>)` that takes the transport's try-read.
@@ -466 +208 @@ target scheme map onto it (see the scheme entries in `types.md`).
@@ -468,3 +210 @@ Reported by the ws hunter.
@@ -472,4 +212,6 @@ port differ (`ParserDisagreement`), and a unit test covers a few vectors.
@fff2139 notes: close the sixth swarm batch, file what it surfaced
@@ -200,14 +199,0 @@ and `#[derive(PartialEq)]` over a canonical (sorted) permitted set.
@@ -224,9 +209,0 @@ Lists(..)}`, so the rule lives with the store rather than in `verify.rs` prose.
@@ -337,3 +314 @@ take its preference from the same owner (see `performance.md`).
@@ -341,23 +316,5 @@ Reported by both the tls-crypto-asym and tls-crypto-sym hunters.
@@ -631,20 +587,0 @@ enforce itself, if it does not already).
@@ -663,19 +599,0 @@ Owner proposed: the engine. `ServerConn` emits the 417 as a policy outcome
@@ -750,13 +667,0 @@ io::Result<Option<usize>>)` that takes the transport's try-read.
-`ServerFailed{Response, kind}`, and the stub `ServerStubFailed{Other}`.
@@ -777,16 +681,0 @@ in the declared body" and exposes it.
@4227997 Design hunt: file the findings into six documents, drop the raw reports
@@ -0,0 +1,1444 @@
@@ -1,496 +0,0 @@
-- **Whose fault**: origin, proxy, local configuration, or the PAC script.
@@ -1,513 +0,0 @@
-  probe state), and a linger error is reported through `ServerFailed`.
-the web driver `ServerFailed{Response, kind}`, and the stub
@82b5022 Design hunt: the eleven raw reports, as the hunters wrote them
@@ -0,0 +1,496 @@
@@ -0,0 +1,513 @@
@cb9fd46 green-2: resolve integration regressions and record hygiene findings
@@ -24 +24 @@ are in `notes/hygiene.md`.
@@ -26,93 +26,3 @@ are in `notes/hygiene.md`.
-errors are swallowed without the once-per-streak `AcceptRetry`; admission-queue
@@ -128,56 +38 @@ on their own merits.
@@ -185,78 +40,4 @@ prefix.
@@ -279,70 +59,0 @@ function, `REGISTRY` deleted, a test that the two cases yield no candidate.
@@ -33 +33 @@ see HYG-060.
@@ -36,3 +36,2 @@ Reconcile the diverged HTTP and server upstream integration suites in the
@@ -59,2 +58 @@ as live (tls-crypto: "the largest finding"):
@@ -88,12 +86,4 @@ as live (tls-crypto: "the largest finding"):
@@ -113,4 +103,5 @@ Enforcement: a test parsing `Cargo.toml` `[features]` and rejecting any
@@ -118 +109 @@ remaining predecessor names in TLS comments and test fixtures.
@@ -120,4 +111,2 @@ remaining predecessor names in TLS comments and test fixtures.
@@ -127,17 +116,7 @@ AES/GCM-specific thread-local caps and per-backend tier reporting.
@@ -147,11 +126,6 @@ Enforcement: structural, by deletion.
@@ -161,43 +135,7 @@ Enforcement: by signature (the floor becomes a required argument).
@@ -207,5 +145,5 @@ Enforcement: text rule that `black_box` and `asm!("/* {0} */"` appear only in
@@ -215,12 +153,7 @@ void-returning host ABI can also trap instead of reporting a host error.
@@ -230,21 +163,7 @@ Enforcement: by the compiler once changed; one fallible API per operation.
@@ -255,3 +174,3 @@ Fixed-size and boxed RSA private keys draw blinding salts during construction,
@@ -270,19 +189,3 @@ permission to accept early data.
@@ -292,17 +195,3 @@ Enforcement: text rule banning `604800`, `86400`, `24 * 60 * 60` in
@@ -314,3 +203 @@ Reported by: tls-protocol (1.5, 1.6, other: `Platform::check`).
@@ -325,22 +212,7 @@ constructor.
@@ -350,35 +222,8 @@ Enforcement: no `const MAX_*`/`MIN_*` in `src/tls/conn/**` outside `limits.rs`.
@@ -388,25 +233,10 @@ poison. The two disagree and the hunter calls both wrong: use
@@ -430,3 +260 @@ randoms}`); enforcement: text rule banning `.expect("... set")` in `conn/`.
@@ -436 +264 @@ retry_keeps_unknown_extensions_and_psk_order` sits at file level outside
@@ -438 +266,4 @@ retry_keeps_unknown_extensions_and_psk_order` sits at file level outside
@@ -440,7 +271 @@ Reported by: tls-protocol (7.1, 3.1).
@@ -448 +273,4 @@ forcing the choice.
@@ -450,121 +278,5 @@ forcing the choice.
@@ -574,34 +286,16 @@ Enforcement: grep rule, `SSL_CERT_` only in `roots.rs`. (The silent
@@ -614 +308,2 @@ verification coverage. Review whether Wycheproof parser failures need the
@@ -627,71 +322,13 @@ independence were verified correct by the hunter.)
@@ -701,7 +338,6 @@ share the probe constant from `blocking`.
@@ -720,75 +356,4 @@ silently. Fix: `Limits::validate() -> Result` called at `Server::bind` and
-`Reply::reply`, and as raw seconds `tls.rs` `Identity::self_signed`. The crate
@@ -796 +361 @@ Reported by: server (7a, 7b, 7c, 7d, 7e).
@@ -798 +363,5 @@ Reported by: server (7a, 7b, 7c, 7d, 7e).
@@ -800,9 +369 @@ Reported by: server (6d, 6e, 8a, 8b, 8c, 8d, 8e).
@@ -810 +371,6 @@ worries). `tls::Info::client_certificates` copies the chain per connection
@@ -812 +378 @@ worries). `tls::Info::client_certificates` copies the chain per connection
@@ -814,6 +380,4 @@ Reported by: server (9a, 9b).
@@ -823,16 +387,7 @@ fingerprints.
@@ -850,14 +405 @@ with server diagnostics.
@@ -864,0 +407,3 @@ server files API on Windows remain separate portability work.
@@ -868,17 +413,7 @@ server files API on Windows remain separate portability work.
@@ -894,99 +429,18 @@ Enforcement: clippy `allow_attributes` (restriction, at warn) or
@@ -998,16 +452,3 @@ Reported by: http (1.3, 1.4, 1.7, 1.8, 5.1, 5.3).
@@ -1021,3 +462 @@ Reported by: http (1.3, 1.4, 1.7, 1.8, 5.1, 5.3).
@@ -1025,12 +464,5 @@ Reported by: http (2.2, 2.3, 11).
@@ -1072,11 +504,4 @@ Reported by: http (4.4, 7.1, 7.2, 7.4, 8.1, 8.2, 8.3).
@@ -1088 +512,0 @@ queueing behind. `p.failure` is never cleared except by overwrite (bounded).
@@ -1102,6 +526 @@ unconditionally, so tokio users get async-io's reactor thread and the
@@ -1112,33 +531,7 @@ one-shot body would remove both.
@@ -1150,5 +543 @@ Reported by: proxy (1.2, 1.10, 7.2).
@@ -1205,2 +594 @@ location")`, and a 0.05 s run-loop slice; winhttp.rs bare codes 12180, 12167,
@@ -1214 +602 @@ module and `#[cfg(test)]`.
@@ -1216,7 +604,3 @@ module and `#[cfg(test)]`.
@@ -1228,10 +612,5 @@ Reported by: proxy (5.1, 5.2, 5.3, 4.3, 7.3, 1.9).
@@ -1239,2 +618 @@ Three backoff policies (password 2^n s, down memory 300 s, PAC 30/300 s) each wi
@@ -1259,5 +637 @@ macOS marks "enabled with an empty host" `unreadable`; GNOME and KDE skip an
@@ -1265 +639 @@ honours only `auto` (documented); NetworkManager manual browser-only settings
@@ -1275,7 +649,3 @@ Reported by: proxy (6.3, 6.4, 11).
@@ -1290 +660 @@ system resolver on its own thread. Helpers found via `PATH` (`gsettings`,
@@ -1307,3 +677 @@ lock and fails ("every connection waits k x 3 s and then fails"); cache the erro
@@ -1317,245 +685,50 @@ with a slow fake reader needs HYG-087's fix.
@@ -1565,5 +738,4 @@ one module each.
@@ -1571,81 +743,22 @@ transport timeout placeholders with a private result type. Add events for
@611397b PSL through AMBIENT: integrate the networking workspace changes
@@ -33,81 +33,6 @@ see HYG-060.
@@ -187,117 +112,13 @@ Enforcement: a test parsing `Cargo.toml` `[features]` and rejecting any
@@ -386,21 +207,7 @@ Enforcement: text rule that `black_box` and `asm!("/* {0} */"` appear only in
@@ -455,51 +262,15 @@ exit; moot on Linux, the path on every other Unix; a process-wide
@@ -811,22 +582,7 @@ Enforcement: grep rule, `SSL_CERT_` only in `roots.rs`. (The silent
@@ -853,12 +608,0 @@ at most 64: fine.
@@ -875,25 +619,7 @@ against upstream head but cannot fail offline.
@@ -984,22 +710,9 @@ share the probe constant from `blocking`.
@@ -1016,20 +729,7 @@ silently. Fix: `Limits::validate() -> Result` called at `Server::bind` and
-severity: `Rejected` and `Panicked` are the same kind of value. `dropped_events`
@@ -1074,3 +774 @@ Reported by: server (1j, 1k, 4c, 5d, 5e, 5f).
@@ -1078,11 +776,4 @@ Reported by: server (4a, 4b).
@@ -1160,120 +851,16 @@ Reported by: server (11b, 11e, 11f, 11g, 11h).
@@ -1283,66 +870,6 @@ phase.
@@ -1365 +892 @@ Reported by: tls-protocol (10.4), tls-trust (10.1, 10.2), proxy (10), sftp
@@ -1367,3 +894 @@ Reported by: tls-protocol (10.4), tls-trust (10.1, 10.2), proxy (10), sftp
@@ -1378,24 +902,0 @@ Enforcement: clippy `allow_attributes` (restriction, at warn) or
@@ -1404,51 +905,5 @@ Enforcement: a script check (in `check_deps.py`) reading each manifest with
@@ -1458,25 +913,5 @@ has none).
@@ -1486 +921,4 @@ READMEs; `include` lists plus brokkr's publish-cycle phase.
@@ -1488,10 +925,0 @@ Reported by: workspace (F, J).
@@ -1536,11 +963,0 @@ alias or a docs line.
@@ -1549 +966,3 @@ Enforcement: textlint refusing `"STRAUMR_` outside the helper files.
@@ -1551,10 +969,0 @@ Reported by: workspace (I).
@@ -1564 +973,2 @@ with the ws owner. (`localhost.pem` written to the cwd is in HYG-009.)
@@ -1566,8 +975,0 @@ Reported by: workspace (J).
@@ -1730,14 +1131,0 @@ reusing `redact.rs`'s rule. (The HPACK credential leak is a BUG entry.)
@@ -1837,25 +1225,9 @@ module and `#[cfg(test)]`.
@@ -1991,19 +1363,6 @@ convention).
@@ -2071 +1430 @@ Enforcement: a test that every status ws writes matches http-core's reason.
@@ -2073,12 +1432,5 @@ Enforcement: a test that every status ws writes matches http-core's reason.
@@ -2104,35 +1456,6 @@ Enforcement: textlint on `const [A-Z_]+: usize = \d+ \* 1024` outside
@@ -2161,8 +1483,0 @@ header and URL field and asserting it is absent from `{:?}` and `{}`.
@@ -2259,25 +1574,10 @@ one module each.
@e28ec2d Hygiene hunt: file the findings into notes/hygiene.md and notes/bugs.md
@@ -0,0 +1,374 @@
@@ -1,292 +0,0 @@
-`blocking.rs` `Driver::send`, `web/drive.rs` `answer`, `stub.rs` `Reply::reply`, and (as raw seconds for validity) `tls.rs` `Identity::self_signed`. The crate exports `DateCache` and its docs (`server.rs`, at `respond_head_dated`) recommend one per driver thread, but none of the crate's own drivers uses it. Each formats a fresh date per response. See also 6a.
-**3a. The tokio server has no diagnostics channel at all.** `runtime::Server::run` spawns each connection into a `JoinSet` and reaps with `_ = tasks.join_next() => continue`. Every connection error (handshake failure, handshake timeout, write timeout, upgrade callback error) and every **panic** is discarded. The blocking servers report all of these as `Failure` or `Panicked`. Accept errors that are retryable are swallowed without the "once per streak" `AcceptRetry` the blocking listener emits. Admission-queue expiry (`pending.pop_front()`) and the over-`max_pending` close are silent, with no `Rejected` event and no `rejected()` counter. The tokio server is the default for bifrost-style async services, and it is the one that tells an operator nothing. Enforceable by structure: one `Events` type taken by all three servers, plus a test per server that a panicking handler yields `Panicked`.
-**3b. `Failure` names a connection id but never its peer.** `ListenerEvent::Failure { id, phase, error }`. Only `Rejected` carries `peer`, and there is no `Accepted { id, peer, listener }` event to join against. An operator who sees `Failure { id: 9123, phase: Handshake, .. }` cannot tell which client or which listener it was. `web::blocking::Server` serves several listeners (`ContextInfo::listener`), and `Failure` does not carry the listener index either. Fix: carry `peer: Option<SocketAddr>` and `listener: usize` in `Failure` and `Panicked`, or emit `Accepted`.
-**3e. Dropped events are counted (`dropped_events`) but the count is never surfaced by an event.** That is reasonable for a lossy channel. Note it only so nobody adds a "dropped" event that itself drops.
@@ -0,0 +1,2362 @@
@a74a423 Hygiene hunt: the nine raw reports, as the hunters wrote them
@@ -0,0 +1,292 @@
~~~

### Test name first appearance at path

~~~
crates/straumr-server/src/blocking/listener.rs wait_resource_pressure_and_listener_context 9e7ebdd
crates/straumr-server/src/blocking/tests.rs standalone_web_socket_uses_one_connection_deadline 2a34830
crates/straumr-server/src/blocking/tests.rs a_stop_excuses_what_goes_wrong_behind_the_goodbye 6521311
crates/straumr-server/src/tls.rs mldsa_identities_load_and_rotate_under_the_chosen_policy d6a595f
crates/straumr-server/src/tls.rs a_refused_identity_leaves_the_old_one 370dea4
crates/straumr-server/src/tls.rs a_manual_key_is_refused 6b66ade
crates/straumr-server/src/tls/stream.rs a_look_does_not_wait_for_a_client_that_takes_nothing 47920ef
crates/straumr-server/src/tls/stream.rs a_stream_goes_by_the_clock_of_whoever_drives_it a755975
crates/straumr-server/src/web/h2/job.rs chunks_wait_for_the_previous_piece_to_pass_flow_control 4f26a56
crates/straumr-server/src/web/h2/job.rs trailers_of_a_buffered_reply_wait_for_flow_control 713573c
crates/straumr-server/src/web/h2/tests.rs a_partial_head_has_its_own_deadline_across_other_replies bf9e2be
crates/straumr-server/src/web/h2/tests.rs a_431_also_needs_confirmation 92d0ace
crates/straumr-server/src/web/runtime.rs a_reply_that_waits_for_its_end_is_not_over 6521311
crates/straumr-server/src/web/runtime.rs listener_settings_use_the_last_number 488b620
crates/straumr-server/src/web/sync.rs a_worker_that_is_done_waits_for_nobody 21c1566
crates/straumr-server/src/web/sync.rs an_empty_body_ends_with_whatever_its_producer_returns d9136fc
crates/straumr-server/tests/conformance.rs every_driver_serves_the_same_exchange 9a87e54
crates/straumr-server/tests/disconnect.rs stream 47920ef
crates/straumr-server/tests/disconnect.rs a_client_that_leaves_tls_has_left f84ed7b
crates/straumr-server/tests/failures.rs a_standalone_driver_says_what_it_answered_and_returns_what_it_could_not 30b9d10
crates/straumr-server/tests/failures.rs a_refused_handshake_is_a_failure_of_tls 30b9d10
crates/straumr-server/tests/failures.rs an_identity_says_which_part_is_wrong 30b9d10
crates/straumr-server/tests/http2.rs start_with 701317a
crates/straumr-server/tests/http2.rs a_hook_that_shakes_hands_itself_speaks_http1 2b0c41d
crates/straumr-server/tests/making_room.rs start_with a6ea75a
crates/straumr-server/tests/projects.rs shared_receiver_on_two_listeners 37472d4
crates/straumr-server/tests/runtime.rs unix_listener 37472d4
crates/straumr-server/tests/runtime.rs admission_waiters_expire_together_and_idle_slots_are_reused 37472d4
crates/straumr-server/tests/runtime.rs request d9136fc
crates/straumr-server/tests/runtime.rs handler_panic_reports_connection_identity d878684
crates/straumr-server/tests/runtime.rs listeners_share_admission_ids_and_idle_eviction d563efc
crates/straumr-server/tests/runtime.rs mixed_listeners_share_slots_and_shutdown d563efc
crates/straumr-server/tests/runtime.rs invalid_listener_ranges_fail_before_serving d563efc
crates/straumr-server/tests/threads.rs several_listeners_share_one_server fa06eed
crates/straumr-server/tests/tls.rs identity 37472d4
crates/straumr-server/tests/tls.rs identities_and_configuration 37472d4
crates/straumr-server/tests/tls.rs mixed_tokio_listener_preserves_tls_identity d563efc
~~~

## Checklist

- bz Incomplete - bz search --closed above, individual threads and links not fully traced.
- Provenance Done - git show a22706d hunt-server-core §18 and server-web §33.
- Item drift Done - git log -G HTTP IDs and git diff b8f9701 to HEAD on hygiene-http.
- Standing procedure Incomplete - docs/security and timeouts grep, lint and build enforcement not fully read.
- Standing decisions Incomplete - git grep document matches above, whole contract reads outstanding.
- History Incomplete - git log path lists and post-filing -G, full range diffs and predecessor paths outstanding.
- Churn Incomplete - git log --name-only and subject searches above, secondary callers outstanding.
- Implementations Incomplete - git grep and excerpts of both loops, events and TLS, whole files and caller graph outstanding.
- Tests Incomplete - git show test site scan and git log -S names, indirect coverage outstanding.
- Neighbours Incomplete - git grep notes and ledger/account searches, full ledger and accountant reads outstanding.
- Settled work Incomplete - git log -G notes removals above, semantic overlaps and settlements outstanding.
- Lateral Done - one, events.rs send read.
