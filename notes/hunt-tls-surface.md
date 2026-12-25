# Hygiene hunt: tls-surface

Scope: what a caller of `straumr-tls` configures, drives and gets back. Paths are relative to
`crates/straumr-tls/src/` unless they name a crate or a root folder.

All of this is from reading. Nothing was built or run. Read in full: every file of the scope in
`tls/`, `stream.rs`, `stream/` (production code), `connector.rs`, `connector/`, `lib.rs`, the README,
`HANDSHAKE.md`, the example, `tests/diagnostics.rs`, `tests/support`. The other tests were only searched
for the subjects of the brief, and `stream/tests.rs`, `tests/drivers.rs` and `tests/ureq_projects.rs` read in
part. Where a claim rests on something I did not check, it says so.

Findings are grouped by subject. The number in brackets is the question of the brief.
The order is no ranking.

---

## Diagnostics

### 1. No event says which TLS failure ended a connection [3, 4]

`straumr-tls` emits events for path-building steps, skipped CRLs, entropy, key logging and the choice of
TLS 1.2. It emits none when a handshake or a stream fails. An application that uses
`TlsStream` directly, or the ureq connector, gets path rejections at `Debug` and nothing for an
alert from the peer, `NothingInCommon`, `OfferRefused`, `QuietLimit`, `PeerFlood`, `SignerFailed`,
`OwnSignatureInvalid` or `VerifierUnavailable`.

The crates above fill the gap separately, and lose what matters:

- straumr-http: `HttpTlsFailed { certificate: bool, kind: io::ErrorKind }` (`report_failure` in its `tls.rs`).
  Nearly every `tls::Error` of a stream is wrapped as `InvalidData`, so the usual event is
  `certificate: false, kind: InvalidData` for a peer alert, a signer that failed and a flood alike.
  It also does not say whether the origin or the proxy was meant (`TlsPeer` exists beside it), and the
  same event is used for a setting that could not be used before any dial (`TlsPolicy::client`).
- straumr-server: `ServerFailed { phase: Handshake, kind }`, with the same `kind`.
- straumr-proxy: `ProxyRouteFailure::OriginTls` with no detail, `ProxyTls { certificate }`.

The facade says that events may have "numeric protocol codes", so an alert code is
allowed. `OwnSignatureInvalid`, which means that a signing device is faulty or has another key, is the
one an operator most needs to hear of, and it is an ordinary `InvalidData`.

Move: a closed `TlsFailure` in straumr-diagnostics (peer alert with code, certificate, nothing in common, limit,
truncated, signer, own signature, verifier unavailable, entropy, no time, other), made by one function in
`tls/error.rs` with an exhaustive match, as `Error::alert` and `client_fault` are. All three crates carry
it instead of `certificate: bool` and `kind`. Whether the TLS crate also emits it itself or leaves that
to the driver on top has to be decided once, or failures are reported twice.

Enforced by: the exhaustive match, so that a new `Error` variant does not compile without a class. That an event
is emitted at all needs a test per driver.

### 2. Severity goes by a wildcard, and entropy failure is `Debug` [3]

`Event::level` (`straumr-diagnostics/src/lib.rs`) ends in `_ => Level::Debug`. `TlsEntropyUnavailable` and
`EntropyUnavailable` fall into it: a host that cannot make random numbers is reported at the level of a
redirect. `TlsKeyLogFailed`, about a debugging aid, is `Warn`. So is `TlsBundledRootsSkipped`, while
`TlsExtraRootRejected`, about a root that the caller gave, is `Debug`.

Move: list every variant and drop the wildcard, then set these levels. Inside the defining crate `non_exhaustive`
does not stand in the way. Enforced by: the compiler, once there is no wildcard
(`clippy::wildcard_enum_match_arm` on that function keeps it so).

### 3. Two events for entropy, and one of them also reports a setting [1, 3]

`TlsEntropyUnavailable` comes from `ConfigRng` (`tls/connection/mod.rs`) and `EntropyUnavailable` from
`ambient_salt` (`rsa/private_op.rs`) in the same crate, and from server, proxy and ws. The names suggest a
difference in subject, but both can be TLS. Whoever watches for one misses the other.
`tests/diagnostics.rs` filters for `TlsEntropyUnavailable` alone, so it would not see the
other one if a draw reported both.

`entropy()` in `tls/connection/translate.rs` also reports `TlsEntropyUnavailable` for
`ConfigError::MissingEntropySource`. That is a build error which the caller gets in its hand, before
there is a connection, and nothing was drawn. No other `ConfigError` is an event.

Move: one `EntropyUnavailable`, with a field for the user of the bytes if anybody needs it, and no event for
the config error. Enforced by: having one variant.

### 4. `TlsKeyLogUnavailable` is never emitted [10]

It is declared and has a level in straumr-diagnostics. A search of the whole tree, without `target` and `research`,
finds no other use. It reads as if a missing key log were reported. Delete it. Nothing outside this
workspace can receive it, since only our crates emit. Enforced by: a script check that
every `Event::X` occurs in some `crates/*/src` outside straumr-diagnostics. rustc does not warn about public variants.

### 5. `TlsPlatformNameMissing` has only unreachable emitters [10]

`Platform::verify` in `tls/connection/translate.rs` says "Not reached" above the `report!`:
`Connection::client` refuses such a configuration first. The second emitter, in `system/windows.rs`, is behind the first one,
which returns before it asks the platform. I did not look for other callers of that function.
The event tells operators of something that cannot happen. Move: give `PeerCertificates` of a server a name that
is not optional where a platform is asked, or keep the error and drop the event. Enforced by: the type, in the first case.

### 6. A broken key log reports once per secret, without end [3, 8]

`WriterKeyLog::log` tries again for every line and emits up to two `Warn` events for each (`write_all` and
`flush`). A TLS 1.3 handshake logs five secrets, so a full disk gives up to ten warnings per connection for as long as the
process runs, none of which says which sink it is. Move: report the change from working to failing
(an `AtomicBool`, cleared by the next success). Enforced by: a unit test with a failing writer.

### 7. Nothing shows that secrets are being exported [2, 9]

A configuration with `key_log` gives up its traffic secrets by design. `ClientConfig` and `ServerConfig` have
accessors for the offer, ALPN, EMS, entropy and the policies of trust, but none for
the key log, the additional `certificate_verifier`, a pinned `verification_time`, the clock, the record size limit or
stapling. Neither implements `Debug`. A crate or operator handed a finished
configuration cannot find out that a key log or a pinned time from a test was left in. See also 20.

Move: `Debug` for both with the settings by name (present or absent, no contents), plus `logs_keys()`. An event
when `build` makes a configuration with a key log would be worth its line.
Enforced by: writing that `Debug` with an exhaustive destructuring of `Common`, `ClientSettings` and
`ServerSettings`, as `EngineCommon::of` already does "so that no setting is forgotten".

## Errors and what they say

### 8. The `Debug` rule for foreign errors is written ten times, and the copies disagree [1, 5, 9]

`reference/error-model.md` has one rule: an `io::Error` without a payload in full, a payload of a known type in full,
of any other the kind. It is implemented in:

- `tls/signer.rs` (`SignerFailure`), `tls/refusal.rs` (`VerifierUnavailable`), `stream/failure.rs`
  (`TransportError`), `connector/failure.rs` (`Shown`);
- `straumr_time::over` (`Over`), `straumr_http::SafeDebug` with `Known`, `straumr-ws/src/error.rs` (`Shown`,
  which has two bodies by feature), `straumr-sftp/src/error.rs` (`IoCause`), `straumr-server/src/failure.rs` (`Shown`),
  and `straumr-proxy/src/pac/script.rs` has the test for a payload once more.

They have already diverged on which types are known:

| Payload | http `SafeDebug` | server `Shown` | tls `VerifierUnavailable` | tls `SignerFailure` |
|---|---|---|---|---|
| `tls::Error` inside an `io::Error` | shown | shown | kind only | kind only |
| `tls::ConfigError` | shown | kind only | hidden | hidden |
| `TransportError` of `TlsStream` | shown | kind only | kind only | kind only |
| `straumr_time::over` | shown | only its own expiry mark | kind only | kind only |
| `CertificateError`, bare | not in the list | not in the list | shown | hidden |
| `PlatformError`, bare | not in the list | not in the list | shown | hidden |

No copy leaks. The loss is in the other direction: straumr-server wraps a `ConfigError` in `invalid`, and where such an
error is shown through its `Shown` the reason is gone, though the type quotes nothing.

Move: one marker instead of lists. A small public trait or registry in straumr-time (which all of them
depend on, and which has `Over` already) that says "`Debug` of this type quotes nobody", and one `SafeDebug` there. A downcast from
`dyn Error` needs a list of types somewhere, so the clean form is a function
`shown(error, &[known::<T>()...])` whose base list each crate extends. That takes away the copies of the rule, and
leaves only the lists. Enforced by: a textlint against `get_ref().is_none()` and `field("kind", &..kind())` outside
the owner, in the manner of `ct-barrier-owner`. That a list is complete can only be tested: the
list of public error types in `tests/errors.rs` of straumr-family-tests could be run through it.

### 9. Protocol names in messages come from `Debug` [3]

`Error::AlertReceived` and `OfferRefused` print `{a:?}` for the alert and `{version:?}` for versions. An operator reads
`UnknownCa`, `Unknown(115)`, `TLSv1_3`. The specification and every other tool say `unknown_ca`, 48. `NamedGroup::name`
and `SupportedCipherSuite::name` exist. `AlertDescription` and `ProtocolVersion` have no name, although the
doc comment of every alert has the IANA name and the number. The output of a message also changes if someone
renames a variant.

`OfferRefused` lists versions and groups by name and then only counts suites and schemes, the
two that differ most between policies.

Move: `name()` and `Display` on both, printing `unknown_ca (48)`. Make the alert table once: the numbers are now in
`as_u8`, in `from_u8` and in the doc comments, and `for_abort` has `0 | 90` as a fourth place, where
its own type has `CloseNotify` and `UserCanceled`. The codec's `u16_id!` macro is the precedent. The same goes for
`ProtocolVersion` and `ContentType` in `tls/version.rs`. Enforced by: one table in a macro makes a second spelling of a number
unnecessary. A textlint for `{\w*:\?}` within `Display` impls of `tls/error.rs` can hold the messages.

### 10. The `io::ErrorKind` of a TLS failure is chosen at each call site [5]

`TlsStream::fail(kind, error)` takes both. All callers but one pass `InvalidData`, and `feed` passes `UnexpectedEof` for
`Truncated`. `into_parts` uses `other` for `OutputQueued`. `stream::invalid` and `invalid` in straumr-http's `tls.rs` are the same function
twice, and the example in the documentation of `Connection::drive` uses `other` for the same errors.

A signer that failed, no entropy, no clock reading and a verifier that could not check are all `InvalidData`, which says that the
peer sent something bad. The error model separates exactly these ("could not check is not refused"). The split exists in the crate, as
`Error::client_fault`, but only under `cfg(feature = "ureq")` and `pub(crate)`.

Move: `Error::kind()` in `tls/error.rs`, exhaustive, and `Failure::Own(Error)` without a kind. Make `client_fault`
independent of ureq and public, with a role: straumr-proxy (`ProxyTlsFault`) and straumr-http want that answer as well. Do not
add `From<tls::Error> for io::Error`, since `Error::of` relies on the stream having made the payload.
Enforced by: the signature, since a kind can then not be passed.

### 11. `ConfigError` has numbers in its text that are constants elsewhere [1]

- `RecordSizeLimit::new` has `64..=RECORD_SIZE_LIMIT_MAX`, and the message says "64 to 16385 bytes". The lower
  bound has no name, though the codec has one for the upper.
- "49151 bytes" is in the docs of `ConfigError::Alpn` and of `alpn_fits`. It is computed from `MAX_HRR_COOKIE_LEN` and a bare
  `8 * 1024`. A change of the cookie limit leaves both comments wrong.
- "4 MiB" is in `Error::PlaintextBufferFull`, `Error::OutputBufferFull`, `Connection::send` and twice in `HANDSHAKE.md`; "1 MiB" in the README;
  "64 certificates and 128 KiB" in `Identity::new`, `HANDSHAKE.md` and `docs/tls-trust.md`; "512 KiB" in `HANDSHAKE.md`;
  "65 updates" in `Connection::request_key_update`.

None has diverged. Users need the numbers and rustdoc cannot interpolate a constant, so the
copies in prose have to exist. Move: `RECORD_SIZE_LIMIT_MIN` and `write!` in `Display`. For the prose, a test in
`tls/limits.rs` that reads `HANDSHAKE.md` and the two source files with `include_str!` and looks for each
value formatted from its constant. That is the only thing that would keep them in step.

### 12. Three error paths in the ureq connector cannot happen [7, 10]

`Secure` keeps its stream in a `Mutex` for `Sync` alone and only ever calls `get_mut`. A mutex is poisoned by a guard that is
dropped in a panic, and there are no guards. So "TLS stream lock poisoned" (twice) and the `return false` in `is_open` are
unreachable, and if one did come up it would be an `Error::Io`, which this module says is the wrong
type to give ureq. The state after a panic is dealt with by `TlsStream` itself.

Move: `get_mut().unwrap_or_else(PoisonError::into_inner)`, as in the rest of the crate, or a small `Exclusive<T>` wrapper that is `Sync`
because it only gives `&mut` (that needs `unsafe`, so the first is better here). Enforced by: nothing worth having.

## Configuration

### 13. A configuration that trusts nobody builds, and fails at the first peer [2]

`ClientConfig::builder(policy).build()` without roots gives a configuration, and every handshake with it ends as
`UnknownIssuer`, which blames the server. The same with `ClientAuth::new(RootCertStore::new(), true)`: the server
starts and turns every client away, with nothing in the log that says why it never could have worked.
A root file that parsed to nothing, or a forgotten `.roots(..)`, is found on the first connection and points at the
wrong party. `RootCertStore::configured` and `native` refuse an empty result for this reason. The builders do not.

The error model says "a connection cannot fail over its configuration". It is documented ("trusts nobody yet"), and
`the_configuration_decides` in `connector.rs` pins that an empty store stays empty, so it is a decision to revisit
and no oversight. The README's own example of policies builds such a configuration only to call `offer()`, for which
`ClientPolicy::offer` exists.

Move: `ConfigError::NoTrust` from `build` if the built-in check is on and the store has no anchor, and the same for `ClientAuth`
with `required`. For clients that are optional the same store is no better. A test that wants to trust
nobody says so with an explicit constructor. Enforced by: a typestate would do it (`builder(policy, trust)` with a
`Trust` that has no empty value, as the server's builder already demands an identity), and it also solves 14.

### 14. Trust depends on the order of the calls, while the policy next to it does not [2, 5]

Policies are proven order-independent by an exhaustive test. Trust in the same builder is not:

- `dangerously_accept_invalid_certificates()` then `dangerously_accept_invalid_hostnames()` turns the chain check back on.
  The other order turns off everything.
- `platform_verifier` and `system_trust` after an exemption remove it. Before, they keep it.
- `server.stapled_crl(x).identity(y)` drops the staple. The other order keeps it.
- `roots` and `platform_verifier` in any order conflict, and that one is an error.

Each is documented at its method. For a caller that sets options from a settings file the result depends on
the order in which the file is read. The first case is the sharp one: the same two calls give either a check of the
chain or none at all.

Move: one `trust(Trust)` setter with `BuiltIn { roots, names }`, `Platform { verifier, names }` and `Unchecked`, and staples as part of
a `ServerIdentity`. Then there is no order. straumr-http's `Source` has this shape already. Enforced by: the types.

### 15. The rule for issuers is set in two places [1]

`ClientPolicy::issuers` and `ClientConfigBuilder::issuers` write the same field, and the last call counts, whichever it was. The doc
calls it "the one part of a policy that a builder can change". straumr-http has a third, `TlsPolicy::with_issuer_policy`, over
both. It exists because `TlsPolicy::custom` hands over a finished configuration that must still be overridden, and a
policy cannot be changed after that. Move: if `to_builder` gave access to narrow the policy
(`narrow(|policy| ..)`, which can only remove), the special setter would go, since a rule for issuers is part of that. Enforced by: not
having the method.

### 16. There is no list of the tunables, and the ones that are fixed cannot be found [2]

`tls/limits.rs` is a good owner for what engines and drivers enforce, and `tls-limits-owner` holds it. What is outside:

| Value | Where | Why the lint misses it |
|---|---|---|
| `Backoff::FIRST` 50 us, `Backoff::LONGEST` 10 ms | `stream/signing.rs` | indented, and named neither `MAX_` nor `MIN_` |
| `MAX_CHAIN` | `tls/identity.rs` | the path is not listed |
| `MOST` and `8 * 1024` for ALPN | `tls/codec/extension.rs` | within a function |
| 64 for the record size limit | `tls/config.rs` | a literal |
| 8 tries for a probe file | `tls/keylog.rs` | a literal |

`SIGNER_WAIT_SLICE` is in `limits.rs`, and the backoff of the same wait is not. The lint's pattern anchors at the start of a
line, so any constant in an `impl` gets past it.

For a caller: none of the bounds can be changed (1 MiB of quiet bytes, 4 MiB queues, 128 KiB of handshake,
64 KiB of hello, 512 KiB while a signer works). That can be the right choice, but no page says "these are fixed on purpose", and
`docs/timeouts-and-errors.md`, which has a table for every other crate, has none for straumr-tls. So whoever looks for the TLS timeout
does not learn there that there is none (see 17).

Move: these constants into `limits.rs`, widen the lint to `^\s*(pub..)?const \w+` with an allow list or at least drop the anchor and add `tls/identity.rs`, `tls/config.rs` and
`tls/keylog.rs`, and add a section for the TLS crate to the timeouts page. Enforced by: the wider textlint.

### 17. The ureq agent from the README has no time limit at all [2, 5]

`TlsConnector::agent(Agent::config_builder().build())`, in the README and in the doc of `TlsConnector::new`, leaves every timeout of ureq unset.
A peer that accepts and says nothing holds the handshake for ever, since `TlsStream::new` has no deadline of its own. The other
entries of the family have a default for the handshake (http 10 s, server 10 s, ws 30 s, proxy 9 s). The
example `https_get.rs` sets 10 s, so the author's own habit differs from the documentation. In ureq 3.6.0 `Timeouts::default` is
`None` for everything but `await_100`.

Move: put `timeout_global` or `timeout_connect` into both examples and say why. A default within `agent()` would change
what the caller's configuration says, so I would not add one silently. Enforced by: a textlint on `config_builder().build()` in the README.

### 18. An empty server name counts as none [2]

`server_name("")` clears the name and `build` succeeds. The mistake comes back as `Error::MissingServerName` from
`Connection::client`, per connection. Any other bad name is `ConfigError::InvalidServerName` at `build`. It is
documented. An empty value from a settings file is the most likely wrong value there is. Move: refuse it, and let a
caller that means none not call the method. Enforced by: a unit test, or `server_name(ReferenceName)` instead of a string, which also ends the
`pending_name` field.

### 19. `h2` is spelled in three crates, and `http/1.1` in one [1]

`ALPN_HTTP_11` is public in `lib.rs` and used by all. `h2` is `H2` in `tls/config.rs` (`pub(crate)`), `ALPN_H2` in
`straumr-server/src/exchange.rs`, and a literal in `straumr-http/src/transport.rs`. The TLS crate applies rules of
its own to that name: `Http2NeedsTls13` and never choosing it on TLS 1.2. Those rules go by equality of bytes, so the copies must agree. They do.

Move: `pub const ALPN_H2` beside the other one. Enforced by: a textlint for `b"h2"` in `crates/*/src` outside `lib.rs`, with `test_code = "skip"`.

### 20. The two configurations do not answer the same questions [2]

`ClientConfig::requires_extended_master_secret` has no counterpart in `ServerConfig`, although the setting comes from the same macro for
both. `ServerConfig` has no way to tell its versions, groups or suites, while the client has `offer()`. So an
operator cannot print what a server will accept, and `HANDSHAKE.md` can only point at tests. Move: the getters into the macro
`common_settings!` or one beside it, and a `Terms` for the server like `Offer`. Enforced by: the macro, for the common part.

### 21. The key kinds of a TLS 1.2 certificate request are numbers in two places [1]

`plan.rs` has local constants `RSA_SIGN = 1` and `ECDSA_SIGN = 64`. `suitable_client_cert_scheme` in `tls/conn/client12.rs` has `1u8` and
`64u8`. One writes the list and the other reads it. Move: a `ClientCertificateType` in the codec with
`SigKind::certificate_type()`. Enforced by: extending `tls-codepoint-owner` once the type exists.

### 22. The targets with an OS entropy source are listed again and again [1, 11]

`any(unix, windows, all(target_arch = "wasm32", target_os = "unknown"))` is in `tls/config.rs` three times (once negated) and in
`rng/mod.rs` twice (once negated). A comment says "matches the targets for which `rng::OsRng` is defined". A new
target needs all of them changed, and if one is missed the build falls back to "no source" at run time: `build` then fails with
`MissingEntropySource` on a platform that has one. Move: `rng::platform_source() -> Option<Arc<dyn EntropySource>>`
beside `OsRng`, and the `EntropySource` impl there too. Enforced by: a textlint for that predicate outside `rng/`.

## The key log file

### 23. `file_keylog` works around a dependency that the crate now has [10, 11]

`tls/keylog.rs` explains twice that "the crate has no `libc` dependency", and therefore:

- finds its own user id by making a probe file (`.straumr-tls-keylog-probe-PID-SEQ`) in the caller's directory and
  reading its owner (`file_creation_uid`, `probe_uid_in`, `finish_probe`, `OwnerUnknown`);
- has `O_NOFOLLOW` as a table of octal literals per system and architecture, whose own comment says that a wrong entry
  quietly follows links, and that it was wrong once on arm.

`rustix` is an unconditional dependency on Unix (`tls/signer.rs` polls with it), `straumr-server/src/web/local.rs` asks
`rustix::process::geteuid()` for the same kind of check, and `straumr-server/src/web/files.rs` uses `OFlags::NOFOLLOW`. Only the features `fs` and `process` are missing in the manifest.

The table has no other justification and can go, together with the `None` for unknown targets. The probe has a second one: on an id-mapped or
squashing mount the id that shows on files is not the id of the process, and the probe goes through the same mapping. With `geteuid`
such a mount would refuse an existing file. That fails closed, and the caller can have the file made anew.
Against it stands a probe that writes an unexpected file into a directory of the caller's, stays behind if the
process dies in between, triggers whatever watches that directory, and makes an unwritable directory with a
perfectly good key log an error.

Move: `rustix::fs::OFlags::NOFOLLOW` in any case, and `geteuid` unless the mapped mounts are worth
the probe, in which case the comment should give that reason and not the missing dependency. Enforced by: a textlint
for `0o\d{6,}` in `tls/keylog.rs` is not worth it. Deleting the table is enough.

### 24. A FIFO in place of the key log hangs the caller [4, 11]

`file_keylog` opens the path for appending and only then looks whether it is a regular file. Opening a FIFO for
writing blocks until somebody reads, so if one is at that path, planted or by mistake, the call never returns, and
the check behind it never runs. Opening a device can have effects of its own. The threat is one that this function
says it defends against (something planted ahead of time). `web/files.rs` in straumr-server opens with `NONBLOCK`
for this. Move: the same flag, from `rustix` with 23, then the check on the handle. Test: `mkfifo` in the scratch directory. From reading, not run.

### 25. Outside Unix the key log has almost no protection, and only the docs say so [9, 11]

On Windows neither owner nor permissions are looked at. The file inherits those of its directory, so in a shared directory other users can
read the session secrets. The rustdoc has it in its last paragraph. Nothing at run time tells the caller, who asked for an "owner-only" file by
using this function and not `File::create`. Move: set a DACL for the owner (`windows-sys` is already there, but optional), or
refuse on systems without a check unless called by a name that says so. Enforced by: a Windows test in CI.

## Drivers

### 26. The waits for a signer use the ambient clock and cannot be tested without waiting [6, 2]

`docs/timeouts-and-errors.md` says that each crate takes its clock at its configuration boundary, and lists all but this one. In
straumr-tls the monotonic clock is `Instant::now()` directly in `await_signer` (`stream.rs`) and in
`schedule`, `pause` and `run_timers` (`stream/reactorless.rs`), with a `thread::sleep` in `TlsStream::new`. `Readiness::wait_timeout` shows how
it can be done: `poll_until_ready` takes a clock and is tested by script.

What follows: the server drives TLS under `Clocks::monotonic`, with its own wait through `new_awaiting`, but the driver
inside still ends a `Pause` by `Instant::now()`. A server on a manual clock therefore mixes two clocks in one
handshake. The async driver has no hook at all, so over `TokioClock` with paused time a signer that polls waits
in real time.

Move: `await_signer` should ask the `wait` callback whether the pause is over (`Awaited::signer` says so already), and the
`Instant` in the loop goes. For async, let the pause come from a `straumr_time::Clock`, with the timer thread as the default.
Enforced by: `disallowed_methods` for `Instant::now` in this crate, with an `#[expect]` at the default clock.

### 27. A blocked platform check leaves a thread for every attempt [8]

A handshake whose verifier blocks starts a thread of its own (`Worker::new` in `stream/reactorless.rs`). Dropping the future does
not end the check, as documented: the thread stays until the verifier returns. `SystemTrust` on Windows and macOS is such a verifier, and
can wait on the network for revocation or missing roots. If that hangs, every connect
timeout leaves another thread behind, and a client that tries again, or a pool with many origins, adds one with
each try. Nothing counts or bounds them, and no event says that it happens. straumr-proxy has a quarantine for the
same situation with PAC scripts (`ProxyPacWorkerQuarantined`).

Move: a bounded pool for verifier checks in the crate, with an error (`VerifierUnavailable`) and an event when all
places are taken by checks nobody waits for any more. Enforced by: a test with a verifier that never returns and N cancelled handshakes, counting live
workers. From reading. How long the systems can really block was not measured.

### 28. The flags for waiting on a signer's descriptor are in two places, held by a comment [1, 5]

`Readiness::wait_timeout` polls for `IN | PRI`. `await_signer` in `straumr-server/src/tls/stream.rs` needs to poll the socket
too, so it repeats `IN | PRI` under the comment "As `Readiness::wait` does". If one changes, a device that
signals through the other flag works with one driver and hangs until the slice ends with the other. The docs tell callers with an event loop to register the
descriptor and do not say for which events. Move: `Readiness::poll_fd()` or a constant for the interest, used by both and named
in the docs of `AsFd`. Enforced by: the server having no reason to import the flag.

### 29. Three policies for asking a signer again that has no descriptor [5]

`Backoff` (50 us doubling to 10 ms) serves both drivers. The example in the docs of `Connection::drive`, which callers with
a loop of their own will copy, sleeps a fixed 1 ms. `SignOp::readiness` says "just call `resume` again", which is a busy
loop. Move: make the backoff public (`SignerPause`), use it in the example, and refer to it from `readiness`. Enforced by:
the example is compiled as a doctest, nothing more.

### 30. The blocking and the asynchronous driver each have the rules of the stream [5]

`push` and `drain_wire`, `receive` and `receive_async`, `tell_peer` and `send_last_alert`, `read_plain` and `read_plain_async`,
`shake_hands` and `handshake` are pairs with the same rules: what latches which direction, that
`Interrupted` is retried, that zero bytes written is an error, that an alert is told only while the output is usable, and in which
order failure, data and end are reported. The shared state (`WireQueue`, `Latch`, `hear`, `heard`, `fill`, `say_goodbye`) is already
common. What is left twice are the loops. Checks such as `usable && tells_peer(..)` are written out in both, and
retrying `Interrupted` is spelled in at least eight places.

I found no divergence that is not deliberate (a timeout of a read, and the wait at the end). Each later rule
has to be put in twice all the same. Move: write the loops once against `Wire`, whose `Poll` a blocking transport gives by
mapping `WouldBlock` to `Pending` with the error kept beside it, and have the blocking driver decide what a `Pending` means. That is a
real rewrite of the most delicate file here, and `stream/tests.rs` is a good net for it. Enforced by: there being one loop.

## Wall clock and limits across the crates

### 31. A server has two wall clocks that do not know of each other [1, 6]

`straumr_server::TransportConfig::clocks.wall` is a `fn() -> SystemTime` and supplies the `Date` header. Client certificates are checked by
`tls::Clock`, a trait with `unix_seconds() -> Option<u64>`, set on the `ServerConfig`. The two are configured in
different places and shapes, and `SystemClock` is the name of three things: `straumr_tls::tls::SystemClock` (wall), `straumr_http::SystemClock`
(monotonic) and the idea behind `Clocks::default`. `straumr_time::Clock` and `straumr_tls::tls::Clock` share a name and nothing else.
A test or a replay that sets one gets half a clock, and certificates are judged at another
time than the header shows. The page on timeouts lists the clocks of each crate and leaves out the TLS one.

Move: a `WallClock` in straumr-time, used by both, and the names kept apart. `Clocks` can hand it to an
`Acceptor` that was not given one. Enforced by: one trait, so that there is no other to pass.

### 32. The port 443 is in five crates [1]

`TlsConnector::connect` reports `port_u16().unwrap_or(443)`. The same number is in `straumr-http-core` twice (`scheme.rs` and
`h2/conn/fields.rs`), in `straumr-proxy/src/proxy.rs` and in `straumr-ws/src/url.rs`. straumr-tls depends on none of
them, and should not for one number, so this copy has to stay. The value cannot change, so nothing needs to keep the copies in step. In
the crates that do depend on straumr-http-core its `Scheme` should be the one place. Enforced by: not worth a rule here.

## Code that carries nothing

### 33. `Alert`, `AlertLevel` and `ContentType` are public and appear in no public signature [10]

`tls/mod.rs` exports them. No `pub fn` in the crate takes or returns one, by a search over the sources, and no other crate or tool of
the workspace names them. A user can construct them and do nothing with them. They are types of the record layer that
got out. That nothing here uses them is no proof by itself for a library, but a type without any function
that knows it has no use elsewhere either. `ProtocolVersion` is another matter: it is used, but four
of its variants (`SSLv3`, `TLSv1_0`, `TLSv1_1`, `Unknown`) exist for a caller only as values that `versions(..)` refuses.
Whether an engine still needs them to name what a peer said was not traced.

Move: `pub(crate)` for the three. For the versions, a public enum of the two that can be negotiated and a wire type
within, which makes `NotInProfile(Versions)` impossible for public policies. Enforced by: rustc's `unreachable_pub` does not
see re-exports. The types do it once split.

### 34. `cpu_handshakes` is a benchmark in the test suite, superseded by `brokkr bench` [10]

`tests/drivers.rs` has an ignored test that runs handshakes for two seconds and prints a rate. `docs/check-time.md`
allows ignored instruments. But `tls-handshake` and `tls-key-exchange` measure whole handshakes with fixed work, params and a
recorded history, under the lock, while this one reports numbers that nobody can compare.
Its one extra is TLS 1.3 with ECDSA P-256 and X25519 alone. Move: a param of `tls-key-exchange` if that is missed, and delete it. `cipher/mod.rs`, `ec/p256.rs` and
`ec/p256_field.rs` have more of the kind, outside of this scope. Enforced by: a textlint for `ignore = "release CPU measurement"`.

### 35. `verify_certificates(bool)` is an internal switch behind a public name [10]

The public `dangerously_accept_invalid_certificates` calls it with `false`. The only production caller with `true` is
`SystemTrust` for the built-in backend. A boolean that turns off authentication is a poor shape, tests use the internal
name some twenty times, and a search for `dangerously_` does not find those. The two `dangerously_` methods are in
`roots.rs`, and what they do in `tls/config.rs`, with the full warning on the private one. Move: both into `config.rs`, a private
`built_in()` for the other direction, and the public name in the tests. Falls away with 14. Enforced by: removing the method.

## Tests

### 36. Validity periods of test certificates are written out everywhere, and expire [1, 6]

`Time::utc(2024, 1, 1, ..)` to 2034, 2044 or 2045 is written out in some twenty places in `tls/tests/`, `stream/tests.rs` and `tests/`,
with at least three different ends. Tests that pin no `verification_time` go by the clock of the machine. Those
with 2034 begin to fail then, all at once, and on any machine whose clock is before 2024 today. Some tests are
right about it: `options.rs` has a `now()` of 2030 and pins it.

Move: `test_util::validity()` for unit tests and one in `tests/support`, and a pinned clock in the
configurations that the helpers build. `x509::Certificate::loopback_server` takes a `Validity`, so the helper can be a single
function. Enforced by: a textlint for `Time::utc(2024, 1, 1` outside the two helpers.

### 37. Guards for time are chosen per test [1]

`tests/drivers.rs` has `LIMIT` of 5 s and besides that bare 5, 8, 10 and 12 s. `tests/openssl.rs` has 4 s four times,
`ureq_projects.rs` a `GUARD` of 3 s and a `DEADLINE` of 250 ms, `reactorless.rs` `LONG` of 10 s. All but the deadlines under
test mean "long enough that only a hang reaches it". On a loaded CI runner the 3 s and 4 s go first. Move: one constant in
`straumr-test-support`, used by `Peer` too. Enforced by: a textlint is possible but noisy, since tests also need short times.

## Noticed besides

- **38. `Error::UnsupportedSignatureScheme(u16)`** is a bare number, while `DisallowedSignature` and
  `SignatureRequest` have `SignatureScheme`, so its message has `0x0804` and no name. Use the type. [4]
- **39. The example in `tls/keylog.rs` is marked `ignore`** and so is compiled by nobody, and it recommends
  `OpenOptions` with `WriterKeyLog` over the function next to it, which exists because that is unsafe: no
  mode, links followed. It should be `no_run` and call `file_keylog`. A textlint for ` ```ignore ` in
  the crate would find it (`x509/ocsp.rs` has one more). [9]
- **40. `HandshakeSigner::is_local` decides nothing.** Its doc says "drivers that cannot wait for a signer rely on this
  declaration". Its value reaches only `Identity::is_external`, and the one internal reader of that, `check_automatic`,
  asks it only if there is no signer. No driver here relies on it, and a signer that says `true` and
  then returns `Pending` is waited for like any other. Either a driver should use it or the doc should say that it is
  information for the application. [10]
- **41. The README says that the 1 MiB limit on traffic without data belongs to `tokio` and `futures-io`.** `TlsStream::receive` has it
  for the blocking driver too (`hear`).
- **42. A failed load of the configured roots is kept for the life of an HTTP `TlsPolicy`** (`configured_roots` in `straumr-http/src/tls.rs`). It
  is documented. A bundle that is being replaced at the first request makes that client useless until it is
  rebuilt, where straumr-proxy keeps a failed read of its settings for 30 s. Outside this scope. [5]
- **43. Comments cite findings of old audits** (`CFG-F4` in the test of `file_keylog`, "Finding: the hex secret line was
  built in a plain `String`"). The first is an ID that nobody can look up. Say what is tested instead.

- **44. The NSS labels of the key log are string literals in each engine** (`tls/conn/client.rs`, `server.rs`, `client12.rs`,
  `server12.rs`) and once more in the table of `tls/keylog.rs`. `KeyLog::log` takes any `&str`, so a typo writes a line that
  Wireshark skips without a word. They agree today. An enum `KeyLogLabel` with `as_str` in `keylog.rs`, as the type of the
  parameter, makes a wrong one impossible. [1]

## Looked at and found in order

So that the next reader need not repeat it:

- `EngineCommon::of` destructures `Common` without `..`, so a new common setting cannot be forgotten.
- Policies, plans and offers are derived in one place, and the engines get the result.
- `Error::alert`, `alert_tls12` and `client_fault` are exhaustive.
- No environment variable is read in this scope: `SSLKEYLOGFILE` is a file format here and no setting. `SSL_CERT_FILE` and
  `SSL_CERT_DIR` are read in `roots.rs` alone.
- No production code in the scope writes to standard output or error.
- Locks in `stream/reactorless.rs` are let go before a waker or anything of the caller's runs. The process-wide timer list
  holds an entry for 10 ms at most after its task has gone, so it does not grow.
- `keylog_line` is wiped and never reallocated, and the diagnostics of the key log name neither label nor path.
- `Acceptor::connection` clones the configuration out of its lock before it builds a connection.
