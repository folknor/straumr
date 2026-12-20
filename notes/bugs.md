# Bugs found during the hygiene hunt

```
1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, verified incorrect, or whose outcome is that no
   action is taken owes comments at the code sites it names - and, where the
   claim touches a documented contract, the relevant `reference/` or `docs/`
   page - before the entry is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents. They are
   stable only until this document is drained; the next hunt writes new ones,
   and they are never deduplicated through git history. Carry the context
   inline instead.
```

Filed from the nine hygiene-hunt reports. Every hunter read code only; nothing
was built or run, so none of these is confirmed by execution. Hygiene findings
are in `notes/hygiene.md`.

---

## BUG-001 - `Acceptor::set_identity` ignores `Config::rng` for the ticket key

Reported by: server (6c, bugs 1).

`straumr-server` `tls.rs` `Acceptor::set_identity` regenerates the ticket key
with `OsRng.fill_bytes` directly, while `prepare` installs `config.rng`; an
operator who configured a deterministic or HSM RNG gets it ignored. The hunter
calls this a correctness finding, not only hygiene. Fix: use `config.rng`.

## BUG-002 - `LocalSigner` draws RSA-PSS salts from `OsRng`, bypassing `Config::rng`

Reported by: tls-protocol (6.2).

`signer.rs:317,327`: the docs promise `Config::rng` (the HSM/TPM source) covers
"RSA-PSS salts" (`config.rs:384`).

## BUG-003 - The tokio server drops every connection error and panic

Reported by: server (3a, 4a, bugs 2).

`runtime::Server::run` spawns each connection into a `JoinSet` and reaps with
`_ = tasks.join_next() => continue`: handshake failure and timeout, write
timeout, upgrade callback error and panics are discarded; retryable accept
errors are swallowed without the once-per-streak `AcceptRetry`; admission-queue
expiry (`pending.pop_front()`) and the over-`max_pending` close are silent, with
no `Rejected` event and no `rejected()` counter. The blocking servers report all
of these. The hunter notes the tokio server is the default for bifrost-style
async services. Fix: one `Events` type taken by all three servers. Enforcement:
a "panicking handler yields `Panicked`" test per server, including tokio.

## BUG-004 - Tokio lingering close runs with a zero deadline and ignores `discarded`

Reported by: server (1f, bugs 3).

Lingering close is implemented twice: `blocking::Driver::close` (half-close
under `min(remaining, write, linger, day)`, discard up to `linger_bytes`,
`UnexpectedEof` clean, other errors `ListenerEvent::Failure`) and
`runtime::Socket::close` (shutdown under `write_timeout`, discard under
`linger_timeout`, every error `break`). The tokio copy ignores
`linger_timeout.is_zero()`, so `timed` gives an immediate `TimedOut`; it
discards on `unread` only (blocking also when `discarded` is set); it reports
nothing. Not lint-enforceable; a sans-IO linger plan both drivers execute would
hold it.

## BUG-005 - `files.rs` serves 404 on descriptor exhaustion and permission errors

Reported by: server (4c, bugs 4).

`Directory::find` maps every failure to 404 via `.ok()?`: `EACCES`,
`EMFILE`/`ENFILE`, `EIO`, a `seek` failure. Descriptor exhaustion looks like
missing content and leaves no trace. Only `ENOENT`, `ELOOP` (NOFOLLOW) and
`ENOTDIR` are legitimately 404; the rest should be 500 or 503 and surface.

## BUG-006 - `bind_unix` and `Local::bind` leak the socket file on their own error path

Reported by: server (4e, 1k, bugs 5).

`UnixListener::bind(&path)?` creates the file; if `SocketFile::new(path)?` then
fails (metadata race, non-socket after a replace) the file stays and the next
start fails with "address in use". Same in `web/runtime.rs` `Local::bind`.

## BUG-007 - `retryable_accept` misclassifies errnos on non-asm-generic Linux arches

Reported by: server (11a, bugs 6).

Under `cfg!(any(target_os = "linux", target_os = "android"))` it matches
`23 | 24 | 64 | 71 | 92 | 95 | 100 | 101 | 105 | 112 | 113` (asm-generic, the
comment says so). On MIPS, SPARC, Alpha and PA-RISC the numbers differ (e.g.
`ENOBUFS` 132 on MIPS), so a transient `ENOBUFS` becomes fatal and the listener
stops. The BSD/macOS (`23 | 24 | 55`) and Windows branches have the same shape.
Fix: `rustix::io::Errno::{NFILE, MFILE, NOBUFS, ..}` (rustix is a dependency of
`web` and `stub`, not of the plain blocking server). Enforcement: textlint
forbidding `raw_os_error()` compared to integer literals; a test against
`rustix::io::Errno` names.

## BUG-008 - Unreaped finished tasks count against tokio admission

Reported by: server (8f, bugs 7).

The tokio `JoinSet` holds finished tasks until `join_next` reaps them, one per
loop iteration with `biased` select ordering after `shutdown`; admission counts
`tasks.len()`, which includes finished-but-unreaped tasks, so a burst causes
spurious queueing. The hunter calls it a small correctness wobble.

## BUG-009 - `compress` turns the server's own refusal into a 406 and duplicates `Vary`

Reported by: server (bugs 8).

When compression is not allowed (HTTP/1.0, ETag present, `no-transform`) and the
client sent `identity;q=0`, the reply becomes 406: the server's policy refusal
reported as the client's fault, discarding the original status and `vary`.
`compress` also appends `vary: Accept-Encoding` when a `Vary` already lists it.

## BUG-010 - `max_connections == 0` means opposite things in the three servers

Reported by: server (1c, bugs 9).

`blocking::Config` documents zero as "rejects new connections"; both
`web::blocking::Server` and `runtime::Server` reject it as `InvalidInput`. Same
field name, opposite meaning. See also hygiene entry on the five configuration
surfaces.

## BUG-011 - Server threads are named `straumr-http`

Reported by: server (1i, bugs 10).

`blocking/listener.rs` `Listen::admit` (per-connection threads of both blocking
servers) and `web/park.rs` `Poller::dispatch` (poller workers) use the client
crate's name, and the two pools cannot be told apart in `ps`/`top`;
`web/sync.rs` `launch` and `pipe` spawn unnamed threads. Fix: one
`spawn_named(kind, f)`; textlint forbidding `thread::Builder::new()` outside it.

## BUG-012 - `Limits` rustdoc cites a project-specific origin for its defaults

Reported by: server (bugs 11).

The doc cites "LexerSketch Studio's localhost server" as the origin of the
defaults, in a published crate; it will go stale. Reword to state the budgets
on their own merits.

## BUG-013 - The blocking accept loop polls every 5 ms

Reported by: server (bugs 12, 2a).

`listener.rs` `Listen::accept` uses `stop.pause(5 ms)` on a non-blocking
listener while the crate has a readiness poller (`park.rs`): up to 5 ms accept
latency and constant wakeups on an idle server. On `web::blocking::Server` the
listeners could be registered with the poller.

## BUG-014 - Redirect hops failing at the proxy do not yield `RedirectAfterDispatch`

Reported by: http (1.6).

The README says a later hop that fails admission or connection setup yields
`RedirectAfterDispatch`. The "failed before dispatch" list in `send()`
(`client.rs:263-271`) covers `Invalid, Limit, Connect, OriginTls,
ConnectTimeout, NotSent, Refused` but not `Proxy`, `ProxyTls`, `Socks(_)`,
`ProxyRefused(_)`, so such a hop surfaces as a plain proxy error, hiding that a
previous hop ran. Only proxy authentication is carved out in the README. Fix:
`Error::before_dispatch(&self) -> bool` as an exhaustive `match` with no `_`
arm.

## BUG-015 - Custom credential headers are HPACK-indexed; header-name tables diverged

Reported by: http (1.1, 9).

At least eight independent header-name lists: `client.rs:295-312` (11 names a
caller may not set), `h1/message.rs:175` `REQUEST_RESERVED` (7),
`RESPONSE_RESERVED` (8), `TRAILER_FORBIDDEN` (33), `h1/forward.rs:19`
`HOP_BY_HOP` (7), `h2/conn/fields.rs:20` `CONNECTION_SPECIFIC` (5),
`h2/hpack/encoder.rs:11` `NEVER_INDEXED` (authorization, proxy-authorization,
cookie, set-cookie), `request.rs:91` sensitivity for three names,
`h1/redact.rs:18` `CREDENTIAL_PARTS` substrings (`auth`, `token`, `key`,
`secret`, `session`, ...), `client.rs:419` kept across origin change,
`client.rs:429` dropped on 301/302/303. Redaction treats `x-api-key` or
`x-auth-token` as credentials but `Request::header` does not mark them
sensitive, so HPACK puts the value in the dynamic table - the compression side
channel `NEVER_INDEXED` exists to prevent (a wire-level leak, not a log leak).
A header put straight into the public `Request::headers` field is never marked
sensitive. Fix: one `fields` module (in http-core) owning `is_framing`,
`is_hop_by_hop`, `is_credential`, `is_trailer_forbidden`; decide sensitivity at
encode time. Enforcement: text rule forbidding literals like
`"proxy-authorization"`, `"keep-alive"` outside it; a test that
`is_credential(n)` implies HPACK never indexes `n`.

## BUG-016 - h2 response headers assume `:status` is the only and first pseudo-header

Reported by: http (other). Stated as a possible bug; the engine's ordering
guarantee was not confirmed.

`session.rs:600` `fields.iter().skip(1)`: if the engine yields another
pseudo-header first, or none, a real header is dropped or
`HeaderName::from_bytes(":status")` fails as `Protocol`. Filter on the `:`
prefix.

## BUG-017 - Pool `Capacity` accounting can drop a just-claimed entry

Reported by: http (7.3).

`used`/`retired` are written by the client side (`Permit::drop`,
`reserve_initial`) and `max`/`retired` by the pump; `idle()` then `swap_remove`
in `acquire` (`client.rs:199-201`) can drop an entry a concurrent `reserve()` on
another thread just claimed. The request still runs (the `Entry` is cloned into
the `Reservation`), but the connection leaves the pool's accounting and the
per-host cap under-counts.

## BUG-018 - Platform and built-in routes judge the same leaf differently

Reported by: tls-trust (1.3). Stated as a fact, not a prediction.

`search.rs:114-122` (`Search::candidate`, leaf branch) refuses a leaf with
nameConstraints, policyMappings, inhibitAnyPolicy, or keyCertSign without CA;
`verify.rs:1382-1402` (`platform_leaf`) refuses CA:TRUE, nameConstraints or any
keyCertSign but not policyMappings or inhibitAnyPolicy. Fix: one
`check_leaf_profile(&Certificate, purpose)`; a table test running each leaf
shape through both and requiring the same verdict.

## BUG-019 - OCSP and CRL signature checks skip the issuer key policy gate

Reported by: tls-trust (5.2).

`verify.rs:499 verify_cert_against_issuer` and `x509/ocsp.rs:1068
verify_cert_signature_with_policy` (doc: "Mirrors" the first) already differ:
the OCSP copy skips `check_key(issuer_key, policy)`, so the RSA size and curve
gate is not applied to a delegated responder's issuer key at this step; the
inline CRL variant in `check_revocation` (`verify.rs:453-461`) also skips it.
Fix: one `verify_signed_under(policy, issuer_key, sig_alg, verify)` for
certificates, CRLs and OCSP. Enforcement: `permits_certificate` has one caller.

## BUG-020 - A set but unreadable `SSL_CERT_FILE` silently falls back to the distro store

Reported by: tls-trust (2.2).

`roots.rs:194-232` records a missing `SSL_CERT_FILE` in `skipped`;
`into_result` (`roots.rs:120-137`) still returns `Ok` if any hashed directory
yielded a root (on Debian `/etc/ssl/certs` always does), so a typo or missing
mount trusts the distro store instead of the operator's bundle, visible only
via `NativeRoots::skipped`/`SystemTrust::skipped()`. Go fails closed here.
Fix: an unreadable env-named file (or `SSL_CERT_DIR` dir) makes `into_result`
return `Err(NotFound)` naming the variable and path. Enforcement: unit test on
`load`/`into_result` with `first_file_only: false`.

## BUG-021 - `tests/limbo.rs` discards trusted-certificate load failures

Reported by: tls-trust (other).

`tests/limbo.rs:13` `let _ =` on `add_pem` for trusted certificates: a refused
root (e.g. unparseable nameConstraints) is dropped and the case fails as
"unknown issuer" for another reason, so pinned `limbo-policy.txt` reasons may
describe the wrong cause. Record the refusal in the outcome. Also
`tests/limbo.rs:68` panics on unset `LIMBO_JSON` with a bare `unwrap()` (behind
`#[ignore]`; use `expect("set LIMBO_JSON, see README")`), and
`limbo-policy.txt` parsing (`limbo.rs:73-79`) panics with no line number.

## BUG-022 - ClientHello encoding panics on configuration the public API accepts

Reported by: tls-protocol (4.1).

`conn/client.rs:1512` `.expect("locally configured ClientHello exceeds the TLS
wire limits")`: the comment argues a peer cannot drive it, but the caller can -
long ALPN lists, many external PSKs, a large resumption ticket or long
`key_shares` can push vectors past u16 limits, panicking inside
`Connection::client`. `conn/client12.rs:911` `.expect("ClientHello encodes")` is
the same class. Should be `Result`.

## BUG-023 - RSA blinding try-lock stays held after a panic

Reported by: tls-crypto (E1).

`rsa/blinding.rs:140-149`: if `refresh()` or a `mont_*` call panics while held,
`lock` stays `true` for good and every later operation on that key silently
takes the stateless path (correct, about 20% slower, invisible); the release
`store(false)` is not in a drop guard. Fix: a guard whose `Drop` releases it,
the only way to get `&mut` access.

## BUG-024 - KDE proxy settings mis-join IPv6 hosts and ports

Reported by: proxy (1.3).

`SystemSettings::set_at` (`system/mod.rs`) brackets a bare IPv6 host before
`:port`; `kde()` in `system/posix.rs` builds `format!("{host}:{port}")` itself.
`httpProxy=http://::1 3128` gives `http://::1:3128`, which `split_port` reads as
host `::1:3128` on port 80; GNOME and macOS (through `set_at`) read it
correctly. Fix: `kde()` calls `set_at`. Enforcement: an IPv6 case in
`kde_settings`; make `set` private to `set_at`'s module.

## BUG-025 - WPAD search can reach public suffixes the hand-written list misses

Reported by: proxy (1.4).

`pac/wpad.rs` `REGISTRY` is a hand list of second-level labels used by
`domains()`; straumr-tls ships the ICANN PSL (`is_public_suffix`,
`pub(crate)`), and proxy's `public-suffix` feature only forwards to tls and http.
`pc.foo.k12.ca.us` passes (`ca` not listed) so `http://wpad.ca.us/wpad.dat` is
fetched though `ca.us` is a public suffix; `pc.city.kawasaki.jp` tries
`wpad.city.kawasaki.jp` though `*.kawasaki.jp` is a PSL wildcard. This is the
WPAD hijack the comment says it prevents: whoever registers the name supplies
the PAC script. Fix: tls exports `is_public_suffix` (or `registrable_domain`) and
`domains()` stops at the first public-suffix parent; without the feature keep
the fallback or refuse above two labels. Enforcement: wpad imports the tls
function, `REGISTRY` deleted, a test that the two cases yield no candidate.

## BUG-026 - A PAC evaluation crash or WinHTTP timeout routes around the PAC script

Reported by: proxy (4.1).

`system/cfnetwork.rs` `evaluate`: `thread::spawn(...).join().ok().flatten()`
turns a panic in the run-loop thread into `Pac::Unreachable`; under the default
`PacFailure::NextSource` that means manual proxies or direct - a crash becomes a
routing decision that bypasses the proxy; it should be `Error::Pac`.
`system/winhttp.rs` `evaluate`: `rx.recv_timeout(...)` timing out becomes
`Pac::Unreachable` with the same result; the README admits "CFNetwork and
WinHTTP do not report every reason", but this reason is known; at least report
it as an event.

## BUG-027 - WebSocket `connect_with` fails on 1xx interim responses that `dial` accepts

Reported by: ws (1.1).

`blocking::connect_with`, `tokio::connect_with` and `dial::upgrade` each read
the response head; only `dial::upgrade` skips 1xx (RFC 9110 15.2) under one
`MAX_HEAD` budget. The others go through `HeadReader::client` ->
`ClientHandshake::verify`, which returns `NotSwitching(100)`, so a server
behind a front end sending `100 Continue` or `103 Early Hints` works through
`dial` and fails through `connect_with`. Refusals differ too: `dial` returns
`Refusal` with status and headers (`retry-after`, `www-authenticate`),
`connect_with` a bare `NotSwitching(status)`. Fix: interim handling and refusal
capture in `HeadReader::client` or a sans-IO `ResponseReader` all three drive;
delete `dial`'s loop. Enforcement: a shared `tests/common` table feeding `100`
then `101` to each driver.

## BUG-028 - `Dialer::open`'s "no deadline" fallback can itself panic

Reported by: ws (2.4, 4.4, other).

`checked_add(self.timeout).unwrap_or_else(|| now + Duration::from_secs(10 * 365
* 86400))`, reached only via `with_timeout(Duration::MAX)`: `Instant +
Duration` panics on overflow, exactly the case being handled (on Linux, `i64`
seconds, ten years fits; the hunter calls the design wrong regardless). Fix:
`Option<Duration>` in `with_timeout`; no deadline means no `until` wrapper.

## BUG-029 - sftp connect timeout: ssh and the client hold different values

Reported by: sftp (1.5, 5.3, other). Called a small bug by the hunter.

`ssh.rs` `command` clamps `ConnectTimeout` to `1..=86_400` s and truncates
`connect_timeout.as_secs()` (1.9 s -> 1 s; zero -> 1 s, while the client's
deadline is already over); `client.rs` `after` falls back to 365 days on
overflow. Two "for ever" caps for a caller meaning "no limit". Fix: validate
`SessionOptions` once with a single `MAX_TIMEOUT` and round up
(`as_secs_f64().ceil()`); a unit test running `command()` and the client
deadline from one `SessionOptions`.

## BUG-030 - `SshConfig::command`'s `Debug` prints the password

Reported by: sftp (9.1).

`set_askpass` sets the secret as an environment variable on the `Command`
(`command.env(prompt, value)`); on Unix std's `impl Debug for Command` prints env
changes (an `env -i` prefix with `env_clear`), so `{:?}` of the public
`command()` result prints the password or passphrase; its docs invite inspecting
it. Fix: a redacting wrapper or `pub(crate)`; a unit test that
`format!("{:?}", cfg.command(..))` lacks the secret.

## BUG-031 - `create_dir_all` can succeed without creating anything

Reported by: sftp (other).

It treats `permissions: None` as "it exists, take the server's word" and stops
looking further up; a server that omits attributes makes it succeed, the
following `open` fails, and the error does not point back.
