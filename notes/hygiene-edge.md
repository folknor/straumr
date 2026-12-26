# Hygiene findings: proxy and SFTP

Everything whose fix lands in `straumr-proxy` or `straumr-sftp`, the two crates
that lean most on the host they run on.

These are the readings of hunters, not verified, and may be wrong. Where several
reported one mechanism, each account is kept, also where they disagree. Inside
an account, "this scope" is what that hunter was given to read, and a number in
square brackets is a question of the hunt's brief.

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

---

## EDGE-001 - Two resolvers of the proxy variables in one process, with opposite precedence

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`Resolver` (`environment` in `resolver.rs`) and ureq, which straumr-tls offers a
connector for and whose default configuration reads the environment
(`Proxy::try_from_env`, ureq 3.6.0). For one process they say:

| | straumr-proxy | ureq |
|---|---|---|
| which name wins for `https` | `HTTPS_PROXY`, then `ALL_PROXY` | `ALL_PROXY`, then `HTTPS_PROXY`, then `HTTP_PROXY` for every target |
| malformed value | fails its targets | skipped, the next variable is used, or none |
| whitespace value | unset | tried and skipped |
| `NO_PROXY=example.com` | the domain and below it | that host only |
| `.example.com` | includes the apex | excludes it |
| CIDR | understood | an exact host name |
| loopback | direct | not special |
| `REQUEST_METHOD` (CGI) | `HTTP_PROXY` ignored | `HTTP_PROXY` used |

`crates/straumr-tls/README.md` says that ureq looks in the environment, not that the
rule differs, and `docs/proxy-discovery.md` does not mention it. The CGI row is a
security property which `docs/security.md` claims for "proxies (straumr-proxy)" only.

It cannot be merged: straumr-tls sits below this crate and ureq owns its rule. Answer:
the ureq agent that straumr-tls builds could default to `.proxy(None)` and take a
proxy explicitly, or the README there carries the table. What would keep it true is a
family test that feeds both with one environment.

Bench: N/A

## EDGE-006 - The proxy crate's tunables have no single answer

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`tuning.rs` looks like it, and is not:

- `Limits::default()` in `handshake.rs`: 16 KiB per head, 128 KiB in all, 6 login
  requests, and 65,536 header fields inside `Limits::new`.
- `HANDSHAKE_READ_SIZE` in `handshake.rs`.
- The first step and the doubling of the login backoff: `Duration::from_secs(1 <<
  doubts.min(63))` in `Permit::drop` (`logins.rs`). `LOGIN_BACKOFF` in `tuning.rs` is
  its maximum only.
- `PacTuning::default()` and `PacScriptTuning::default()` have their numbers inline, below the constants.
- `Meter::POLL`, `FIRST`, `WIDEST` in `bypass.rs`; 300 in `parse_entry`.

And `tuning.rs` holds things that are no tunables: `wall_now`, `answer`, `NoAnswer`.

For whoever tunes from outside: `with_limits` and `Limits` appear in no document and
not in the README. `with_socks_addresses` (4) is
missing from the table in `docs/timeouts-and-errors.md` that its siblings are in. The
process-wide capacities (16 lookups, 4 per resolver, 16 DNS workers, 64 script workers
with 16 MiB of stack each, 16 helpers) can be neither changed nor found, though
running into one is a public error (`ReaderCapacity`, `WorkerCapacity`,
`LoginCapacity`).

Enforce: a text rule like `tls-limits-owner` (`^(?:pub(?:\([a-z]+\))? )?const [A-Z_]+:
(usize|u32|u64|Duration)` outside `tuning.rs`, with exceptions for wire constants), and
for completeness the test that compares the guide's tables with the compiled settings
(`crates/straumr-family-tests/tests/settings.rs`).

Bench: N/A

## EDGE-011 - Fetching a script over HTTPS trusts what cannot be changed

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`fetch` in `pac/script/cache/fetch.rs` builds its own `ProxyConnector` with `TlsPolicy::default()`,
no user agent, 3 redirects. A PAC server with a certificate of the company's own CA
fails on Linux, whatever `with_proxy_tls` and `with_origin_tls` say, and the only ways
out are a `settings_reader` that fetches the text itself, or a build with
`native-roots`. The doc says that the two do not apply. There is no setting that does.
A fetcher that can be injected (`ResolverBuilder::pac_tls`, or a `Network` for it,
which `Network`'s rustdoc rules out for the resolver) would also spare the tests their
servers. In the same function every time limit of `Config` is turned off one by one; a
limit that straumr-http adds would be on here. `Config::without_limits()` there would own
that list.

Bench: N/A

## EDGE-019 - Some failures of a proxy reader still lose their cause

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

A settings program keeps the errors of its output and of the wait, and macOS that of a worker which could not start. Still
without: `NativePacFailure::CfNetworkThread` and `ScriptFailure::WorkerStart`, which are `Copy`.

Files of every kind share `FileFailure`, with one conversion from `Unanswered` and `Unread` in `aside.rs`.
`SettingsProgramFailure` and `MacOsSettingsFailure` still repeat "deadline, stopped, no thread, capacity" with a set of
sentences each, and map the two themselves. Enforce: the type.

Bench: N/A

## EDGE-022 - Proxy secrets are wiped on one platform and by one reader

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

The desktop reader keeps everything that can hold a password in `Zeroizing`, down to
decoding GVariant strings in place so that no unwiped copy exists, and says why. Next to
it:

- `ResolverBuilder::environment` and `build` hold `HTTP_PROXY` with its login in plain
  `OsString`s, and `to_string` in `parse_endpoint` in plain `String`s.
- macOS: `Value::Text(String)`, `Settings::written`. Windows: `InternetOptions`,
  `String::from_utf16_lossy` in `copy`. Their own comments say "can hold a login".
- `ProxyConfig` has three public `String`s.
- What goes out: `Phase::Send(Vec<u8>)` with the SOCKS 5 password or the Basic
  header, the `concat` in `Socks5::receive`, the `format!` in `basic_authorization`
  (whose input `pair` is wiped), `HA1` as a hex `String` in `digest.rs`.
- `Credentials::user` is not wiped, though `docs/proxy-discovery.md` treats a SOCKS 4
  user as a secret and `holds_secret` says so for it.

Either the policy is "the stored credentials are wiped, transient copies are not", and
then the pains in `strings()` are for nothing, or it holds for all. Enforce: a
`SecretText` type as the only input of `Proxy::parse_endpoint` and the only output of
the platform readers.

Bench: N/A

## EDGE-032 - Whether an entry is in use is read from reference counts

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`Entry::is_needed` (`Arc::strong_count(self) > 1 || strong_count(&self.nonces) > 1`) and
`Cache::entry` (`Arc::get_mut(entry).is_none()`, `strong_count == 1`) decide by them
whether to forget a refused login or a script. They are asked under the lock of the list,
which is what makes it sound, and the comments say so. A `Weak`, or a clone kept for a
debug field, would silently change what is evicted. Noted, not urgent: a test pins the
logins.

Bench: N/A

## EDGE-036 - What the proxy crate assumes about its host

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

- **The BSDs have no WPAD domain.** `fqdn` reads `/proc/sys/kernel/hostname`, then
  `/etc/hostname`. To my knowledge FreeBSD, NetBSD and OpenBSD normally have
  neither. The result is "no name", so the search ends as "this network has no
  script" and the lookup goes on to direct. The doc offers this for "other Unix systems".
  `rustix::system::uname().nodename()` answers on all of them and in another UTS
  namespace, without a file, a thread or a permit. `rustix` is in the workspace, though not
  yet a dependency of this crate.
- **The C.UTF-8 locale.** `command` in `system/process.rs` sets `LC_ALL=C.UTF-8`, and its comment says what
  happens without that locale: GLib prints `?` for every letter outside ASCII, "a
  password would be another one, and a `?` in a bypass list is a wildcard". A system
  without it "gives that one", with no notice. A `?` in `ignore-hosts` or in the user or
  password could be made an unreadable slot when it cannot be told from a replaced
  letter, or the locale be checked once.
- **Any `gsettings` or `nmcli` on `PATH`** is run. Documented. The absolute path is
  resolved by each spawn anew.
- **`/etc/xdg`** is the default for `XDG_CONFIG_DIRS`, as the specification has it.
- **Documentation addresses** in `own_address`: a host with no default route tells the
  script `127.0.0.1`, as browsers do.
- **Windows services** see no Internet Options. Documented.
- Nothing in this crate writes a file, in production or in its tests outside the shared
  scratch directory.

Bench: N/A

## EDGE-038 - `connector.rs` holds four things

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

The route loop and its evidence (`Attempt`, `Reach`, `Phase`, `Error::evidence`,
`Error::fallback`), the observed stream (`Heard`, `Wire`, `fault`), the stream types (`Tunnel`,
`BlockingTunnel`, six trait impls), and the diagnostic mapping. The first is the
security-relevant part (may traffic go to the next route?) and would profit from
standing alone: `evidence` and `fallback` are two functions over the error, how far the proxy
had answered and what was waited for, whose whole table could be one file, with the doc's lists
"Failover tries the next route" and "When a proxy is marked down" next to it.

Bench: N/A

## EDGE-039 - Two streams that watch, called `Heard`

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`Heard` in `connector.rs` and `Heard` in `pac/script/cache/fetch.rs` both wrap a stream to learn whether the peer
ever said a word, with different rules about what counts as hanging up
(`Line::note` lists kinds, `fault` goes by a marker and `Truncated`). The second exists
since "the errors of HTTP do not say it". If `ConnectError` or the HTTP error told "no byte of a
response came", the wrapper in the PAC fetch would go. That is a question to straumr-http.

Bench: N/A

## EDGE-051 - What becomes of a failed kill depends on the crate

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

Here a refused kill is `SftpProcessStopFailed`, a warning. In straumr-proxy `Running::drop`
drops the results of `kill` and `wait`, "What of that fails nobody can do anything about",
and then waits without a limit on that thread. Both start programs of the system
and can leave one behind. An operator hears of one of them.

Move: one event `ProcessStopFailed { owner, kind }` for both.
Enforce: nothing mechanical that is worth it. `Child::kill` in `disallowed_methods` for both
crates would at least make each site give a reason.

Bench: N/A

## EDGE-057 - The Windows half of `ssh.rs` has never met an `ssh`

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`tests/openssh.rs` is `cfg(unix)`, as the comment in `.github/workflows/windows.yml` says. The
process tests of the family crate run on Windows with a peer that is no `ssh`. So BUG-055, `NUL` as
an askpass that answers nothing, the `KEEP` list with `SystemRoot`, the rule in `Said::parse`
for a path in the mark, and the claim that a login failure is recognised there are untested.
The runner image has an `ssh` client, if I remember it right.

Move: at least `connect` to a `ProxyCommand` that ends, and a refused host key, with the
system's own `ssh`.
Enforce: `scripts/ci_required_tests.py`, which exists for exactly this.

Bench: N/A

## EDGE-058 - Processes that cannot be killed are kept and asked for ever

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`orphans::ORPHANS` is a static list without a bound, whose thread asks each process again at
least once a second as long as one is left. It takes a process that survives its kill, for
instance one that hangs in a file system that is gone, on a runtime that has ended. A
program that makes a runtime for each job and has such a mount collects them, and nobody
hears of it. straumr-proxy bounds the same case with `HELPER_READERS`.

The blocking driver has a thread for each such process instead, equally without a bound or
a word.

Move: nothing can be done for the process, so tell: an event with the count when a
process has not ended some seconds after its kill.
Enforce: nothing beyond a test of the event.

Bench: NONE - needs processes that outlive their kill, with the wake-ups of whoever asks after them. Those of sftp-close all die of it.

## EDGE-060 - The moments that matter in an SFTP session have no event

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

There are events for a failed read, and none for a failed write, flush or shutdown:
`PipeFailure::new` reports only `ReadOutput` and `ReadStderr`, and a failed `try_wait` (`Wait`,
`Reap`) is at most in the error. `SftpReadFailed` even has the flag `stderr` in place of the `PipeOp` that would fit
all. Nothing is reported for a session that began, one that ended by itself, each of the three
timeouts, a refused host key or login, or a breach of the protocol. straumr-ws has
`WsIdleTimeout`, straumr-http `HttpPingTimeout`.

On the other hand `SftpProcessStopRequested` comes with every session that is dropped and
says nothing about why.

Move: `SftpEnded { session, reason }`, from `Client::end_with`, which is the one place that
every end goes through, and `SftpPipeFailed { op, kind }` from `PipeFailure::new` for all.
Enforce: both are single places already. A test like `tests/diagnostics.rs` for each reason.

Bench: N/A

## EDGE-070 - Remaining SFTP diagnostics and lint coverage

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- Check whether the session end reason and the event in EDGE-060 can report
  the same values from the client.
- Review `thread::sleep` and `Instant::now` for the crate's existing
  `clippy.toml` alongside the bans on environment access, local file opens
  and `tokio::time::sleep`.

Bench: N/A

## EDGE-074 - A PAC worker whose thread is gone is reported as one that was too slow

*Paths relative to `crates/straumr-proxy/src/`. From reading, not run.*

`Worker::ask` in `pac/script.rs` returns `ScriptFailure::NoAnswer`, sets the script aside and marks the answer as
hung, which gives `ProxyPacWorkerQuarantined`, both when the time is up and when the question cannot be sent or the
reply channel closes without a reply. The second means that the thread panicked, in Boa or in our code. `start` tells
the two apart for a load (`LoadTimeout` and `Engine`). It takes a panic on the script's thread during a call.

Bench: N/A

## EDGE-076 - The events about helper programs are sent while the proxy settings are being read

*Paths relative to `crates/straumr-proxy/src/`. From reading, not run.*

`ProxyHelperMissing` and `ProxyHelperFailed` go out in `classify` (`system/process.rs`) and in `active_proxy`
(`system/posix.rs`), inside the shared read of the settings: before its result is there, and on the time of the lookup.
With the `log` feature the logger is the application's, and nothing forbids it to use the network. One that sends its
lines through a client with the same resolver waits for the read that waits for it, and a slow one takes time from the
helpers that come after. It takes a desktop with `gsettings` or `nmcli` missing or failing, and such a logger.

Move: queue them and tell them once the result is there, as `resolver/news.rs` does for the events about the settings
themselves. The events of the search for a DHCP lease and of loading a PAC script are worth the same look.

Enforce: a test with an observer that asks the same resolver from within a helper event.

Bench: N/A

## EDGE-077 - A SOCKS 5 proxy that knows no IPv6 is not asked for the IPv4 address of an origin

*Paths relative to `crates/straumr-proxy/src/`. From reading, not run.*

`via_proxy` in `connector.rs` goes on to the next address of an origin after the replies 3, 4, 5 and 6 (network or host
unreachable, connection refused, TTL expired). Reply 8, address type unsupported, ends the attempt, although it is what
a proxy without IPv6 says to an IPv6 address, and the next address can be an IPv4 one that it would take. It takes a
`socks5://` proxy without IPv6 that answers with 8, and an origin whose first address is an IPv6 one.

Move: go on after reply 8 too, or at least to an address of the other family. `docs/proxy-discovery.md`, "SOCKS
local-DNS retries", lists the replies.

Enforce: a test in `tests/tunnel.rs` with an IPv6 address first and a proxy that answers it with 8.

Bench: N/A
