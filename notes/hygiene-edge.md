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
security property which `docs/security.md` claims for "Proxies (`straumr-proxy`)" only.

It cannot be merged: straumr-tls sits below this crate and ureq owns its rule. Answer:
the ureq agent that straumr-tls builds could default to `.proxy(None)` and take a
proxy explicitly, or the README there carries the table. What would keep it true is a
family test that feeds both with one environment.

Bench: N/A

## EDGE-011 - Fetching a script over HTTPS trusts what cannot be changed

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

In `pac/script/cache/fetch.rs`, `fetch` builds a direct `ProxyConnector` with the
default `TlsPolicy`. It follows up to three redirects and sets no user agent. On Linux
a PAC server signed by a private CA outside the default roots fails verification even
if the caller supplies that CA through `with_proxy_tls` or `with_origin_tls`. The
caller can use `SettingsSource::reader` to fetch the text or use `native-roots` with
the CA installed.

Let the caller supply a policy through `ResolverBuilder::pac_tls` or inject a fetcher
so tests can supply scripts without running servers. The `Network` rustdoc excludes
resolver traffic.

`fetch` also disables each HTTP timeout separately. A new timeout in `Config` would
apply here by default. A `Config::without_limits()` method in straumr-http could keep
the list in one place.

Bench: N/A

## EDGE-019 - Some failures of a proxy reader still lose their cause

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

The settings helper retains output and wait errors, and the macOS settings reader
retains thread start errors. The following `Copy` variants still discard the cause of a failed
thread start. They are `NativePacFailure::CfNetworkThread` and `ScriptFailure::WorkerStart`.

In `aside.rs`, all file readers share the conversions from `Unanswered` and `Unread` to
`FileFailure`. The helper and macOS readers each map `Unanswered` to their own variants
for an expired deadline, a stopped worker, a failed thread start or a full reader pool.
Give `SettingsProgramFailure` and `MacOsSettingsFailure` a shared type for those
failures and their messages.

Bench: N/A

## EDGE-022 - Proxy secrets are wiped on one platform and by one reader

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

In `system/posix.rs`, `strings` decodes GVariant strings in place and stores them in
`Zeroizing` to avoid leaving copies of passwords behind. Other paths use ordinary buffers.

- `ResolverBuilder::environment` and `build` hold `HTTP_PROXY` with its login in plain
  `OsString`s, which `parse_endpoint` borrows after conversion to text.
- macOS: `Value::Text(String)`, `Settings::written`. Windows: `InternetOptions`,
  `String::from_utf16_lossy` in `copy`. Their own comments say "can hold a login".
- `ProxyConfig` has four public `String`s.
- What goes out: `Phase::Send` with the SOCKS 5 password or the Basic
  header, the `concat` in `Socks5::receive`, the `format!` in `basic_authorization`
  (whose input `pair` is wiped), `ha1` as a hex `String` in `digest.rs`.
- `Credentials::user` is not wiped, though `docs/proxy-discovery.md` treats a SOCKS 4
  user as a secret and `holds_secret` says so for it.

Decide whether the wiping policy covers transient copies as well as stored credentials.
If it covers both, require the platform readers to return `SecretText` and make that the
only input type for the endpoint text in `Proxy::parse_endpoint`.

Bench: N/A

## EDGE-032 - Whether an entry is in use is read from reference counts

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

In `logins.rs`, `Entry::is_needed` checks whether the strong count of the entry or its
`nonces` exceeds one. In `pac/script/cache.rs`, `Cache::entry` checks
`Arc::get_mut(entry).is_none()` and looks for a strong count of one when choosing a
script to evict. Both hold the list lock during these checks. A weak reference can
prevent mutable access, and a clone kept for debugging can change which entries
survive. The login tests cover refusals and nonces under pressure.

Bench: N/A

## EDGE-038 - `connector.rs` holds evidence, streams and diagnostics

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

The route loop now lives in `connector/search.rs`, in `Search::run` and
`Search::failed`. The rules that decide whether traffic may go to the next route still
live in `connector.rs`. They share the file with the stream observer (`Heard`, `Wire`,
`fault`), the streams (`Tunnel` and `BlockingTunnel`) and the diagnostic mapping.

Move `Error::evidence` and `Error::fallback` together with the relevant parts of
`Attempt`, `Reach` and `Phase`. Keep the rules from "Failover tries the next route" and
"When a proxy is marked down" in `docs/proxy-discovery.md` next to the decisions they
describe.

Bench: N/A

## EDGE-039 - Two stream wrappers named `Heard`

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`connector.rs` and `pac/script/cache/fetch.rs` each define a `Heard` wrapper to track
whether the peer sent any bytes. They recognise a hangup differently. `Line::note`
checks error kinds, while `fault` checks for `Wire` and `Truncated`.

The PAC fetch needs its wrapper because the HTTP error leaves out whether any response
bytes arrived. If straumr-http exposed that information through `ConnectError` or the
HTTP error, the fetcher could drop its wrapper.

Bench: N/A

## EDGE-051 - What becomes of a failed kill depends on the crate

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

In `process.rs`, `stop` reports a failed kill through `SftpPipeFailed` with
`PipeOp::Kill`. In straumr-proxy, `Running::drop` in `system/process.rs` discards the
results of `kill` and `wait`. If the child survives, that thread can wait indefinitely.
Only the SFTP operator hears about the failed kill.

Move both reports to a shared `ProcessStopFailed { owner, kind }` event. Listing
`Child::kill` in `disallowed_methods` for both crates would make each call site explain
the exception.

Bench: N/A

## EDGE-057 - Windows tests use a stand-in for `ssh`

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

The OpenSSH suite in `tests/openssh.rs` runs only under `cfg(unix)`, as the comment in
`.github/workflows/windows.yml` says. On Windows the family tests run both drivers
against `sftp_peer`. They cannot tell us whether Windows OpenSSH accepts `NUL` for
askpass, whether `ISOLATED_ENVIRONMENT` with `SystemRoot` suffices, or whether
`Said::parse` in `login.rs` recognises the path in the log prefix and lets the client
identify a login failure.

Use the Windows runner's own `ssh` to test a connection with a `ProxyCommand` that
exits and one with a refused host key. Check that the runner has the client and require
the tests in `scripts/ci_required_tests.py`.

Bench: N/A

## EDGE-058 - The reaper keeps polling children that survive a kill request

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

On Unix, when a child outlives its Tokio runtime, `orphans::adopt` in
`driver/tokio/child.rs` can add it to `ORPHANS`. The list has no size limit. The reaper
polls surviving children with a delay capped at one second. A program that creates a
runtime per job can accumulate children stuck on a lost file system. The blocking
driver can leave a thread waiting for each child.

In straumr-proxy, `helper::READERS` limits concurrent helper reads to 64. A reader can
keep its permit after the child exits if a descendant holds stdout open.

Report how many children are still running several seconds after a kill request. Test
that event.

Bench: NONE - Measuring reaper wake-ups requires children that survive a kill request.
The children in `sftp-close` exit when killed.

## EDGE-074 - A lost PAC worker looks like a timeout

*Paths relative to `crates/straumr-proxy/src/`. From reading, not run.*

In `pac/script.rs`, `Worker::ask` returns `ScriptFailure::NoAnswer` when the deadline
expires, when it cannot send the question or when the reply channel closes without an
answer. In each case it sets the script aside and records the wait in `hung`, which
triggers `ProxyPacWorkerQuarantined`.

A panic on the worker thread during evaluation can close the channel. Distinguish that
case from a timeout as `start` already does during loading with `LoadTimeout` and
`Engine`. Test a panic during a call.

Bench: N/A

## EDGE-079 - A logger can still wait on its own proxy settings read

Two events can reach a synchronous logger before straumr-proxy publishes a result. In
`aside.rs` and `pac/script.rs`, a failed `NamedThread` start triggers
`ThreadStartFailed` in straumr-diagnostics before the caller gets the error. During a
PAC fetch in `pac/script/cache/fetch.rs`, straumr-http can report `HttpRedirect` before
the script is available.

A logger that uses the same resolver can wait for the read that called it. Deliver the
events after publication. Test reentry under a hang guard with a refused thread start
and a redirected script.

Bench: N/A

## EDGE-080 - An empty hostname skips the nearest WPAD domain

In straumr-proxy's `pac/wpad.rs`, `qualify` joins an empty host name to the search
suffix `office.example.com`, producing `.office.example.com`. `domains` strips the
leading dot and treats `office` as the host label. If DHCP yields no script, the first
DNS query can go to `wpad.example.com` instead of `wpad.office.example.com`.

Test empty host name files and files containing only whitespace. Keep the nearest
eligible suffix when the host label is missing.

Bench: N/A

## EDGE-081 - Overlapping waits can miss the first proxy answer

In straumr-proxy's `down.rs`, `DownList::before` returns `None` when the proxy has no
record. If two waits start then and one gets an answer, `DownList::answered` has no
record to remove. When the other wait ends in silence, `DownList::silent` has no
earlier record ID to compare and can count that silence despite the answer.

Qualify the guarantee in `docs/proxy-discovery.md` that an answer breaks a run of
silence. Test the initially empty case alongside
`an_answer_ends_the_silence_for_those_who_still_wait`, which starts with a record.

Bench: N/A
