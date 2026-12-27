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

## EDGE-085 - A logger on a thread of the blocking pool can wait for that pool for ever

*Paths relative to `crates/straumr-proxy/src/`. From reading, not run.*

The work of a proxy lookup runs on a thread of the blocking pool, and what it gathered is reported on that thread
(`told_after` within `Claim::run_then` in `work.rs`). A logger that does a synchronous lookup from such an event waits
for work that is queued on the same pool. If every thread of the pool does, none of the queued work starts.
`docs/proxy-discovery.md` says so under "Events of a lookup".

Move: report outside of the pool, and still report when the caller has dropped its future.

Bench: N/A

## EDGE-092 - `PacUnreachable` takes a native failure that says nothing of a server

*Paths relative to `crates/straumr-proxy/src/`. From reading, not run.*

"Unreachable" is what lets traffic go past a named script. `PacUnreachable::Native` in `error.rs` holds any
`NativePacFailure`, so also a refused thread, a timeout or a lack of places, none of which proves that. Nothing is wrong
today: `judge` in `system/native_pac.rs` and the evaluation in `system/winhttp.rs` alone make one, both for codes of the
system. It takes a later mistake to matter.

Move: a type of its own for the codes that prove it.

Bench: N/A

## EDGE-093 - The rustdoc of `Tunnel` does not say that it has to be closed

*Paths relative to `crates/straumr-proxy/src/`. From reading, not run.*

Through an `https` proxy a `Tunnel` (`connector.rs`) holds a TLS stream that `TlsSession::open` of straumr-http opened.
That stream gives its end as soon as the peer has said goodbye, and before TLS 1.3 our answer can still be on its way
then. An application that reads to the end and only drops the tunnel can cut the answer off, if output was stuck at that
moment. No data is lost. `TlsSession::open` says this, the type that `ProxyConnector::connect` and `connect_tokio` give
does not.

Move: a paragraph in the rustdoc of `Tunnel`: close it at the end and do not only drop it, since an `https` proxy is
told by a `close_notify` that the end was meant.

Bench: N/A
