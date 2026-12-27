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

## EDGE-019 - Four error types repeat what can happen to a thread of a proxy lookup

*Paths relative to `crates/straumr-proxy/src/`.*

Work on a thread of its own (`aside.rs`) can find no place, be refused the thread, or lose it. `FileFailure`,
`SettingsProgramFailure` and `MacOsSettingsFailure` each have a variant for each of the three (`ReaderCapacity`,
`WorkerStart`, `Stopped`), and `NativePacFailure` has `CfNetworkCapacity`, `CfNetworkThread` and `CfNetworkPanicked`. So
the conversion from `Unanswered`, the text, `Debug`, `source` and what `says` makes of them (`cache_settings_error` in
`resolver.rs` for macOS) are written out for each type, and the first three once more in `resolver/news.rs`.

Move, agreed in a spar: a public `WorkerFailure { Capacity, Stopped, Start(io::Error) }`, held by one variant
`Worker(WorkerFailure)` in each of the four types, and `Unanswered` as `Expired` or `Worker(WorkerFailure)`. Each type
keeps a deadline of its own, since time can also run out where there was no thread, as in `read_name` of `pac/wpad.rs`
on the BSDs. `SettingsProgramFailure::ReadOutput(None)` stays apart from a lost supervisor. The text has to fit behind
the name of a file as well as behind a colon. `ScriptFailure` stays out: a lost script thread is `Engine`, and is
remembered if it was lost while the script was loaded. It waited only for `resolver/news.rs` and `pac/script/names.rs`,
which belonged to other work.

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

## EDGE-090 - A PAC script is told that a name is missing when this host could not look it up

*Paths relative to `crates/straumr-proxy/src/pac/script/`.*

A lookup that fails for want of something on this host is `Unresolved::Local`, also where glibc says that the name does
not exist. It is not kept, and a script that was loaded with it is loaded again. But `resolve` in `names.rs` still
tells the script in that moment that the name does not exist, with the event `NameLookup`, so the script can answer
`DIRECT`. Without a place or a thread for the lookup the function throws instead, and the lookup of the route ends in
`ScriptFailure::Limit` if the script does not catch it.

It takes a process at its limit of open files or memory, or a resolver that fails with `EAI_SYSTEM`, and a script on the
portable engine that asks for a name in that moment.

Move, agreed in a spar: throw for `Local`, and for a lookup whose thread panicked, with an event of its own in
straumr-diagnostics. That holds for every `Local`, `EAI_SYSTEM` included, and the guide has to say so ("Names that a
script asks for" in `docs/proxy-discovery.md`). `settle` in `names.rs` has to tell such a refusal from a lookup that never
began. One that `harvest` finds later throws nothing, and only makes the load stale. Within one load or call the script
is told the same again, but not past its deadline, which goes first. A script that catches the exception decides for
itself, as it does now for the other shortages.

Bench: N/A

## EDGE-091 - A caller that is not polled can keep others from trying a proxy login

*Paths relative to `crates/straumr-proxy/src/`. From reading, not run.*

`logins.rs` lets one unproven password attempt through at a time, by an `async_lock::Mutex` for each login
(`entry.gate.lock_arc().await` in `turn`), and the `Permit` holds the guard while the attempt goes on in its caller's
future. If that future is kept and not polled, in a `select!` for one, during the attempt, the pause before it or the
wait for the turn, all other connections that need the same login wait until their own deadline. It takes a login that
is not proven yet and a caller that starts a connection and parks it.

The gate for dials of straumr-http lets a turn pass on from a caller that is not polled. That does not carry over as it
is: a turn that goes on to the next while an attempt is open could send a wrong password twice, which this gate exists to
prevent. The other gates of that kind in the crate, `Turn` in `work.rs` and `reporting` in `resolver/news.rs`, were not
looked into.

Bench: N/A
