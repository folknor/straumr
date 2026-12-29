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

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`Pac::Unreachable(Arc<PacFailureCause>)` can hold any cause, including evaluation failure.

Keep `PacUnreachable` narrow until formatting the public failure.
