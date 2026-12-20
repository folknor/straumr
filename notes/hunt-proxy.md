# Hygiene hunt: straumr-proxy

Scope: all of `crates/straumr-proxy/`. I only read code: no build, clippy or
tests were run. Anything that depends on what the compiler or clippy says is
marked unverified. File paths are relative to `crates/straumr-proxy/` unless a
path says otherwise.

Enforcement already in place, which I read before starting: `brokkr.toml` has
a single `[[check]] all` sweep, `docs/check-time.md` covers test cost and
ignore rules, and the root `Cargo.toml` `[workspace.lints]` sets the cast,
await-holding-lock and unwrap_in_result lints. `docs/lints.md` says natle's
`disallowed_methods`, `print_stdout` and `print_stderr` were left out because
"straumr has no such owners yet". Several findings below are about this crate
needing those owners, and `disallowed_methods` is the obvious way to hold them.

---

## 1. One value, one owner

### 1.1 The four proxy variables are read by two independent parsers that already disagree

`resolver.rs`: `Resolver::explicit` (from `ProxyConfig`) and `environment()`
(from the process environment) each implement the "HTTP_PROXY / HTTPS_PROXY /
ALL_PROXY / NO_PROXY" rule on their own. They have already diverged:

- A value that cannot be read: `explicit` fails at construction
  (`Proxy::parse(value)?`). `environment` stores `None` and fails each lookup
  of the targets it covers with `Error::Invalid("proxy environment variable")`.
  So the same bad text is refused at boot in one path and hours later in the
  other.
- Emptiness: `explicit` trims a `&str`. `environment` treats an empty `OsString`
  as unset and also skips a whitespace-only UTF-8 value, but a non-UTF-8 value
  becomes "unreadable" (fails lookups). Meanwhile a non-UTF-8 `NO_PROXY` is
  read with `to_string_lossy`, so for the same kind of bytes one variable
  fails and the other turns them into U+FFFD entries that `Bypass` quietly
  skips.
- Loopback: `explicit` clears `bypass.loopback`. `environment` keeps it. This
  is documented, but it is a third difference in one rule.

The key-to-variable table (`("http","HTTP_PROXY")…`) and the
key-to-`ProxyConfig`-field table are written separately as well.

Fix: one function from "four optional texts plus a source" to `Table`, used
by both. Each source states its loopback default and its read-error policy as
data, not by being a different function. Enforceable: a unit test that runs
the same table of inputs through both entry points and compares the results.
Once there is one function, the duplication cannot come back without someone
writing a second parser on purpose.

### 1.2 Mapping a scheme to a proxy slot is written three times

"`http`|`ws` means the http slot, `https`|`wss` means the https slot, anything
else falls back" appears in `Table::routes` (resolver.rs),
`SystemSettings::manual` (system/mod.rs) and `Target::pac_url` (proxy.rs, as
default ports 80/443). The fallbacks differ, legitimately: `all` against
`socks`. The scheme set does not differ yet. The first site to add `h3`, or
treat `ftp` specially, will update one copy. Fix: a
`Target::slot() -> Slot { Http, Https, Other }` method, plus its default port.
Enforceable by making `Table` and `SystemSettings` index by that enum instead
of by `&'static str` keys (`HashMap<&'static str, …>` in `Table` lets any
string in).

### 1.3 Host and port joined from separate fields: KDE has its own copy, and it is already wrong for IPv6

`SystemSettings::set_at` (system/mod.rs) brackets a bare IPv6 host before
adding `:port`. `kde()` in system/posix.rs does not use it. It builds
`format!("{host}:{port}")` itself. With `httpProxy=http://::1 3128` the result
is `http://::1:3128`. `split_port` sees a valid IPv6 literal `::1:3128` and
reads it as host `::1:3128` on the default port 80. That is a wrong answer
from the same settings that GNOME and macOS (both going through `set_at`) read
correctly. Fix: `kde()` calls `set_at`. Enforceable: add an IPv6 case to
`kde_settings`. Structurally, make `set` private to `set_at`'s module so a
reader has to go through the host and port path.

### 1.4 "Is this a public suffix" has two owners, and the proxy's own copy is worse

`pac/wpad.rs` `REGISTRY` is a hand-written list of second-level labels, and
`domains()` uses it to stop the WPAD search before it reaches a registrable
public name. straumr-tls already ships the ICANN Public Suffix List
(`straumr-tls/src/tls/pki/public_suffix.rs`, `is_public_suffix`,
`pub(crate)`). straumr-proxy even has a `public-suffix` feature, but it only
forwards to straumr-tls and straumr-http and does not reach `wpad.rs`. The two
lists disagree today:

- `pc.foo.k12.ca.us`: `[ca, us]` passes the REGISTRY test because `ca` is not
  listed, so WPAD fetches `http://wpad.ca.us/wpad.dat`, and `ca.us` is a public
  suffix.
- `pc.city.kawasaki.jp`: `*.kawasaki.jp` is a PSL wildcard, so
  `city.kawasaki.jp` is public, yet `wpad.city.kawasaki.jp` is tried.

This is the classic WPAD hijack the comment says it prevents: whoever
registers that name supplies the PAC script. Fix: straumr-tls exports
`is_public_suffix` (or a `registrable_domain`), and `domains()` stops at the
first parent that is a public suffix. Without the feature, keep the current
fallback, or refuse to search above two labels. Enforceable by a dependency
rule: wpad.rs imports the tls function, `REGISTRY` is deleted, and a test
asserts that the two cases above produce no candidate.

### 1.5 Timeouts derived from `pac_timeout` are spelled per call site

`ResolverBuilder::pac_timeout` is documented as "for each step of getting
settings or a script". What each site does with it:

- `pac/script.rs` `fetch`: `connect_timeout = t + 500 ms`,
  `total_timeout = 2t`, and the inner `ProxyConnector::with_timeout(t)`.
- `system/winhttp.rs`: `recv_timeout(self.timeout * 2)`, plus
  `WinHttpSetTimeouts(t, t, t, t)`.
- `system/cfnetwork.rs` `run`: `t` per script.
- `PacScript::new`: `t` to load, `t` per call.
- `process::run`: `t` per helper program. posix `read` runs up to
  gsettings×2 + kioslaverc + nmcli×(1 + active connections), so a full read is
  k×t with k unbounded.
- `wpad::candidates`: `t` for nmcli, then `fetch` (2t) per candidate.
- `SystemSettings::read` on Windows ignores `t` entirely (`let _ = timeout`).
- `DNS_TIMEOUT` in script.rs is a fixed 2 s, not derived from `t` at all.

Nothing defines what "a step" is, so nobody can say how long a lookup may
take. `Inner.timeout` in resolver.rs is the same value stored a second time
under another name (`Options::build` copies `pac_timeout` into both
`Engine::new` and `Inner.timeout`), and it doubles as the settings-program
timeout. These are two knobs welded into one.

Fix: one `Budget` (deadline) passed down from `lookup`, with each layer taking
what it needs from what is left, the way `connector::open` already shares a
deadline across routes. Enforceable only partly: a signature rule that
functions under `pac/` and `system/` take `Instant`/`Budget` rather than
`Duration`. A test with a fake clock (see 6.1) can then assert the ceiling.

### 1.6 Connector defaults restate straumr-http's

`ProxyConnector::new` sets `timeout: 9 s` and `keepalive: Some(60 s)`.
`straumr-http/src/client.rs` `Config::default` sets `connect_timeout: 10 s`
and `tcp_keepalive: Some(60 s)`. The keepalive is a plain copy. The 9 against
10 looks deliberate (the proxy's budget ends before the client's, so the
proxy's error is the one reported), but nothing says so and nothing keeps
them apart. If one moves, the "proxy reports first" property silently goes
away. Fix: derive the proxy default from the client constant
(`straumr_http::DEFAULT_CONNECT_TIMEOUT - 1 s`), or drop the proxy's own
default and always use `request.deadline` (`HttpConnector::transport` already
takes `min`). The keepalive default lives in straumr-http only. Enforceable:
one `pub const` in straumr-http and a test that asserts the ordering.

### 1.7 The 4096-byte read size, three times

`handshake.rs` `Step::Receive` clamps body reads to `left.min(4096)`, and both
drivers then clamp again with their own `[0; 4096]` (`drive` in handshake.rs,
`negotiate` in connector.rs). It is harmless today. It goes away with 3.x/5.1,
which merges the drivers.

### 1.8 Error strings reused for different meanings

`Error::Invalid("system proxy settings")` is raised for "a manual proxy could
not be parsed" (`SystemSettings::manual`), for "WinHttpGetIEProxyConfig
failed" (winhttp.rs `read`) and for "`scutil` missing or failed" (macos.rs
`read`). `Error::Pac("the script cannot be reached")` is written twice in
resolver.rs. One string covering three causes is exactly the "names no
subject" problem in 4.2. Fix: give the variants a typed subject (see 4.2).
Enforceable by making the `&'static str` payloads an enum.

### 1.9 Small helpers duplicated

- `wide()` is in both `system/winhttp.rs` and `sspi.rs`.
- The `DOMAIN\user` split is in both `ntlm.rs` `Client::new` and `sspi.rs`
  `Client::new`. Both doc comments promise `user@domain` too, and neither
  parses it: both pass it through whole, which happens to work because NTLMv2
  and SSPI accept a UPN with an empty domain. Owning the rule in one place
  would also make that promise explicit.
- Hex encoding is in `digest.rs` (`Hash::hex`, a `format!` per byte),
  `md.rs` `hex` (test-only) and `tests/logins.rs` `hex`.
- `.lock().unwrap_or_else(|e| e.into_inner())` appears about a dozen times in
  resolver.rs, connector.rs, logins.rs, pac/script.rs and winhttp.rs. One
  `lock_ignoring_poison` helper. Enforceable with a `disallowed_methods` entry
  on `Mutex::lock` outside the helper. That is a heavy rule, so a text rule is
  more realistic.

### 1.10 Two definitions of "loopback" and three of "below a domain"

- `Bypass::matches` treats `localhost`, `*.localhost` and loopback addresses
  as loopback. `LoginPolicy::allows` accepts only loopback *addresses*, and
  its test asserts that `http://localhost:1` is not plain-HTTP-safe. Both are
  defensible, but they are separate rules with no shared name, and neither
  refers to the other.
- Suffix matching: `Bypass` `Rule::Suffix` (an empty front or a front ending
  in `.`), `LoginPolicy` `*.x` (front longer than 1 character and ending in
  `.`, so the bare domain is excluded), and the PAC `dnsDomainIs` (plain
  `ends_with`, as browsers do). That makes three on purpose, each different
  without a comment saying so.

Report-only: say in each place why it differs. These cannot be enforced
mechanically.

---

## 2. Values nobody can find, change, or trust

### 2.1 What are the tunables? Nothing answers that

Public knobs:
- `ResolverBuilder`: `refresh` (60 s), `pac_timeout` (3 s), `pac_failure`,
  `pac_auto_logon`.
- `ProxyConnector`: `with_timeout` (9 s), `with_keepalive` (60 s),
  `with_limits` (`Limits`: head 16 KiB, total 128 KiB, legs 6).

Hard-coded where first needed, with no injection point:
- connector.rs: proxy "down" memory 300 s (`down()`); SOCKS local-resolve
  fan-out `.take(4)`.
- logins.rs: `MAX = 64` login entries; password backoff `1 << doubts.min(6)`
  seconds (2 s to 64 s).
- pac/script.rs:
  - `MAX_SCRIPT` 1 MiB;
  - `DNS_TIMEOUT` 2 s;
  - the name cache: 30 s TTL, 256 entries;
  - the stuck-worker quarantine: 30 s;
  - the script cache: 300 s for a loaded script, 30 s for a failure;
  - the Boa loop limit (20,000,000), recursion limit 400, and the 16 MiB
    worker stack;
  - `Redirect::Follow(3)` for script fetches.
- system/process.rs: `MAX` 1 MiB of helper output; a 1 ms `try_wait` poll.
- handshake.rs: 1024-byte chunk-line limit (not in `Limits`, although the
  sibling limits are).
- cfnetwork.rs: a 2048-byte string buffer (`text()`), so a PAC URL longer than
  that, such as one carrying a token, is treated as unreadable (`None`), which
  becomes `Error::Pac("script location")`. Also a 0.05 s run-loop slice.
- winhttp.rs: the WinHTTP error codes 12180, 12167, 12002, 12007, 12029,
  12030 and 12015 as bare numbers, sorted into "unreachable" and "error".

Fix: a `Tuning` (or `Limits` extended) struct on the resolver and the
connector holding the operational ones (down TTL, backoff ceiling, cache
TTLs, quarantine, DNS timeout, fan-out). The protocol limits become named
`const`s in one `limits.rs`. The WinHTTP codes become named consts from
`windows-sys` (`ERROR_WINHTTP_*` exist there). Enforceable partly: a text rule
in `brokkr.toml` forbidding `Duration::from_secs(` / `from_millis(` literals in
`crates/straumr-proxy/src/` outside the defaults module and `#[cfg(test)]`.

### 2.2 Values that tests must wait out or cannot reach

- The 300 s "down" memory: no test can observe it ending.
  `a_proxy_that_is_down_goes_last_but_not_behind_direct` checks only the
  ordering.
- The 30 s PAC quarantine (`Worker::Stuck`): `runaway_scripts_are_left_behind`
  proves only that the second call fails fast. Recovery after 30 s is
  untested.
- The 2^n s password backoff: `half_a_reply_to_a_password_slows_the_next_attempt`
  shows a slowdown but cannot test the ceiling or the reset without waiting
  over a minute.
- The 300/30 s PAC cache TTLs and the 60 s settings refresh: untested.
- `PacScript::new` uses one timeout for both loading and each call, so a test
  of slow loading also slows its calls.

All of these follow from 6.1 (the clock is ambient). With an injected clock
each becomes a test that runs instantly.

### 2.3 Configuration read when used, not validated at build

- `ResolverBuilder::build` reads the environment eagerly but keeps parse
  failures as `None` and reports them only on the first lookup of an affected
  scheme (`Table::routes`). A typo in `HTTPS_PROXY` in a service that makes
  only http calls at start-up surfaces when the first https call is made.
  `explicit` refuses at build, so the asymmetry already exists (1.1).
- `Bypass::parse` keeps unreadable `NO_PROXY` entries in `skipped`, and no
  caller anywhere reads `Bypass::skipped()` (only its unit test does). A
  mistyped `NO_PROXY=10.0.0.0/33` silently sends that range through the proxy
  forever.
- System settings are read at the first lookup and then every 60 s. An
  unreadable desktop setting (`unreadable = true`) surfaces as a per-target
  error at whatever moment a target first needs it.

Fix: `ResolverBuilder::build` returns `Result<Resolver, Vec<Problem>>`, or
`Resolver::problems()` lists unreadable variables by name (never by value)
and skipped bypass entries. `Resolver::default()` can still be infallible.
Enforceable by a type: make `try_build` the primary constructor and have the
README example use it.

---

## 3. One channel, one implementation

### 3.1 There is no diagnostic channel at all, and significant events say nothing

The crate's only outward path is `ProxyConnector::on_failure(target, error)`.
It is called with the *final* error of a connection, plus 407s on forwarded
requests. These things happen with no trace anywhere:

- A proxy is marked down and moved to the back for 300 s (`down().insert`).
- An earlier route in a failover list fails before a later one succeeds, or
  before the last error is returned. Every error except the last is dropped
  in `open` (`last = error`).
- **A system PAC script is unreachable and routing silently falls back to the
  manual proxies or to DIRECT** (`PacFailure::NextSource`, the default). This
  is the most security-relevant routing decision the crate makes, and it is
  invisible. The README calls it "as in browsers", but browsers show it in
  their net-internals view.
- WPAD: every candidate URL that fails.
- A PAC worker is quarantined as stuck for 30 s.
- A password is marked refused, or put into backoff (`not_before`).
- System settings are re-read, and which desktop's settings won (`Origin`).
- Bypass entries were skipped (2.3).
- A helper program was missing (counted as "nothing configured", by design).

There is no project-wide logging crate, and `docs/lints.md` records that
straumr has no output owner. The fix fits a library: an event observer next
to `on_failure`, `on_event(&Event)`, with a typed
`Event { ProxyDown { proxy }, RouteFailed { route, error }, PacFallback { source_kind }, ... }`.
`on_failure` becomes one variant of it, and `PacFailure` can be paired with
it. Enforceable: once `Event` exists, a `disallowed_macros` entry for
`eprintln!`/`println!`/`log::*` in the crate keeps output on that path.
Today there are no stray prints in `src/`, only the README example's
`eprintln!` inside `on_failure`, which is the right place for it.

### 3.2 What does reach the operator lacks the route

`on_failure` gets `&Target` and `&Error`, but not the route or proxy that
failed. With a three-proxy PAC answer, "the proxy refused the tunnel with HTTP
403" does not say which proxy. `Proxy`'s `Display` is already safe to print
(`scheme://host:port`, never credentials), so the route can be passed without
any risk to secrets. See 4.2.

---

## 4. Errors

### 4.1 Swallowed

- connector.rs `open`: errors from all routes but the last are dropped
  (above).
- system/cfnetwork.rs `evaluate`: `thread::spawn(...).join().ok().flatten()`
  turns a *panic* in the run-loop thread into `Pac::Unreachable`. Under the
  default `PacFailure::NextSource` that means "use the manual proxies or go
  direct". A crash becomes a routing decision that bypasses the proxy. It
  should be `Error::Pac`.
- system/winhttp.rs `evaluate`: `rx.recv_timeout(...)` timing out becomes
  `Pac::Unreachable`, with the same result: a slow PAC server under the
  default policy silently routes around the PAC script. The README admits
  "CFNetwork and WinHTTP do not report every reason", but a timeout is a
  reason this code does know about. It should at least be reported as an
  event (3.1).
- pac/script.rs `fetch`: the `unreachable` flag is set by whichever
  `on_failure` call ran *last*. With `Redirect::Follow(3)` a reachable PAC
  server that redirects to an unreachable host counts as "no way to the
  server", so the request goes around the proxy. That is arguable, but it is
  implicit.
- pac/wpad.rs `candidates`: an nmcli error is swallowed into "no DHCP
  candidates". That is fine by design, but see 3.1.
- system/posix.rs `kioslaverc`: every error other than NotFound becomes
  `Error::Invalid("kioslaverc")`, which loses the `io::Error` (for example
  EACCES against EISDIR).

### 4.2 Context shed: errors name no subject

`Error` carries `&'static str`, by a deliberate and good rule: "never quotes a
URL, a credential, a script or anything a proxy sent". But it also drops
subjects that are safe to name:

- `Invalid("proxy environment variable")` does not say which one.
  `HTTPS_PROXY` against `ALL_PROXY` is the first thing an operator needs to
  know, and the variable *name* is not a secret.
- `Invalid("answer from a settings program")` (process.rs `FAILED`) does not
  say whether it was gsettings, nmcli or scutil, or whether it timed out, was
  too long, or was not UTF-8. Three causes share one string.
- `Pac("...")` does not say whether it was the system's named script, a
  detected one, or the application's.
- `Dial(io::Error)` / `Timeout` do not say whether it was the proxy or the
  origin that could not be reached. On a `Route::Direct` and on `reach()` to a
  proxy the same variant comes out.

Fix: structured fields that are safe by type:
`Invalid { what: Subject }` where `Subject` is an enum (`EnvVar(&'static str)`,
`Program(&'static str)`, `Bypass`, …), and `Dial { to: Hop }` with
`Hop::Proxy(Proxy)` / `Hop::Origin`. Enforceable by the type: a subject that
cannot hold a `String` cannot leak one, and the existing
`errors_hold_no_secrets` test keeps covering the rest.

### 4.3 Abort on controlled input

I found no panics on input from a proxy, a settings file or the environment.
The slicing and arithmetic in handshake.rs, ntlm.rs, digest.rs, bypass.rs
`glob` and `split_port` are all bounded by checks before them. Fragile spots
worth a comment or a type:

- `connector::negotiate` uses `max == 0` as the "this is a Send" sentinel,
  carried in a `(Vec<u8>, usize)` tuple. Today `Step::Receive(0)` cannot
  happen, but nothing makes it impossible. Use an enum.
- `handshake::socks5_request` `name.len() as u8` relies on `parse_host`'s
  255-byte cap, which lives in another file (proxy.rs). The cap and the cast
  should sit together. The same goes for `as u8`/`as u16`/`as u32` in
  handshake.rs, ntlm.rs `authenticate`, sspi.rs and winhttp.rs.
  **Unverified:** the workspace sets `cast_possible_truncation = "warn"`, and
  there is no `#[expect]` anywhere in this crate, so either clippy is not run
  over it in the gate or these warnings are being tolerated. Worth checking
  with one `brokkr check`.

---

## 5. Policy invented per call site

### 5.1 Two handshake drivers

`handshake::drive` (blocking, public) and `connector::negotiate` (async,
internal) each implement the same loop. They already differ:

- `drive` maps `TimedOut`/`WouldBlock` to `Error::Timeout`. `negotiate` maps
  everything to `Error::Io`, so the same stall comes out as two different
  variants. `Io` is "silent" for failover and `Timeout` is too, but they
  differ in `full_budget`'s check.
- `drive` retries `Interrupted`. `negotiate` does not need to, but nothing
  says why.
- `negotiate` checks the login permit before every write and updates
  `pending` after every complete reply. `drive` cannot, so a user of `drive`
  with credentials gets none of the refusal memory.

Fix: one generic driver over a small `Io` trait (blocking or async), with the
permit hooks as an optional parameter. The sans-IO design is meant to make
this easy. Enforceable: a test running the same scripted transcript through
both drivers and asserting identical `Result`s.

### 5.2 The rule "did the proxy refuse the password" is written twice

`handshake.rs` `Handshake::digest` (CONNECT) and `http.rs`
`Exchange::response` (forwarded requests) both encode: "a nonce that was
never proven and is not stale means refused; a stale or replaced one says
nothing; Basic sent to a proxy that offers Basic means refused". They use
different parsers to ask "is Basic offered":

- handshake uses `Fields::offers("basic")`, a quote-aware comma split
  followed by a first-word compare;
- http.rs uses `digest::parse(c)…any(|c| c.scheme == "basic")`, the full
  RFC 9110 grammar.

For a malformed `Proxy-Authenticate`, `digest::parse` returns `None` and
http.rs then sees "no Basic", while `Fields::offers` may still find it. Same
proxy, same header, different verdict depending on whether the request was
tunnelled or forwarded. Fix: one challenge parser (`digest::parse` is the
better one, so give it its own module, for example `challenge.rs`). One pure
`fn verdict(sent: Sent, offered: &[Challenge], last: Option<&Session>) -> Verdict`
used by both paths. Enforceable: a table test of challenge/verdict pairs
called from both paths.

### 5.3 Retry and backoff

There are three independent policies:

- password backoff in logins.rs (2^n s, held across the async gate);
- the proxy-down memory in connector.rs (300 s, sort-to-back);
- PAC quarantine and cache TTLs in pac/script.rs (30/300 s).

Each has its own clock reads and its own map. No structural fix is needed
beyond 2.1/6.1, but once they share a `Tuning` and a clock they are easy to
review together.

### 5.4 Validating values from settings sources

Each source decides on its own what an unreadable value means:

- macOS marks "enabled with an empty host" as `unreadable`.
- GNOME and KDE skip an empty host as "not set" (`set_at` / `set` return
  early).
- KDE `ProxyType=2` with an empty script URL becomes "nothing configured",
  where macOS's equivalent (`ProxyAutoConfigEnable=1` with an empty URL) is
  `unreadable`. The same misconfiguration fails closed on macOS and fails
  open (direct) on KDE.
- `gsettings` `autoconfig-url` is trimmed, KDE's `Proxy Config Script` is not,
  and NetworkManager's is unescaped but not trimmed after unescaping.

Fix: each reader emits raw `(slot, Option<&str>, enabled)` triples, and one
function in system/mod.rs applies the fail-closed rule. Enforceable with a
table test over the three readers with the same misconfigurations.

---

## 6. Ambient dependencies

### 6.1 The clock

`Instant::now()` is called directly in:
- connector.rs (`until`, `open`, `down`);
- logins.rs (`not_before`);
- resolver.rs (settings refresh);
- pac/script.rs (cache, quarantine, name cache);
- process.rs, cfnetwork.rs.

`SystemTime::now()` is called in ntlm.rs `filetime`, although `authenticate`
takes `now`, which is good, and `Client::step` then fills it ambiently. This
is what makes everything in 2.2 untestable without waiting. Fix: a `Clock`
handle carried by `Resolver`/`ProxyConnector` (the `async_io::Timer` would
need to go through it too, as `Clock::sleep_until`). Enforceable:
`disallowed_methods = ["std::time::Instant::now", "std::time::SystemTime::now"]`
in a crate-level `clippy.toml`, with one `#[expect]` in the clock module.
This is exactly the natle precedent that `docs/lints.md` said straumr had no
owner for.

### 6.2 Randomness

`OsRng` is called directly in digest.rs `Session::authorization` (the cnonce)
and ntlm.rs `Client::step` (the client challenge). Both already have an inner
function that takes the value (`answer`, `authenticate`), so the tests are
fine. Only the outer layer is ambient. This is low cost as it stands.
Enforceable with the same `disallowed_methods` on `OsRng::fill_bytes` outside
those two wrappers.

### 6.3 The environment: `ResolverBuilder::environment` does not cover all of it

`ResolverBuilder::environment(vars)` promises "read these variables and not
those of the process". But `system/posix.rs` `read` still calls
`env::var("XDG_CURRENT_DESKTOP")`, `env::var_os("XDG_CONFIG_HOME")` and
`env::var_os("HOME")` directly, and `process::run` inherits the process's
`PATH` to find `gsettings`, `nmcli` and `scutil`. A caller that hands in an
environment, such as a service resolving for a user session that is not its
own, gets that user's proxy variables but the service's desktop and home
directory. The resolver tests avoid this only by also calling
`.system(false)` or `.settings(...)`.

Fix: the builder's environment (or the process environment, once) is passed
to `SystemSettings::read(&Env, timeout)`. `choose()` is already separated for
testing and takes the desktop string. Enforceable:
`disallowed_methods = ["std::env::var", "std::env::var_os", "std::env::vars_os"]`
in the crate, allowed only in the one builder function.

### 6.4 The host's filesystem and network

- pac/wpad.rs `fqdn` reads `/proc/sys/kernel/hostname`, `/etc/hostname` and
  `/etc/resolv.conf` directly (see 11).
- pac/script.rs `own_address` opens UDP sockets to find the default route,
  for `myIpAddress`.
- `resolve` in script.rs uses the system resolver on its own thread.

These are what a PAC script expects, but a test cannot fake the hostname or
domain, so `candidates()` has no test (only `domains` and `leased` do). Fix:
`candidates(fqdn: Option<String>, dhcp: Option<String>)`, with the probing
moved one level up.

### 6.5 Tests that use the real host

- `tests/tunnel.rs` `this_machine_can_be_read` runs
  `SystemSettings::read(5 s)` against the host's real gsettings, nmcli and
  `kioslaverc` inside the gate. On a host with a corrupt or unreadable
  `kioslaverc`, or an nmcli that hangs, the gate fails for reasons unrelated
  to the code. On a host with none of them it tests nothing.
- `tests/http.rs` `node_forward_and_curl_through_local_routes` returns
  *success* when `node` or `curl` is missing. The test passes without
  running, which is a silent degradation. It should be
  `#[ignore = "requires node and curl"]`, or report the skip.
  `docs/check-time.md` sets the pattern for public-internet tests; nothing
  covers "requires a program".

---

## 7. Shared state and locking

### 7.1 Locks held across blocking work, serialising every lookup

- `Resolver::settings` holds `system.read` (a `std::sync::Mutex`) while
  `SystemSettings::read` spawns and waits on helper programs, up to k×timeout
  (1.5). Every concurrent lookup blocks behind it on a `blocking` pool thread.
  **And failures are not cached:** if the read errors (an nmcli that hangs, a
  `kioslaverc` that cannot be read), `*read` is left unchanged, so *every*
  later lookup repeats the slow read under the lock and fails. A broken
  desktop setting turns into "every connection waits k×3 s and then fails".
  Fix: cache the error with a shorter TTL, the way `pac::script::Cache`
  caches failures for 30 s.
- `pac::script::Cache::evaluate` holds the cache mutex across `load_source`.
  That means a network fetch (2t), or for `Detect` the nmcli run plus one
  fetch per WPAD candidate. Lookups of *other* sources, even an already-cached
  script, wait behind it. Fix: a per-key once-cell (insert a "loading"
  placeholder, then release the lock).
- `PacScript::find_proxy` holds the worker mutex across `recv_timeout`, by
  design ("calls run one at a time"). Combined with the above, one slow
  script serialises all routing.
- logins.rs `admit` holds the per-login async gate (`MutexGuardArc`) across
  the backoff `Timer::at(not_before)`, up to 64 s. This is the intended
  serialisation, but a caller with a short deadline still queues behind a
  long sleeper.

In the async path `ProxyConnector::lookup` runs all of this on `blocking`
threads, and `until(end, ...)` abandons the future but not the thread. Under
a stuck settings read or PAC fetch, every connection attempt parks another
`blocking` thread on the same mutex until that pool's ceiling (500 by
default) is reached. Enforceable only partly: the clippy lint
`await_holding_lock` catches the async cases but not a `std` mutex held
across a blocking syscall. That needs review plus a test with a slow fake
reader, which needs 6.3.

### 7.2 Proxy identity as a `String`

`Shared.down` is keyed by `proxy.to_string()`, rebuilt on every `order()`
sort comparison and every insert and remove. The real identity
`(Scheme, Host, port)` is already spelled out in `logins::Key` and in
`Resolver::lookup`'s login matching. That is three ways to say "the same
proxy". Fix: a `ProxyAddr` type with `Hash + Eq`, used by all three.
Enforceable by the type.

### 7.3 `Logins::refused` and `check` insert as they query

`ProxyConnector::check` calls `Logins::refused`, which calls `entry()`, which
*creates* an entry, and can trigger the eviction sweep, just to answer a
question. It is harmless at 64 entries, but a read with side effects is the
kind of thing a later change gets wrong. Split `entry()` into `get` and
`get_or_insert`.

---

## 8. Unbounded growth

- logins.rs: `MAX = 64` is soft. The sweep keeps every `Refused` entry, every
  entry in backoff and every entry in use. A client fed many distinct wrong
  passwords (say, an app that builds proxy URLs from user input) grows the
  list without bound, and each `entry()` call is a linear scan with a
  credential compare. The comment says "up to the application", but the
  application has no knob and no way to see the size.
- pac/script.rs `resolve`: every uncached name spawns a thread, abandoned
  after `DNS_TIMEOUT` if `getaddrinfo` hangs. The name cache caps at 256 and
  then refuses new names, but entries expire after 30 s, so with a hung
  resolver a script calling `dnsResolve` on fresh names leaks up to about 256
  threads every 30 s, without limit over time.
- `PacScript` quarantine: after 30 s a new worker thread starts. A worker
  that was "stuck" because a native call blocked, rather than a JS loop the
  iteration limit ends, is never joined. Each 30 s cycle under persistent
  hanging adds one 16 MiB-stack thread.
- process.rs `run`: the stdout reader thread is not joined ("a grandchild can
  hold the pipe open"). One leaked thread per helper invocation per hung
  grandchild, repeated every refresh (60 s) and, because of 7.1, on every
  lookup after a failure.
- connector.rs `down`: one `HashMap<String, Instant>` entry per distinct
  unreachable proxy for 300 s. It is bounded by time only, not by count.
  A PAC script returning many distinct dead proxies grows it. Low risk.
- `pac::script::Cache` key for `Source::Text` is the whole script text, up to
  1 MiB per entry, retained 300 s. Bounded by the number of distinct sources,
  which in practice is small.

Enforceable: hard caps as named constants with eviction (LRU, or drop the
oldest refusal), plus a test that pushes 10×cap entries and asserts the size.
For threads, a counter in a test build, or route all left-behind work through
one bounded pool.

---

## 9. Secrets in diagnostic output

The crate is careful here: Debug for `Credentials`, `Proxy`, `ProxyConfig`,
`SystemSettings`, `Resolver`, `Tunnel` and `PacScript` all redact, and
`Error` never carries strings from outside. Remaining points:

- digest.rs `Session` is `#[derive(Debug)]`, which prints `realm`, `nonce`
  and `opaque`. Nothing prints it today, but `Handshake`'s Debug is manual
  and safe, while a future `#[derive(Debug)]` on `Permit`, `Forward` or
  `Login` would pull the nonce in. A nonce is a short-lived token, worth
  redacting on principle. Enforceable by a manual Debug impl plus the
  `errors_hold_no_secrets` pattern.
- Secret hygiene in memory is inconsistent: `ntlm.rs` keeps user, domain and
  key in `Zeroizing`. `Credentials` itself (`Vec<u8>`), the Basic header
  built in `basic_authorization` (`pair`), `sspi.rs`'s UTF-16 password
  buffer, the gsettings dump that holds `authentication-password` (as
  `process::run`'s `String`), and the `logins::Key` copy of every password
  are all plain. Fix: make `Credentials.password` a `Zeroizing<Vec<u8>>`.
  That is one type change, and every copy follows from it.
- `Bypass` is `#[derive(Debug)]` and prints its rules and `skipped` entries.
  Those are host names, which is usually fine, but a `NO_PROXY` is not
  secret only by convention.

---

## 10. Code that is no longer load-bearing, or never was

- **Windows code is never compiled in the gate.** `system/winhttp.rs`,
  `sspi.rs`, `wininet::read`'s caller, and the `#[cfg(windows)]` arms of
  `pac::Engine` and `SystemSettings::read` are compiled only on Windows, and
  `brokkr.toml` has no cross-target lane. The ledger says "Windows and macOS
  code was never run". It has also never been type-checked since the last
  `windows-sys` bump to 0.101, and there is a pending `windows-sys`
  0.61→0.101 outdated listing in this session. Enforceable: a
  `[[lint_sweep]]` (clippy, no tests, so it adds little time, per
  check-time.md) with `--target x86_64-pc-windows-gnu` for straumr-proxy, if
  brokkr's lint sweep can take a target. Pure-Rust `windows-sys` needs no
  linker for a check.
- **The macOS switch `straumr_check_macos` is set by hand and nothing ever
  sets it.** It is declared in `[workspace.lints.rust] unexpected_cfgs` and
  documented in cfnetwork.rs, but no lane passes `--cfg straumr_check_macos`.
  It is a switch that has had one value (off) since it was added. In
  addition, under that cfg `pac::Engine` still does not call cfnetwork (its
  arm is `cfg(target_os = "macos")`), so the blanket
  `#![cfg_attr(not(target_os = "macos"), allow(dead_code))]` at the top of
  cfnetwork.rs hides the whole file from the dead-code lint. `macos::read` is
  `cfg(target_os = "macos")` only. Either wire it into a lint sweep (same as
  above, with a `--target aarch64-apple-darwin` check, which makes the cfg
  unnecessary) or delete the cfg.
- **WPAD, script fetching and `Source::Location` under Boa are dead on
  Windows and macOS with `pac` on.** `Engine::evaluate` sends `Detect` and
  `Location` to WinHTTP or CFNetwork there, so `pac/wpad.rs`, `fetch`, the
  `Location`/`Detect` arms of `load_source`, and `system/process.rs` (compiled
  under `feature = "pac"`) are built but unreachable on those platforms. This
  is not wrong, but it is compiled code that nothing runs, and a reader would
  take it for live. A `cfg` on those arms makes the real shape visible.
- `Bypass::skipped()` is public, and only its own unit test reads it. It is
  dead unless 2.3 gives it a caller.
- `Handshake::answered()` is public, and nothing in the workspace calls it
  (the connector uses its own `Progress.answered`). It is probably intended
  for `drive` users, but it has no test and no caller.
- `Ntlm::start`'s `Err(Error::Unsupported("Negotiate outside Windows"))` arm
  is unreachable through the handshake, because `Ntlm::schemes()` returns
  only `[Ntlm]` and `Handshake::start` only asks for offered schemes in that
  list. It is reachable only if an application calls `start` directly.
- The scattered `#[cfg_attr(not(any(windows, target_os="macos", feature="pac")), allow(dead_code))]`
  on `Pac`, `Target::pac_url` and `Engine.timeout`, and
  `#[cfg_attr(not(feature = "http"), allow(dead_code))]` on `origin_tls` and
  `Forward`: each is `allow` rather than the `expect` that `docs/lints.md`
  requires ("`expect` rather than `allow`, so the exception fails once it
  stops matching anything"). These are exactly the kind that go stale.
  Enforceable: `clippy::allow_attributes` (restriction lint) at warn, which
  turns every `allow` into a must-be-`expect`.
- Name collision: `handshake::Progress` (a public enum, `Open`/`Reconnect`)
  and `connector::Progress` (a private struct of atomics) mean different
  things. It is not dead code, but it misleads the next reader.

---

## 11. Where it assumes it runs, and what it touches

- **pac/wpad.rs `fqdn`** hard-codes `/proc/sys/kernel/hostname`, then
  `/etc/hostname`, then `/etc/resolv.conf` (first `search`/`domain` word only).
  It is compiled wherever `pac` is on, which includes the BSDs.
  - On FreeBSD and OpenBSD there is no `/proc/sys` and usually no
    `/etc/hostname` (the name is in `rc.conf`), so `fqdn()` returns `None`
    and WPAD's DNS search silently does nothing.
  - On systemd-resolved hosts `/etc/resolv.conf` is the stub file with
    `search` copied from the link, which usually works. With several search
    domains only the first is used, again without any notice.
  - `gethostname(2)` via `rustix`/`libc` would be portable, but it is not
    pure Rust under libc. `std::net` has no hostname API, so stating the
    limitation may be the right answer.
- **Helper programs are found through `PATH`**: `gsettings`, `nmcli`,
  `scutil`. `LC_ALL=C` is forced, which is good. A missing program counts as
  "nothing configured", by design and as documented. But with a hostile
  `PATH`, for example a CGI context (resolver.rs already defends `HTTP_PROXY`
  against CGI), the helper can be anything. macOS's `scutil` is always
  `/usr/sbin/scutil`. Fix: try the absolute path first on macOS, and state
  the `PATH` trust in the docs elsewhere.
- **The desktop is detected only from `XDG_CURRENT_DESKTOP`**: under `sudo`,
  cron, systemd user services or SSH it is usually unset. Then every reader
  runs (gnome, mate, kde, network) and the first configured one wins, so a
  leftover KDE file on a GNOME machine can win when run from cron. The doc
  comment on `choose` acknowledges this. Result: possibly the wrong proxy,
  silently.
- **`kioslaverc` path**: `$XDG_CONFIG_HOME` or `$HOME/.config`, from the
  process environment (6.3).
- **Writes**: `src/` writes nothing to disk. Tests: `tests/http.rs`
  `scripts_from_files_and_text` writes `proxy-test.pac` into
  `CARGO_TARGET_TMPDIR`. That is the directory cargo sets aside for
  integration-test scratch data, so it is owned and correct. The fixed file
  name means two concurrent runs of that binary collide. That is minor, but
  brokkr's `parallel` runs binaries concurrently, not the same one twice, so
  it is fine today.
- **The CPU and AVX2 requirement**: nothing here is CPU-specific. MD4 and MD5
  in `md.rs` are scalar and portable.
- **Windows `SystemSettings::read`** ignores `timeout` and calls
  `WinHttpGetIEProxyConfigForCurrentUser`, which reads the *user's* settings.
  Under a service account it returns the service account's settings, usually
  none, so the result is silently direct. That is fine as long as it is
  documented, and it is not documented.

---

## Other things noticed

- **Possible doc and config drift, outside this scope.** `docs/lints.md` says
  `brokkr.toml` has a `[manifest]` check (`lints_workspace_required`), a
  `deps` script check and the text rules (`gremlins`,
  `docs-cite-no-line-numbers`, `durable-text-never-cites-notes`,
  `build-scripts-set-no-rustc-env`). The `brokkr.toml` I read contains only
  `[[check]] all`, `[test]` and `[bin]`. lints.md also says
  `unfulfilled_lint_expectations` is "denied", where `Cargo.toml` has `warn`.
  This may be the lint-adoption work happening in parallel. Whoever owns that
  should reconcile them.
- `README.md`: "`ResolverBuilder::login` adds a login to a discovered proxy".
  The code applies it to *every* route `lookup` returns, including
  `Resolver::routes(...)` and `explicit`, not only discovered ones.
  `Resolver::routes` and `explicit` cannot take a builder, so in practice
  this only reaches PAC and system results. The wording is narrower than the
  mechanism, which is harmless.
- `README.md` failover paragraph: one line runs on ("A refusal, a broken
  reply and a failed TLS handshake with a proxy that answered are final. A
  direct route is used only"), with a hard wrap in the middle of a sentence.
  Cosmetic.
- `connector.rs` `open`: the forward path sets `seen.contacted` but never
  `seen.connected`, so a forward-path TLS failure that is not about the
  certificate (silent) marks the proxy down. In the tunnel path `connected`
  is set only after `reach` succeeds too, so it is consistent, but `connected`
  then means "reached and TLS done", not "TCP connected", and the name
  misleads.
- `digest.rs`: a shared `Session` used by concurrent forwarded requests hands
  out `nc` values atomically but can send them out of order. Some proxies
  (Squid with `nonce_strictness on`) reject out-of-order `nc`, which then
  shows up as a stale or refused verdict. A known Digest pitfall, worth a
  comment or one nonce per connection.
- `KDE ProxyType=2`: the `proxy config script` value is used without
  `trim()`, unlike GNOME's `autoconfig-url` (5.4).
- `posix::network`: only `auto` is honoured, as documented. NetworkManager's
  `proxy.method` also has manual browser-only settings, which are ignored. A
  note in the README "Where a proxy comes from" list would prevent surprises.
