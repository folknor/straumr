# Hygiene hunt: `proxy`

Scope: `crates/straumr-proxy` and `docs/proxy-discovery.md`, with the lines that
cross into straumr-http, straumr-http-core, straumr-tls, straumr-ws and
straumr-diagnostics. Everything here is from reading. Nothing was built or run.
The desktop and platform sources, the PAC engine up to its tests, the connector,
handshakes, logins, errors and tuning were read in full; most integration tests
only by name.

Paths are relative to `crates/straumr-proxy/src/` unless they name a crate or a
top-level folder. "Enforce" says what could hold the fixed version.

Not a ranking. A few were wrong answers rather than hygiene when read, and are
marked **[bug]**.

---

## A. Wrong answers met on the way

### A1. [bug] With `HOME` set but empty, KDE's proxy settings are read from the working directory

`DesktopEnvironment::from_vars` in `system/posix.rs` resolves the user's
directory as

```rust
get("XDG_CONFIG_HOME").filter(|dir| !dir.is_empty()).map(PathBuf::from)
    .or_else(|| get("HOME").map(|home| PathBuf::from(home).join(".config")))
```

`HOME=""` gives the relative path `.config`, so `read_kde` opens
`./.config/kioslaverc`. A relative `XDG_CONFIG_HOME` is taken as well. Three
lines up, relative entries of `XDG_CONFIG_DIRS` are filtered out with
`is_absolute`, so the two rules already disagree in one function. With no proxy
variable set, KDE is also consulted where `XDG_CURRENT_DESKTOP` is unset and GNOME's
settings name nothing, as in most services and containers. Whoever can write to the
directory a program is started in can then choose its proxy or its PAC script. It
takes an empty `HOME` or a relative `XDG_CONFIG_HOME`. How often that occurs I do not
know. From reading, not reproduced.

The test `kde_directories_end_with_the_users_own` covers a relative shared
directory and no relative or empty home.

Move: one function "an absolute directory from this variable, or none", used for
all three. Enforce: a small `AbsoluteDir` newtype that `config_dirs` is a `Vec` of,
so a relative path cannot be stored, plus two rows in that test.

### A2. [bug] WPAD takes the first `search`/`domain` line of `resolv.conf`, the system takes the last

`fqdn` in `pac/wpad.rs` uses `find_map` over the lines. `resolv.conf(5)`: "If
there are multiple search directives, only the search list from the last instance
is used", and `domain` is another name for the same directive. On a host with two
such lines, discovery asks `http://wpad.<other domain>/wpad.dat`: another
organisation's name, over plain HTTP, for a script that decides where traffic goes.
`docs/proxy-discovery.md` ("the first `search` or `domain` entry") can be read as
the first name of the list or as the first line, so it hides the difference.
The per-process override `LOCALDOMAIN` is not looked at either, which is fine if the
doc says so.

Enforce: a test row in `a_domain_that_cannot_be_read_is_an_error` with two lines.

### A3. [bug] `nmcli`'s terse escaping is undone in two places, by two rules

`network_manager` in `system/posix.rs` drops the backslash before any character.
`leased` in `pac/wpad.rs` does `value.replace("\\:", ":")` and leaves `\\`
doubled. nmcli escapes both `:` and `\` in terse output, as the comment in `posix.rs`
says. A leased location with a backslash in it reaches `fetchable` in another
spelling than the network leased. The value is rarely such, but this is the one
rule of the helper's output, written twice and already diverged.

Move: one `nmcli::unescape`, best in a module that owns everything about that
program: field lists, exit codes 1 and 8, `--` for "nothing", escaping.
Enforce: by placement (the helper's `run` private to that module), not by a lint.

### A4. A script server that answers 404 is "unreachable" on Windows and an error elsewhere, and no document says so

For a **named** script:

- Boa: any status but 200 is `PacFetchFailure::Refused`, an error (`fetch`,
  `load_named` in `pac/script.rs`).
- macOS: an error; the test `a_status_that_refuses_is_an_error` pins it.
- Windows: `ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT` is `Pac::Unreachable`, and the
  comment in `system/winhttp.rs` says that "12167 covers a server that answers with
  404 as well".

Under the default `PacFailure::NextSource`, a mistyped path in the PAC URL therefore
means manual proxies and then **direct** on Windows, and a refusal on the other two.
"How the engines differ" in `docs/proxy-discovery.md` lists redirects as
indistinguishable for WinHTTP and is silent about refusals. The API may leave no
choice; then it is a doc fix and a sentence at `PacFailure::Error`. The three
classifications of "no way to a script" (`judge` in `pac/script.rs`, `unreachable`
in `system/native_pac.rs`, `failed` in `winhttp.rs`) have no common table to compare
them with. Enforce: only a CI fixture with a 404 on each system could; there is none
for WinHTTP (`.github/workflows/windows.yml` says so).

---

## B. One value, one owner

### B1. Two resolvers of the proxy variables in one process, with opposite precedence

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

### B2. The CGI rule is stated twice

`environment` in `resolver.rs` (name equals `HTTP_PROXY`, `REQUEST_METHOD` present,
case by platform) and `kde` in `system/posix.rs` (any name that starts with `HTTP_`,
case-sensitive). They agree in effect today, since none of the other variables starts
with `HTTP_`. A fourth variable such as `HTTP2_PROXY`, or CGI on another platform,
would have to be added in both. The same pair also states "the first of two variables
with one name counts" three times: `find`, `get` in `from_vars`, and the `.rev()`
before the collect.

Move: one `EnvironmentSnapshot` type (made once from `vars_os` or from
`ResolverBuilder::environment`) with `get(name)`, `from_request_header(name)` and the
empty rule. It would also be the place for A1. Enforce: a text rule that
`REQUEST_METHOD` and `"HTTP_` appear in that file only.

### B3. Host names are normalised by four rules, and one of them fails without a word

- `host::parse_host`: IDNA, IPv4 shorthand, one trailing dot, 253/63 limits.
- `bypass::parse_place` and `idna`: IDNA, one trailing dot, brackets, no length limit.
- `wpad::domains`: IDNA, all trailing and leading dots, its own 253/63 limits.
- `LoginPolicy::new` in `auth/policy.rs`: lower case, all trailing dots, nothing else.

`LoginPolicy` is the diverged one. The proxy's host is compared in its normalised form,
so these entries never match and nobody is told: `bücher.corp` (the proxy is
`xn--...`), `[::1]`, `0:0:0:0:0:0:0:1`, `127.1`, and `proxy.corp:8080`. The policy is
closed by default, so it fails safe: NTLM is silently not used, and the
credentials of the URL are then sent as preemptive **Basic**, over plain HTTP too
(`docs/proxy-discovery.md`, "Negotiate and NTLM"). So the typo in the policy does not
just turn a login off, it downgrades it.

Move: `LoginPolicy::new` parses with `host::parse_host` and `HostPattern`, and returns
an error for an entry that is no host. Enforce: `HostPattern` with a private
constructor that takes a `url::Host`, so that no unnormalised string can be a pattern;
the DNS limits as one function in `host.rs`, used by `wpad`. `parse_entry` in
`pac/mod.rs` adds a fifth bound (300 characters), and straumr-sftp (`ssh.rs`) a sixth.

### B4. The same Windows error codes, and the same question, in two crates

`lookup_broke` in `pac/script.rs` has `10024 | 10055` (WSAEMFILE, WSAENOBUFS);
`os::EXHAUSTED` in straumr-http's `socket/connect.rs` has the same two, behind
`DialError::lookup`. Both decide "did the lookup fail on this side?". On Unix they
already differ: here every raw code counts, there three. The PAC engine also has its own
`to_socket_addrs` on its own 16 threads (`DNS_WORKERS`) beside straumr-http's `DnsPool`,
whose shared default is 16 too. One process can thus have 32 blocked resolver threads
under two limits of the same size with no common owner.

Move: `resolve` in `pac/script.rs` asks `DialError::lookup` and matches `Local`.
Whether it can share `DnsPool` is a design question: it fails at once without a permit
where the pool waits.

### B5. Two constants called `FILE_READERS`, and a rationale that three of its siblings contradict

`tuning.rs`: `FILE_READERS` = 64 with "Each holds a thread, also when it was given up.
Well above `LOOKUP_CAPACITY`"; `CF_EVALUATIONS` = 256 with the same reason. But
`pac::FILE_READERS`, `HELPER_READERS` and `SETTINGS_READERS` are 16, which **is**
`LOOKUP_CAPACITY`. A held helper keeps a permit in just the same way. Sixteen stuck
`gsettings` (home directory on a dead file server) and every later settings read in
the process fails with `ReaderCapacity`, while sixteen stuck `kioslaverc` reads
leave 48.

`FILE_READERS` also sizes two separate semaphores (`KDE_READS`, `HOST_READS`), which
only the comment says.

Enforce: `const _: () = assert!(HELPER_READERS > LOOKUP_CAPACITY)` and so on beside
the constants, as straumr-tls does in its `limits.rs`. That turns the prose into a
check and decides which of the numbers is wrong.

### B6. 407, header names and schemes spelled at the site

`straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED` is used in
`handshake/connect.rs` and `auth/attempt.rs`; the literal 407 in `forward.rs` (six
times), `http.rs` and `auth/verdict.rs`. `"proxy-authenticate"` twice in
`connect.rs`; `"Proxy-Authorization"` once in production. `"basic"` and `"digest"` in
`challenge.rs` and `digest.rs` beside `LoginScheme::name` for the other two.
`"http"`/`"https"` as text in `http.rs` (`transport`) and `Target::native_pac_url`,
where `WebScheme` exists. `"FindProxyForURL"` twice in `pac/script.rs`: the entry point
that is called and the text that `load_guessed` searches for, which have to be equal.
`wpad.dat` in `pac/wpad.rs` and `system/native_pac.rs` (two different rules, so a
common constant would only be the file name).

Enforce: a `[[textlint]]` for `\b407\b` with `region = "code"`, `test_code = "skip"`
over this crate, as `tls-codepoint-owner` does for TLS.

### B7. Defaults and limits are copied into prose in four places

`tuning.rs` owns the numbers. They are repeated in rustdoc ("9 seconds by default",
"3 seconds by default", "one minute", "30 seconds", "60 seconds", "more than 1 MiB"
at `SettingsFileFailure::TooLong`), in `docs/proxy-discovery.md` (20,000,000 loops,
recursion 400, 32 lookups, 1 MiB three times, 1,024, 64, 300 s, 4 addresses, 2/4/8 s),
in `docs/timeouts-and-errors.md` and in the README. "9 s" is moreover derived
(`DEFAULT_CONNECT_TIMEOUT` minus `CONNECT_MARGIN`), so a change in **straumr-http**
makes three texts here wrong. All agree today as far as I compared them.

Enforce: this is checkable. A script in `scripts/` that reads the constants and looks
for them in the docs' tables, or a test in this crate that includes
`docs/timeouts-and-errors.md` and asserts the rows. Else drop the numbers from
rustdoc and link to the table.

### B8. Whether there is a PAC engine is written three times (kept in step)

`Engine::AVAILABLE` (a `cfg!`), the `#[cfg]` arms of `Engine::evaluate`, and the
text of `Error::MissingEngine` ("the pac feature is off"). A wrong `AVAILABLE`
would pool connections across paths that a script tells apart. The tests
`an_engine_is_missing_only_where_there_is_none` and the `proxy-without-pac` check in
`brokkr.toml` hold the first two together, on Linux and in CI. That is an answered
duplicate. One leftover: the message says "the settings name a PAC script", which is
wrong for `Resolver::pac_url` and `pac_script`, where the application did.

### B9. `clippy.toml` repeats the root's list, and only half of it is guarded

The copy of the root list is a forced duplicate and `scripts/check_workspace.py`
compares it. But the reason that this file exists at all is its first two entries,
`Instant::now` and `SystemTime::now`, and nothing requires those: the script asks only
that the root's bans are **kept**. Whoever regenerates the file from the root loses the
clock rule of this crate, and the gate stays green. Either the script lists what a
crate's own file must add, or the clock ban moves to the root with exceptions in the
crates that own clocks, which would also drop the duplicate.

Two small ones beside it: `#![deny(..., clippy::disallowed_methods)]` in `lib.rs`
repeats what `[workspace.lints.clippy]` denies already; and `wall_now` in `tuning.rs`
has an `#[allow]`, where `docs/lints.md` asks for `#[expect]`.

---

## C. Values nobody can find, change or trust

### C1. The set of tunables has no single answer

`tuning.rs` looks like it, and is not:

- `Limits::default()` in `handshake.rs`: 16 KiB per head, 128 KiB in all, 6 login
  requests, and 65,536 header fields inside `Limits::new`.
- `HANDSHAKE_READ_SIZE` in `handshake.rs`.
- The first step and the doubling of the login backoff: `Duration::from_secs(1 <<
  doubts.min(63))` in `Permit::drop` (`logins.rs`). `LOGIN_BACKOFF` in `tuning.rs` is
  its maximum only.
- `PacTuning::default()` has its five numbers inline, below the constants.
- `Meter::POLL`, `FIRST`, `WIDEST` in `bypass.rs`; 300 in `parse_entry`.

And `tuning.rs` holds things that are no tunables: `wall_now`, `answer`, `NoAnswer`.

For whoever tunes from outside: `with_limits` and `Limits` appear in no document and
not in the README. `ResolverBuilder::refresh` (60 s) and `with_socks_addresses` (4) are
missing from the table in `docs/timeouts-and-errors.md` that its siblings are in. The
process-wide capacities (16 lookups, 4 per resolver, 16 DNS workers, 64 script workers
with 16 MiB of stack each, 16 helpers) can be neither changed nor found, though
running into one is a public error (`ReaderCapacity`, `WorkerCapacity`,
`LoginCapacity`).

Enforce: a text rule like `tls-limits-owner` (`^(?:pub(?:\([a-z]+\))? )?const [A-Z_]+:
(usize|u32|u64|Duration)` outside `tuning.rs`, with exceptions for wire constants), and
the table test of B7 for completeness.

### C2. `pac_timeout` is not only about PAC

It bounds every settings read: `gsettings`, `nmcli`, `kioslaverc`, `SCDynamicStore`
(`Resolver::allowance`), also for machines without a script. The rustdoc says so in
its first sentence. `docs/timeouts-and-errors.md` says "Time to fetch or evaluate a
PAC/route lookup". Someone whose log says `nmcli: did not finish within the deadline`
will not look for a knob called PAC. Rename to `lookup_timeout`.

### C3. Knobs that are accepted and do nothing

`ResolverBuilder` takes everything and decides in `build`, without a word:

- `settings_reader`, `refresh`, `settings_failure_ttl`, `pac_failure`, when any proxy
  variable is set, or when `settings` is given too (which wins over the reader).
- `settings_reader` with `system(false)`: ignored. `settings` with `system(false)`:
  used. The two ways to inject settings answer the same switch differently.
- `pac_tuning`: ignored on macOS altogether (`let _ = (clock, tuning)` in
  `Engine::new`), and on Windows it reaches only scripts given as text.
- `pac_auto_logon`: does nothing outside Windows, for scripts run by Boa on Windows
  either.
- `PacScript::with_runtime` takes a whole `PacTuning`, of which `script_ttl` and
  `failure_ttl` mean nothing there.
- `login(Proxy)` keeps the credentials and **drops the header fields**:
  `ConfiguredLogins::add` stores `(address, credentials)`. A proxy made with
  `.with_header("Proxy-Authorization", ...)`, which `docs/proxy-discovery.md` describes
  as the override for every built-in login, is accepted as the login of a discovered
  proxy and never sent. An entry without credentials is kept as well and hides a later
  one for the same address.

And one across the crates: under `HttpConnector`, `straumr_http::Config::resolver`,
`ClientLimits::attempt_delay` and `ClientLimits::dns` are ignored
(`connect_until` in `http.rs` names them `_`), also for a direct route. `dial` in
straumr-http then uses its fixed `DEFAULT_ATTEMPT_DELAY` and the shared DNS pool. The
trait says that "custom connectors own their DNS policy", but `Config::resolver` says
"for direct connections", and a direct route through this connector is one. An
application that pins its DNS there and then adds proxy support loses the pin silently.

Enforce: types. A builder that has `settings(Source)` with an enum (system, given,
reader, none) cannot hold two. `login` could take `(ProxyAddress, Credentials)`. The
connector could pass resolver, delay and pool on to `SystemNetwork`, whose place it
is; otherwise `BlockingClient` could refuse the combination, for which `Connector`
would have to say what it honours.

### C4. Nothing is validated, where the HTTP client validates everything

`straumr_http::Config::validate` refuses a zero `connect_timeout` and names the
setting. Here `with_timeout(ZERO)`, `pac_timeout(ZERO)` and zeros in `PacTuning` are
taken, and every connection fails with `Timeout { step: Routes }`, a full limit or a
deadline. `Resolver::routes(vec![])` fails at the first connection
(`EmptyRouteList`), `Resolver::pac_url("htp:/typo")` at the first lookup
(`PacFetchFailure::Location`), although `Resolver::explicit` returns a `Result` for
its strings at once. A keepalive that the system does not take fails each dial, as a
local failure, so no other route is tried.

`ResolverBuilder::build()` cannot fail by design (a bad variable must fail its targets,
not the program), and `invalid_environment_variables()` is the check for startup. But
that asks about three variables only. It does not say that entries of `NO_PROXY` were
skipped (a second method does), nor anything about the settings of the system, whose
own skipped exceptions are only at `settings()?.bypass.skipped()`. There is no one call
"tell me all that is wrong with this configuration", which is what a program would run
at boot.

Move: `try_build`/`validate` returning a list of typed problems: variables, skipped
entries, unusable URL, zero limits, knobs without effect (C3), and optionally one
settings read. Enforce: `NonZeroDuration` from straumr-time in the signatures, and a
non-empty route list as a type.

### C5. A shorter HTTP connect timeout quietly turns off the memory of dead proxies

`marks_down` needs `TimeLimit::Connector` for a timeout, and `within` gives that only
if the connector's 9 s end before the caller's time. The 9 s are made to fit
straumr-http's **default** of 10 s. Whoever sets `connect_timeout` to 5 s, or
straumr-ws' `with_timeout` below 9 s, and does not know to change
`ProxyConnector::with_timeout` too, gets `TimeLimit::Caller` for every silent proxy.
None is ever marked down, and each new connection spends its share of the time on
the dead one again. The same happens at the defaults to a request that waited more
than a second for its place in the pool. `docs/proxy-discovery.md` lists "a shorter
caller deadline expired" among what does not mark down, not that an ordinary
setting makes that permanent.

Move: `HttpConnector` could derive its limit from the time that it is given less
`CONNECT_MARGIN`, so that the relation holds for every value and not for one pair of
constants. Enforce: a test in the family crate that dials a silent proxy with a 5 s
client and asserts the order of the next attempt.

### C6. The effective configuration cannot be shown

`Debug` of `ProxyConnector`, `Resolver`, `ProxyConfig`, `ResolverBuilder` (none) and
`Bypass` print `(..)`, and there are no getters for the timeouts, backoff, TTLs,
limits or policy. `straumr_http::Config` prints every tunable and hides only what can
be a secret. So a support log can say what the client was set to and not what the
connector under it was. `Origin` is available through `settings()`, which can start
programs.

### C7. Fetching a script over HTTPS trusts what cannot be changed

`fetch` in `pac/script.rs` builds its own `ProxyConnector` with `TlsPolicy::default()`,
no user agent, 3 redirects. A PAC server with a certificate of the company's own CA
fails on Linux, whatever `with_proxy_tls` and `with_origin_tls` say, and the only ways
out are a `settings_reader` that fetches the text itself, or a build with
`native-roots`. The doc says that the two do not apply. There is no setting that does.
A fetcher that can be injected (`ResolverBuilder::pac_tls`, or a `Network` for it,
which `Network`'s rustdoc rules out for the resolver) would also spare the tests their
servers. In the same function every time limit of `Config` is turned off one by one; a
limit that straumr-http adds would be on here. `Config::without_limits()` there would own
that list.

---

## D. The diagnostic channel

The channel itself is respected: no print in production code, no `log` or `tracing`,
and the textlint `diagnostic-facade-owner` holds that. What goes through it is the
problem.

### D1. A failure to find the routes is reported by nobody

`ProxyConnector::open` reports `ProxyRouteFailed` in the loop over the routes. If the
**lookup** fails, it returns before that. So these reach the caller as an error and the
observer not at all: a PAC script that cannot be fetched, throws, is quarantined; a
malformed variable; unreadable system settings; the time running out while choosing a
route. They are the failures an operator can do something about. Both failures after the
route are missing too: the origin's TLS in `HttpConnector::transport`, and a forwarded
407.

Two variants of `ProxyRouteFailure` are therefore dead: `Lookup` (its own rustdoc
says that "route attempts do not produce them today") and `OriginTls`, since
`Error::OriginTls` is made only in `http.rs`, behind `open`. `route_failure` maps
eleven errors to `Lookup` that never get there. Whoever reads the enum believes that
lookups are covered.

Move: an event `ProxyLookupFailed { cause }` from the one place that has the error,
or report in `ProxyConnector::report`, which sees every outcome once already.

### D2. Levels

`Event::level` in straumr-diagnostics ends in `_ => Level::Debug`, so this crate's
events are all debug but `ProxyPacFallback`. At `Warn`, the usual level in production,
nobody hears of:

- `ProxyPasswordRefused`: the password is wrong and is not sent any more.
- `ProxySettingsRefreshed { succeeded: false }`: every target fails for 30 s.
- `ProxyPacWorkerQuarantined`: the script hangs, and lookups fail for 30 s.
- `ProxyBypassEntrySkipped`: internal hosts go to the proxy because of a typo.
- `ProxyMarkedDown`.

while `HttpPingTimeout` and `TlsBundledRootsSkipped`, which are of the same class or
below, are warnings. Enforce: drop the wildcard arm, so that a new event does not
compile without a decision.

### D3. Events that omit what one would need

No event of this crate says which proxy, which program, which entry or which source.
Host names are ruled out by the crate's promise ("no URLs"), but typed fields are not:

- `ProxySettingsHelperMissing`: gsettings or nmcli? `SettingsHelper` is an enum.
- `ProxyBypassEntrySkipped`: which list (variable or system) and the index of the
  entry. `TlsExtraRootRejected` has an index.
- `ProxySettingsRefreshed { succeeded: false }`: no cause and no origin.
- `ProxyPasswordBackoff`: not for how long; the quarantine neither.
- `ProxyMarkedDown` and `ProxyRouteFailed`: the scheme, and the route's index and
  count. With two proxies the log cannot tell a dead one from two.

### D4. One name for two events, and a name for the opposite

- `ProxyWpadCandidateFailed` is sent when a candidate is known to have **no** script,
  which is the normal way on. If a candidate really fails, which ends the search and
  fails the lookup, nothing is sent (`search` in `pac/script.rs`).
- `ProxyDiscoveryUnavailable` stands for "this network has no script" and for "this
  build has no engine" (`Inner::system`). The second is permanent, a matter of the
  build, and repeated at every connection.
- `ProxyPasswordRefused` is also sent for `LoginVerdict::Exhausted`, of which
  `reference/error-model.md` says that it "says less than a refusal".

### D5. Per lookup instead of per change

`ProxySystemSettingsSelected` goes out in `select` for each connection, also when the
settings say direct and when nothing changed. The news is a change of origin, or of
"has a script". There is no event when a proxy that was down answers again
(`DownList::recovered`), although every success calls it, nor when a connection was made
by a later route.

### D6. Silent degradations with no event at all

- A helper that exits non-zero counts as "nothing to read" (`run` in
  `system/process.rs`). `gsettings` that cannot reach its backend then means: no proxy,
  go direct. Documented, but nothing marks the moment. The missing program has an event,
  the failing one has not.
- A DNS lookup in a script that times out or finds no worker is an empty answer to the
  script (`resolve`, `fell_short`) and is remembered as that for `dns_ttl`.
  `isResolvable(host)` is then false for 30 s and a common script says `DIRECT`:
  traffic goes past the proxy because DNS was slow. During the **load** the `shortage`
  is examined and the result is `ScriptFailure::Limit`; during a **call** nobody looks at
  the same field. Browsers do the same, but at least an event is owed, and the
  remembered time for "not known" should not be that for "does not exist".
- `alert()` is thrown away, and what a script throws is dropped (`work`) since it can
  quote the URL. That leaves "the script failed" for a script of a few hundred lines.
  Line and column are numbers, which rule 6 of the error model allows.

---

## E. Errors

### E1. The wrong variable is named

`InvalidEnvironment(ProxyVariable)` displays `HTTPS_PROXY` also if `https_proxy` was
read. `get` knows which spelling won and does not say. The worst case is CGI: there
`HTTP_PROXY` is ignored by rule and `http_proxy` is what was malformed, and the message
points to the variable that the request's sender controls and that was not used. The
rustdoc of `invalid_environment_variables` promises "only the selected variable for each
slot". Move: `ProxyVariable` carries the spelling, a `&'static str` out of six.

### E2. `Resolver::explicit` does not say which field

Three strings are parsed with one `?`, and what arrives is `invalid proxy port`. The
environment path has a variant for exactly this. Likewise `skipped_bypass_entries`
gives strings without a source.

### E3. PAC and WPAD failures shed their numbers

`PacFailureCause` and everything in it is `Copy`, so nothing can be kept:

- `PacFetchFailure::Refused`: `FetchFailure::Status` has the status and the `From`
  drops it. A 403 from a captive portal and a 503 look the same. Rule 6 allows numbers.
- `PacFetchFailure::Failed`: covers a TLS failure, a content coding, a broken body.
  `docs/proxy-discovery.md` tells people to look for a "mismatched certificate" on
  wildcard DNS, and the error does not say certificate. `Error::tls()` is `None`.
- `FileUnreadable`: not found, or not permitted?
- `WpadFailure::Lease`: `Err(_)` in `leases` drops program, exit code and I/O error,
  which the same helper gives in full as `SettingsProgram` when it reads settings.
  `Domain`: which of three files, and why.
- For discovery, whether it was the lease or which guess that ended the search.

`reference/error-model.md` rule 7 ("a cause survives until the caller has it") is what
this breaks. Move: an `Arc`ed cause, as `Error::SystemRead` has.

### E4. The same failure kept by one reader and dropped by the next

A thread that could not be started: `SettingsProgramFailure::WorkerStart(io::Error)`,
`SettingsFileFailure::WorkerStart(io::Error)`, but `MacOsSettingsFailure::WorkerStart`,
`NativePacFailure::CfNetworkThread`, `ScriptFailure::WorkerStart` without, and
`WpadFailure` calls it `Lease` or `Domain`. `Wait` and `ReadOutput` in
`system/process.rs` have an `io::Error` in hand and drop it. `Session::new` in
`system/winhttp.rs` returns `None` for three calls that each left an error code, so the
later `WinHttpStart` has none.

There are five enums with "deadline, stopped, no thread, capacity, unreadable" and five
sets of sentences for them. `Unanswered` and `Unread` in `aside.rs` are the common
core. If they were public (`ReadFailure`), each source would add its own part and the
mapping closures would go. Enforce: the type.

### E5. A WinHTTP session that fails once fails for good

`Engine::new` opens the session when a resolver is **built**, also for
`Resolver::direct()`, `routes` and `explicit`, which never ask a script. If that fails
(low resources at start), `session` stays `None` and each PAC lookup of that resolver is
`WinHttpStart` for its whole life. Move: `OnceLock` with retry, at the first script. A
code from `GetLastError` belongs into the error (E4).

### E6. Public variants that cannot arrive

`Error::NativePac`: `Engine::evaluate` maps every one to `PacLookup` through
`Source::native_error`, and there is no public way to an engine besides. `Error::Script`
arrives from `PacScript` and `parse_pac_result` only. The rustdoc of both presents them
as results of a lookup, and `route_failure`, `http_kind`, `io_kind` and `Display` carry
arms for them. `ScriptFailure::Stopped` is returned behind a `let ... else` that
the lines above it have made impossible. Two private helpers would do where the enum is
used as an intermediate.

---

## F. Policy invented per call site

### F1. "This says nothing about the source" is remembered in one cache and not in the other

`Loaded::on` in `pac/script.rs` turns `ReaderCapacity`, and a deadline that something
else had used up, into `Hurried`, which is not kept: "Neither says anything about the
script, so whoever asks next tries again". `Resolver::settings_with` keeps **every**
error for `settings_failure_ttl`, `ReaderCapacity` and `WorkerStart` included. One
moment without a thread fails all system-proxied connections for 30 s.

Inside `on` the rule has holes too: `ScriptFailure::WorkerCapacity` and `WorkerStart`
are the same kind of event and are kept for `failure_ttl`, as are a `WorkerStart` that
`leases` has renamed `Lease`, and `Limit`, whose rustdoc says "whether it works is not
known".

Move: `fn is_about_the_source(&self) -> bool` on the failure types, exhaustive, asked by
both caches. Enforce: the exhaustive match.

### F2. Secrets are wiped on one platform and by one reader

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

### F3. The snapshot for KDE keeps the whole environment

`DesktopEnvironment::variables` copies **every** variable of the process into the
default resolver of every Unix program, for as long as that lives: API keys, tokens,
all of it, wiped at the end. It is needed only if KDE is consulted and `kioslaverc` is
in mode 4, and then for five names. On a machine where `XDG_CURRENT_DESKTOP` names
another desktop, `choose` never asks KDE, and that is known at construction. Move: keep
none in that case. Better still, look the names up at the read in the environment that
the application handed in, or keep only variables that parse as a proxy or list.

### F4. Trimming of script locations

`Resolver::pac_url`, GNOME and macOS trim the location. Windows filters by the trimmed
text and keeps the untrimmed one (`wininet::settings`). One constructor
`PacSource::location(&str) -> PacSource`, which also decides about blank, would replace
four versions of "blank is unreadable, or absent".

### F5. Permission to wait

Some limits refuse at once (`KDE_READS`, `READERS`, `HOST_READS`, `FILE_READS`,
`DNS_LOOKUPS`, `EVALUATIONS` and `READS` on macOS, `SCRIPT_WORKERS`), others wait (`LOOKUPS`, the resolver's
places, turns). The reason is given once, at `aside`, and is right. But the pattern
"check `end`, take a permit or fail with this enum's `ReaderCapacity`, move the permit
into the closure, map `Unanswered`" is written out seven times, and `aside` can only ask
its callers in prose to do it. Move: `aside(end, &'static Semaphore, work)` with
`Unanswered::Capacity`, so that no caller can forget the bound. Enforce: that signature.

---

## G. Ambient dependencies

### G1. The date functions of a script read the system's clock and time zone, past the ban on both

`prelude.js` uses `new Date()`, Boa takes `SystemTime::now` and `localtime_r`. So
`timeRange`, `dateRange` and `weekdayRange` cannot be tested except with ranges that
are always true, and that is what `functions()` does: `timeRange(0, 23)`,
`weekdayRange('SUN', 'SAT')`. Whether `timeRange(9, 17)` ends at 17:59:59, wrap-around
and `GMT`, which the head of `prelude.js` promises, no test here checks. The clippy ban
on `SystemTime::now` does not see into Boa. If the offset cannot be found, Boa takes 0
without a word, so a script with office hours goes by UTC. In a container without
`TZ` or zone data it is UTC as well.

`Ntlm::with_sources` shows how this crate injects wall time elsewhere. Boa's `Context`
takes a clock and host hooks when it is built. Move: a wall clock in `Runtime` beside the
monotonic one, passed to both. The variable `__clock` in the prelude is a hook for just that,
and nothing uses it. The names with `__` are also global, so a script can overwrite them; that
harms only itself.

### G2. `SystemSettings::read` and the helpers read the environment again

`build()` takes a snapshot; `SystemSettings::read` (public) reads `vars_os` anew; and
`gsettings` and `nmcli` inherit the environment of the process **at the time they are
started**, up to minutes later and again at each refresh. So one resolver can choose the
desktop by one environment and ask it in another. The doc says that the helpers get the
application's environment, not that it is the later one. For
`ResolverBuilder::environment` that is a stated limitation, whose only way out is to
replace the reader altogether. Move: the snapshot type of B2 with an "inherit" flag,
passed to `Command`.

### G3. Nothing between "real program" and "no reader"

`run` can only start what is on `PATH`. The tests get there with
`SettingsHelper::Test(&'static str)`, a `#[cfg(test)]` variant inside a **public** enum.
What `read` in `posix.rs` does with two active connections, a missing helper or an exit
code is therefore untested: the parsers are, the sequence is not. A
`trait Helpers { fn run(...) }` handed to `read` would do, and the variant could go.

### G4. A real sleep under an injected clock

`supervise` in `system/process.rs` polls the child each millisecond with
`thread::sleep(HELPER_POLL.min(end.left()))`, on a thread of its own, for as long as the
program lives after closing its output. Under a clock that stands still that is 1,000
wake-ups a second until the child goes. `Child::wait` on the supervising thread with the kill
from the waiting one, or `pidfd`/`kqueue` through rustix, would end the polling.

---

## H. Shared state and locks

### H1. Two writers of one attempt, kept apart by a comment

`Attempt` in `connector.rs` has `waiting: AtomicU8` and `step: Mutex<ConnectStep>`.
`change`, `peer` and `network` load and then store. "Two threads never write at the same
time: a `Network` is heard under the lock of its `Term`, and the attempt writes nothing
itself during one". True today as far as I can follow: `lookup` and `dial` drop the term
before going on. But it rests on every future caller of `start` doing the same, and
`admit` writes the pair in two steps. The result decides whether traffic may go to the
next route, direct included.

Move: one `Mutex<Waiting { phase, step }>` with the transitions as methods, or
`fetch_update`. The states exist twice as well: the `u8` constants `LOCAL`, `NETWORK`,
`LATE`, `PARTIAL` with their odd order, and the enum `Phase`. `ProgressMark::get` maps
discriminants back by hand and ends in `unreachable!`. Enforce: the enum inside the
mutex makes the lost update impossible.

### H2. A lock held across a blocking wait

`PacScript::find_with_budget` holds the `std::sync::Mutex` of the worker while it waits
in `answer` for up to the whole PAC timeout, and in `start` for the load. The comment
says that the caller has the turn, so nobody waits. Both callers do take it, by
convention: `find_on` drops nothing and `find_proxy` holds `_turn`. A third caller would
block an executor thread. Enforce: let the turn guard **own** the worker (an
`async_lock::Mutex<Worker>` whose guard is the claim), so there is no second lock.

`resolve` in the same file keeps `NAMES` mutably borrowed while it waits for DNS and
then calls the application's clock. It is a thread-local, so only a clock that itself runs a
script on this thread could meet it.

### H3. Whether an entry is in use is read from reference counts

`Entry::is_needed` (`Arc::strong_count(self) > 1 || strong_count(&self.nonces) > 1`) and
`Cache::entry` (`Arc::get_mut(entry).is_none()`, `strong_count == 1`) decide by them
whether to forget a refused login or a script. They are asked under the lock of the list,
which is what makes it sound, and the comments say so. A `Weak`, or a clone kept for a
debug field, would silently change what is evicted. Noted, not urgent: a test pins the
logins.

---

## I. Growth

### I1. One `nmcli` for each active connection, inside three seconds

`read` in `system/posix.rs` starts `nmcli ... connection show UUID` for every active
connection, one after another, each with two threads. NetworkManager lists bridges and
virtual interfaces as active connections, so a container host can have dozens. If they
take more than the 3 s of `pac_timeout` together, the settings read is
`SettingsProgram { Nmcli, Deadline }`, which fails **every** target and is kept for
30 s; then it starts again. A machine without any proxy loses its connections because
of a proxy lookup. Move: one call for all UUIDs, and no reading beyond the first match.
Check with the nmcli at hand that it takes several.

### I2. The routes of a script's answer are not counted

`parse_pac_result` and `collect` take as many entries as the answer has. Each lookup
clones them all, and `Plan::share` divides the remaining time by their number: a script
that returns 500 entries gives each route 18 ms, so none can work. Browsers have no hard
limit either, but the first N would be tried with useful time. `SOCKS_ADDRESSES` is the
same idea for origins.

### I3. 1,024 refused logins are for ever

The table never forgets a refusal, on purpose. An application that rotates credentials
(a token as the proxy password, a login per tenant) fills it with refusals, and after
that **new** logins fail with `LoginCapacity` until `clear_refusals()`, which also makes
all the refused ones go out again. There is no event when it fills up, no count to
look at, and no way to forget one login. A `clear_refusal(&Proxy)` and a counter would
help.

### I4. Threads left behind are bounded, but anonymous

Every place has its semaphore. But `aside` starts its threads without a name
(`thread::Builder::new()`), so a process with 60 threads stuck in `open` on a dead mount
shows 60 times the name of the program. The PAC worker has one (`straumr-pac`). Give
`aside` a `&'static str`.

---

## J. No longer load-bearing

- `ProxyRouteFailure::{Lookup, OriginTls}` (D1), `Error::NativePac` as something a caller
  can meet, `ScriptFailure::Stopped` (E6).
- `__clock` in `prelude.js`: a seam with one value (G1). The `NOTICE` says that the file
  is unchanged from upstream, so removing it costs that sentence.
- `Err(Error::Invalid(TargetHost))` at the end of `via_proxy` and `EmptyRouteList` at the
  end of `open` cannot be reached: the lists are not empty. The second returns a wrong
  setting for what would be a bug here. A non-empty list type (C4) removes both.
- `# drop(page);` in the README's first example hides a line that does nothing.
- `Vocabulary::Curl` is alive but misnamed: it is the vocabulary of the variables, of
  `Proxy::parse` and of every prefixed URL.

---

## K. Where it assumes it runs

- **The BSDs have no WPAD domain.** `fqdn` reads `/proc/sys/kernel/hostname`, then
  `/etc/hostname`. To my knowledge FreeBSD, NetBSD and OpenBSD normally have
  neither. The result is "no name", so the search ends as "this network has no
  script" and the lookup goes on to direct. The doc offers this for "other Unix systems".
  `rustix::system::uname().nodename()` answers on all of them and in another UTS
  namespace, without a file, a thread or a permit. `rustix` is in the workspace, though not
  yet a dependency of this crate.
- **The C.UTF-8 locale.** `run_unless` sets `LC_ALL=C.UTF-8`, and its comment says what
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

---

## L. Structure

### L1. One predicate, eight times, and another, twenty-six times

`any(all(unix, any(test, not(target_os = "macos"))), all(feature = "pac", any(test,
not(any(windows, target_os = "macos")))))` stands on `HELPER_POLL`, `HELPER_OUTPUT`,
`HELPER_READERS`, `SettingsHelper::command`, `system::process`, and three items in
`aside.rs`. `FILE_READERS` and `FILE_BYTES` have a near twin with another first arm.
`any(test, not(any(windows, target_os = "macos")))` stands on nearly every item of the
fetching half of `pac/script.rs`. Nobody can review these, and the sweeps `windows` and
`macos` that would notice a wrong one run by hand.

Move: split `pac/script.rs` (2,264 lines) into `pac/engine.rs` (Boa, host functions,
budget), `pac/cache.rs` and `pac/fetch.rs` with one `#[cfg]` on the `mod` line; put the
helper constants into `system/process.rs`' module under its one `cfg`. `tuning.rs` can
then name them through nested modules, as it does with `pac`. Enforce: a text rule that a
`cfg` with `target_os` may stand on `mod` lines only, in `pac/`.

### L2. `connector.rs` holds four things

The route loop and its evidence (`Attempt`, `Reach`, `Phase`, `marks_down`,
`fallback`), the observed stream (`Heard`, `Wire`, `fault`), the stream types (`Tunnel`,
`BlockingTunnel`, six trait impls), and the diagnostic mapping. The first is the
security-relevant part (may traffic go to the next route?) and would profit from
standing alone: `marks_down` and `fallback` are two boolean functions over (error, reach,
phase, limit) whose whole table could be one `match` in one file, with the doc's lists
"Failover tries the next route" and "When a proxy is marked down" next to it.

### L3. Two streams that watch, called `Heard`

`connector::Heard` and `pac::script::Heard` both wrap a stream to learn whether the peer
ever said a word, with different rules about what counts as hanging up
(`Line::note` lists kinds, `fault` goes by a marker and `Truncated`). The second exists
since "the errors of HTTP do not say it". If `ConnectError` or the HTTP error told "no byte of a
response came", the wrapper in the PAC fetch would go. That is a question to straumr-http.

---

## M. Suggested order, if only a few are taken

1. A1, A2, A3: small and wrong today.
2. D1 with D2: without them the rest is invisible in the field.
3. The environment snapshot (A1, B2, E1, F3, G2) as one change.
4. `aside` with its semaphore and one public read failure (E4, F1, F5, I4) as one change.
5. The builder (C3, C4) and `LoginPolicy` (B3), since they change public signatures and
   are cheapest before the first release.
