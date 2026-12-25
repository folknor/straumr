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

## EDGE-002 - The CGI rule is stated twice

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`environment` in `resolver.rs` (name equals `HTTP_PROXY`, `REQUEST_METHOD` present,
case by platform) and `kde` in `system/posix.rs` (any name that starts with `HTTP_`,
case-sensitive). They agree in effect today, since none of the other variables starts
with `HTTP_`. A fourth variable such as `HTTP2_PROXY`, or CGI on another platform,
would have to be added in both. The same pair also states "the first of two variables
with one name counts" three times: `find`, `get` in `from_vars`, and the `.rev()`
before the collect.

Move: one `EnvironmentSnapshot` type (made once from `vars_os` or from
`ResolverBuilder::environment`) with `get(name)`, `from_request_header(name)` and the
empty rule. It would also be the place for BUG-032. Enforce: a text rule that
`REQUEST_METHOD` and `"HTTP_` appear in that file only.

## EDGE-003 - Two constants called `FILE_READERS`, and a rationale that three of its siblings contradict

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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

## EDGE-004 - 407, header names and schemes are spelled at the site in the proxy crate

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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

## EDGE-005 - Whether there is a PAC engine is written three times (kept in step)

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`Engine::AVAILABLE` (a `cfg!`), the `#[cfg]` arms of `Engine::evaluate`, and the
text of `Error::MissingEngine` ("the pac feature is off"). A wrong `AVAILABLE`
would pool connections across paths that a script tells apart. The tests
`an_engine_is_missing_only_where_there_is_none` and the `proxy-without-pac` check in
`brokkr.toml` hold the first two together, on Linux and in CI. That is an answered
duplicate. One leftover: the message says "the settings name a PAC script", which is
wrong for `Resolver::pac_url` and `pac_script`, where the application did.

## EDGE-006 - The proxy crate's tunables have no single answer

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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
the table test of SHR-031 for completeness.

## EDGE-007 - `pac_timeout` is not only about PAC

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

It bounds every settings read: `gsettings`, `nmcli`, `kioslaverc`, `SCDynamicStore`
(`Resolver::allowance`), also for machines without a script. The rustdoc says so in
its first sentence. `docs/timeouts-and-errors.md` says "Time to fetch or evaluate a
PAC/route lookup". Someone whose log says `nmcli: did not finish within the deadline`
will not look for a knob called PAC. Rename to `lookup_timeout`.

## EDGE-008 - Knobs of the proxy resolver that are accepted and do nothing

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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


Enforce: types. A builder that has `settings(Source)` with an enum (system, given,
reader, none) cannot hold two. `login` could take `(ProxyAddress, Credentials)`. The
connector could pass resolver, delay and pool on to `SystemNetwork`, whose place it
is; otherwise `BlockingClient` could refuse the combination, for which `Connector`
would have to say what it honours.

## EDGE-009 - Nothing in the proxy configuration is validated, where the HTTP client validates everything

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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
entries, unusable URL, zero limits, knobs without effect (EDGE-008), and optionally one
settings read. Enforce: `NonZeroDuration` from straumr-time in the signatures, and a
non-empty route list as a type.

## EDGE-010 - The proxy crate's effective configuration cannot be shown

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`Debug` of `ProxyConnector`, `Resolver`, `ProxyConfig`, `ResolverBuilder` (none) and
`Bypass` print `(..)`, and there are no getters for the timeouts, backoff, TTLs,
limits or policy. `straumr_http::Config` prints every tunable and hides only what can
be a secret. So a support log can say what the client was set to and not what the
connector under it was. `Origin` is available through `settings()`, which can start
programs.

## EDGE-011 - Fetching a script over HTTPS trusts what cannot be changed

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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

## EDGE-012 - A failure to find the routes is reported by nobody

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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

## EDGE-013 - Proxy events omit what one would need

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

No event of this crate says which proxy, which program, which entry or which source.
Host names are ruled out by the crate's promise ("no URLs"), but typed fields are not:

- `ProxySettingsHelperMissing`: gsettings or nmcli? `SettingsHelper` is an enum.
- `ProxyBypassEntrySkipped`: which list (variable or system) and the index of the
  entry. `TlsExtraRootRejected` has an index.
- `ProxySettingsRefreshed { succeeded: false }`: no cause and no origin.
- `ProxyPasswordBackoff`: not for how long; the quarantine neither.
- `ProxyMarkedDown` and `ProxyRouteFailed`: the scheme, and the route's index and
  count. With two proxies the log cannot tell a dead one from two.

## EDGE-014 - Three proxy events have names that mislead

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

- `ProxyWpadCandidateFailed` is sent when a candidate is known to have **no** script,
  which is the normal way on. If a candidate really fails, which ends the search and
  fails the lookup, nothing is sent (`search` in `pac/script.rs`).
- `ProxyDiscoveryUnavailable` stands for "this network has no script" and for "this
  build has no engine" (`Inner::system`). The second is permanent, a matter of the
  build, and repeated at every connection.
- `ProxyPasswordRefused` is also sent for `LoginVerdict::Exhausted`, of which
  `reference/error-model.md` says that it "says less than a refusal".

## EDGE-015 - `ProxySystemSettingsSelected` is sent for each lookup and not for each change

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`ProxySystemSettingsSelected` goes out in `select` for each connection, also when the
settings say direct and when nothing changed. The news is a change of origin, or of
"has a script". There is no event when a proxy that was down answers again
(`DownList::recovered`), although every success calls it, nor when a connection was made
by a later route.

## EDGE-016 - Degradations in the proxy crate that have no event

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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

## EDGE-017 - `Resolver::explicit` does not say which field

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

Three strings are parsed with one `?`, and what arrives is `invalid proxy port`. The
environment path has a variant for exactly this. Likewise `skipped_bypass_entries`
gives strings without a source.

## EDGE-018 - PAC and WPAD failures shed their numbers

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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

## EDGE-019 - The same failure kept by one reader and dropped by the next

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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

## EDGE-020 - Public error variants of the proxy crate that cannot arrive

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`Error::NativePac`: `Engine::evaluate` maps every one to `PacLookup` through
`Source::native_error`, and there is no public way to an engine besides. `Error::Script`
arrives from `PacScript` and `parse_pac_result` only. The rustdoc of both presents them
as results of a lookup, and `route_failure`, `http_kind`, `io_kind` and `Display` carry
arms for them. `ScriptFailure::Stopped` is returned behind a `let ... else` that
the lines above it have made impossible. Two private helpers would do where the enum is
used as an intermediate.

## EDGE-021 - "This says nothing about the source" is remembered in one cache and not in the other

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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

## EDGE-023 - The snapshot for KDE keeps the whole environment

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`DesktopEnvironment::variables` copies **every** variable of the process into the
default resolver of every Unix program, for as long as that lives: API keys, tokens,
all of it, wiped at the end. It is needed only if KDE is consulted and `kioslaverc` is
in mode 4, and then for five names. On a machine where `XDG_CURRENT_DESKTOP` names
another desktop, `choose` never asks KDE, and that is known at construction. Move: keep
none in that case. Better still, look the names up at the read in the environment that
the application handed in, or keep only variables that parse as a proxy or list.

## EDGE-024 - The location of a proxy script is trimmed by four rules

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`Resolver::pac_url`, GNOME and macOS trim the location. Windows filters by the trimmed
text and keeps the untrimmed one (`wininet::settings`). One constructor
`PacSource::location(&str) -> PacSource`, which also decides about blank, would replace
four versions of "blank is unreadable, or absent".

## EDGE-025 - Taking a permit before a blocking read is written out seven times

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

Some limits refuse at once (`KDE_READS`, `READERS`, `HOST_READS`, `FILE_READS`,
`DNS_LOOKUPS`, `EVALUATIONS` and `READS` on macOS, `SCRIPT_WORKERS`), others wait (`LOOKUPS`, the resolver's
places, turns). The reason is given once, at `aside`, and is right. But the pattern
"check `end`, take a permit or fail with this enum's `ReaderCapacity`, move the permit
into the closure, map `Unanswered`" is written out seven times, and `aside` can only ask
its callers in prose to do it. Move: `aside(end, &'static Semaphore, work)` with
`Unanswered::Capacity`, so that no caller can forget the bound. Enforce: that signature.

## EDGE-026 - The date functions of a script read the system's clock and time zone, past the ban on both

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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

## EDGE-027 - `SystemSettings::read` and the helpers read the environment again

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`build()` takes a snapshot; `SystemSettings::read` (public) reads `vars_os` anew; and
`gsettings` and `nmcli` inherit the environment of the process **at the time they are
started**, up to minutes later and again at each refresh. So one resolver can choose the
desktop by one environment and ask it in another. The doc says that the helpers get the
application's environment, not that it is the later one. For
`ResolverBuilder::environment` that is a stated limitation, whose only way out is to
replace the reader altogether. Move: the snapshot type of EDGE-002 with an "inherit" flag,
passed to `Command`.

## EDGE-028 - The desktop readers cannot be tested between a real program and no reader

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`run` can only start what is on `PATH`. The tests get there with
`SettingsHelper::Test(&'static str)`, a `#[cfg(test)]` variant inside a **public** enum.
What `read` in `posix.rs` does with two active connections, a missing helper or an exit
code is therefore untested: the parsers are, the sequence is not. A
`trait Helpers { fn run(...) }` handed to `read` would do, and the variant could go.

## EDGE-029 - The helper's supervisor really sleeps under an injected clock

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`supervise` in `system/process.rs` polls the child each millisecond with
`thread::sleep(HELPER_POLL.min(end.left()))`, on a thread of its own, for as long as the
program lives after closing its output. Under a clock that stands still that is 1,000
wake-ups a second until the child goes. `Child::wait` on the supervising thread with the kill
from the waiting one, or `pidfd`/`kqueue` through rustix, would end the polling.

## EDGE-030 - Two writers of one attempt, kept apart by a comment

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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

## EDGE-031 - The PAC worker's lock is held across a blocking wait

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`PacScript::find_with_budget` holds the `std::sync::Mutex` of the worker while it waits
in `answer` for up to the whole PAC timeout, and in `start` for the load. The comment
says that the caller has the turn, so nobody waits. Both callers do take it, by
convention: `find_on` drops nothing and `find_proxy` holds `_turn`. A third caller would
block an executor thread. Enforce: let the turn guard **own** the worker (an
`async_lock::Mutex<Worker>` whose guard is the claim), so there is no second lock.

`resolve` in the same file keeps `NAMES` mutably borrowed while it waits for DNS and
then calls the application's clock. It is a thread-local, so only a clock that itself runs a
script on this thread could meet it.

## EDGE-032 - Whether an entry is in use is read from reference counts

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`Entry::is_needed` (`Arc::strong_count(self) > 1 || strong_count(&self.nonces) > 1`) and
`Cache::entry` (`Arc::get_mut(entry).is_none()`, `strong_count == 1`) decide by them
whether to forget a refused login or a script. They are asked under the lock of the list,
which is what makes it sound, and the comments say so. A `Weak`, or a clone kept for a
debug field, would silently change what is evicted. Noted, not urgent: a test pins the
logins.

## EDGE-033 - The routes of a script's answer are not counted

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`parse_pac_result` and `collect` take as many entries as the answer has. Each lookup
clones them all, and `Plan::share` divides the remaining time by their number: a script
that returns 500 entries gives each route 18 ms, so none can work. Browsers have no hard
limit either, but the first N would be tried with useful time. `SOCKS_ADDRESSES` is the
same idea for origins.

## EDGE-034 - 1,024 refused logins are for ever

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

The table never forgets a refusal, on purpose. An application that rotates credentials
(a token as the proxy password, a login per tenant) fills it with refusals, and after
that **new** logins fail with `LoginCapacity` until `clear_refusals()`, which also makes
all the refused ones go out again. There is no event when it fills up, no count to
look at, and no way to forget one login. A `clear_refusal(&Proxy)` and a counter would
help.

## EDGE-035 - Parts of the proxy crate that are no longer load-bearing

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

- `ProxyRouteFailure::{Lookup, OriginTls}` (EDGE-012), `Error::NativePac` as something a caller
  can meet, `ScriptFailure::Stopped` (EDGE-020).
- `__clock` in `prelude.js`: a seam with one value (EDGE-026). The `NOTICE` says that the file
  is unchanged from upstream, so removing it costs that sentence.
- `Err(Error::Invalid(TargetHost))` at the end of `via_proxy` and `EmptyRouteList` at the
  end of `open` cannot be reached: the lists are not empty. The second returns a wrong
  setting for what would be a bug here. A non-empty list type (EDGE-009) removes both.
- `# drop(page);` in the README's first example hides a line that does nothing.
- `Vocabulary::Curl` is alive but misnamed: it is the vocabulary of the variables, of
  `Proxy::parse` and of every prefixed URL.

## EDGE-036 - What the proxy crate assumes about its host

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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

## EDGE-037 - Two platform predicates are written out eight and twenty-six times

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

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

## EDGE-038 - `connector.rs` holds four things

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

The route loop and its evidence (`Attempt`, `Reach`, `Phase`, `marks_down`,
`fallback`), the observed stream (`Heard`, `Wire`, `fault`), the stream types (`Tunnel`,
`BlockingTunnel`, six trait impls), and the diagnostic mapping. The first is the
security-relevant part (may traffic go to the next route?) and would profit from
standing alone: `marks_down` and `fallback` are two boolean functions over (error, reach,
phase, limit) whose whole table could be one `match` in one file, with the doc's lists
"Failover tries the next route" and "When a proxy is marked down" next to it.

## EDGE-039 - Two streams that watch, called `Heard`

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*

`connector::Heard` and `pac::script::Heard` both wrap a stream to learn whether the peer
ever said a word, with different rules about what counts as hanging up
(`Line::note` lists kinds, `fault` goes by a marker and `Truncated`). The second exists
since "the errors of HTTP do not say it". If `ConnectError` or the HTTP error told "no byte of a
response came", the wrapper in the PAC fetch would go. That is a question to straumr-http.

## EDGE-040 - Three searches for the same program

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

Where `ssh` is, is decided by:

- `ssh_program`: `/usr/bin/ssh` if executable, else the bare name;
- `resolve_program`, only through `validate`: its own walk over `PATH`, `.exe` if the name
  has no extension, the execute bits, `NotFound` if `PATH` is unset;
- the system or the standard library when `connect` starts the bare name: `execvp`, which
  has a built-in path where `PATH` is unset, or on Windows the directories of the child's
  `PATH`, of the application and of the system.

They have diverged (BUG-056). An unset `PATH` works with `connect` and fails with `validate`. The
same wrong program is `InvalidConfig(Program, ProgramNotFound)` from one and `Error::Spawn`
from the other, which the last case in `refused_settings_are_named_and_never_quoted` pins.
A fourth copy is `find` in straumr-test-support, with the same bits and the same `.exe`
rule. That one is forced: the crate is not published, so production cannot use it, and it
must not use production code as its oracle. Nothing keeps it in step and nothing has to.

Move: `command` resolves the program as `validate` does. Then `connect` is `validate` plus
start, there is one rule, and a typo is the same error by both ways.
Enforce: `SshCommand.program` as a newtype `ResolvedProgram(PathBuf)` that only
`resolve_program` makes.

## EDGE-041 - The default chunk is also the guess about a silent server

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`DEFAULT_CHUNK` (32 KiB, `types.rs`) is the default of `SessionOptions::chunk_size` and, in
`read_chunk` and `write_chunk`, the limit assumed of a server that does not state one. The
first is a tunable. The second is a fact about the protocol, which obliges servers to take
packets of 34000 bytes. Whoever raises the default for speed also sends more than old
servers must accept, on the servers that cannot say so.

Move: `UNSTATED_LIMIT` beside the packet sizes in `proto`, with the reason.
Enforce: `const _: () = assert!(UNSTATED_LIMIT + OVERHEAD <= 34_000)`.

## EDGE-042 - Sizes and flags of the protocol written as bare numbers

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- The four bytes of the length prefix have a name, `PREFIX`, private to `proto/codec.rs`.
  They are also `4` in `Request::encode` (twice), in `OUTPUT_COMPACT_AT` and in
  `Session::queue`. `MAX_HANDLE + 13` beside that is a CLOSE frame, worked out by hand.
- The open flags in `model/mod.rs`: `TRUNCATE` and `EXCLUSIVE` have names. `0x01` and
  `0x02` are in the constructors, `0x04` is in `appends` and `append`, `0x08` in `changes`
  and `create`. The attribute flags are all in `proto/kinds.rs`.
- `PROTOCOL_VERSION` is 3. `Violation::Version` prints "not 3".
- Port 22 is in `SshConfig::command`, and three rustdocs.

Move: all of them to `proto/kinds.rs`, and a `const fn frame_len(body)`.
Enforce: the compiler for the names. `tests/wire.rs` spells the numbers out on purpose and
is the independent check that must stay.

## EDGE-043 - The SFTP defaults are in three places, and one of them is incomplete

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`Default for SessionOptions`, `README.md` and the table in `docs/timeouts-and-errors.md` all
have 30, 60, 60 and 2 seconds. They agree today. The rustdoc of the fields, where one
looks first, has no default at all. `max_entries` (a million) is in neither document, and the
numbers for `chunk_size` and `window` are in none.

Move: the number into the rustdoc of the field, and a table in one document only.
Enforce: a doctest on `SessionOptions` that asserts each default.

## EDGE-044 - The version of OpenSSH is stated in seven texts

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

8.5 and 8.7 are in `README.md` of the crate and of the repository, `docs/test-environment.md`,
the rustdoc of `SshConfig`, `SshConfigFile::User` and `Error::HostKey`, and the header of
`login.rs`. Nothing in the code knows either number (EDGE-056).

Move: two constants, used by the check that EDGE-056 proposes, and one text that explains them.
Enforce: a textlint for `OpenSSH (before )?8\.\d` outside the owner and the READMEs.

## EDGE-045 - A test process and its test agree by strings

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`sftp_peer.rs` and `sftp_process.rs` share, each with its own spelling, the roles (`"fail"`,
`"flood"`, `"bequeath"` and others), the files `go`, `verdict` and `log`, the exit code 7, the
texts `went wrong`, `late`, `final`, `still here`, and the size of the flood (500 times
1000 bytes there, 500 000 here). `LIFE` (20 s) has to be below the 30 s in `judged`. The
half second in `heir` has to be longer than `REAP_BACKOFF_MAX`, which is private to
the crate. An unknown role panics, so that one shows itself. A renamed file ends as "the
descendant never looked" after 30 seconds.

The opening messages `[0, 0, 0, 5, 2, 0, 0, 0, 3]` are written out three times there, in the
tests of `driver/blocking.rs`, and as `printf` escapes in two shell scripts of
`tests/common/mod.rs`. The shell function `take()` is in `common::shell` and again in
`text_after_the_server_has_spoken_is_not_about_the_login`.

Move: a small module of the family tests with the roles as an enum, the names and the
numbers, used by both sides. `openssh.rs` uses `common::process`.
Enforce: the enum makes an unknown role impossible.

## EDGE-046 - `limits.rs` holds two of about twenty limits, and the test that guards it guards nothing

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

The file with that name has `IO_BUFFER` and `STDERR_BUFFER`. The rest:

| Where | What |
|---|---|
| `driver/blocking.rs` | `RECEIVE_BUFFER`, `SEND_BUFFER` |
| `process.rs` | `STDERR_TAIL`, `REAP_BACKOFF_INITIAL`, `REAP_BACKOFF_MAX`, below the code that uses them |
| `driver/tokio/child.rs` | 1 ms and 1 s, inline |
| `client.rs` | `OVERHEAD`, `MAX_LISTING` |
| `change.rs` | `MOST_KEPT` |
| `session.rs` | `MAX_OUTSTANDING`, `CLOSE_RESERVE`, `OUTPUT_COMPACT_AT` |
| `proto/codec.rs` | `MAX_PACKET`, `MAX_HANDLE`, `SPARE_DATA`, `QUOTED_TEXT` |
| `login.rs` | `LINE_MAX` |
| `ssh.rs` | 1023, 253, 30, 128, 100 |
| `types.rs` | the defaults and `MAX_TIMEOUT`, at the end of the file |

`resource_limit_constants_live_in_limits` in `tests/metadata.rs` claims what its name says.
It takes the names in `limits.rs` and checks that no other file defines the same name. So it
would fail only if somebody wrote a second `IO_BUFFER`. All of the above pass.

Relations between them live in comments: "A default window fits" in `SEND_BUFFER` depends
on two defaults in `types.rs`. The window is capped at half of `MAX_OUTSTANDING`.

Move: `limits.rs` for what bounds memory and time, with `const` assertions for the
relations. The numbers that copy `ssh` stay with the function they mirror.
Enforce: a textlint like `tls-limits-owner` on `const (MAX|MIN|MOST)_` and `_(BUFFER|TAIL)`,
in place of the test, which should go.

## EDGE-047 - `window` and `chunk_size` are lowered without a word

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- `window` "Limit on in-flight reads or writes" is `NonZeroUsize` and is cut to 512 in
  `Client::window`. The rustdoc does not say so.
- `chunk_size` is documented with "The server's own limits can lower it". So do the fixed
  packet size (255 KiB) and, more often, a server that states no limits, which gives
  32 KiB whatever was set (EDGE-041).

Whoever tunes throughput with either sees no effect and no reason. Nothing reports what is
in use: `limits()` has the server's numbers, not the result.

Move: refuse what can never hold when the options are made, and an accessor for the chunk
and window in use.
Enforce: a constructor that checks. `SessionOptions` has public fields today, so there is
nowhere to put one except in the types of the fields.

## EDGE-048 - The memory for a listing has no setting, no number and no test

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`MAX_LISTING` is 256 MiB, the same number as `MAX_DIRENT_MEM` in OpenSSH's client.
`SessionOptions::max_entries` mentions "a fixed limit on its memory" and
`Limit::ListingBytes` "its byte budget", neither with the number, though `MaxSize` and
`MaxEntries` carry theirs. No test reaches it, and none can without sending that much. It
counts entries and names, not the spare room of the vector that holds them.

Move: `max_listing_bytes` beside `max_entries`, and the limit in the error.
Enforce: a field `limit` in the variant, as its neighbours have, and a test with a small one.

## EDGE-049 - `ssh` options that cannot have an effect are taken in silence

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`SshConfig::option("StrictHostKeyChecking", "no")`, `"BatchMode"`, `"ConnectTimeout"` and
some twenty more are put on the command line behind the crate's own, where `ssh` ignores them.
The rustdoc says so. The caller who has not read it believes that a setting holds, which for `ConnectTimeout` or `LogLevel`
is a nuisance and for `ForwardAgent` or `ControlPath` a wrong idea of what runs. All names that `command` sets are known at that point.

A name that `ssh` does not know is worse off: it passes `validate` too and is found by
`ssh` at the first connect, as `Error::Connect` with the text of its parser.

Move: `command` keeps the names it has set and refuses a second one with a new
`SettingFault`. Those that take several values, such as `IdentityFile`, are left
out. For unknown names `validate` could run `ssh -G`, which parses everything and connects
to nothing. With a user's configuration that can run its `Match exec`, so only where the
configuration is isolated.
Enforce: `set` records the name itself, so a new fixed option is covered by being set.

## EDGE-050 - The environment that `ssh` gets is written down nowhere

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`isolated_environment` keeps twelve variables, and `SSH_AUTH_SOCK` for `Auth::Default`. The
README and `docs/security.md` say "a small fixed environment". What is left out shows as
something else: without `SHELL` a `ProxyCommand` runs under `/bin/sh` and not under the
user's shell, and without `KRB5CCNAME` a login by a Kerberos ticket
(with the option `GSSAPIAuthentication`) does not find one kept in another place than usual. There is no way to add one. The way out that is offered,
`SshConfigFile::User`, passes everything on and forbids the built-in askpass.

Move: the list in the rustdoc of `SshConfigFile::Isolated`, and a method to add a variable by
name.
Enforce: a public constant that the rustdoc shows, so text and code are one.

## EDGE-051 - What becomes of a failed kill depends on the crate

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

Here a refused kill is `SftpProcessStopFailed`, a warning. In straumr-proxy `Running::drop`
drops the results of `kill` and `wait`, "What of that fails nobody can do anything about",
and then waits without a limit on that thread. Both start programs of the system
and can leave one behind. An operator hears of one of them.

Move: one event `ProcessStopFailed { owner, kind }` for both.
Enforce: nothing mechanical that is worth it. `Child::kill` in `disallowed_methods` for both
crates would at least make each site give a reason.

## EDGE-052 - The rule that binds a checkpoint to a path is there twice

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`UploadCheckpoint::bind` is a method over private fields. `bind_checkpoint` for downloads is a
free function in `client.rs` over public ones. A caller can build a `DownloadCheckpoint`
with an offset and no path, or change `offset` and leave `size`, and gets
`CheckpointMismatch` or worse a comparison with nothing. `resume(path, offset, created)`
exists for one and not for the other.

Move: private fields, accessors and `resume` for both.
Enforce: the privacy.

## EDGE-053 - The SFTP client reaches for the environment and the working directory

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`std::env::var_os` in `isolated_environment`, `vars_os` in `validate`, `PATH` in
`resolve_program`, `current_dir` in `local::Place::new`, and `std::path::absolute` for every
path of the configuration. None can be given. straumr-proxy has solved this:
`DesktopEnvironment::from_vars` and the resolver take a list of variables and fall back to
the process. So here no unit test shows which variables pass, that `SSH_AUTH_SOCK` stays
out for a key or a password, or what an empty `PATH` does (BUG-056).

They are also read at different times. `connect` reads them at each connect, `validate`
once. With `SshConfigFile::User` one connect passes on whatever the process has then.

Move: `SshConfig::environment(vars)`, with the process's own as the default, read once when
the command is made.
Enforce: `std::env::{var_os, vars_os, current_dir}` in `disallowed_methods` for the crate.

## EDGE-054 - Time that is not on the session's clock

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`SessionOptions::clock` covers the limits, and its rustdoc names two exceptions. There is a
third: on Windows the reader of standard error under Tokio sleeps on the time of the runtime
(`Polled`), and `ended` does so on every system. With a paused runtime and a clock of
one's own that is still right, since the signal wakes on Unix, but it is not what the
text says.

Enforce: `tokio::time::sleep` in `disallowed_methods`, with an `expect` at the two sites that
says so.

## EDGE-055 - SFTP tests wait for real time although there is a clock

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`HandClock` is used in `clock.rs`, `tokio.rs` and parts of `changes.rs`. `hostile.rs` waits:
300 ms of idle timeout, 200 ms of connect timeout, 60 ms after every byte in
`a_trickle_of_bytes_is_not_progress`, and a server thread that sleeps five seconds. Each has
an upper bound of one or two seconds of real time, which a busy machine can miss.
`changes.rs` and `interop.rs` have the like. Where a real process is involved that cannot be
helped. In `hostile.rs` there is none.

Move: the scripted server's tests on `HandClock`, which also shows that nothing but the
clock ends them.
Enforce: a textlint on `elapsed() <` in `tests/hostile.rs`, with a marker for the ones that
have a process.

## EDGE-056 - An `ssh` that is too old is found out by its symptoms

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- Before 8.5: `-o PermitRemoteOpen=none` is in the command line for no other reason than to
  make such an `ssh` fail before it can ask on a terminal. A clever tripwire. What the
  operator sees is `Error::Connect` with "Bad configuration option: permitremoteopen",
  about an option that nobody set.
- 8.5 and 8.6 with a configuration file: the same with `stdinnull`.
- 8.5 and 8.6 without one: it works, and every refused key and every wrong password is
  `Error::Connect`. So it is with a `%` in the program's path, a path that is too long, or a
  script that does not `exec`. Nobody is told that classification is off. A caller that asks for
  a new password on `Authentication` never does.

Move: when the output holds the refusal of one of our own options, say `SshTooOld` with the
version that is needed. For the rest an accessor or an event that says that the failures of
this `ssh` have no category: `launch` knows it for the `%`, and for the others the reader
knows it once an unmarked line has come where a marked one must be.
Enforce: a test that feeds the reader the output of an old `ssh`.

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

## EDGE-059 - One SFTP failure can be a log line of hundreds of kilobytes

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`Display` puts foreign text on one line and escapes it, which is right, and never cuts it:

- `Error::Connect`, `HostKey`, `Authentication`, `TimedOut`, `Closed`: the tail of standard
  error, up to `STDERR_TAIL`, 16 KiB, and each control character grows to several;
- `Error::Status`: the server's message, up to `MAX_PACKET`, 256 KiB;
- `Error::UnsafeName`: a name of the same size;
- `Error::Unsettled`: up to 1024 changes and 1024 uploads, each with its paths.

The third and second are the server's to choose. That the text goes into somebody's log is
the purpose of the escaping, by the rustdoc of `ForeignText`. The rule is known: what is
not SFTP is quoted with at most `QUOTED_TEXT`, 120 bytes. It holds at that one site.

Move: `Line` cuts what it prints and says how much was left out, best in the middle, so
that both ends of ssh's text stay. `Unsettled` names a few and counts the rest.
`as_bytes()` and the fields have everything.
Enforce: `ForeignText` is the only way such text gets printed already, so one test on it.
For `Unsettled` a test with a thousand.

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

## EDGE-061 - An SFTP timeout does not say how long, nor a failure of what

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- `Error::TimedOut` names the limit, `Idle`, and not its length. "timed out: no progress from
  the server" cannot be acted on without the source of the program.
- No error has or offers the host. The family keeps hosts out of `Display`, by
  `reference/error-model.md`, and straumr-http has `origin()` for whoever asks. Here nobody
  can ask.
- `Error::Spawn` says "cannot start the SFTP process" and leaves the program out, as it does
  with every setting. But when the caller has set none, the crate chose it. `/usr/bin/ssh` or
  "the first in `PATH`" gives nothing away and is what the reader needs.
- `InvalidConfig` for a timeout says "the timeout is out of range", not which range.
- What `ssh` said on standard error while all went well is kept, 16 KiB of it, and can be read
  only if the session fails later. A warning at login is lost.

Move: the duration in `TimedOut`, a `program` in `Spawn` that says only "the default" or "the
configured one", an accessor `messages()` on a live session.
Enforce: fields of the variants.

## EDGE-062 - A `close` that runs out of time is a success

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`poll_close` returns `Ok` when `shutdown_timeout` passes, and the process is killed. By then
every request has its answer, so no data is at risk and `Ok` can be defended. But the caller
waited a minute by default, and neither the result nor an event says why. `Timeout`
has no variant for it. The rustdoc of `Sftp::close` says that it is killed, and not that this
is success.

Move: an event with the reason, and a shorter default. A minute is the idle limit, which
is about a transfer, copied to a moment where nothing is left to transfer.
Enforce: EDGE-060.

## EDGE-063 - `Error::Spawn` is used after the process has started

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`prepare_process` returns one closure for every failure up to the session. It also wraps a
failed `io::pipe` for the wake, `fcntl` on the child's ends, `from_std` of Tokio, and "the pipes
are missing". The rustdoc says so, and `Display` says "cannot start the SFTP process" for all of
them. Rule 1 of the error model is that a variant names one event. Out of descriptors and
"no such program" need different answers, and `NotFound` cannot be told apart from the kind
alone by whoever does not know the list.

Move: `Error::Pipes { source }` for all after the start.
Enforce: a function for each instead of the closure.

## EDGE-064 - The end of the connection is an error with an empty payload, made at thirteen places

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`Error::Closed(Failure::default())` is what the transports return to say "over". The client
matches `Error::Closed(_)`, throws the payload away and fills it from `known_failure`. Two
sites in `pump` of the Tokio driver do fill in `io` first, for nobody. Whoever adds a detail
at such a site will find that it never arrives.

Move: `StepError { Deadline, Ended, Session(Error) }`, and the same for `pump` and
`poll_close`. `end_with` then takes an enum that says whether the process is to be heard.
Enforce: the type. A driver can no longer make an `Error::Closed`.

## EDGE-065 - `Expect` and the function that takes the answer apart are paired by hand

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

Each row of `define_calls!` in `session.rs` names an `Expect` and an `extract_*`. If the two do
not match, it compiles, and the reply of the server ends in `unreachable!("validated reply and
ticket disagree")`, a panic in the caller's process, set off by the peer. All rows are right
today. The eight `extract_*` functions are the same ten lines.

Move: a trait on the result type with `const EXPECT` and `fn from_answer`, and the return
type picks both. The two `Vec<u8>` (data and a single name) need a newtype.
Enforce: that is the enforcement. The panics go.

While there: each of these functions is documented as "Queue the ... operation". They make a
`Call`. `Session::request` queues it.

## EDGE-066 - `InvalidPath` and `Internal` hold free text

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

Everything else in this crate that can be refused has an enum, and tests that read it.
`Error::InvalidPath(&'static str)` has four sentences, and its rustdoc knows two: "empty or
holds a NUL byte". The others are "it does not name a file" and "it is its own temporary
name". The last is no fault of the path at all, but of the caller's entropy.

`NotADirectory` prints "mkdir ...", from a call named `create_dir_all`.

Move: an enum `PathFault`, and the last as an error of the entropy source.
Enforce: the type.

## EDGE-067 - `validate` builds a command with a timeout that nobody wants

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`SshConfig::validate` calls `command(SessionTimeout::new(1 s)?)` to get at the rest and
overwrites the second later. If the second survived somewhere, connects would fail after one.
`ValidatedSshConfig` is a `SshCommand` with a field that must not be read.

Move: the template is a struct without the timeout, `SshCommand` is that and a timeout, and
`command` is `validate` and a timeout, which is EDGE-040 again.
Enforce: the missing field.

## EDGE-068 - Parts of the SFTP crate that are not load-bearing

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- **`tests/metadata.rs`, `resource_limit_constants_live_in_limits`**: see EDGE-046. It passes
  whatever anybody does except one thing.
- **`tests/metadata.rs`, `wire_metadata_has_one_source`**: the list of test files to check is
  written out. `changes.rs`, `upload_mode.rs`, `clock.rs` and `diagnostics.rs` are not
  in it, and `changes.rs` has `.message(201)` and `.message(105)`. The names of the
  extensions are checked in `src/` only. `hostile.rs`, `changes.rs`, `tokio.rs` and
  `upload_mode.rs` spell `"posix-rename@openssh.com"` and others by hand, `openssh.rs` uses
  `Extension::LIMITS.name`. Both tests read source text, for which the repository has
  textlints now, with globs and one place to look. Move them there. `wire.rs` stays the
  exception that is spelled out on purpose.
- **`pub use crate::error::Capability` in `proto/codec.rs`**: with `pub use codec::*` this
  makes `proto::Capability` a second public name of `straumr_sftp::Capability`. Nothing in the
  workspace uses it, and `AGENTS.md` wants no such names. It looks like a leftover of the time
  when the protocol was apart from the errors.
- **`[[example]]` in `Cargo.toml`** with `required-features = []`: both keys say what Cargo
  finds by itself. It came with the move out of the old umbrella crate.
- **`#[path = "atomic.rs"] mod atomic` and `#[path = "transfer/mod.rs"] mod transfer` in
  `client.rs`**: the modules are children of `client` and their files lie beside it. With
  `client/atomic.rs` and `client/transfer/` neither attribute is needed, `super::super::*` can be
  followed, and nobody looks for `crate::atomic`.
- **The textlint `sftp-temporary-name-entropy`** forbids `RandomState` in this crate. It
  guards against one spelling of one mistake. If SHR-002 is done, the shared rule replaces it.
- **`README.md`**: "Connection failures are classified from `ssh` stderr as ...
  `Error::TimedOut`, or `Error::Connect`". `TimedOut` comes from the clock and `Connect` is
  the absence of a classification.

## EDGE-069 - That at most one change waits is a convention

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- **At most one change waits.** `Changes::waiting` searches for "the one that waits" and says
  that there is never another, since each call settles first. `ask`, `ask_step`, `write_part`
  and `admit_close` each make an entry `Waiting` without a look. If a second one existed,
  `die` would settle only the newer at the end of the session. The older would stay
  `Waiting` and be told as `Unknown` for ever, also where its request was never sent. The rule is kept by every public operation calling `settle` as its
  first line, which is a convention over some twenty functions.

  Move: `settle` returns a token `Settled<'_>`, which `ask` takes by value. Enforce: the
  token. Until then a `debug_assert` in `Changes::push`.

## EDGE-070 - Three moves that would settle most of the SFTP findings

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*

Three of these are worth doing as one change each:

1. **`command` = resolve once, then render** (BUG-055, BUG-056, EDGE-040, EDGE-049, EDGE-050, SHR-024, EDGE-053, EDGE-067). One template
   that has the program, the variables, the secret as `Secret`, and the names of its options,
   made from an environment that is handed in. `connect` and `connect_validated` then differ
   in who keeps it.
2. **An end with a reason** (SHR-005, EDGE-060, EDGE-061, EDGE-062, EDGE-064). The transports say `Ended`, the client
   makes the reason, and error and event come from the same value with the same number.
3. **A `clippy.toml` for the crate**, as straumr-proxy has one, with `std::env`,
   `File::open`, `thread::sleep`, `tokio::time::sleep` and `Instant::now`. The `workspace`
   script already compares the family's list with that of a crate that has its own.
