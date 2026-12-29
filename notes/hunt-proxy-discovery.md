# Design reading: proxy discovery

Scope: how `crates/straumr-proxy` finds out which proxies a target uses. Read from
code only. Nothing was built or run, so every behaviour below is derived from the
source. Paths are relative to `crates/straumr-proxy/src` unless they start with
`crates/` or `tests/`.

## Summary

The local work is careful: unreadable input rarely turns into "direct", limits are
charged before work, and secrets are mostly held in wiped types. The weak point is
one level up. The question "what will this resolver do for this target" has no
single representation. It is executed by `Inner::system`, predicted by `Scripts` and
`may_ask_script`, inspected by `validate`, and told to the diagnostics by `news.rs`,
each from the raw `SystemSettings`. Most findings below follow from that.

What I would act on first:

1. B1: a full process shows up as "there was no thread for the script" (wrong type).
2. B2: unreadable settings are reported to observers as "connections are direct".
3. B3: on Windows a warning per lookup on every network without WPAD.
4. B4: a wildcard with a non-ASCII letter never matches and is not reported. In a
   reversed KDE list that sends the host past the proxy.
5. S1: compile settings into a `Plan` that is both executed and inspected. This is
   the rewrite that pays: it removes D1, D2, D3 and several type holes together.
6. A1 and S2: give PAC sources a parsed type per backend, and put the backends
   behind one seam.

---

## B. Bugs and wrong answers found on the way

### B1. Process saturation is mistyped on the PAC load path
`Allowance::admit` in `work.rs` reports "no place" as
`io::Error` with `ErrorKind::QuotaExceeded`. `Flight::join_then` returns that in the
same `io::Result` as a refused thread. Callers then decide what it means:

- `resolver/store.rs`, `settings_with`: checks for `QuotaExceeded`, gives
  `Error::LookupCapacity`.
- `pac/mod.rs`, `Engine::evaluate` (WinHTTP, CFNetwork), and `pac/script.rs`,
  `Shared::find_on`: map every `admit` error to `LookupCapacity`.
- `pac/script/cache.rs`, `Cache::evaluate`: maps every `join` error to
  `PacFailureCause::Evaluate(ScriptFailure::WorkerStart(error))`.

So the same saturation is `LookupCapacity` everywhere except while a script is being
loaded. There the caller sees `PacLookup { WorkerStart }`, the text "there was no
thread for the script", `ProxyLookupFailure::PacEvaluation` instead of `Capacity`, and
io kind `Other` instead of `QuotaExceeded`. A caller that backs off on capacity does not.

Fix: `admit` and `join_then` return an enum
`NotRun { NoPlace, Thread(io::Error) }`, with one conversion. Then no caller looks at
an `ErrorKind`.

### B2. Unreadable settings are announced as direct
`resolver/news.rs`, `News::read`, builds `Event::ProxySettingsRead` from
`auto_detect`, `pac` and `proxies`. It never looks at `SystemSettings::source_problem`.
Settings made by `SystemSettings::unreadable` (unknown GNOME mode, unknown KDE
`ProxyType`, unknown NetworkManager method, malformed macOS flags) have all three
unset. The event's contract in `crates/straumr-diagnostics/src/event.rs` says "With
none of them set, connections are direct". In fact every proxied target is refused.
The event is at `Debug`, so nothing above that level tells of it at read time either.

Fix: the event needs the state as a closed type
(`Absent | Direct | Unreadable(cause) | Configured{..}`), which follows from A2.

### B3. Windows: a notice for each lookup where the portable engine gives one
`pac::Generation` exists so that a cached search reports once.
`system/winhttp.rs` (`failed`) and `system/native_pac.rs` (`judge`) return
`Pac::Unreachable(.., Default::default())`, a new generation for every evaluation. So
`load.tell(..)` in `Inner::system` fires at every lookup. With automatic detection on
and no WPAD on the network (`ERROR_WINHTTP_AUTODETECTION_FAILED`), the cause is
`DiscoveryCause::WinHttp`, which `crates/straumr-diagnostics/src/subject.rs` ranks
`Warn`. The portable engine calls the same situation `Empty`, at `Debug`, once.

Fix: native evaluation should distinguish "no script on this network" from "a named
script is unreachable" (it has the code), and the notice should belong to the settings
snapshot and stage, not to the value returned by an engine.

### B4. Wildcards with non-ASCII letters are silently dead
`bypass.rs`, `parse_place`: names go through `HostPattern`, which normalises by IDNA,
and an entry that cannot match is reported in `skipped`. Entries with `*` or `?` inside
become `Rule::Glob` or `Rule::NameGlob` with the written text. Targets are always
punycode. `pc?.blå.office` or `a*.bücher.example` therefore never matches and is not in
`skipped`. For an ordinary list that sends traffic to the proxy. For
`Dialect::KdeReversed` it is the dangerous way round: an entry that never matches makes
the host go direct, past the proxy it was listed for, and the guard
(`self.skipped.is_empty()`) does not trip.

Fix: normalise each label that has no wildcard, and skip (thus report) an entry whose
wildcard label contains non-ASCII. The constructor should be on `HostPattern`, whose
own comment already promises that no pattern can be one that never matches.

### B5. Windows decoding failures lose their origin
`system/wininet.rs`, `decoded`, returns
`Error::InvalidSystemSettings { origin: Windows, cause: Encoding }` out of a read.
`resolver/news.rs`, `failure`, has no arm for it and answers
`(Application, Other)`: "an error that a reader of the application made up". The
right words exist (`Origin::Windows`, `ProxySettingsFailure::Unreadable`).

The public `Error::settings_summary` uses the same function, so it also gives
`(Application, Other)` for `Error::SettingsThread` and `Error::LookupCapacity`, though
`WorkerStart(kind)` and `ReaderCapacity` exist in the target enum. The wildcard arm is
what hides all three.

### B6. Transient errors from a nested resolver are cached
`resolver/store.rs`, `cache_settings_error`, ends in `_ => Retention::Keep`. The docs of
`SettingsSource::reader` invite a reader to call another resolver. If that inner
resolver returns `LookupCapacity` or `SettingsThread`, or a `PacLookup` whose cause
`says()` `Here`, the outer one keeps the failure for `settings_failure_ttl` (30 seconds)
although `Error::SettingsThread` is documented as "the next lookup tries again".

Fix: `Error::says(&self) -> Says` as a total match in `error/`. `Error::unreachable`
already shows the style: every variant is listed.

### B7. Native PAC locations with a login depend on a Cargo feature
`pac/mod.rs`, `location`: for native backends a login in the URL is explicitly allowed
(`!native && ..username..`). The next statement, compiled with `http-connector`, calls
`straumr_http::OriginHost::from_url(url.clone()).ok()?`, and that refuses any URL with
credentials (`crates/straumr-http/src/transport/endpoint.rs`, `sanitize`). With the
default features `http://u:p@pac/x` is refused on Windows and macOS. Without
`http-connector` it is accepted. The guard is dead in the default build, and the
meaning of a setting changes with a feature another crate can turn on.

### B8. The string that is checked is not the string that is used
`location` parses a URL leniently (the parser drops surrounding blanks and inner tabs
and newlines), then `Named::location` stores the raw text. WinHTTP and CFNetwork
receive the raw text. The comment there knows the problem but handles NUL only.
`pac/wpad.rs`, `fetchable`, knows it too and refuses whitespace and control characters.
Same hazard, two answers. `ResolverBuilder::pac_url` trims, while
`PacSource::Location` from an application does not.

### B9. `<-loopback>` in the system's own list has two meanings
`SystemSettings::manual` (public) evaluates the bypass as `Context::Standalone`, so
`<-loopback>` in a Windows `ProxyOverride` sends localhost to the proxy. A `Resolver`
over the same settings answers "direct": `NO_PROXY` is applied first with implicit
loopback, then the system list with `Context::AlreadyApplied`, where `remove_loopback`
is not read. The docs of `Resolver` say only `NO_PROXY` can lift it, so this may be
wanted, but then a readable system entry is dropped without appearing in `skipped`
or `validate`, and the public method disagrees with the resolver.

### B10. A guessed host that answers 404: three platforms, two outcomes
- Portable (`pac/script/load/discovery.rs`, `load_guessed`): 404, 410 and 421 are
  `Absent`, and the lookup goes on.
- WinHTTP (`system/winhttp.rs`, `failed`): 12167 covers 404 and is `Unreachable`, so
  the lookup goes on, also for a script that was named.
- CFNetwork (`system/native_pac.rs`, `judge`): discovery is judged as a named location
  is. The test `a_status_that_refuses_is_an_error` expects a hard error for a 404. So a
  Mac with automatic discovery on, in a network where `http://wpad/` is some web server,
  fails every lookup.

Differences between native engines are partly unavoidable. That a guess is judged like
a named script on macOS alone looks unintended: `judge` receives the `Source` and could
tell them apart.

### B11. Settings given to the builder and then ignored without a word
`ResolverBuilder::pac_url` and `pac_script` discard `environment` and `source`.
`Resolver::validate` reports `Ignored(..)` for refresh, failure TTL and others, but in
the `Kind::Pac` arm it does not report `Ignored(ConfigOption::Settings)`, as the
`Kind::Table` arm does, and `ConfigOption` has no variant for the environment.

Likewise `PacScript::with_runtime` accepts a `PacScriptTuning` whose `PacInputs` may
have `hostname` and `fetch_resolver`. A `PacScript` neither searches nor fetches, so
both do nothing.

### B12. Smaller ones
- **Positions mean different things.** `system/wininet.rs`, `settings`, enumerates
  within one assignment, so in `http=a;http=b:bad` the bad proxy has index 0. In
  `bypass.rs`, `from_entries` removes blanks before counting (all text lists and GNOME),
  while the macOS list goes to `native` and counts them. `SkippedBypass::index` and
  `SystemProblem::index` thus have no single definition.
- **Wrong reason.** `Proxy::parse_endpoint` reports a malformed percent escape in a
  login, and an `@` behind the authority, as `InvalidInput::ProxyHost`. The operator
  looks at the wrong part. It needs a `ProxyLogin` reason.
- **`Debug` text in user messages.** `Display` of `Error::InvalidSystemSettings` prints
  the whole `SystemProblem` with `{:?}` (the binding is still called `origin`), and
  `KdeSettings` prints `{root:?}`.
- **A lookup that only wants to join fails too.** In `admit`, an `Apart` caller gets an
  error at once if the process has no free place, even if it only waits for a read that
  somebody else is already running and needs no place for it. The comment gives the
  reason (nested readers), but the rule also hits callers who are not nested.

---

## A. Axes that should be types

### A1. The PAC script source
The most valuable one. A script location is a `String` from the settings to the engine:
`PacSource::Location(String)`, `Source::Location(String)`, `Source::Apple(String)`,
`Loaded::load_named(&str)`, `wpad::Location { url: String }`. Whether it is usable is
asked again at each step (D2). The backend that will run it is not in the type either:

- `Session::evaluate` in `system/winhttp.rs` treats every source that is not a
  `Location` as automatic detection (`_ => None`). Only `ScriptKind::select`, elsewhere,
  keeps a `Source::Text` from silently becoming WPAD.
- `load_source` in `pac/script/load.rs` has two `unreachable!` arms for sources that
  belong to another engine.
- `Engine::evaluate` recomputes `source.kind().backend()` and matches it against `cfg`.

Proposed: `ScriptLocation` (parsed, private fields, constructors that say who named it:
`configured`, `leased`, `guessed`), and one source enum per backend:
`PortableSource { Text, Location, Search }`, `WinHttpSource { Location, Detect }`,
`CfNetworkSource { .. }`. Choosing the backend is then the conversion, and it happens
once.

### A2. `SystemSettings` permits states that mean nothing
Public fields `auto_detect: bool`, `source_problem: Option<SettingCause>`,
`pac: Option<PacSource>`, `proxies`, and the hidden
`apple_discovery: Option<Result<String, ()>>`. An application can set
`source_problem` beside a script, and then the script is asked and the problem shows
only when it is not there. `apple_discovery` is compared by `PartialEq` but absent from
`Debug`, and `Err(())` carries a failure without saying which.

Proposed:

```rust
enum Configured { Unreadable(SettingCause), Usable(Settings) }
struct Settings { discovery: Option<Discovery>, script: Option<Script>,
                  manual: ManualProxies, bypass: Bypass }
```

with `Discovery::{Search, Found(ScriptLocation), Unreadable}`. That also fixes B2 by
construction.

### A3. Which settings source
One fact, "which vendor's settings are these", is spelled as `Origin`,
`proxy::Vocabulary`, `bypass::Dialect`, `SettingsHelper`, and in the diagnostics as
`ProxySettingsOrigin` and `ProxyHelperQuery`. Each reader pairs them by hand:
`gnome.rs` names `Origin::Gnome`, `Vocabulary::GSettings` and `Dialect::GSettings` in one
function. Any mismatch compiles. `Vocabulary` even mixes vendors with the
syntaxes `ProxyUrl` and `Pac`, and has `CfNetwork` and `MacOs` as separate values with
identical rows.

Proposed: a descriptor per vendor (`Vendor { origin, schemes, bypass syntax }`), and
readers that build through it, so `set_at` needs no vocabulary argument.

### A4. The slot-to-scheme step goes through strings
`SystemSettings::set_endpoint` turns a `RouteSlot` into `"http"`, `"https"` or
`"socks"`, then `Scheme::from_vocabulary(..).expect(..)` turns that into a `Scheme`.
`wininet.rs` does the same from its `PROTOCOLS` strings with its own `expect`, and
`cfnetwork.rs` makes a word from a CFNetwork constant. What is wanted is
`fn default_scheme(vendor, RouteSlot) -> Scheme`, total, with no `expect`.
`from_vocabulary` should parse only words that a person or a script wrote.

### A5. `SlotFailure` mixes two worlds
`SlotFailure::Variable` can only come from the environment, `Malformed` and `Endpoint`
only from system settings. Consequences: `Resolver::select` needs an
`Error::Internal(Invariant::TableOrigin)` arm, `SystemProblem::slot` drops the variable,
and since the type is public an application can put a `Variable` failure into system
settings. `ManualProxies<F>` or a table that owns its failure type would remove the
invariant and the `unreadable` callback of `ManualProxies::routes`.

`ConfigError::field` is documented as "one of `http`, `https` or `all`" and typed
`RouteSlot`, which also has `Ftp`, and calls `all` `Fallback`.

### A6. Which desktop
`DesktopEnvironment::desktop` is the raw `String` of `XDG_CURRENT_DESKTOP`, with `""`
for "not set" and also for "not readable". It is interpreted in four places (D4). It
should be `Desktop::{Unnamed, Kde, Gnome, OtherAsGnome}`, made once.

### A7. Which helper was asked for what
`process::execute` takes a `HelperInvocation` (with a query) and a `SettingsHelper`
(the program) as separate arguments. The query determines the program.
`posix.rs` maps program to query, `wpad.rs` pairs them by hand, `error/script.rs`
hardcodes `SettingsHelper::Nmcli` for display, and `news.rs` maps program to origin.
Make the query the only input. The arguments of the command belong to it as well.

### A8. Helper exits
`classify` in `system/process.rs` knows that an exit is `Vanished`, then flattens it to
`Failure::Exit(code)`. `active_proxy` and `read_with` each run `query.exit(..)` again to
recover it, and `read_with` keeps a `Cell` with the last PID so that it can report the
event later. Return a typed `Vanished` and the cell, the second classification and the
third one go.

### A9. Helper environment
`HelperEnvironment { pinned: bool, vars: Option<..> }` encodes four states, and
`vars: None` means "not captured", "no usable PATH" and "discarded because unneeded".
`session` throws the reason away with `.ok()`, and at use it comes back as
`Failure::Spawn(InvalidInput)`, "could not start". Three named states plus the reason
would let the error say "no absolute directory in PATH", which `InvalidInput::HelperPath`
already does for the pinned case.

### A10. Script secrets fall out of the wiped types
A PAC location "can hold a login" and "can hold a token" according to the comments on
`Source` and `SystemSettings`. `InternetOptions::pac_url` and `macos::Value::Text` hold it
as `SecretText`, and `PacSource::location` copies it into a plain `String`. From there it
is cloned into `Source`, the cache key, and one or two snapshots, none of which is
wiped. `nmcli::unescape` returns a plain `String` for the same field. The type should
carry it from the reader to the engine. `tests/wipe.rs` has no case for a script source.

### A11. Fact and absence collapsed in public results
- `Resolver::settings() -> Result<Option<SystemSettings>>`: `None` is "the system has
  none" and also "this resolver does not consult the system".
- `Inner::named` returns
  `Result<Result<Vec<Route>, (PacDiscovery, PacUnreachable, Generation)>>`. That tuple
  deserves a name.
- `Snapshot::named: Option<Result<Named, Origin>>`, where `Err` is "unreadable" and its
  value repeats `settings.origin`.

### A12. Flags
`Scripts` has seven booleans, `Syntax` five and a separator, `PacAnswer.skipped` and
`first_rejected` can disagree since both are public, and `judge(error, hung_up: bool)` in
`pac/script/document.rs` separates an error from the evidence about it, which the error
itself has (`connection_ended_without_input`). `Scripts` disappears with S1.

---

## D. Decisions made in more than one place

### D1. "Will a script be asked for this target, and by which engine?"
Sites: `Inner::system` and `Inner::detected` (do it), `Scripts::settings` and
`Scripts::for_kind` (predict it), `Inner::may_ask_script`, `Resolver::path_dependent`,
`inspection.rs` (`settings`, `validate`), `Snapshot::new`, `Engine::evaluate`.

They are held in step by a `debug_assert!` in `Inner::ask`, by
`only_a_script_makes_the_route_depend_on_the_path` and by
`script_backends_and_the_options_they_use`, which restates the table it tests. The cost
of drift is real: `path_dependent` decides whether HTTP connections are pooled across
paths, so a wrong "no" would send a request over a proxy chosen for another path.

Owner: the plan of S1.

### D2. "Is this script location usable?"
Sites: `pac::location`, called by `Named::location`, `Scripts::location`,
`Scripts::for_kind` (an inline copy of the previous one), `inspection::location`,
`Engine::evaluate`, `document::fetch`; plus `wpad::fetchable`, the NUL check in
`winhttp.rs`, `url()` in `cfnetwork.rs`, and `Request::get` in `fetch`.

They already disagree on whitespace and control characters (B8) and on logins (B7).
`Named` holds the checked answer, yet `validate` for fixed system settings asks again
from the raw text. The size of inline text has the same pattern: `Named::text`,
`Cache::evaluate`, `PacScript::load_inline`, `inspection::inline`.

Owner: the constructor of `ScriptLocation` and of a `ScriptText` (A1).

### D3. "Which settings source did the application choose?"
`ResolverBuilder::source` holds it, `Options::requested_source` a second copy, and
"unset means desktop" is written out in `Options::build`, in `validate` and in `Debug`.
`Options::build` and `validate` each compute "helpers are used" from it. One enum with
a `Default`, kept in the plan, answers all of them.

### D4. "Which desktop is this, and whose settings count?"
- `input.rs`: `names_kde` or empty decides whether KDE directories are gathered.
- `input.rs`: the same test again decides whether KDE variables are kept.
- `input.rs`: GNOME and MATE are known, everything else is `Issue::UnknownDesktop`.
- `system/posix.rs`, `choose`: everything that is not KDE is read as GNOME.

The last two say different things of Cinnamon, Budgie or XFCE: `validate` calls the
desktop unknown, so `checked()` fails, while the lookup reads GSettings for it on purpose
and a test (`the_running_desktop_decides`) confirms that. Owner: A6.

### D5. "What does a bypass list mean that is not text?"
- `resolver/compile.rs`: `NO_PROXY` through `from_utf8_lossy`. Readable entries count,
  damaged ones are mostly skipped, a damaged wildcard is silently dead.
- `system/posix/kde.rs`, mode 4: the whole variable becomes one unreadable entry, so its
  readable entries are lost.
- `system/posix/gnome.rs`: one damaged string loses the whole list.
- `system/wininet.rs`: one unpaired surrogate fails the entire read, so every target is
  refused.
- `system/macos.rs`: only the damaged item is unreadable.

Five answers to one policy question. Owner: `Bypass`, with constructors from bytes and
from items, decoding per entry.

### D6. "Can what is kept still be used, and for how long?"
- `resolver/store.rs`: `Reading { retention, ttl }`, tested in `settings_with`.
- `pac/script/cache.rs`: `Judged.retention`, tested in `entry` with TTLs from the cache.
- `pac/script/names.rs`: `Names::refresh`.

The first two are the same rule (failure class times budget, then age) over the same
`Flight`, written twice with two expressions of "never expires". `load_source` fills
`Judged.retention` with a placeholder `Keep`, and `Cache::evaluate` overwrites it.
Owner: `Flight`, storing `Lifetime::{Once, For(Duration), Always}` with the value, and
`fresh(now)`. The placeholder then has nowhere to live.

### D7. "What does a failure say about its source?"
`Says` is the good central idea, but the mapping is spread:
`SettingsProgramFailure::says`, `FileFailure::says` and `NativeSettingsFailure::says` in
`error/`, `PacFailureCause::says` as an inherent method in `pac/script/load.rs` on a
type of `error/`, `cache_settings_error` in the resolver with a catch-all (B6), and
`WorkerFailure`, which has no `says` and is repeated as `Says::Here` in each. Owner:
`error/`, one total method per type including `Error`.

### D8. "How is this failure told to the diagnostics?"
`error/stage.rs` plus `connector/report.rs` (exhaustive, good), `resolver/news.rs`
(catch-all, B5), the 30-line match inside `search` in
`pac/script/load/discovery.rs`, `pac::unreachable_cause`, and the `From` impls for
`Origin` and `Scheme`. Put the projections for discovery beside `stage.rs`, all without
wildcards.

### D9. "What does a failed lookup by the system's resolver mean?"
`pac/script/names/system.rs` calls `getaddrinfo` itself and distinguishes missing, for
now, and local. `crates/straumr-http/src/socket/dns.rs` (`ask_system`, `short_of`) and
`socket/failure.rs` (`DialError::lookup`) ask through the standard library with the same
`errno` technique and the same reasoning in comments. They disagree: a name server that
did not answer (`EAI_AGAIN`) is "nobody knows" to a script and `Unreachable` to a dial,
and `Unreachable` is what lets a lookup go past a PAC script and marks a proxy as down.
Each also has its own pool of 16 threads and its own limit on addresses.

Owner: `straumr_http::socket::dns`, with the finer result, used by both. The PAC
engine would drop its `libc` and `errno` dependencies, and dials would gain the
distinction.

### D10. "Is an entry for FTP an HTTP proxy?"
`SystemSettings::set_endpoint` (`RouteSlot::Ftp => "http"`) and
`Scheme::from_vocabulary` (`(WinInet, "ftp") => Http`). They agree today. Resolved by A4.

### D11. "The network has changed"
Nothing owns it. `Resolver::invalidate_network` clears portable scripts only. Desktop
settings stay up to a minute, WinHTTP's session cache stays, and the method does not
exist on macOS or without `pac`, so an application needs its own `cfg` to call it.
There is no way to have the settings read again. There is also no watching: discovery
polls by age, and GSettings, System Configuration and the KDE files are never
subscribed to. One `Resolver::network_changed()`, present in every build, that expires
settings, scripts, names and the WinHTTP session, would be the owner, and a later
watcher would call the same.

### D12. Lists and limits held in step by tests
- `straumr_test_support::PROXY_VARIABLES` repeats the names of `slots!`, `NO_PROXY` and
  `REQUEST_METHOD`. `isolated_tests_clear_every_route_variable` compares them. The
  crate edge forces a copy, but the proxy crate could export the list for tests.
- `tuning.rs` claims the fixed limits, yet `work.rs` has 256 callers for a resolver,
  4096 for the process and 120 seconds of waiting as literals in code and tests. The
  test `guide_proxy_resource_limits` cannot see them.
- `ConfigError::fmt` maps `Fallback` to `"all"`, which `RouteSlot::explicit` already
  returns.
- `PacScript::with_date_sources` and `PacInputs::dates` are two ways to give the same
  thing, and `Runtime` stores `dates` and `resolver` beside the `tuning.inputs` they
  came from. `probe` is read from the tuning instead.

---

## S. Structure

### S1. Compile once, then execute and inspect the same thing (rewrite)
Today a lookup interprets `Kind`, `Snapshot`, `SystemSettings` and options as it goes,
and three other parts re-interpret them. I would replace that by a pure function

```rust
fn plan(input: &Selected, engines: Engines) -> Plan
struct Plan { bypass: Bypass, stages: Vec<Stage>, issues: Vec<ConfigIssue> }
enum Stage {
    Script { source: BackendSource, if_unreachable: Next, .. },
    Manual { proxies, bypass, implicit_loopback: No },
    Refuse(Error), Direct,
}
```

- `lookup` walks the stages. It is the only code that knows what follows what.
- `validate`, `Debug`, `path_dependent`, `names_https_proxy` and the settings event are
  folds over the same stages. `Scripts`, `may_ask_script`, `Named`, `TableOrigin`,
  `Options::requested_source` and the `debug_assert!` go.
- `Engines` (which backend runs text, locations and searches) is a value, so the plans
  of all platforms can be tested on one host. `ScriptKind::select` and its test already
  want this.
- For live settings the plan is made once for each read and shared by `Arc`.

The last point is also a saving. `settings_with` clones the whole `Snapshot` for every
lookup: the settings, the script text (twice, in `settings.pac` and `named`), all
proxies with their logins, and the bypass list. `Cache::evaluate` then clones the
`Source` again and hashes it as map key. With an inline script of up to 1 MiB that is
several megabytes copied for each connection.

### S2. One seam for the three engines
`pac/mod.rs` is the parser of PAC answers, the notice bookkeeping, the choice of
backend, URL admission, the source type and the engine with three bodies spliced by
`cfg`. `Engine::new` takes parameters that exist in some builds, and names them `_` in
others. Suggested:

- `pac/answer.rs`: `parse_pac_result`, `PacAnswer`, `collect`. Pure.
- `pac/source.rs`: A1.
- `pac/engine.rs`: a trait or enum with `evaluate(&Source, &Target, ..)`, and
  `engine/portable`, `engine/winhttp`, `engine/cfnetwork`.

`system/winhttp.rs` and `system/cfnetwork.rs` each hold two unrelated things today:
reading settings and running scripts. `native_pac.rs` and `pac/mod.rs` import from each
other's side (`system` uses `pac::{Pac, Source, collect, endpoint}`, `pac` uses
`system::{winhttp, cfnetwork, process, nmcli}`), so `pac` and `system` are a cycle. With
the engines under `pac/engine` the arrow is `resolver -> {pac, system}`, and both use
helpers from a third module.

### S3. Platform predicates
There are 114 lines with a `target_os = "macos"` predicate in the crate, mostly spelled
variants of three facts: "reads a Unix desktop", "fetches scripts itself", "has a native
engine", each with and without `test`. Some leak into the logic: `Pac::Absent` exists
under one predicate, so every match on `Pac` repeats it. Two remedies:

- Gate whole modules, and let variants exist in every build. `expect(dead_code)` on one
  enum is cheaper than a predicate in every match.
- Name the facts once, with a small Rust `build.rs` that emits `cfg(unix_desktop)`,
  `cfg(portable_fetch)` and `cfg(native_pac)`. No C is involved.

### S4. Split `resolver.rs`
It has 1130 lines and at least six subjects: `ProxyVariable`, `ProxyConfig` and
`ConfigError`; the plan (`Named`, `Snapshot`, `Scripts`, `Kind`); the resolver; the
options and the builder; `SettingsSource`; and an inherent impl on `Error`
(`settings_summary`) that belongs in `error/`. Children start with `use super::*`, so the
split into files gives no boundary. After S1: `config.rs` (explicit and environment
input), `plan.rs`, `builder.rs`, `resolver.rs`, `settings_cache.rs` with the news.

The two halves of news are worth keeping apart: ordered delivery (`queue`, `published`,
`reporting`) is a general mechanism, and "what changed" is about settings.

### S5. Names and homes that mislead
- `route.rs` has no route. It holds what the connector says afterwards (`RouteTaken`,
  `FailedRoute`, `ConnectError`, `Way`) and belongs to `connector/`. `Route` is in
  `proxy.rs`, the tables are in `routing.rs`.
- `answer.rs` is about waiting for a thread, not about answers of proxies. It belongs in
  `work/`.
- `work/grant.rs` serves only the logins and the connector. It also defines a second
  `Turn` next to `work::Turn`. It should live with `logins.rs`.
- `input.rs` is the process environment, and in half of it the desktop. The desktop part
  belongs to `system/posix`.
- `system::process` is used by `pac::wpad` as well. Helpers (`process`, `nmcli`,
  `HelperEnvironment`) are a module of their own. There are two types called `Variables`,
  one of wiped values and one of plain ones.
- `bypass::Prefix` is shared with the PAC function `isInNetEx`. It and `HostPattern`
  form an address-and-host matching module with `glob.rs`.
- `work::told_after` is about the delivery of diagnostics, not about work. It would fit
  beside `straumr_diagnostics::gather`.

### S6. Generic machinery in the wrong crate
`Board`, `Flight`, `Turn` and `aside` know nothing of proxies.
`crates/straumr-http/src/offload.rs` has its own `Places`, `Place`, shared results and
`QuotaExceeded`. Two crates of one family each maintain an admission queue, a "one
result for all" primitive and "leave the thread behind" rules. One home (straumr-base or
a small crate of its own) would let the subtle parts (wakes without a lock, results
published before the turn is given back, panics) be proven once. `ADMISSION` itself and
the numbers stay here.

### S7. Policy in the diagnostics crate
`ProxyHelperQuery::exit` in `crates/straumr-diagnostics/src/proxy.rs` decides which exit
code of `nmcli` or `gsettings` means "no settings", and so whether traffic goes direct.
That is discovery policy, in the crate that only reports, and `subject.rs` calls it again
to pick a level. The proxy crate should classify and put the class into the event, which
then derives its level from what it was told.

### S8. Tests that mirror an accident
- `pac/script/load/discovery_tests.rs` is included with `#[path]` from
  `pac/script/cache/tests.rs` because it borrows that file's fixtures. `cache/tests.rs`
  also holds tests of the worker, of files, of decoding, of `PacScript` and of
  retention, and `cache/tests/execution.rs` tests the JavaScript functions. The cache is
  the subject of perhaps a quarter. A `pac/script/testing.rs` with the server and the
  runtimes would let each test live beside its subject.
- `cache.rs` ends with `#[cfg(test)] use` lines that exist for the child module.
- `tests/parked.rs` is about connections and logins. Nothing in it concerns discovery.
- `tests/http/pac.rs` is mostly about `Resolver::lookup`. Only one or two cases need an
  HTTP client on top.
- Stand-alone `#[test]` functions sit between production items in `system/mod.rs`,
  `system/wininet.rs`, `pac/mod.rs`, `pac/wpad.rs`, `work.rs` and `tuning.rs`.
- WinHTTP's error table in `Session::evaluate` is a closure inside an `unsafe` function
  and can be tested on Windows only. CFNetwork's `judge` is pure and tested everywhere.
  Do the same for WinHTTP.

### S9. A thread for every question to a script
`Shared::find_on` runs `Worker::ask` through `Claim::run`. For an asynchronous caller
that starts a new OS thread for each lookup, whose only job is to block on a channel from
the script's own thread. The reply channel is an `async_channel` and the time limit is an
`Alarm`, so an asynchronous `ask` could be awaited by the caller. What has to survive a
dropped caller is the state change of `Worker` (`Stuck`, `Lost`) and the delivery of the
events. The worker thread can do both, if it returns the turn itself. This removes a
thread start for each PAC-routed connection, and one of the process-wide places.

A related option: expired settings are read while every lookup waits, so on a desktop
once a minute a connection pays for `gsettings` and several starts of `nmcli`. Serving
the old settings during a refresh would hide that. It is a trade, since a proxy that was
just switched off would be used once more.

---

## Looked at and left alone

- The bypass is parsed and matched in one place, for the environment, explicit
  configuration and all systems. `LoginPolicy` deliberately differs on the apex, uses
  the same `HostPattern`, and is tested beside it (`host_suffix_semantics`).
- Loopback has one owner, `straumr_http_core::grammar`.
- `Target` has one place for what a script may see (`shows_path`, `in_the_open`), used by
  both URL forms and by the pooling question.
- `collect` and `endpoint` in `pac/mod.rs` judge the answers of all three engines.
- `Says` crossed with `Budget` is a clear model of what may be remembered.
- The repeated deadline checks (`end.expired()` before each step, `BudgetSpent`) are one
  answer confirmed at each chokepoint, not copies.
- `inline_fits` before the cache key is built is a needed guard, though it should be a
  property of the type.
- In CGI programs `HTTP_*` is removed before anything else sees it, KDE's indirect
  variables and the helpers included.
- The `unsafe` code in `winhttp.rs`, `cfnetwork.rs` and `names/system.rs` looked sound on
  reading. In particular a late WinHTTP callback gets a number, not a pointer.

## Order I would do it in

1. B1 to B6, each small and local. B1 with the `NotRun` type, B5 and B6 with total
   matches.
2. A1 and A2, which change the readers in `system/` and the public `SystemSettings`.
3. S1 on top of them, deleting `Scripts`, `Named`, `may_ask_script`.
4. S2, S3 and S5 as moves, with the tests of S8 following their subjects.
5. D9 and S6 with straumr-http, S7 with straumr-diagnostics.
