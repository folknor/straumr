# Proxy discovery, routing, and logins

How `straumr-proxy` decides whether a connection goes through a proxy, how it
reads environment and operating-system settings, how it runs PAC scripts and
WPAD, when it fails over between routes, and how it handles proxy logins.

For certificate trust on `https://` proxies, origins, and HTTPS PAC fetches,
see [TLS trust](tls-trust.md). For connect deadlines, clocks, and error types,
see [timeouts and errors](timeouts-and-errors.md).

## Resolution order

The HTTP client and WebSocket dialer connect directly by default. With the
default `http-connector` feature of `straumr-proxy`, assign
`straumr_base::Shared::new(Arc::new(HttpConnector::shared()))` to the `connector`
field of `straumr_http::Config`. For WebSocket pass `Arc::new(HttpConnector::shared())`
to `straumr_ws::Dialer::with_connector`.
The [`ureq` agent](#ureq-reads-the-variables-by-its-own-rule)
has its own defaults.

`Resolver::default()` chooses routes for a `Target` in this order:

1. **Environment variables**: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and
   `NO_PROXY`. If any of the three proxy variables is set, the environment
   decides alone and system settings are not consulted. If only `NO_PROXY` is
   set, system settings supply the proxy and `NO_PROXY` still applies.
2. **System settings**: Internet Options on Windows, System Configuration on
   macOS, and GNOME, MATE, KDE, or NetworkManager on other Unix systems. Within
   system settings, automatic discovery (WPAD) runs first, then a configured
   PAC script, then manual proxies.
3. **Direct** (`Route::Direct`).

The resolver checks `NO_PROXY` and implicit loopback exceptions before reading
system settings. System exceptions apply only when selecting a manual proxy,
except those of GNOME and MATE (`Origin::Gnome`), which come before automatic
discovery and the PAC script too. For example, a host listed in Windows
`ProxyOverride` can still go through a proxy chosen by PAC, and one listed in
GNOME's `ignore-hosts` goes direct without the script being asked. A matching
`NO_PROXY` entry skips PAC on every system.

Malformed proxy settings fail closed for the targets they cover instead of
silently going direct. Call `Resolver::invalid_environment_variables()` at
startup to detect invalid environment variables before making connections.

Target schemes map to four manual slots:

- `http` and `ws` use the HTTP slot.
- `https` and `wss` use the HTTPS slot.
- `ftp` uses the FTP slot, which only system settings fill. The variable
  `FTP_PROXY` is not read by itself, and `ProxyConfig` has no field for FTP.
- Every other scheme (including `ftps`, `imap`, and custom schemes), and any
  unset HTTP, HTTPS, or FTP slot, uses the fallback slot (`ALL_PROXY` or the
  system fallback list).

A server in an FTP field without a scheme is read as an HTTP proxy, which has
to accept `CONNECT` to FTP ports. `ftp://` before it names a gateway that speaks
FTP and expects a login such as `user@host`. Such a gateway makes no tunnel, so
it leaves the FTP slot unreadable: FTP targets that select it fail with
`LookupError::InvalidSystemSettings` and use neither the fallback nor a direct
connection.

To bypass environment and system discovery completely, construct a fixed
resolver with `Resolver::explicit(&ProxyConfig)`, `Resolver::pac_url`,
`Resolver::pac_script`, `Resolver::routes`, or `Resolver::direct`. Use
`Resolver::builder()` to supply a custom environment (`environment`), disable
system reads (`settings(SettingsSource::Disabled)`), supply fixed settings or a reader, control settings caching (`refresh`, default 60 seconds;
`settings_failure_ttl`, default 30 seconds, though a local shortage of readers or
threads, or of descriptors or memory for opening and reading a file or starting a helper, is
tried again at once), change PAC fallback
(`pac_failure`), or add default credentials (`login`).

### Checking startup settings

Each call to `ResolverBuilder::settings` replaces the previous source. Pass a
`SystemRules` or `SystemSettings` value directly, or choose `SettingsSource::Desktop` (the default),
`SettingsSource::Disabled` or `SettingsSource::reader(read)`. A reader receives
the cutoff for the whole read and must honour it. Environment proxy variables
still take precedence. Fixed settings skip the read cache and can still select PAC.

Start with `SystemRules::new(Origin::Application)`. Set `discovery` to
`Discovery::Search` for automatic discovery and `pac` to `Some(PacSource::url(url))`
or `Some(PacSource::inline(text))` for a named script. An invalid script keeps
its place in the lookup order and fails when selected. The manual proxy slots
and their bypass list come last. With `Origin::Gnome` the bypass list comes first. A reader can return `Ok(Some(rules.into()))`
or `Ok(Some(SystemSettings::Unreadable { origin, cause }))` when a selected
source is unreadable. `Resolver::settings()` returns `SettingsSnapshot::Unused` when
the plan does not consult the system, including when proxy variables take
precedence. It returns `Absent` when the reader found no settings and
`Present(settings)` for a fixed or read snapshot. The latter holds a shared
`Arc<SystemSettings>`. Inspect it with `settings.rules()`.

Each successful read compiles one shared plan. An environment bypass is checked
before reading settings or asking a script. Inspection, diagnostics and lookup
use the same stages. Connection pooling accounts for every script a future read
could select.

Call `ProxyConnector::validate()` for a list of `ConfigIssue` values. It checks
the resolver snapshot and connector timeout without running a reader. Use
`validate_with_settings()` at startup to include a settings read through the
shared cache. It returns `(issues, read_result)` so the cause of a failed read
is available without repeating it. This can block and start desktop helpers. Both methods are also
available on `Resolver`. Neither fetches a script, tests a socket or runs login
or TLS callbacks. PAC locations are checked for URL syntax and supported schemes.
Native engines decide which locations they can load.

Inspection and lookup use the same `VariableProblem` or `SystemProblem` for
a bad proxy slot. These include the cause and the selected variable spelling or
system field. A list index, when known, starts at zero. Whole-source problems
use `SettingField::Source`. For a failed read, `LookupError::settings_summary()` gives
the classification reported to the settings observer.

Review findings per setting. An ignored option or skipped exception may be
intentional. An empty fixed route list fails every lookup. A zero timeout can
leave no time for the operation, while a zero cache lifetime disables reuse.
A live settings source may select a different script after refresh. Portable
PAC tuning applies to script text only on Windows and to no resolver scripts
on macOS. Windows auto-logon applies only to native discovery and downloads.

`Debug` shows source selection, counts, timing and limits without reading
settings or printing addresses, scripts or credentials. The HTTP client supplies
its own socket options. A dynamic desktop origin is known only after a read.

For failed opens, diagnostics report `ProxyLookupFailed` before a route can be
tried and `ProxyRouteFailed` per failed attempt, including `LoginCapacity`.
`ProxyTlsEstablished` says what TLS with an `https` proxy has settled, whatever becomes of the route.
`ProxyOriginTlsFailed` says that a route was open and TLS with the origin failed over it, and how. A
policy for the origin that gives no session is only in the error, since nothing was tried.
`ProxyForward407` reports whether the transport took the whole request and
whether the exchange rejected a login, even with `refusals_as_responses()`.

No event names a host. The `purpose` on an HTTP connection distinguishes a
[fetch of a PAC script](timeouts-and-errors.md#process-wide-diagnostics-straumr-diagnostics)
from an application request. Fetching the script uses the direct HTTP connector,
so failures appear in HTTP diagnostics without a proxy route event.

A `ProxyRoute` carries the `connection` number used to correlate events on it.
The route also says which place it has in the list that the
resolver gave for that connection, how long the list is, and the scheme of the proxy, or none for
a direct route. Lists can differ from target to target, so the same place can be another proxy.
What else is told of the settings:

- `ProxySettingsRead`: the settings of the system were read for the first time, are not what
  they were, or can be read again. Reading them again with the same result is no event. Its `state` is
  one of these. A change of an address or of the exceptions is news with the same state as before.
  - `Absent`: no source has settings.
  - `Direct(origin)`: the source has neither a proxy nor a script, nor asks for a search.
  - `Configured`: with the `origin`, and whether there is a search for a script (`detect`), a named
    `script` or `proxies`. One entry that cannot be read counts as being there.
  - `Unreadable(origin, problem)`, at `Warn`: the source was read and cannot be made sense of as a whole, as with an
    unknown proxy mode. Every target that goes by the settings fails with `LookupError::InvalidSystemSettings`, and
    none of them goes direct. `ProxySourceProblem` has the kind of fault.
- `ProxySettingsReadFailed`, at `Warn`: whose settings could not be read, and the kind of failure.
  Each kind comes once until the settings can be read again.
- `ProxyBypassEntrySkipped`, at `Warn`: an entry of a [bypass list](#environment-variables-and-no_proxy)
  that is in use cannot be read, by its place among those that are not empty, from 0. It comes when
  the resolver is made, and for the settings of the system when they are read and anything
  about the unreadable entries is not as before, and then for all of them. `Bypass::parse` tells of nothing, since its result has `skipped()`.

### When the network changes

Nothing here watches the network or the settings of the desktop. What was found out is used until it is
too old, and for good where a lifetime is `Timeout::Off`. An application that knows of a change, as when
a VPN goes up or a laptop has moved, says so with `Resolver::network_changed()`. It is there on every platform and with any features. From then on:

- The settings of the system are read again.
- A script is searched for, fetched and loaded again, and asks for its names again. The threads of the
  scripts before end once no lookup has them.
- Failures to read, find, fetch or load are forgotten.
- Which proxies did not answer is forgotten, for the [order of the routes](#failover-between-routes).
- What an HTTP client remembers of the [routes of its paths](#pooled-connections) is void. It looks each path
  up again with the next request for it.
- A later request of an HTTP client does not share a dial from before the call, over `https` too, and so has
  nothing of its failure. Only if the limits on connections leave no room for a second dial does it wait for the
  first one to end.
- On Windows WinHTTP gets a new session, without what it had cached in this process. The service that
  it shares with the whole machine is left to notice a change of address itself. What CFNetwork keeps
  on macOS is up to that system.

The call itself reads nothing. It is for all clones of the resolver, for those made from it with
`with_pac_tls`, and for every `ProxyConnector` that has one of them, also in an `HttpConnector`. For the connector of the process that
is `ProxyConnector::shared().resolver().network_changed()`, which counts for `shared_system()` too.

A lookup that is under way can finish with settings or a script that it already had, and what it does after that
can be on the new network. Work of the resolver that began before the call is finished for those who had joined it and
is not kept. So a `SettingsSource::reader` can be called while an earlier call of it has not returned.

These stay as they are: settings and scripts that the application gave, refused logins, a `PacScript` that the application
holds itself, and [open connections](#pooled-connections).

### Events of a lookup

What happens while the settings are read, or a script is searched for, fetched, loaded or asked, is
reported once the part of it that others share is done, or can end without whoever reports. Work of an
asynchronous lookup is never queued in a pool of the application. It has a thread of its own, `straumr-lookup`,
which reports it also if the lookup was given up. If the system refuses that thread, whoever polls the
lookup reports the refusal. All this goes
for every event that comes of it: also the redirect of a script or TLS with its server, a
refused certificate of its server and a thread that the system did not give. The thread that reports them need not be the one that did the work or that
asked, and reporting can delay the caller but does
not use the lookup allowance. If the work panics, they are lost.

So an observer or an application logger that needs a proxy itself can make a synchronous lookup, with the same resolver too,
and from any event of the family. That is the one exception to
[what a logger may do](timeouts-and-errors.md#process-wide-diagnostics-straumr-diagnostics). What a
lookup can still wait for:

- A `SettingsSource::reader` gets the same for what it calls on its own thread of `straumr-proxy`,
  such as `SystemSettings::read`, and of the client of `straumr-http`, and for the threads that those
  start. If it asks another resolver, the news of that one's settings wait too, and later news can
  come before them. Not covered are threads of your own, those of the other crates, and
  connections that an HTTP client had open before: their events
  come at once, and a logger that then asks the resolver waits for the reader.
- A reader that uses an HTTP client of the application shares its connections, its dials and its
  limits with all that this client does. If the event is of a dial that is still under way there, the reader can wait
  for that dial, which waits for the logger. Give a reader a client of its own.
- A logger that causes another read with each event, as with a `refresh` of zero, never comes to an
  end. A guard against recursion does not help, since the events come one after the other.
- A lookup of the logger's tells its own events, most of them before it returns and on its thread. The logger must
  not hold a lock then that it takes for each event.
- On the thread of an async runtime a lookup keeps other tasks waiting, and can itself need
  one of them. Hand such an event to another thread. Waiting tasks reserve no places for
  name lookups or root loads. Once a worker starts, it keeps its place until the system call
  returns, even if the task that asked stops running.
- `ProxyConnector::connect_blocking` gathers diagnostics on its calling thread until the route
  search has released its claims on root loads and name lookups. A synchronous observer there
  can start another lookup without waiting on a competing route in the same call.
- Code of the application that a lookup runs, such as a clock or a certificate verifier, must not wait for the logger.

## Environment variables and `NO_PROXY`

For duplicate names the first value wins, even when empty. Empty and
whitespace-only values count as unset. On Unix, uppercase names are
checked before lowercase (`HTTP_PROXY` before `http_proxy`, after discarding
empty values). On Windows, environment variable names are case-insensitive.

When `REQUEST_METHOD` is set (as in CGI programs), `HTTP_PROXY` is ignored so
an incoming HTTP `Proxy` header cannot redirect outbound requests. On Unix,
lowercase `http_proxy` still counts; on Windows, case-insensitivity means
neither is used.

A non-UTF-8 or unparseable proxy endpoint marks that slot unreadable and fails
every target that selects it, even when `ALL_PROXY` is valid. In `NO_PROXY`,
each entry is decoded separately. A damaged entry counts as unreadable,
even when it contains a wildcard. Other complete entries still apply.

`NO_PROXY` is a comma- or whitespace-separated list of bypass rules:

- **Domain names**: `example.com`, `.example.com`, and `*.example.com` all
  match both the domain itself and its subdomains (normalized with IDNA).
- **Addresses and CIDRs**: IPv4 and IPv6 literals (bracketed or not) and CIDR
  ranges, including short IPv4 forms such as `169.254/16`. Address rules match
  address literals only and never perform DNS lookups.
- **Ports**: any host, IP, or CIDR rule may end with `:port`. Use brackets
  for an IPv6 address with a port, as in `[2001:db8::1]:443`. An entry that
  parses as a whole IPv6 address has no port restriction.
- **Wildcards and `<local>`**: `*` matches everything; `<local>` matches
  single-label hostnames without a dot (never IP literals); `*` and `?` globs
  match hostnames, except numeric-only globs (such as `10.*`) match IP literals
  only. Labels without a wildcard are normalized with IDNA. A label that has both a wildcard and
  letters outside ASCII (such as `pø*.example`) has no form that a hostname could match, so its
  entry is skipped and reported.
- **Scheme prefixes**: prefixing an entry with a scheme (such as
  `http://example.com` or `imap://mail.example:143`) restricts it to that
  scheme. `http` and `ws` match each other; `https` and `wss` match each other.
- **Loopback**: discovered settings (environment and system) implicitly bypass
  loopback targets (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`, and
  IPv4-mapped loopback) unless `NO_PROXY` contains `<-loopback>`. `<-loopback>`
  removes only the implicit exception; explicit bypass rules still apply. In the exceptions of
  the system the entry has no effect, in `SystemSettings::manual` either.
  `Resolver::explicit` has no implicit loopback exception.

Unparseable bypass entries are skipped (those targets keep using the proxy) and
can be inspected via `Resolver::skipped_bypass_entries()`. When entries were
skipped, `Resolver::skipped_bypass_source()` identifies `NO_PROXY` or
`ProxyConfig.no_proxy`.

The same rule applies to individual desktop exceptions, including KDE variables,
GNOME strings with invalid escapes and macOS array items. When the boundaries
of a GNOME list are lost, the entire list counts as one unreadable entry.
An exception recovered from a damaged system list cannot override an unreadable
proxy slot, nor, in GNOME's `auto` mode, a script setting that cannot be used. Failures decoding a whole settings source still fail the read,
including an unpaired UTF-16 surrogate in Windows Internet Options.

`Resolver::explicit` returns a `ConfigError` for a malformed proxy endpoint.
Its `field` is the first failing `ConfigField` in order (`Http`, `Https`, `All`).
Its `source` preserves the parse error.

`ProxyConfig::http`, `https` and `all` are of the type `SecretText`, made with `into()` from a
`String` or `&str`, since they can hold a login. `no_proxy` is a plain `String`, and entries of it
can be shown, so put no secret there. Which copies of a login are wiped is in
[Security](security.md#what-is-wiped).

### `ureq` reads the variables by its own rule

`TlsConnector::agent` requires an explicit choice of `UreqRouting::Direct`,
`UreqRouting::Proxy(proxy)` or `UreqRouting::Builder`. Only the last accepts
the builder's default selection from the same variables. `ureq` reads them itself, and one
program that uses both can get two answers:

- It keeps one proxy for every target, whatever the scheme: the first that it can read of
  `ALL_PROXY`, `all_proxy`, `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY` and `http_proxy`.
- A value that it cannot read is skipped, as if it were not set. If no other variable has a
  proxy, the request can go to the server directly.
- `HTTP_PROXY` counts under CGI too, where the client that sent the request chooses it with a
  `Proxy` header.
- Loopback targets go through the proxy as well, unless `NO_PROXY` names them.
- `NO_PROXY` is split at commas only, and spaces around an entry do not count. A name matches
  that host alone, a leading `.` or `*.` covers subdomains only, and there are no ports or address
  ranges.

They also ask different things of an HTTP or HTTPS proxy. `ureq` forwards requests for `http`
URLs, unless the proxy was built with `force_tunnel(true)`, and `HttpConnector` of
`straumr-proxy` [asks for a tunnel](#tunnels-http-forwarding-and-failover) unless it is told to forward.

In a program that can run under CGI, or where a request must not go around the proxy, do not leave
the choice to `ureq`: give its configuration a proxy that you made yourself, or `.proxy(None)`
for none.

The table has what each reader makes of some environments in which no other proxy variable is set.
"direct" means that the variables name no proxy for the target. `straumr-proxy` asks the system
settings then if none of the three proxy variables is set, and so does `ureq` on Windows if it was
built with `win-system-proxy`.

<!-- guide_tables variables -->

| Variables | Target | `straumr-proxy` | `ureq` |
| --- | --- | --- | --- |
| `HTTP_PROXY=` | `http://example.com` | direct | direct |
| `HTTP_PROXY=http://one.test:8080` | `https://example.com` | direct | `http://one.test:8080` |
| `HTTPS_PROXY=http://one.test:8080` | `http://example.com` | direct | `http://one.test:8080` |
| `HTTP_PROXY=http://one.test:8080`, `HTTPS_PROXY=http://two.test:8080` | `http://example.com` | `http://one.test:8080` | `http://two.test:8080` |
| `HTTPS_PROXY=http://one.test:8080`, `ALL_PROXY=http://two.test:8080` | `https://example.com` | `http://one.test:8080` | `http://two.test:8080` |
| `HTTPS_PROXY=ftp://one.test`, `HTTP_PROXY=http://two.test:8080` | `https://example.com` | fails | `http://two.test:8080` |
| `HTTPS_PROXY=ftp://one.test` | `https://example.com` | fails | direct |
| `HTTP_PROXY=http://one.test:8080`, `REQUEST_METHOD=GET` | `http://example.com` | direct | `http://one.test:8080` |
| `ALL_PROXY=http://one.test:8080` | `http://127.0.0.1` | direct | `http://one.test:8080` |
| `ALL_PROXY=http://one.test:8080`, `NO_PROXY=example.com` | `https://example.com` | direct | direct |
| `ALL_PROXY=http://one.test:8080`, `NO_PROXY=example.com` | `https://a.example.com` | direct | `http://one.test:8080` |
| `ALL_PROXY=http://one.test:8080`, `NO_PROXY=.example.com` | `https://a.example.com` | direct | direct |
| `ALL_PROXY=http://one.test:8080`, `NO_PROXY=.example.com` | `https://example.com` | direct | `http://one.test:8080` |
| `ALL_PROXY=http://one.test:8080`, `NO_PROXY=example.com:443` | `https://example.com` | direct | `http://one.test:8080` |
| `ALL_PROXY=http://one.test:8080`, `NO_PROXY=[2001:db8::1]:443` | `https://[2001:db8::1]` | direct | `http://one.test:8080` |
| `ALL_PROXY=http://one.test:8080`, `NO_PROXY=[2001:db8::1]:443` | `https://[2001:db8::1]:8443` | `http://one.test:8080` | `http://one.test:8080` |
| `ALL_PROXY=http://one.test:8080`, `NO_PROXY=10.0.0.0/8` | `https://10.1.2.3` | direct | `http://one.test:8080` |
| `ALL_PROXY=http://one.test:8080`, `NO_PROXY=other.test, example.com` | `https://example.com` | direct | direct |
| `ALL_PROXY=http://one.test:8080`, `NO_PROXY=other.test example.com` | `https://example.com` | direct | `http://one.test:8080` |
| `ALL_PROXY=http://one.test:8080`, `NO_PROXY=other.test` | `https://example.com` | `http://one.test:8080` | `http://one.test:8080` |
| `ALL_PROXY=socks://one.test:1080` | `https://example.com` | `socks4://one.test:1080` | `socks5://one.test:1080` |

<!-- /guide_tables variables -->

## Proxy URLs, schemes, and percent-encoding

Proxy URLs follow `[scheme://][user[:password]@]host[:port]`. The scheme
defaults to `http`. Default ports are `80` for `http`, `443` for `https`, and
`1080` for SOCKS.

| Scheme | Transport and DNS resolution |
| --- | --- |
| `http` | Plain HTTP proxy (`CONNECT` or forwarding) |
| `https` | TLS to the proxy (`CONNECT` or forwarding) |
| `socks4` | SOCKS 4; resolves the origin locally (IPv4 only) |
| `socks4a` | SOCKS 4a; proxy resolves the origin |
| `socks5` | SOCKS 5; resolves the origin locally |
| `socks5h` | SOCKS 5; proxy resolves the origin |

Bare `socks://` means `socks4` in environment variables, `Proxy::parse` and
Windows Internet Options, and `socks5h` in macOS, GNOME/MATE and KDE settings.
PAC answers use a keyword followed by a host and optional port. For example,
`SOCKS proxy.example:1080` selects `socks4` in the portable parser and
`SOCKS5 proxy.example:1080` selects `socks5h`. A URL such as
`socks://proxy.example:1080` is unusable there.

Credentials in a proxy URL are percent-decoded. In a username or password:

- `/`, `?`, `#`, and `%` must be percent-encoded. A login where one of them is not, as far as
  that can be told, is refused with `InvalidInput::ProxyLogin`.
- `Proxy::parse` ignores the path, query and fragment of an HTTP or HTTPS
  proxy URL unless one contains `@`. It rejects that URL because an unencoded
  `/`, `?` or `#` in a password could turn the username into the proxy host.
- A path other than empty or `/` on a SOCKS proxy is rejected
  (`UnsupportedFeature::SocksPath`).
- In Windows Internet Options proxy lists, `;` and whitespace end an entry and
  must also be percent-encoded inside credentials.

## Fixed capacities

These limits apply across resolvers in a process. A worker can still hold
its place after the caller gives up.

- Each resolver (including its clones) or standalone script admits 256 concurrent callers,
  with 4096 across the process. Admission to a shared read, script load or script turn
  waits at most 120 s independently of the work allowance. Standalone script calls
  use the script timeout for the turn and evaluation together. A new asynchronous claim
  that would wait when all 16 process places are occupied fails immediately. This also
  applies to an HTTP request made inside a settings reader, so nested readers cannot
  wait indefinitely for the places they hold. Joining a read or a script load that is
  under way needs no place, so it does not fail for want of one.
  Caller exhaustion and settings admission refusal return `LookupError::LookupCapacity`.
- A settings reader cannot ask its own resolver for a route, since that lookup would wait for the very read.
  A lookup from the thread of the reader fails at once with `LookupError::LookupCapacity`. That also goes
  for a task of somebody else that an executor in the reader polls on that thread: it could go on only once the reader has
  returned, and the next lookup finds the result. If the reader waits for another thread that asks,
  nobody can see that, and that lookup fails at the admission limit or at its own deadline.
- Asynchronous lookups wait for admission to work on threads of their own, with 16 places per
  process and 4 per resolver. Waiting uses the connection deadline but leaves
  the lookup allowance intact. Synchronous work on the calling thread takes
  no such place. The places bound the work and not the threads: one that is done gives its
  place back and then tells its [events](#events-of-a-lookup), so a logger that is slow or hangs keeps
  a thread for each. A thread that the system refuses fails that lookup alone and is not
  remembered: with `LookupError::SettingsThread` for a read of settings, and for a script with
  `ScriptFailure::Worker` or `NativePacFailure::Worker`.
- Helper programs, KDE settings, WPAD host files, local PAC files and native OS
  settings have separate pools of 64 readers each where supported. A full
  pool fails that operation with `Worker(WorkerFailure::Capacity)`, which `FileFailure`,
  `SettingsProgramFailure`, `NativeSettingsFailure`, `NativePacFailure` and `ScriptFailure` have alike, as they have a thread that the system
  refused (`Start`) and one that is gone without a result (`Stopped`). A helper program that does not end when
  it is killed keeps its place for as long as it can be waited for, and no lookup waits
  for that. The events
  `ProcessStopFailed` and `ProcessOutlivesKill` of `straumr-host` tell of it, with the name of the program. On macOS the limit of
  256 concurrent CFNetwork evaluations is separate (`NativePacFailure::Worker`).
- The portable engine has 64 script workers with 16 MiB of stack each and
  16 DNS workers. Without a script worker the load fails with
  `ScriptFailure::Worker(WorkerFailure::Capacity)`. A shortage of DNS workers raises an
  exception the script can catch.
  The `NameCapacity` diagnostic can also mean that the script's own name
  cache has no room.
  A resolver keeps up to 8 scripts at a time. If all of them are in use, one more
  fails with `ScriptFailure::CacheCapacity`.

The [login limit](#logins) applies to connectors sharing login memory.

## System settings

Desktop helpers (`gsettings`, `nmcli`) use the desktop session captured when the
resolver is built. By default they get absolute `PATH` directories, home and user
names, display and message bus addresses, XDG session and configuration paths,
GSettings and dconf settings, and where GIO finds its modules (dconf is one). Other
application variables are withheld.
Every launch sets `LC_ALL=C.UTF-8` and `CHARSET=UTF-8` and removes `LANGUAGE`.
The explicit encoding asks GLib to print UTF-8 even when the locale is missing.
Use trusted programs and directories. The executable is found anew on each
launch, and a helper that substitutes `?` for a character can change a password
or introduce a wildcard in a bypass rule. That output is valid UTF-8.
Without an absolute directory in `PATH`, inspection reports `MissingHelperPath` where helpers are used.
A helper request fails before launch with
`SettingsProgramFailure::Environment(InvalidInput::HelperPath)`.

Two independent settings control the environment.

- `ResolverBuilder::environment` controls proxy variables and desktop selection
  (`XDG_CURRENT_DESKTOP`, `XDG_CONFIG_DIRS`, `XDG_CONFIG_HOME`, `HOME`) and supplies
  the default session variables for helpers.
- `ResolverBuilder::helper_environment` replaces what helpers inherit, for settings reads
  and for the DHCP lease of [WPAD](#wpad). A resolver that outlives a desktop session
  then keeps asking the one it was made in. They get the given variables, with
  the same `LC_ALL` and `CHARSET` and without `LANGUAGE`, and nothing else of the application, so include what the programs need, such as `DBUS_SESSION_BUS_ADDRESS` and
  `XDG_RUNTIME_DIR`. Programs are looked for in the absolute directories of the given
  `PATH`, which are also all that they get of it. An environment without one is refused,
  since a program that is not found counts as a desktop that is not in use. The
  first value for each name wins. Later duplicates are discarded without validation. Retained values are wiped when the last user drops them. It has no
  effect on Windows and macOS, which run no helper.

Use `settings(SettingsSource::reader(read))` to replace settings reads. A search with
WPAD still asks `nmcli` for the lease. `SystemSettings::read` captures a fresh session on each call.

The resolver tries absolute directories in order. A permission denial allows a later
executable to run. If none starts, the denial fails the lookup. When a program starts,
the debug event `ProxyHelperSelected` gives its query, invocation number, process ID
and the zero-based position of the directory among the absolute entries. It omits
paths, arguments and environment values.

A missing helper, inactive NetworkManager (8) or exit 1 (which can mean
a missing schema or message bus) counts as nothing to read. Other failures
stop the read, with one retry for vanished NetworkManager profiles. A
`gsettings` that fails can thus lead to a direct connection. The events
`ProxyHelperMissing` and `ProxyHelperFailed` of `straumr-proxy` say so each time,
with what was asked for, and the second with the exit code.
They come [after the result](#events-of-a-lookup).

In an application that ignores `SIGCHLD` the exit status of every helper is lost, and in one that
reaps every child itself, as with `waitpid(-1)`, whenever it is faster. Without the status nobody knows
whether what the helper printed is all of it, so reading the settings fails with
`SettingsProgramFailure::Reaped`, and never leads to a direct connection. Such an application has
to give the settings itself, with `SettingsSource::reader` or as fixed settings, and to
leave `discovery` set to `Discovery::Off`, since a search with WPAD runs `nmcli`.

An unknown proxy mode in GNOME, MATE, KDE, or NetworkManager fails every target with
`LookupError::InvalidSystemSettings` rather than going direct.

### Windows (Internet Options)

Read from the current Windows account via
`WinHttpGetIEProxyConfigForCurrentUser`. A Windows service running under an
account without Internet Options configured sees no system settings and goes
direct.

Manual proxy lists separate entries with `;` or whitespace. A single protocol
assignment without `@` may also separate multiple servers with `,`. Each server
in the selected list becomes a route in order, with no `Route::Direct`
appended:

- `http=`, `https=`, and `ftp=` each have their own list (all default to
  `http://` unless a scheme such as `https://` is written).
- Bare servers (defaulting to `http://`) and `socks=` (defaulting to
  `socks4://`) share the fallback list.
- For example, `http=a;http=b;c;d` uses `a` then `b` for `http`/`ws`, and `c`
  then `d` for `https`/`wss` and other targets.
- `gopher=` and unrecognized protocol assignments without `@` are ignored.
- One unreadable server marks its entire slot unreadable.

`ProxyOverride` (`Dialect::WinInet`) separates entries with `;` or whitespace.
Unlike `NO_PROXY`, bare `example.com` is an exact host match, and
`*.example.com` matches subdomains only (not `example.com` itself). `<local>`
matches hostnames without a dot.

### macOS (System Configuration)

Read with `SCDynamicStoreCopyProxies`, which gives the settings that
`scutil --proxy` prints. Only top-level values and arrays are read. The settings
of each interface (`__SCOPED__`), which hold for sockets that are bound to it, are
ignored. The resolver reports `LookupError::InvalidSystemSettings` for a nonnumeric
enable flag or a nonnumeric `ExcludeSimpleHostnames`. Settings that System
Configuration cannot be asked for, or not in time, are an
`LookupError::MacOsSettings` (wrapped in `LookupError::SystemRead`), never a direct
connection.

- Manual slots read `HTTPEnable`/`HTTPProxy`/`HTTPPort`,
  `HTTPSEnable`/`HTTPSProxy`/`HTTPSPort`, `FTPEnable`/`FTPProxy`/`FTPPort`, and
  `SOCKSEnable`/`SOCKSProxy`/`SOCKSPort` (fallback, defaulting to `socks5h`).
- Bypass reads `ExceptionsList`, plus `<local>` when `ExcludeSimpleHostnames`
  is non-zero (`Dialect::MacOs`: bare names are exact, `*.example.com` and
  `.example.com` match subdomains only, not `example.com` itself, and short
  CIDRs such as `169.254/16` are accepted).
- While `ProxyAutoDiscoveryEnable` is on, macOS `configd` publishes the
  discovered URL in `ProxyAutoConfigURLString` with `ProxyAutoConfigEnable`
  set. `straumr-proxy` treats that as discovery only, not a configured PAC
  script, so `PacFailure::Error` will not fail on networks that have no script.
  The resolver keeps the discovered URL with the settings that supplied it.
  A change to that URL takes effect on the next settings refresh.
- A configured PAC script is a location (`ProxyAutoConfigURLString`) or, as a VPN
  profile can have it, the text itself (`ProxyAutoConfigJavaScript`). The location
  takes precedence. `configd` never publishes a text for discovery, so a text
  counts as configured, and discovery is not asked before it. While discovery is
  off, an enabled script whose location or text is missing or blank fails every
  target with `LookupError::InvalidSystemSettings`, and so does a blank text while it is
  on.

### GNOME, MATE, KDE, and NetworkManager

On other Unix systems, `XDG_CURRENT_DESKTOP` (colon-separated,
case-insensitive) picks which desktop to consult before NetworkManager:

- `KDE` anywhere in the list checks KDE, then NetworkManager.
- Any other non-empty value checks GNOME's settings, then NetworkManager. MATE
  has no proxy settings of its own: its network settings change GNOME's, and
  `SystemSettings::origin()` returns `Origin::Gnome` there too.
- If `XDG_CURRENT_DESKTOP` is unset or empty, GNOME's settings, KDE, and
  NetworkManager are checked in that order.

The first source with a PAC script, discovery, or an HTTP, HTTPS, or fallback
proxy wins. If there is none, the first with an FTP proxy does, so a proxy for
FTP alone takes no other target from the sources after it. The winner decides
for every target: settings of two sources are never combined.

- **GNOME and MATE** (`gsettings list-recursively org.gnome.system.proxy`):
  - Modes: `none`, `auto` (uses `autoconfig-url` if non-empty, otherwise
    WPAD), and `manual`.
  - A port of `0` disables a slot even if a host is still stored, and an unset
    or disabled HTTPS slot inherits the entire HTTP slot (including its
    credentials or unreadable state).
  - The SOCKS proxy fills the fallback slot. If it is unset or disabled, the
    fallback slot inherits the entire HTTP slot in the same way, so the HTTP
    proxy is used for all protocols, including FTP without a proxy of its own.
    Only `use-same-proxy` set to `false` (the default is `true`) turns that off;
    HTTPS inherits HTTP regardless. MATE's network settings do not show that
    key, but `gsettings` can set it. A SOCKS proxy that cannot be read is not
    replaced by the HTTP proxy, and fails the targets it covers.
  - When `use-authentication` is `true` on the HTTP slot, `authentication-user`
    and `authentication-password` are attached to the HTTP proxy and go with it
    to the slots that inherit it.
  - `ignore-hosts` (`Dialect::GSettings`) takes the forms that GLib documents:
    `example.com`, `.example.com` and `*.example.com` each match the host and
    all its subdomains; an IPv4 or IPv6 address matches that address, and a
    network such as `10.0.0.0/8` the addresses in it. A name or an address can
    end with `:port`, an IPv6 address then in brackets (`[2001:db8::1]:443`).
    The port of a URL without one is the default of its scheme, where GLib
    wants the port written in the URL.
  - Any other entry is skipped and reported, and its hosts use the proxy, as they
    do in GLib: `*` and other wildcards (`10.*`, `pc?.example`), `<local>`,
    schemes, brackets without a port, short networks (`169.254/16`), networks
    with a port, and addresses with bits set beyond the prefix (`10.1.2.3/8`).
    So is a port that is 0, empty or too large, which GLib reads as some other port or
    as all of them, and a partial address such as `10.1`, which GLib compares with
    the end of the text of an address.
  - The list applies in the modes `manual` and `auto`, as in GLib. In `auto` an
    excepted host goes direct without discovery or the script being asked, also
    when the script is missing or broken. A list that was set for `manual` counts
    there too.
- **KDE** (`[Proxy Settings]` in `kioslaverc`):
  - Reads `kioslaverc` from `XDG_CONFIG_DIRS` (default `/etc/xdg`, least
    important first) followed by `XDG_CONFIG_HOME` (or `$HOME/.config`).
    Only absolute directory paths qualify.
  - Administrator locks (`[$i]` on a key, section, or whole file) prevent later
    files from overriding locked values. A lock on the section or file stops
    reading further files, so an unreachable home directory behind a lock is
    ignored.
  - All `kioslaverc` files combined are capped at 1 MiB; unreadable, non-UTF-8,
    oversized, or timed-out files fail with `LookupError::KdeSettings` (wrapped in
    `LookupError::SystemRead`).
  - `ProxyType`: `0` (none), `1` (manual), `2` (PAC URL in
    `Proxy Config Script`), `3` (WPAD), `4` (environment-variable indirection).
    A section without it means none, unless it names a proxy or a script. Then the
    settings are unreadable.
  - In manual mode (`1`), `httpProxy`, `httpsProxy`, `ftpProxy`, and
    `socksProxy` accept a port after whitespace (`http://host 3128`). Settings
    pages before August 2026 put `ftp://` before a host entered for FTP without
    a scheme. That still names a gateway, which fails FTP targets; for an HTTP
    proxy, enter it with `http://`. `NoProxyFor` uses `Dialect::Kde`
    (bare names cover subdomains). `ReversedException` inverts the bypass list
    when set to anything other than empty, `false`, `no`, `off`, or `0`; in
    reversed mode, any unparseable bypass entry forces every host to use the
    proxy.
  - In system/environment mode (`4`), `httpProxy`, `httpsProxy`, `ftpProxy`,
    `socksProxy`, and `NoProxyFor` name environment variables (case-sensitive, looked up in
    the resolver's environment snapshot at construction). Standard proxy
    variables still take precedence over KDE. An empty field names no variable;
    a missing, empty, non-UTF-8, or unparseable named proxy variable fails the
    targets it covers. A missing or empty exceptions variable bypasses nothing.
    `ReversedException` is ignored in mode `4`. Under CGI (`REQUEST_METHOD`
    set), variables beginning with `HTTP_` are unavailable to mode `4`.
- **NetworkManager** (`nmcli` across every active connection, so VPNs are
  checked):
  - Methods are queried in batches of up to 64 profiles. If the output
    cannot be matched to the active list, discovery checks those profiles
    individually in order within the original deadline.
  - If a profile disappears between calls (exit code 10), discovery retries
    once from a fresh active list within the same deadline. A second such
    failure ends the read with `SettingsProgramFailure::Vanished`. Its invocation,
    process ID and exit code identify the final attempt.
  - The first active profile with automatic settings counts. If it has lost
    them by the time that they are read, the next one that had some does.
  - Supplies automatic proxy settings when `proxy.method` is `auto` (`none`,
    `--`, and empty are ignored). Its `browser-only` setting is not checked and
    does not affect this client.
  - `proxy.pac-url` takes precedence over an inline `proxy.pac-script`; only
    when both are empty does `auto` enable WPAD.

## PAC scripts

Windows (WinHTTP) and macOS (CFNetwork) fetch and run system PAC scripts and
`Resolver::pac_url` natively. On other platforms, enable the `pac` feature,
which includes a portable PAC interpreter. Without `pac` on those platforms, a configured PAC script fails
with `LookupError::MissingEngine`, and WPAD discovery counts as having found nothing,
which the resolver reports as `ProxyDiscovery` with cause `MissingEngine`.
The event identifies the search stage, candidate position if available, and the
fallback action. Cached results share one report. An empty search is debug-level,
and a missing engine or an unreachable script produces a warning.

Write a web location with `http://` or `https://`, a host, and valid percent
escapes. Discovery accepts only web locations. A configured script may also use
a `file:` URL. A URL with user information, whitespace or control characters
anywhere, including around it, is invalid. `Resolver::validate` reports it as `ConfigIssue::InvalidPacLocation`, and lookups fail instead of
going on without the script. The portable engine never sends such a login, and Windows and macOS get
the text as it was written, where a URL parser would drop some of these characters. Write a space
as `%20`.

The resolver and its script cache share the original spelling and inline text.
The last owner wipes their storage. This does not cover copies made before
configuration or inside the HTTP client, JavaScript engine or operating system.

A script given as text (`Resolver::pac_script`, `PacSource::inline`) is run by
CFNetwork on macOS, also with the `pac` feature on. On every other platform,
Windows included, it requires `pac`. Without it the lookup fails with
`LookupError::MissingEngine`.

### Portable PAC language and resource limits

The portable interpreter runs a **subset of JavaScript** in the application.
Check each script before rollout, including hosts that reach rarely used rules.
Unsupported syntax fails during loading. Calling an unavailable method can
fail only when the script reaches that call.

Use function declarations or expressions, `var`, conditionals, `switch`,
`for`, `while`, `do ... while`, `break`, `return`, `throw` and
`try`/`catch`/`finally`. Scripts can keep state between calls, including
closures, arrays and records. Use the PAC predicates, string methods such as
`toLowerCase`, `indexOf`, `substring`, `endsWith` and `split`, and array
methods such as `push` and `join`. A regular expression can test an anchored
run of one positive ASCII character class, as in `/^[0-9.]+$/.test(host)`.
For wildcard patterns use `shExpMatch`.

This is a change from the previous full JavaScript engine. Use explicit
semicolons and ASCII identifiers. There are no modules, dynamic code
evaluation, general regular expressions, typed arrays or asynchronous jobs.
The interpreter has its own built-ins. Prototype changes do not override
them. Coercion, object descriptors, variable scoping and string indexing
outside ASCII can differ from browser JavaScript.

Each worker admits up to **32 MiB of script heap**. Parsing and execution
share it. It covers syntax nodes, strings, records, array storage, closures,
arguments, temporary tables in host functions and the answer copy. Growing
a table requires room for both capacities. Unreachable objects, including
cycles, are reclaimed after loading and after each call, even on failure.
Globals remain charged. A failed call can leave mutations in place. If a script
retains too much, later calls can also fail until the script is reloaded.

These other resources have separate bounds per worker.

- The stack is 16 MiB. Parsing and evaluation each allow 64 nested interpreter
  frames. Each load or call gets 1,000,000 evaluation steps. Calls into
  `shExpMatch` also share a glob work budget.
- The source is at most 1 MiB before decoding and at most 2 MiB decoded.
  The worker checks the visible URL against a 1 MiB allowance before copying
  it and its host, allowing space for a port and punctuation.
- The DNS cache holds up to 256 names of at most 1,024 bytes and up to
  64 addresses each. A load or call can start 32 new lookups. The worker
  also remembers unresolved answers during that evaluation.
- One `ArrayBuffer` reserves up to 1 MiB, including growth. Only its length
  is available. A string passed to a PAC helper can have up to 8,388,608
  UTF-16 code units. Exceeding either limit throws a catchable exception.
  The final string can have up to 65,536 UTF-16 code units.

Heap exhaustion stops the evaluation with `ScriptFailure::ExecutionLimit`
even inside a `try` block. The same failure covers excessive depth, steps,
question size or answer length. The load failure rules below apply when a
host function also lacked resources. These bounds apply to storage requested
by the interpreter. Allow separately for allocator overhead, the operating
system, application callbacks and other workers.

A timeout quarantines the worker (`PacScriptTuning::quarantine`, default
30 seconds). A panic on its thread ends one question with
`ScriptFailure::Worker(WorkerFailure::Stopped)`. The next question gets a
new worker at once. With WPAD enabled, anyone who answers DHCP or
`http://wpad.<domain>/wpad.dat` can supply routing rules. Leave discovery
disabled on untrusted networks.

### What scripts see and return

In the portable engine, JavaScript `Date`, `timeRange`, `dateRange` and
`weekdayRange` use the system wall clock and the host's local offset at the
requested instant. If the offset is unavailable, they use UTC. A final
`"GMT"` argument to a range function selects UTC. Use `PacInputs::dates` to
supply Unix milliseconds and the offset in seconds east of UTC at a given Unix
second. These sources apply during loading, calls and worker restarts.
They do not change lookup deadlines.

Scripts never receive userinfo, query strings, or fragments. For secure schemes
(`https`, `wss`) and non-web schemes, scripts receive only the origin
(`scheme://host[:port]/`); plain `http` and `ws` include the path. On macOS CFNetwork leaves the path
out there too, so a script sees no more than the origin of any URL and cannot choose by path.

`FindProxyForURL` returns a semicolon-separated list. The portable parser accepts
`DIRECT`, `PROXY` or `HTTP` (plain HTTP), `HTTPS` (TLS to the proxy),
`SOCKS` or `SOCKS4` (`socks4`), and `SOCKS5` (`socks5h`).
Native engines parse the script's answer themselves. The connector maps a
WinHTTP SOCKS result to `socks4` and a CFNetwork SOCKS result to `socks5h`.
Both CFNetwork HTTP and HTTPS proxy types select a plain HTTP proxy.
The portable engine caches up to 256 DNS names and retries an unknown name after
at most 5 seconds. Its glob budget is 50,000,000 steps per call.
Each DNS input is limited to 1024 bytes and each answer
to 64 addresses. Excess input or output fails the host call. The script input limit is
1 MiB. A Latin-1 script can expand to 2 MiB when decoded to UTF-8.

A proxy address in
a PAC result can take up to 300 bytes. Helper output has its own 1 MiB limit.

At most 32 routes of an answer are used, the first ones that can be, whichever
engine ran the script. They [share the time](#failover-between-routes) for the connection. The resolver skips unusable
entries. It reports `ScriptFailure::UnusableAnswer` if none remain or skipping an earlier
entry would put `DIRECT` first.

The portable engine remembers a failure to fetch or load a script for `PacTuning::failure_ttl`.
An exception or unusable answer from a call to `FindProxyForURL` fails that
lookup. The next lookup can ask the loaded script again. A timed-out worker
has a separate [quarantine](#portable-pac-language-and-resource-limits).

The next lookup retries immediately if the script server lookup was inconclusive,
returned too many addresses, or this host had no route to the server.
It also retries if a load failed because the host lacked
a reader, worker, thread, descriptor or memory, the TLS policy could not be
used, or the load timed out after earlier work spent part of its allowance.
The same applies if a host function could not do its part during loading, whether its
exception ended the load (`ScriptFailure::Shortage`, with the cause) or the script did not load
after it in another way (`ScriptFailure::Inconclusive`). Hitting the portable engine's execution limits during loading, such
as the loop count, without such a shortage before it, produces `ScriptFailure::ExecutionLimit` and the failure
TTL applies.

### Names that a script asks for

`dnsResolve`, `dnsResolveEx`, `isResolvable`, `isResolvableEx` and `isInNet` ask the
system's resolver in the portable engine, except for literal IP addresses and names at or below
`localhost`. Those use the same addresses as the dialer even with DNS disabled
(IPv4 loopback then IPv6 loopback for names). A name that the resolver says does not exist, one that it says nothing about within
`PacScriptTuning::dns_timeout`, and one that no name server says anything about are the same to the
script: `null`, `false` or an empty text. If this host could not ask, the function throws. Many scripts ask for a name of the office to find out whether they are in it, and
say `DIRECT` if not. So while DNS is slow or broken, traffic can go past the proxy.

- The event `ProxyPacShortage` says that a script was told less than it asked for, and
  why. `loading` tells whether that was while it was loaded.
- An answer is kept for `PacScriptTuning::dns_ttl`, also that a name does not exist. That
  nothing is known is not kept: the lookup goes on, and the next question after its
  answer uses that while it is fresh. Until then the script is told at once that the name
  does not exist, and waits no more once `dns_timeout` is over. The system's resolver decides how long it tries.
- It can also end without an answer: no name server was there, or one had a failure or refused to say.
  A script that asks is told that the name does not exist, and the event has the cause `NameUnavailable`. The
  name is asked for again by the first question that needs it after five seconds, or after
  `dns_ttl` if that is shorter. It can be sooner if the script asks for so many names that there is no room
  to remember this one, and all names are forgotten with the thread of the script: when it did not load, was
  set aside, or is not kept any longer (`PacTuning::script_ttl`). For some names a system says so each time, such as those of a
  zone whose name servers are broken.
- With a failure for want of something on this host, such as too many open files, too many lookups
  under way, no thread for one, or more than 32 new lookups in one call, the function throws. That says
  nothing of the name, and a script that took it for a missing one would go past the proxy. If the script
  does not catch it, the lookup fails with `ScriptFailure::Shortage` and the cause that the event has, which is not remembered. If it does,
  it gets the same for that name until its call is over, and the next call asks again.
  A failed lookup has the cause `NameLookup` in the event. On Unix the resolver itself often says of
  one only that there is no such name. It counts as one of these if this host was seen to be
  out of descriptors or memory during it, so also a name that really is missing can be an exception then.
- A script whose top level was told so is loaded again, without another fetch, before the
  next question once it is known that the name does exist, when a name that the resolver could not say
  anything about is to be asked for again, or if this host could not look
  it up at all. This happens once for a question, at its beginning. The script begins anew then, with nothing of what it had put aside. If it does not
  load, the lookup fails, and the next one tries again. What a script puts aside in a call
  of `FindProxyForURL` is no reason to load it again, also if that rests on such an answer.

### What a failure says

A lookup that fails over a script is an `LookupError::PacLookup`. Its `discovery` says how the
script was selected, for a script that the portable search found or stopped at also as
which one: `PacDiscovery::Wpad(Some(WpadCandidate::Guess { index: 1 }))` is the second
nearest domain. Its `cause` has the stage and the evidence:

- `PacFailureCause::Fetch`: the HTTP status, the refused redirect, the
  `straumr_http::Error` of the request, or what the system said of the file.
- `PacFailureCause::Unreachable`: the same error of the request, or the code of the
  engine of the system.
- `PacFailureCause::Discovery`: why `nmcli` gave no lease, or which file with the name or
  the domain of this host could not be read and why, or on the BSDs why the system gave no
  usable name (`WpadFailure::Hostname`).
- `PacFailureCause::Evaluate`: what became of the script. In the portable engine, `ScriptFailure::Threw` and
  `DoesNotLoad` have the line and column, if the engine tells them. For an `Error` that is
  where it was made. The portable engine places some errors of its own, such as for a name that is not
  defined, only at the expression or the function around them. What the script threw, and what it gives to `alert()`, is dropped, since
  it can quote the URL. A thrown object that is no `Error` has no place.

`LookupError::tls()` gives a failure of TLS with the server of the script as that of
`TlsPeer::PacServer`. None of these says where a script is or how this host is called: the
error of the request has no `origin()`. All lookups that share a failed load, or meet it while
it is remembered, get the same cause.

### Whom scripts are fetched from

Where the portable engine runs the scripts, `Resolver::with_pac_tls(policy)` says how their HTTPS servers are
authenticated, for a script server with a certificate of a private authority for one. It works on
every resolver, also that of `Resolver::pac_url`. `ProxyConnector::with_pac_tls(policy)` does the
same for the resolver of a connector, which keeps what it knows of logins and proxies.
`shared_system()` fetches scripts by the trust of the machine.

- The policy is for every HTTPS server that a script is asked of: that of the location in the
  settings or of the application, one that a DHCP lease names, and wherever a redirect leads. Any
  of them can ask for a client identity. A `TlsPolicy::custom` is told the name of the server and
  the protocols to offer, and not how the server was found.
- The new resolver has the settings in common with the old one. If it can come to fetch a script
  over HTTP it begins without any, so make it once. Otherwise it goes on with the scripts that
  are there.
- A policy that cannot be used, such as one whose roots do not load, fails the lookup with an HTTP
  error of the kind `TlsSetup` in its cause. That is not remembered. Plain `http://` scripts do
  not need the policy.
- Roots that have been loaded are kept by the policy, however often a script is fetched again.
- On Windows and macOS, and for a resolver that never fetches a script, `validate()` gives
  `ConfigIssue::Ignored(ConfigOption::PacTls)` for a policy that you gave. It says nothing about that of
  `shared_system()`.

### How the engines differ

- **Target schemes**: WinHTTP and CFNetwork only accept web URLs. `ws` is shown
  as `http`, `wss` as `https`, and every other scheme (such as `imap`) as
  `https` with its own host and port. The portable engine passes the target's actual scheme,
  except when `straumr-ws` dials through `HttpConnector`, where `straumr-ws`
  supplies an `http` or `https` target so even the portable engine sees the HTTP scheme.
- **Empty answers and top-level throws**: The portable engine treats an empty string from
  `FindProxyForURL` as `DIRECT`. On macOS, a script that throws at top level
  after declaring `function FindProxyForURL` can still return an answer,
  whereas the portable engine rejects it.
- **Unreachable scripts and fallback**: When a *system-configured* PAC script
  cannot be reached, `PacFailure::NextSource` (default) falls back to manual
  proxies and then direct; `PacFailure::Error` forbids fallback. For
  `Resolver::pac_url`, unreachable is always an error. Script errors, unusable
  answers, timeouts, and TLS failures never fall back.
  An inconclusive name lookup or a lack of routes on this host stops the search.
  A negative answer for the server name permits fallback.
- **Windows** permits fallback when automatic detection finds nothing (WinHTTP
  error 12180), since there is no script then. That is the normal state of a
  machine that is set to detect its settings, and is reported as
  `DiscoveryCause::Empty` at `Debug`. WinHTTP does not say whether its search
  could ask a name server. A script with an address is passed over only on a
  connection failure (12029, 12030). Name resolution and download errors can
  hide a DNS outage and stop discovery, including error 12167 for an HTTP 404.
- **macOS** permits fallback for host not found, failure to connect or a lost
  connection (URL and CFNetwork codes `-1003`, `-1004`, `-1005`, and CFNetwork
  code `1`). Resolver errors (`2` or `-1006`) and offline status (`-1009`)
  stop discovery. A script given as text has no server and never permits fallback.
- **Redirects to unreachable hosts**: The portable engine follows up to 3 redirects. When a reachable
  PAC server redirects to an unreachable destination, that is a
  `PacFetchFailure::Http` whose error says `redirected()`, and never permits fallback.
  One redirect too many, or one to no usable URL, is a `PacFetchFailure::Redirect`.
  WinHTTP and CFNetwork do not distinguish an unreachable destination from an
  unreachable PAC server.
- **Fetching and TLS**: The portable engine fetches `http://`, `https://`, and `file://`
  scripts directly (up to 1 MiB, without proxy credentials). It sends no
  `User-Agent`. HTTPS servers of scripts are authenticated by the default
  `TlsPolicy`, which trusts the root sets that the build has, or by the one given to
  `Resolver::with_pac_tls`. `with_tls`, `with_proxy_tls` and `with_origin_tls` do not
  apply. See [whom scripts are fetched from](#whom-scripts-are-fetched-from).
  WinHTTP and CFNetwork trust what the machine trusts.
- **Windows auto-logon**: `ResolverBuilder::pac_auto_logon(true)` allows
  WinHTTP to authenticate as the current Windows user when fetching a PAC
  script (off by default, because whoever answers discovery can prompt for a
  login; enabling it also disables WinHTTP's PAC cache).
- **Host functions in the portable engine**: DNS helpers (`dnsResolve`, `isResolvable`, and
  their `Ex` variants) use the system resolver; `myIpAddress` queries the local
  routing table for a route to `192.0.2.1` via a UDP socket without sending
  packets and returns `127.0.0.1` if no source address is available.
  `myIpAddressEx` also checks `2001:db8::1` and returns only available
  addresses, IPv6 first. `shExpMatch` treats
  only `*` and `?` as wildcards rather than compiling a regular expression.

## WPAD

- **Windows**: WinHTTP performs DHCP and DNS WPAD natively.
- **macOS**: CFNetwork asks the script URL published by System Configuration
  (from DHCP, or `http://wpad/wpad.dat`), never a manually configured script.
- **Portable (`pac` feature on other Unix systems)**:
  1. Reads DHCP option 252 from NetworkManager via
     `nmcli -t -f DHCP4,DHCP6 device show`. Only values starting with a URI
     scheme are treated as locations; a leased URL must be `http://` or
     `https://` (not `file://`). Missing `nmcli` or exit codes `1` (e.g. no
     message bus) and `8` (NetworkManager not running) mean no lease, not an
     error. They are reported as `ProxyHelperMissing` and `ProxyHelperFailed`.
  2. Searches `http://wpad.<domain>/wpad.dat` from the host's nearest parent
     domain upward. When any dependency enables `straumr-pki/public-suffix`,
     the search stops before the ICANN suffix, using the final label for
     an unlisted domain. Without the list, the search uses only domains of three
     or more labels. That length rule cannot exclude all public suffixes.
     FreeBSD, NetBSD, OpenBSD and DragonFly BSD use
     `gethostname`. A failed call, truncated name or invalid UTF-8 fails discovery with `WpadFailure::Hostname`.
     Other systems read `/proc/sys/kernel/hostname`, trying `/etc/hostname`
     only when the first file is absent. On every system an empty name gives no
     guesses, and a name without a dot takes its
     domain from the first name on the last `search` or `domain` line with a
     name in `/etc/resolv.conf`. Discovery ignores `LOCALDOMAIN`.
     Each file is capped at
     1 MiB; unreadable, oversized, or timed-out files fail discovery.

The portable search moves past a candidate only when it is known to have no
script or its name does not resolve, and finishes with no script found when no candidates remain:

- **Skipped (search continues)**:
  - The name has no address, nothing listens there, or the connection closes
    before any response byte. A TLS connection that breaks without a goodbye
    (`close_notify`) after its handshake is an error and is not skipped.
  - For a **guessed** `wpad.<domain>` host only: HTTP status `404`, `410`, or
    `421`; or a document that fails to load as JavaScript, does not contain
    `FindProxyForURL`, and is not served with
    `Content-Type: application/x-ns-proxy-autoconfig`.
- **Error (stops immediately; no later candidate, configured PAC, manual proxy,
  or direct route is used)**:
  - The resolver cannot answer (including `EAI_AGAIN` and `EAI_FAIL`), this host
    cannot ask or has no route, or the answer exceeds 64 addresses.
  - A candidate that times out or drops packets (for example, an office `wpad`
    name resolved from home).
  - Any other HTTP status (such as `400` or `403` from a wildcard DNS server).
  - A TLS failure, a redirect to an unreachable host, or too many redirects.
  - A document that fails to load when it declares
    `application/x-ns-proxy-autoconfig` or contains `FindProxyForURL`.
  - An unusable DHCP lease URL, or a lease or hostname source that cannot be
    read (`PacFailureCause::Discovery`).

On networks with blackholed `wpad` hosts or wildcard DNS that returns `400`,
`403`, or an HTTPS redirect with a mismatched certificate, turn off automatic
discovery in the machine's settings or set `SystemRules::discovery` to
`Discovery::Off`.

## Tunnels, HTTP forwarding, and failover

`ProxyConnector::connect`, `connect_tokio`, and `connect_blocking` open a
tunnel (`CONNECT` or SOCKS) and never speak TLS to the origin.
If local socket setup fails while making an established tunnel blocking,
`connect_blocking` reports `RouteError::BlockingSetup` with the original I/O error
on both direct and proxied routes.

`ProxyConnector::with_limits` takes `Limits::new(HandshakeBudget { head_bytes, total_bytes, login_requests })`.
When driving a `Handshake` yourself, call `step()?` immediately before each write,
including after a wait. A request can change up to its first byte. On `Step::Send`,
keep both `Disclosure::Private` and `Disclosure::Password` out of logs. The latter
uses the password. `Step::Login` says whether the operation needs credentials.
After `received` and `log_in`, read `observations()` even on error. For example,
one SOCKS reply can both answer a password attempt and refuse it. A standalone
handshake has no memory of other connections. Use `ProxyConnector` to coordinate
attempts and remember refusals.

Each tunnel handshake can read 128 KiB by default, including reconnections.
A new handshake for another SOCKS address gets a fresh budget. For CONNECT,
each response head gets 16 KiB by default and the initial request counts
toward the default six requests. Raising the head budget leaves the
chunk and trailer limits on 407 bodies in place. Lowering it below one of them
lowers that as well.
These limits do not apply to forwarded HTTP responses.

`HttpConnector` (for `straumr-http`) defaults to `CONNECT` even for plain
`http://`. Call `HttpConnector::new(proxies).forward_http()` to send
absolute-form plain HTTP/1.1 requests. A connection to the proxy is used again for requests to the
same origin, as a tunnel is, and each request brings the login anew. HTTPS
origins, plain HTTP with `ProtocolPolicy::Http2PriorKnowledgeOnHttp`, address
overrides, SOCKS proxies, connection-bound authentication (`Negotiate` /
`NTLM`), and custom `CONNECT` headers (`Proxy::with_header`) still use tunnels.
The WebSocket dialer requires a tunnel through a proxy for both `ws` and `wss`,
even with `forward_http()`.
`Proxy::with_header` rejects framing, hop-by-hop, `Host`, and `Expect` fields.
A single `Proxy-Authorization` header replaces and discards any configured
credentials for both `CONNECT` and forwarding. Defaults leave the header alone
and providers are skipped. Adding credentials over that header fails with
`InvalidInput::ConflictingLogin`. SOCKS proxies reject all header fields with
`UnsupportedFeature::SocksHeaders`.

The authorization field goes out unchanged with every forwarded request.
Choose a value that can be reused. A Digest response is good for only one request.
Call `HttpConnector::refusals_as_responses()` to receive a forwarded `407` as an
HTTP response. The connector still judges the login and calls `on_failure`.

### One connector for the program

A connector is made once and shared: between the HTTP clients and WebSocket dialers of
a program, and between one attempt to connect and the next. It holds what is known of
refused logins and of proxies that are down. A connector made anew for each attempt knows
nothing, and sends a wrong password every time.

- `ProxyConnector::shared()` and `HttpConnector::shared()` follow
  `Resolver::default()` and trust the compiled-in roots. Every call in the process
  gives a clone of the same connector, so calling them for each attempt does no harm.
  They share the caches of the resolver too, a failed read of the system's settings
  included. The first call reads the environment, and later changes to it are not seen.
- `shared_system()` on either, with the `system-trust` feature, is that connector with
  the trust of the machine for proxies, origins and the servers of
  [PAC scripts](#whom-scripts-are-fetched-from). It returns the error of
  `SystemTrust::new()`, and the next call tries again. Where the trust is an installed
  bundle, the first one that could be read is kept. Concurrent callers wait
  for the current load. A failure leaves the first environment snapshot in
  place. Call `shared_system()` at startup to initialize both eagerly. To read
  the trust again, pass a new policy
  to `ProxyConnector::shared().with_tls(policy)`, and with the `pac` feature to
  `with_pac_tls(policy)` as well.
- `HttpConnector::shared_without_roots()` is that connector without TLS to proxies and
  origins, for a program that goes on with plain `http://` when there are no certificates. A PAC
  script at an `https://` location is still fetched as for `shared()`.
- `ProxyConnector::new(resolver)` has a memory of its own, which its clones share.
  `with_network` begins a new memory on the same resolver.

`clear_refusals()` is for every clone, so on a shared connector it is for the whole
process, libraries included. A program or library that has to be the only one to
decide about that makes one connector with `new` and hands out clones.
`HttpConnector::proxies()` gives the `ProxyConnector` inside.

### Name lookups

Under an HTTP client or a WebSocket dialer, `HttpConnector` goes by what that has
set: `dial.resolver`, `dial.dns`, `dial.attempt_delay` and `dial.keepalive`
of `straumr-http`, or `with_resolver`, `with_dns_pool`, `with_attempt_delay` and
`with_tcp_keepalive` of `straumr-ws`.

- The client's resolver is asked for the origin of a direct connection, for the
  name of the proxy itself, and for the origin behind a `socks4://` or `socks5://`
  proxy, which takes addresses only.
- The name of an origin behind any other proxy goes to that proxy. Nothing here
  looks it up.
- No resolver is asked about an address, `localhost` or a name below it.
- A resolver's error decides about failover as that of the system does.
  Of `straumr_proxy::straumr_dial::socket::LookupError`, only `Missing` or an empty answer counts against the proxy.
  `LookupError::Unknown` gives `DialError::UnknownName`. It can leave another
  route from the same list to try, without marking the proxy down.
  `LookupError::Local` and `TooMany` end the search. Use `Local` for a name
  that nobody may connect to. On Unix a descriptor or memory shortage can
  look like a missing name, so evidence of a shortage takes precedence.
- By default PAC helpers and script fetches ask the same system resolver.
  `PacInputs::dns` and `PacInputs::fetch_resolver` override them separately.
- A `Network` of your own gets these settings with each request, and the number of the connection for
  its diagnostics (`Lookup::context`, `Dial::context`), and has to go by them itself, unless it
  passes the request on to `SystemNetwork`.

`ProxyConnector` without such a client uses the system's resolver, the shared
lookup permits and the default delay.

### Implementing a network

Return a wait with each operation. Use `Looking::local(work)` or
`Dialling::local(work)` for an immediate result or a local queue. Within that
work, await `lookup.asking(query)` while waiting for a resolver and
`dial.trying(coverage, connection)` while waiting for the peer. These wrappers
check the cutoff when first polled. Dropping a wait restores the previous
active wait. Use `Coverage::Partial` while addresses remain untried and
`Coverage::All` when every address has been tried.

Return `Found::Addresses` for IP addresses that take the requested port.
`Found::Endpoints` supplies complete socket addresses for a local dial.
A SOCKS request still uses the destination port the caller asked for.
Use `Found::ByName` only when the dial can use the name itself.

### Pooled connections

Each runtime has its own path keys. The same path used on two runtimes takes two
places in the origin's shared budget.

Unless a script could tell the paths of an origin apart, `straumr-http` looks up a route when it opens
a connection, not when it reuses one. A new connection uses the settings and scripts the resolver has cached,
under its refresh policy; an open one keeps the route it was opened on, also
after the system settings change or `Resolver::network_changed`.

A connection can be reused for any path of its origin, unless a PAC script could
tell the paths apart. Only for plain `http://` URLs is an engine given the path. For them the
client looks up the route of each path, and a connection is reused for all paths with the same
answer: the same list of proxies, in the same order and with the same logins. It remembers the route of up to
256 paths of an origin, each until no request has used it for `IdlePool::timeout`, and does not look a
path up again while a connection is there that can be used for it. So with a steady flow of
requests to one path a change of the settings, or of what the script says, can stay unnoticed for that path
for as long as the flow lasts, also while one connection takes the place of another. Whenever a new connection has
to be opened the route is looked up again, and the last answer counts from then on. After
`Resolver::network_changed` every path is looked up again, and goes on with an open connection only if the answer is
the one that this was opened with. A path of more
than 1,024 bytes is looked up for every request.

It is so if the resolver:

- was made with `Resolver::pac_url` or `Resolver::pac_script`, or
- follows the system, and the target is not bypassed by `NO_PROXY` or as
  loopback. The settings can name a script the next time they are read, so this
  holds even while they name none. Settings given with
  `ResolverBuilder::settings` do not change, and count only if they have a
  usable script or automatic discovery with an available engine, and not for a
  host that GNOME's exceptions in them name.

That holds also on macOS, where CFNetwork does not show the path to the
script: each path is looked up, and all of them have the same answer.

Without an engine to run scripts (no `pac` feature on systems other than Windows
and macOS), connections are never kept apart by path.

A lookup that fails before a connection is asked for fails the request, and `on_failure` hears of it. The
time of `ProxyConnector::with_timeout` is for the lookup and the opening of the connection
together. What the request waits in the pool between the two does not count, and ends with the
`connect_timeout` of the client.

### Failover between routes

Routes are tried in the order returned by `Resolver`. A direct connection is
attempted only if the route list contains `Route::Direct`.

Clones of `ProxyConnector` share a bounded memory of down proxies (up to 1,024
entries). Each clone applies its own `with_down_ttl` (default 300 seconds) to
move down proxies behind other proxies **within the same contiguous group of
proxies**, and never past a `Route::Direct`. As soon as a proxy answers, whatever it says,
it is no longer down. `Resolver::network_changed` makes the memory begin anew.

What is remembered is a preference and no verdict. It can be wrong: a proxy can be back, or slow
for a while. If a proxy that was put first fails for good, for instance with a refusal, those that
the resolver has before it and that were passed over are still asked. The first of
them that opens the connection or fails for good decides. One that runs out of time while
it is this side that is waited for, or after it has answered, ends the search too, but the refusal
stays the error. If none decides, the refusal is the error. It never leads to a route that the
resolver has after it. A [forwarded](#tunnels-http-forwarding-and-failover) request has none of
this, since it gets its refusal as an answer to the request.

Routes share the time that is left. When a route begins, its part is an equal one among those that
have not begun, itself included. If it has only been silent when its part is over, the next one begins
**beside** it: the first of them that opens is used and the others are dropped. So a proxy that needs
more than its part is not cut short, and a silent one holds up the next by its part and no more. What the first one says from then on does not hold up the others,
except that a final failure ends the search for those behind it, also for one that has begun. If the
part went on something else than the network, or the proxy has answered, no other route begins and
this one has the rest of the time, beside those that had begun before it. A proxy is never asked for two routes of one connection at the
same time: the second route through it takes the place of the first. Without a limit there are no
parts, and nothing begins beside a silent route.

- **Failover tries the next route** only when the proxy never sent a byte:
  inconclusive lookup, unreachable dial, silent dial, no route, connection closed or I/O error
  before the first byte, a proxy-TLS transport error before the proxy sent a
  byte, or a network timeout before the proxy answered.
- **A SOCKS 4 proxy is passed over for an IPv6 target.** The protocol has no form for such an address, so
  this route is out before the proxy is dialled, and nothing is held against the proxy. The next one is
  tried, `Route::Direct` only if the list has it. That is so with `socks4://` and `socks4a://` if the
  target is an IPv6 address, and with `socks4://` if the lookup of its name finds nothing but IPv6
  addresses. IPv4-mapped addresses count as IPv4. With `socks4a://` the proxy looks a name up, so a name is
  never a reason. The route is reported as any that failed, with
  `Incompatibility::Ipv6ThroughSocks4`, which is the error if no route is left.
- **Failures that are final (no failover to a later route)**:
  - Any proxy refusal (`407`, non-2xx `CONNECT`, SOCKS refusal), malformed
    reply, or proxy TLS handshake/certificate failure (or any TLS failure after
    the proxy sent a byte).
  - Any local failure: local socket setup error (`DialError::Local`), TLS
    session setup failure (`RouteError::ProxyTlsSetup`, `ConnectFailure::OriginTlsSetup`,
    before dialing), or a timeout while waiting on local work (a login slot, a
    `LoginProvider`, or certificate verification).
- **When a proxy is marked down**:
  - Only on an unreachable failure while dialing, during proxy TLS before the
    handshake completes, or before a `socks5` or `socks5h` proxy has answered the greeting.
  - **Not** marked down for `DialError::NoRoute` (local host has no route),
    for `DialError::Retired` (an address that had not answered was given up to make room for
    a later one), when a dial timed out before trying all addresses, or after TCP already
    connected to an `http`, `socks4` or `socks4a` proxy, or because another route opened
    before its part of the time was over.
  - A silent proxy is marked down after 1.5 seconds of silence, whoever's limit ended
    the wait: the connector's (`TimeLimit::Connector`) or a shorter one of the caller
    (`TimeLimit::Caller`), such as an HTTP connect timeout. What counts is the time
    that it was waited for until the connection opened or failed, and for the last of
    its addresses if it has several. Time that went on a lookup of the routes or on the
    turn with a login, or waiting for DNS, never counts against a proxy.
    A `Network` of your own that gives up on a peer
    by itself, with `DialError::Silent`, marks the proxy down at once.
  - Shorter waits add up to 1.5 seconds, if they came one after the other and the proxy
    has not answered since. Two routes under a connect timeout of 2 seconds have a second
    each if lookup took no time. The sum belongs to a budget class and also
    counts for smaller classes. Classes start at 0, 125, 250, 500, 750, 1000, 1250, 1500, 2000, 3000 ms.
    Equality starts the next class. The connector divides the time that is left when it begins with the
    routes, after the lookup and after any wait in the pool of the client, by the original route count, once. The time actually available can
    differ. An early failure can leave more for a later route. Waiting half a
    second for a login can leave only half a second before another route wins.
    Only that last half second of silence adds to the sum, still in the
    one-second class. A request with the full second available can therefore
    pass over the proxy too. An answer clears the mark across classes, and the silence of
    connections that were already waiting for the proxy counts for nothing. The next wait
    has to come within 300 seconds. Once they have come to 1.5 seconds, a single one is
    enough to mark the proxy down again.
- **A proxy that connects and never answers for a target** is not marked down. It
  is silent too while it waits for an origin that does not answer, and that would then
  make every proxy look down. If a later proxy of the same attempt opens the tunnel, in less
  time than the first one had been silent, then that one goes before it **for this target**
  (host and port), again within the group and for `with_down_ttl`. It is over as soon as the
  proxy that was silent answers for this target, or the other one fails for it. So a proxy that
  answers nobody still costs a wait for each new target. This is about `CONNECT`, `socks4` and
  `socks4a`, and it neither comes from forwarded requests nor counts for them, as a forwarding
  proxy has done its part once it is connected. After TLS with an `https` proxy or the
  greeting of SOCKS 5, silence is the end of the search, unless a later route had begun before that.
- **SOCKS local-DNS retries**: a `socks5://` proxy, for which the origin is resolved
  locally, is asked for
  up to `with_socks_addresses` (default 4) origin addresses. The replies
  `NetworkUnreachable`, `HostUnreachable`, `ConnectionRefused` and `TtlExpired`
  lead to the next one. After `AddressTypeUnsupported` (8), the connector skips
  the rest of that address family for this attempt. Only addresses sent to the
  proxy count towards the limit. If none opens, the latest of these five replies
  is the error, also if a
  timeout, a closed connection, an I/O error or a proxy that cannot be reached came after it. Any other
  reply, a malformed one and a refused login are the error themselves. A `socks4://` proxy is asked for the first IPv4 address alone, since its reply does
  not say why it refused. With `socks4a://` and `socks5h://` the proxy resolves the name.

Each of these `straumr_proxy::telemetry::Event` variants carries the `ProxyRoute`.

- `ProxyMarkedDown`, at `Warn`: a proxy is remembered as down, and why. It comes once for
  requests with about the same time for each route, and not for each that finds the same.
  `added_up` says that it took several short waits, so it counts for requests with about as much time
  or less.
- `ProxyAnsweredAgain`: such a proxy has answered. That is often long after the time in which it
  was passed over, since nobody asks it before if another one works.
- `ProxySilentForTarget`: no reply came from a proxy that was connected, and another one opened a
  tunnel to the same target in less time. That is remembered for this target.
- `ProxyFailedOver`: a route has opened after others had failed in the same attempt. One that
  works at once because a proxy is passed over is not told of.

See [timeouts and errors](timeouts-and-errors.md) for how deadlines are split
across routes and how `ConnectError` reports the other routes that failed.

Under an HTTP client, a failure of this side is `ErrorKind::Local` and not `ErrorKind::Proxy`, since
neither the proxy nor its settings are at fault:

- `LocalKind::Tls` means this host could not prepare or run TLS, for example because its
  verifier could not check the certificate. This also ends the search without marking the proxy down.
- `LocalKind::TlsWorker` means TLS to the proxy or to the origin lacked a worker or its result,
  including for a load of trust roots.
  For `RouteError::ProxyTls(source)`, `straumr_dial::TlsFault::of(&source)` gives `Worker` in this case.
  That ends the search without marking the proxy down.
- `LocalKind::LoginProvider`: a `LoginProvider` failed for a reason of its own (`HandshakeError::LoginProvider`).
- `LocalKind::ProxyCapacity`: there was no place for another login or lookup, or the count of a Digest
  nonce is used up (`HandshakeError::LoginCapacity`, `LookupError::LookupCapacity`, `HandshakeError::DigestCountExhausted`).
  That includes a TLS worker limit while fetching a PAC script and other steps that found no place, such as with `WorkerFailure::Capacity`,
  `ScriptFailure::CacheCapacity` or `ProxyPacShortage::NameCapacity`, also within `LookupError::SystemRead`.
- `LocalKind::ProxyLookup`: this host could not do its part of a lookup, at whichever step. The system refused a thread,
  or one ended without a result (`LookupError::SettingsThread`, `WorkerFailure::Start` and `Stopped`). It was
  out of descriptors or memory, or a Unix process limit kept a settings program from starting. The request for a PAC script failed with an `ErrorKind::Local` of its own, including
  a TLS worker that failed or a verifier that could not check. A worker limit goes under `ProxyCapacity` above. The exception that a script got for a name that could not be looked up for such a reason ended it. Or
  an engine failed by itself: `ScriptFailure::Engine`, a WinHTTP that did not start, or the callback of WinHTTP or CFNetwork
  that was lost. Or a text could not be copied to or from Core Foundation (`CoreFoundationCopy`). These are examples, and the source has the failure.

No lookup that failed in one of the last two ways is remembered, and the next one tries again. `ProxyLookupFailed` has the
causes `Capacity` and `Host` for them, at `Warn`. What is not known to be a failure of this host stays
`ErrorKind::Proxy`, such as one that got no conclusive answer for the name of the PAC server, and `ScriptFailure::Inconclusive`.

The source of each is the `ConnectError`.

## Logins

Credentials come from the proxy URL, GNOME HTTP auth settings, or
`ResolverBuilder::login(Proxy)`. `ResolverBuilder::login` supplies defaults for
routes without credentials; the first entry matching the exact scheme, host,
and port wins, and discovered credentials always take precedence. An IPv4 address and its
IPv4-mapped IPv6 form (`10.0.0.1` and `[::ffff:10.0.0.1]`) are the same host here. An entry
without credentials masks later defaults for that address. The method returns
a `Result` and rejects all headers, including `Proxy-Authorization`. Attach
headers to an explicit route instead. Credentials
go to the proxy only, never into the tunnel or to the origin, and never appear in
`Display`, `Debug`, or errors.

### Basic

When credentials are present and no `LoginProvider` claims the proxy (and the
proxy has not already asked for Digest), Basic is sent preemptively with the
first request. Credentials that Basic cannot encode (a `:` in the username or
an ASCII control byte in user or password) are held back until challenged and
fail with `HandshakeInput::BasicCredentials` only if the proxy asks for Basic. On
a plain `http://` proxy, Basic credentials cross the network in the clear.

### Digest

Supports RFC 7616 with `qop=auth` only, UTF-8 charset, and `SHA-256` /
`SHA-256-sess` preferred over `MD5` / `MD5-sess`.

- If a proxy answers a complete Basic login with a `407` offering both Basic
  and Digest, the login is refused. The connector will not try the same
  password again with Digest. A supported Digest challenge alone can switch
  the login from Basic to Digest.
- The connector caches a Digest nonce with the login and uses it
  preemptively on later tunnels and forwarded requests, incrementing `nc`. One that
  works stays until the proxy rejects it.
- While no request has succeeded with the challenge that the login has, a tunnel does not begin with that. Another
  connection got it, and a proxy that binds its nonces to connections can take the answer for a wrong password. The
  first `CONNECT` goes out without a login then, and the tunnel answers the challenge that it gets, which takes one more
  request. Tunnels begin with the challenge all the same if their `login_requests` allow no more than one, or
  once a handshake with that login has come to the end of its `Limits` outside of the exchange of a provider. That is
  kept with the login for as long as the connector remembers it.
- RFC 7616 makes a refusal without `stale=true` one of the password. The connector takes it so, unless the same challenge has
  worked before. So if a proxy breaks the RFC, binds its nonces to connections and leaves out `stale=true`, a password that is
  right can still be remembered as refused, where an unproven challenge of another connection is answered: by a forwarded
  request, which cannot answer one itself, by the tunnels that the limits keep from being asked, and by a tunnel whose own
  challenge was rejected meanwhile. With such a proxy, leave `forward_http()` off. `clear_refusal(&proxy)` lifts the refusal.
- A tunnel that the proxy challenges answers that challenge, and not one that another connection got
  meanwhile. Only if the login knows that the proxy has rejected the same challenge, and the offer can be from before
  that, does the tunnel use another one that the login knows.
- The count of a nonce goes on if the proxy comes back to it. The connector keeps the counts of the nonces in use and of
  the last 16 others for each login.
- When `nc` reaches `ffffffff`, further requests with that nonce fail with
  `HandshakeError::DigestCountExhausted`. `clear_refusals()` forgets the nonce.
- A nonce can be renewed once (on `stale=true`, or after a previously proven
  nonce is challenged) before a request must succeed, across requests and
  connections. If the renewed nonce is also called stale, the login is marked
  exhausted until an in-flight Digest request succeeds or the entry is cleared.
  `HandshakeError::DigestRenewalExhausted { remembered }` distinguishes the reply that
  exhausted the renewal from a later attempt blocked locally. HTTP reports
  `ErrorKind::ProxyDigestRenewalExhausted` for both.
- While the connector remembers the Digest challenge, later requests never
  fall back to Basic. Clearing the entry or [evicting it to make room](#remembered-refusals)
  loses that preference.
- A `CONNECT` or a forwarded request that waits for its socket goes by what other requests learn of the
  password meanwhile. If the proxy turns out to want Digest, or has replaced the nonce, the request is made again as one
  that begins now would be, as long as nothing of it is out. Later than that, the rest of a Basic login is held back from a proxy
  that wants Digest, and the request fails: a tunnel with `ProxyAuthenticationRequired`, a forwarded request with
  `Transport`, since a part of it is out, and with the refusal among the causes.
- A forwarded request that meets the first Digest challenge itself is not repeated. Unless
  `refusals_as_responses()` gives you the 407, it fails with `ProxyAuthenticationRequired`. If the configured
  password can answer the challenge, the next request does.
- A username that is not UTF-8 can only be sent hashed. If the challenge has no `userhash=true`, a tunnel and
  a forwarded request fail at once with `HandshakeInput::DigestCredentials`.

### Negotiate and NTLM

Configured with `ProxyConnector::with_login(Arc<dyn LoginProvider>)`:

- **`Sspi`** (Windows): Negotiate (Kerberos/NTLM) and NTLM via Windows SSPI.
  Uses the proxy's credentials if present, otherwise the logged-on Windows
  user.
- **`Ntlm`** (all platforms): pure-Rust NTLMv2 from proxy credentials written
  `DOMAIN\user` or `user@domain`. Never sends NTLMv1 or LM. There is no
  Kerberos client outside Windows; if a proxy offers both Negotiate and NTLM,
  `Ntlm` answers with NTLM.

Both authenticate only to proxies permitted by their `LoginPolicy`, which is
empty by default. `LoginPolicy::new` accepts host names, addresses and `*.suffix`
(subdomains only, not the apex). An entry is read as the host of a proxy URL is,
so an international name, `[::1]` and `127.1` work. Anything else, such as an entry
with a port, is refused with `InvalidLoginHost`. Plain `http://` proxies require
`LoginPolicy::allow_plain_http()`, except at literal loopback IP addresses
(`127.0.0.1`, `::1`, IPv4-mapped loopback; `localhost` by name does not
qualify). A proxy disallowed by the policy is skipped by the provider alone:
credentials in its URL are then handled as without a provider (so Basic can
still be sent preemptively, over plain HTTP too).

A provider selects an identity once per candidate. It can decline, use
`LoginIdentity::INDEPENDENT`, or return `LoginIdentity::configured(proxy)` when
that HTTP proxy has credentials. Selection is shared by route ordering, admission
and the handshake. If none of the provider's schemes is offered, Basic or Digest
can still use the configured password after admission. Once the exchange starts
there is no fallback. Each call to `Exchange::initial` or `Exchange::respond`
returns a `LoginOutput` with the token and its proof state. A final token in
a success goes to `Exchange::finish`, which can still reject the exchange.

`LoginError::Denied` becomes `HandshakeError::LoginDenied { identity, cause }`. The connector
blocks the configured password exactly when `identity.is_configured()` is true. `LoginError::Other`
becomes `HandshakeError::LoginProvider` and is not remembered. Negotiate and NTLM prove
the user to the proxy; only TLS proves the proxy.

Use `LoginError::denied(cause)` or `LoginError::other(cause)` to supply a cause.
Both the login and the handshake carry it in a `straumr_base::SharedCause`.
Use `downcast_ref` to inspect it. Even a handle moved out of the error contains
a panic when the last reference drops.

### SOCKS

SOCKS credentials are validated when the proxy is parsed or constructed, and
cross the network in the clear:

- **SOCKS 4 / 4a**: username with no NUL byte and no password
  (`UnsupportedFeature::Socks4Password` if a password is set).
- **SOCKS 5 / 5h**: non-empty username (1-255 bytes) and password of 0-255
  bytes.

### Remembered refusals

A refused password is remembered per `(ProxyAddress, Credentials)` across
connector clones and is not sent again until the entry is cleared,
preventing retries from locking accounts. A `ProxyAddress` with an IPv4 address equals the one with its
IPv4-mapped IPv6 form, so the other spelling does not get the password out again. The
turns of a login, its Digest nonces and the memory of proxies that are down go by the same rule, and
so does a `Target`. What is dialled and shown keeps the spelling it was given. This works only as long as the
connector lives, so [share one](#one-connector-for-the-program).

- `ProxyConnector::refusal_count()` counts currently blocked logins, including
  exhausted Digest renewals. `clear_refusal(&proxy)` removes just that blocked
  address and credential pair and returns whether it did so. A spent renewal
  that can still succeed stays pinned. Clearing also forgets that login's
  Digest preference, so Basic may go out again.
- `clear_refusals()` resets the entire table, including active gates, backoff
  and Digest history. Both operations affect all clones. Attempts holding an
  old entry keep it and cannot change its replacement.
- `HandshakeError::HeaderRejected` means the caller's header was refused.
  `HandshakeError::ExchangeRejected` means the proxy rejected an exchange without
  evidence against the configured password. Neither blocks a password.
- `HandshakeError::AuthenticationRejected { remembered }` means the configured password is
  blocked. The refusal is fresh (`false`) or recalled (`true`). Count fresh refusals
  in `ProxyConnector::on_failure`, which hears what a connection failed with. If a proxy
  that had been [passed over](#failover-between-routes) makes up for a refusal, the
  connection has not failed: the refusal is in `Tunnel::earlier`, and the diagnostic event
  `ProxyPasswordRefused` comes for every password that is remembered as refused.
- `ProxyConnector::check(&target)` fails early if
  `connect` would end with a login blocked by refusal or exhausted Digest renewal (unless a
  `LoginProvider` logs in as someone else). It opens no connection to the
  target or its proxies. Route lookup can still run discovery, fetch a PAC
  script and make DNS queries. Both the resolver and connector timeouts bound
  discovery. The remaining time determines which proxies count as down.
  For HTTP use `HttpConnector::check_route(&request)` with a `straumr_proxy::straumr_dial::Target`
  to include its deadline, address override and eligibility for forwarding.
  Both checks stop at the first route that could proceed. A later dial checks again.
- Up to 1,024 logins are tracked (swept starting at 64 entries). Idle entries
  are evicted to make room, keeping Digest-preferring proxies longer; refused
  logins, logins in backoff, active logins, and logins with an exhausted Digest
  renewal are never evicted. If all 1,024 slots are pinned, new logins fail
  with `HandshakeError::LoginCapacity`.
- Custom `Proxy-Authorization` headers and SOCKS 4/4a usernames are not tracked
  in the refusal table.

### The wait while a password is unproven

Until a password is known to work, only one connection at a time tries it for a
given `(ProxyAddress, Credentials)`; other connections wait for a turn.

- The turn does not depend on the task that has it. Whoever waits for it also polls the attempt that has it, so a caller
  that is no longer polled, without having dropped its connection, holds up nobody while others wait. The futures of a
  `Network` can thus be polled, and a `LoginProvider` called, by the task of another connection through
  the same proxy, on its thread. Under tokio an attempt goes on in the runtime it was begun in, which
  has to be running: one that was stopped, or is not driven, holds up the others until the
  attempt runs out of time.
- A forwarded request takes its turn when there is a request to send, and not when its
  connection is opened. So several connections to the proxy can be open and wait, and the proxy can close
  one of them meanwhile, which fails that request like any on a connection that was
  closed. Whether the connection is new or used again, the wait for the turn ends after the
  time of `ProxyConnector::with_timeout`, counted from the beginning of that wait, or with the
  `connect_timeout` or the total time of the request, whichever is over first.
- A `2xx` reply after the full credential-bearing message was sent (on either
  `CONNECT` or a forwarded request), or a successful SOCKS 5 login, marks the
  password proven and releases waiting connections immediately. Even if the
  proxy did not check the credentials, `2xx` proves them. After a complete
  request, other final statuses apart from `407` leave the verdict unchanged
  and do not trigger backoff.
- If an attempt with an unproven password ends without a complete answer after
  at least one byte of the credential-bearing message was taken by the
  transport (or a write failed or panicked, or a
  forwarded request received an early reply after a partial write),
  the next attempt waits longer: 2 s, 4 s, 8 s, ... up to
  `ProxyConnector::with_login_backoff` (default 64 seconds).
- For forwarding, the transport must accept the whole request, including
  body and framing (`Dispatch::Sent`). A reply while the body is still going
  out neither proves the password nor records a refusal, even when the
  proxy received the entire head.
- If the transport is known to have taken no bytes of the credential-bearing
  message, no backoff is added. Pending and zero-byte writes alone add none.
  If the login clock panics while setting a delay, the turn is released
  immediately and `ProxyPasswordBackoffSkipped` reports the missed delay.
  The attempt still counts toward the next delay.
- Once proven, connections no longer wait on each other and silence does not
  add backoff. Connections through a SOCKS 5 proxy that chooses no-auth,
  SOCKS 4/4a users, custom `Proxy-Authorization` headers, and providers that do
  not use the proxy's credentials do not serialize or back off.
