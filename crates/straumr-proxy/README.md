# straumr-proxy

Finds the proxy for a connection and opens a tunnel through it: CONNECT,
SOCKS 4, 4a, 5 and 5h, and TLS to the proxy.

```rust,no_run
# #[cfg(feature = "http-connector")]
# fn example() -> straumr_http::Result<()> {
use straumr_http::{BlockingClient, Config, Request};
use straumr_proxy::{HttpConnector, ProxyConnector, Resolver};
use std::sync::Arc;


let proxies = ProxyConnector::new(Resolver::default())
    .on_failure(|target, error| eprintln!("{target:?}: {error}"));
let client = BlockingClient::new(Config {
    connector: Arc::new(HttpConnector::new(proxies)),
    ..Config::default()
});
let page = client.send(Request::get("https://example.com/")?)?.text()?;
# drop(page);
# Ok(())
# }
# fn main() {}
```

The HTTP adapter defaults to CONNECT even for plain HTTP. For proxies that
require absolute form, use `HttpConnector::new(proxies).forward_http()`.
This sends one plain HTTP/1.1 request per connection to an HTTP(S) proxy.
HTTPS origins, address overrides, HTTP/2, connection-bound authentication
and extra CONNECT fields still use tunnels. `Proxy::with_header` rejects
framing, hop-by-hop, `Host` and `Expect` fields. A single
`Proxy-Authorization` overrides the built-in login for both CONNECT and
forwarding. A plain HTTP tunnel does not encrypt the origin traffic. Plain
HTTP connections are pooled by path since PAC scripts can choose different
routes within an origin.

The HTTP client's connect deadline bounds the complete route and TLS setup.
It brings the client's clock, on which the connector's own limit and the
shares of its routes are judged too. What outlives a connection has a clock of
its own: the caches of a resolver that given to `ResolverBuilder::clock`, and
the memory of refused logins and proxies that are down that given to
`ProxyConnector::new_with_clock`, or else the resolver's. Without either both
use the operating system's.
A 407 from a forward proxy or CONNECT maps to `ProxyAuthenticationRequired`
or `ProxyAuthenticationRejected`, unless making the answer to it failed, which has a
kind of its own. With `HttpConnector::refusals_as_responses` one
from a forward proxy reaches the caller as the response instead, and the login is
judged all the same. The source of the HTTP error is a
`straumr_proxy::ConnectError`, see below. A failure of TLS keeps
its owner: `ProxyTls` for that with an `https` proxy, also while the tunnel is
asked for and under a plain HTTP request, and `OriginTls` for that with the origin.
Both have it in `tls()`. No request is replayed. The first use of
a password serializes other attempts until the proxy returns a final head,
which may wait on the origin. A 407 inside a tunnel is an origin response.
The socket and TLS adapters come from straumr-http even when the `http-connector`
feature is disabled. The high-level HTTP client stays optional.

Other protocols take the stream itself.

```rust,no_run
use straumr_proxy::{ProxyConnector, Target};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let target = Target::new("imap", "mail.example.com", 143)?;
let mut stream = ProxyConnector::default().connect_blocking(&target)?;
stream.set_read_timeout(Some(std::time::Duration::from_secs(60)));
# Ok(())
# }
```

Its timeouts, off at first, are `set_read_timeout` and `set_write_timeout`. They hold
whatever signals the process gets.

`connect` gives the same as an async stream for any executor. With the
`tokio` feature `connect_tokio` uses the sockets of the runtime.

`ProxyConnector::with_network` takes a `Network`, which makes every lookup and every
connection of the connector, also under an `HttpConnector`. It can hand out streams that are
no sockets, so a test can run a configured connector against a proxy in memory: forwarding,
CONNECT, logins, failover and all errors are those of the real one. What a `Resolver` does to
find the routes does not go through it. Use `Resolver::routes` or `Resolver::explicit`, which
ask nobody. `connect_blocking` takes only the sockets of `SystemNetwork`.

| Feature | What it adds |
| --- | --- |
| `http-connector`, on by default | `HttpConnector`, for the client of straumr-http |
| `webpki-roots`, on by default | the bundled Mozilla roots |
| `native-roots` | the root certificates installed on a Unix system |
| `public-suffix`, on by default | a wildcard certificate matches no name directly under a public suffix such as `co.uk` |
| `system-trust` | `TlsPolicy::with_system_trust`, to be given to the two methods below |
| `tokio` | `connect_tokio`, on the sockets of a Tokio runtime |
| `pac` | PAC scripts in the Boa engine, see [below](#pac-scripts) |

TLS to an `https` proxy, and `HttpConnector`'s to the origin, trust the root sets that
are compiled in, all of them together. Without any, both fail before the dial. Set the
trust with `ProxyConnector::with_proxy_tls` and `with_origin_tls`. The one says nothing
about the other. `connect` and its variants never speak TLS to the origin.

## Errors

`connect`, its two variants, `check` and `on_failure` give a `ConnectError`. It has
the `Error` that ended the attempt, the route that this is about, and the routes
that were given up before with an error each. An open `Tunnel` says the same of
itself with `route` and `earlier`. A `RouteTaken` names a proxy by scheme, host and
port and never has a login. The sentence of an error is about itself alone. What
is behind it is in `source()`:

```rust
# fn show(error: &straumr_proxy::ConnectError) {
let mut next: Option<&dyn std::error::Error> = Some(error);
while let Some(error) = next {
    eprintln!("{error}");
    next = error.source();
}
# }
```

`Error::Timeout` has the step in which the time ran out, whose limit it was, and
whether only the route's part of it was over. `Error::Dial` says whether it was the
lookup or the connection, and of whom. Under an HTTP client a lookup, a dial and the
TLS of the origin have the stage in `connect_stage()` that they have without a
proxy, and everything else is `ConnectStage::Connector`. Once the client has the
stream, a failure of it is the client's error and says nothing of routes.

`Error::Socks` keeps the version with the code, since the two versions of the
protocol give the same numbers different meanings.

## Where a proxy comes from

`Resolver::default()` follows the machine:

1. `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`, uppercase first.
   When any proxy variable is set they decide alone. Empty and whitespace-only
   values count as unset. With only `NO_PROXY` set, the system supplies the
   proxy. Where `REQUEST_METHOD` is set, as for a CGI program, `HTTP_PROXY`
   is ignored, since a client could have set it with a `Proxy` header. On
   Unix `http_proxy` still counts there.
2. The system: Internet Options on Windows, System Configuration on macOS,
   and GNOME, MATE, KDE or NetworkManager elsewhere. Their PAC script or
   discovery comes before their manual proxies. `NO_PROXY` still counts.
3. Direct.

`Resolver::explicit` takes the same four values from the application and looks
at nothing else. `Resolver::pac_url`, `pac_script` and `routes` are fixed too.

A value that cannot be read fails the targets it covers. Call
`Resolver::invalid_environment_variables` before routing to report malformed
proxy variables at startup.

Desktop helpers run in the application's environment, including its `PATH`
and desktop session variables. `ResolverBuilder::environment` supplies routing
and desktop-selection variables. Use `settings_reader` to replace the system
read, which gets the `Cutoff` it has to end at, or `system(false)` to use
environment routing alone. On Windows, system settings belong to the current
Windows account. A service without Internet Options configured can get a direct
route.

In Windows Internet Options, each server in the selected list is a route,
in order, with no direct route appended. For example, `http=a;http=b;c;d`
uses `a` then `b` for `http` and `ws`, and `c` then `d` for `https`, `wss`
and other destinations. This follows [WinINet's default rule](https://learn.microsoft.com/en-us/windows/win32/wininet/enabling-internet-functionality)
for mixed lists. Chromium can ignore entries after the first bare server
or ignore bare servers after a protocol assignment. Here `http=` and
`https=` each have their own list. Bare servers and `socks=` share the
fallback list and default to HTTP and SOCKS 4 respectively. Separate entries
with semicolons or whitespace. A single assignment without a login can
also list servers separated by commas. One unreadable server makes its
whole list unreadable. The manual table has no separate FTP slot. FTP
destinations use the fallback list even when Windows or KDE names an
FTP proxy.

In GNOME a zero port disables a proxy, and HTTPS uses the HTTP proxy when
its own is disabled. NetworkManager supplies automatic proxy configuration.
Its browser-only setting does not affect this client. A configured PAC URL
takes precedence over an inline script. Only when both are empty does
NetworkManager's automatic mode select WPAD. KDE's settings are those of
`kioslaverc` in `XDG_CONFIG_HOME` over those in `XDG_CONFIG_DIRS`, except for
what an administrator locked there with `[$i]`. A mode that is not known is an
error for every target, in any of these.
A lock on the section or the whole file also ends the reading, so a home that
cannot be read does not matter behind one. One that can matter and is not read in
time, as from a file server that is gone, is an error (`Error::KdeSettings`, in the
`Error::SystemRead` of a lookup), and so are files of more than 1 MiB together.

In KDE's system proxy mode (`ProxyType=4`), `httpProxy`, `httpsProxy`,
`socksProxy` and `NoProxyFor` name environment variables, as
[Plasma writes them](https://github.com/KDE/kio-extras/blob/master/kcms/proxy/ui/main.qml)
and Chromium reads them. libproxy treats the names themselves as manual
settings. Here the names are case sensitive and refer to the environment
at resolver construction, including one supplied to `ResolverBuilder::environment`.
The standard proxy variables still take precedence. An empty field names
no variable. Chromium drops a name that resolves to nothing. Here a
missing, empty or unreadable named proxy variable fails the destinations
it covers. A missing or empty exceptions variable
bypasses nothing. `ReversedException` counts for manual proxies only, as on
Plasma's settings page and in KIO as long as it read these settings itself.
Chromium reverses the list in this mode too. In CGI, variables beginning
with `HTTP_` are unavailable to these settings because request headers can
supply them.

A proxy URL can have a login, in which `/`, `?`, `#` and `%` have to be
percent-encoded. A path after an HTTP proxy is ignored, but one with an `@`
is refused: it is the rest of a login that was not encoded. In the Windows list
`;` and whitespace have to be encoded too, since they end an entry.

`NO_PROXY` takes names, which cover their subdomains, addresses, CIDR ranges,
each with an optional port, `*`, and globs. The forms `example.com`,
`.example.com` and `*.example.com` all include the domain itself. An entry
with a scheme, such as `http://example.com`, holds for that protocol alone.
`http` includes `ws`, and `https` includes `wss`.
Address rules match address literals and never resolve a name. Discovered
settings leave loopback targets alone unless `NO_PROXY` holds `<-loopback>`.
This removes only the implicit exception. Explicit bypass rules still apply.
`Resolver::explicit` has no implicit exception.

`socks5://` and `socks4://` resolve the origin on this machine. `socks5h://`
and `socks4a://` leave that to the proxy, so the name is not seen by the local
DNS. A PAC script's `SOCKS5` means `socks5h`, as in browsers.

## PAC scripts

WinHTTP and CFNetwork run them on Windows and macOS. Elsewhere enable `pac`,
which uses the Boa engine. Without it a script named by the system is an
error, and discovery counts as having found nothing. `Resolver::pac_script`, for
a script of your own, needs `pac` on every system. Loops and time are
bounded but Boa has no limit on memory, and the script runs inside your
application, so whoever supplies it can use up that memory. With discovery on,
that is whoever runs the network or can answer on it: the location comes from the
DHCP lease or is a guessed `http://wpad.<domain>/wpad.dat`, without TLS. Leave `pac`
off, or discovery, where the network is not trusted.

The portable engine fetches a script from an `https` location with the root sets that
are compiled in. `with_proxy_tls` and `with_origin_tls` do not apply to that.

A script sees the origin of a secure URL only, and never a query. When the
system's script cannot be reached the manual proxies and then a direct route
are used, as in browsers. `PacFailure::Error` forbids that. A script that
fails, answers with nothing usable, or comes from a server that fails TLS is
always an error. The portable engine treats an empty string as an explicit
direct answer. A script that gives no answer in time is an error. On macOS
only a CFNetwork failure that says the script was unreachable permits fallback.
`NativePacFailure::CfNetwork` carries the code for other failures. The
`pac` engine also reports an error when a reachable PAC server redirects
to an unreachable destination. CFNetwork and WinHTTP do not tell that
apart from a server that is itself unreachable.

On macOS discovery asks the script that System Configuration found, by DHCP or
as `http://wpad/wpad.dat`, and never a script that is configured.

WinHTTP and CFNetwork are asked about web pages only. Their scripts see the
`http` or `https` URL of a WebSocket, and any other protocol as `https` with
its own host and port. So what a script says for `https` decides for those too,
also when it says `DIRECT`. With `pac` elsewhere, and in a `pac_script` on every
system, a script sees the scheme of the target. When straumr-ws dials through
`HttpConnector`, it supplies an `http` target for `ws` and an `https` target
for `wss`, so even a portable script sees the HTTP scheme in that case.

A script fails there only if the system says so. One that throws at its top
level can still give an answer on macOS, where Boa refuses it.

The portable WPAD backend reads DHCP options through NetworkManager. For DNS
discovery it uses `/proc/sys/kernel/hostname` or `/etc/hostname`, plus the first
`search` or `domain` value in `/etc/resolv.conf` when needed. On systems without
those hostname files, only DHCP discovery is available. One of these files that is
over 1 MiB or not read in time is an error. PAC DNS helpers use
the system resolver and `myIpAddress` uses the local routing table.

It asks the locations in the DHCP lease first, then `wpad` in the domains of
this host from the nearest up. The search goes on only past a location that is
known to have no script, and ends without one when there are no more:

- its name does not resolve, nothing listens there, there is no route, or the
  connection ends before a byte of an answer. A resolver that fails for the
  moment cannot be told from a name that does not exist;
- for a guessed `wpad` host, also a status of 404, 410 or 421, and a document
  that is no PAC script: it does not load, never says `FindProxyForURL` and is
  not served as `application/x-ns-proxy-autoconfig`.

Everything else is an error, and no later location, named script, manual proxy
or direct route is used in its place: a location that does not answer in time,
another status, TLS that fails, a redirect that leads nowhere, a script that
does not load, a leased location that cannot be used, and a lease or a domain
that cannot be read (`PacFailureCause::Discovery`). So the lookups that reach
discovery fail where a `wpad` name leads to a host that swallows packets, such
as one of the office resolved from home, or where a wildcard DNS record leads it
to a server that answers unknown hosts with 400 or 403, or sends them to HTTPS
with a certificate for another name. The remedy is to turn discovery off, in the
settings of the machine or as `SystemSettings::auto_detect`. An `nmcli` that is
missing or says that NetworkManager does not run has no lease, and so does one
that fails with exit code 1, which it gives where there is no message bus.

## Logins

Credentials in a proxy URL are sent as Basic, Digest or with the SOCKS login.
Basic goes with the first request; once a proxy asks for Digest (RFC 7616,
SHA-256 preferred over MD5, `qop=auth` only) its nonce is kept with the login
and answers later tunnels and forwarded requests directly, counting `nc` up.
Once that count reaches `ffffffff`, further answers with that nonce fail
with `DigestCountExhausted`, until `clear_refusals`.
A nonce can be renewed once before the login must succeed, even across
requests and connections, with or without a `LoginProvider`. A proxy that calls
the renewed one stale as well has refused the login, unless a Digest answer
that was under way still succeeds. Once a proxy is known to ask for Digest,
later requests do not fall back to Basic: if it takes only Basic by then, the
login fails until `clear_refusals`. At most 1024 logins are kept. To make room,
some that are not in use are forgotten and begin anew, those whose proxy asked
for Digest last. One that was refused or has used up its renewal is never
forgotten. A tunnel that was going to begin with Basic when another request
learns of Digest begins with Digest. A forwarded request in that place, and one
that meets the first Digest challenge, fails with `ProxyAuthenticationRequired`,
and the next one answers it, since retries are the application's. A login Basic cannot carry
(a `:` in the user, a control byte) is not sent first; it waits for the
challenge, and fails there only if Basic is what the proxy asks for. A SOCKS
login is checked when the proxy is named: SOCKS 4 takes a user with no NUL
and no password, SOCKS 5 a user and password of at most 255 bytes, the user
not empty. On an `http` or SOCKS proxy
Basic and the SOCKS login cross the network in the clear. Credentials go to
the proxy only, never into the tunnel or to the origin, and no Debug output or
error holds them.

A refused password is remembered and not sent again until `clear_refusals`,
so that retries do not lock the account. `AuthenticationRejected` has `remembered`
to tell a refusal that the proxy has just given from one that is only recalled. To
count refusals, count the fresh ones in `on_failure`. A forwarded
request that is answered before all of its head had gone out proves and refuses
nothing. Until a password is known to work,
one connection at a time tries it, and each attempt that got no answer makes the
next one wait longer, unless it was given up before any of the message with the
password could leave. An answer that a forwarded request got after a part of its head
was out, and before the rest, counts as none here. Once it is, no connection waits for another. Neither does
one through a SOCKS 5 proxy that asks for no login, or with the user of SOCKS 4,
which is no password. A 2xx reply after all of a message with credentials was sent
counts as success on both CONNECT and forwarded requests, even if the proxy
never checked them. Other final replies apart from 407 leave the password
verdict unchanged.

`ResolverBuilder::login` supplies a default for routes without credentials.
The first entry matching the exact scheme, host and port wins.

Negotiate and NTLM take a `LoginProvider`. Its `LoginError` says something about
the login only where a variant does. The error of anything else, a connection that
the provider made itself included, is `LoginError::Other`, which is what `?` makes of an error of this crate, and
reaches the caller as `Error::LoginProvider`, which is not remembered.
`LoginError::Denied` is for a login that the provider, or whom it asked, refused.
It becomes `Error::LoginDenied`, and is remembered if the login was made with the
credentials of the proxy, which `LoginProvider::uses_credentials` says.
`Sspi` is the one for Windows.
`Ntlm` computes NTLMv2 in Rust on every platform, from the proxy's
credentials written `DOMAIN\user`; it never sends NTLMv1 or LM. Both log in
only to the proxies their policy names. Plain HTTP needs explicit permission
except at literal loopback addresses. A policy that says no to a proxy keeps it
from these logins alone: credentials in its URL are then sent as without a
provider, so Basic goes with the first request, over plain HTTP too.
These prove the user to the proxy, while only TLS proves the proxy.
Negotiate (Kerberos) is Windows only: there is no Kerberos client here, and
`Ntlm` answers a proxy that offers both with NTLM.

## Failover

Connector clones share the time of a proxy failure. Each applies its own
`with_down_ttl` when moving a failed proxy behind others in the same group
of proxies between direct routes.

The next route is tried when a proxy never sends a byte: it could not be
reached, or the connection failed or went silent before it answered. A
refusal, a broken reply and a failed TLS handshake with a proxy that answered
are final. So is every failure on this side: a socket that cannot be made or set up
(`Error::Dial` with `DialError::Local`), a TLS policy that cannot build a
session (`Error::ProxyTlsSetup` and, under an HTTP client,
`Error::OriginTlsSetup`, before the dial that it is for, as when the roots fail
to load), a TLS handshake that fails here before the proxy sends
anything, and a deadline that runs out while this side is still working, such
as waiting for a login slot or verifying a certificate. A stream that a `Network` has
opened is the way to the peer, though: what it waits for or fails with counts as the
connection's doing. An address that there
was no time left to try counts for nothing: a dial that the time cut short
only marks a proxy as down once all its addresses were tried. Nor is a proxy
marked that this host has no route to. A direct route is used only where the list
of routes has one.

The handshake itself is `Handshake`, which does no IO. `drive` runs it on a
stream of your own. If that is a socket with timeouts, make it a `TimedSocket`. A caller
driving the handshake directly must send the current request before supplying reply bytes, flush when `Step::Flush` says so, call
`log_in` for `Step::Login`, and respect the maximum in
`Step::Receive`. A handshake error is terminal (`Step::Failed`). `drive` gives
`Error::NotReady` if the stream's own time limit for a read ran out or a non-blocking
stream is not ready, and goes on where it was when it is called again. Only
`Progress::Open` is a tunnel. The total
reply budget includes all login rounds and reconnects. The HTTP/1 client
limits each request to 16 interim responses whose combined size must fit
the head budget.
