# straumr-proxy

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository.

Pure-Rust proxy discovery, `NO_PROXY` matching, and tunneling: HTTP `CONNECT`,
SOCKS4/4a/5/5h, and TLS to `https` proxies, with an `HttpConnector` for
`straumr-http` and `straumr-ws` and a sans-IO `Handshake`.

## Quick start

The connector implements `straumr_proxy::straumr_dial::Connector` for both
HTTP and WebSocket clients. The `TlsPolicy` that it takes is in the same place. Only `pac`
brings in `straumr-http`, to fetch scripts.
The proxy handshake and connector need only HTTP/1.1. Enable `h2` on `straumr-http` for HTTP/2 to the origin.

With `straumr-http` (using the default `http-connector` feature):

```rust,no_run
# #[cfg(feature = "http-connector")]
# fn example() -> straumr_http::Result<()> {
use std::sync::Arc;
use straumr_http::{BlockingClient, Config, Request};
use straumr_proxy::HttpConnector;

let client = BlockingClient::try_new(Config {
    connector: straumr_base::Shared::new(Arc::new(HttpConnector::shared())),
    ..Config::default()
})?;
let _page = client.send(Request::get("https://example.com/").build()?)?.text()?;
# Ok(())
# }
# fn main() {}
```

`HttpConnector::shared()` follows the proxy settings of the environment and the
system, and trusts the compiled-in roots. With the `system-trust` feature,
`HttpConnector::shared_system()?` trusts what the machine trusts. The same connector
fits `Dialer::with_connector` of `straumr-ws`.

### Share one connector

A connector remembers which logins a proxy has refused, and which proxies are down.
Clones have that memory in common, and every `shared` call in a process gives a clone
of the same connector. One from `ProxyConnector::new(resolver)` has a memory of its own:
make it once, and give clones of it to every client and every reconnect. With a new one
for each attempt, a wrong password goes out every time, which can lock the account.

```rust,no_run
use straumr_proxy::{ProxyConnector, Resolver};

let proxies = ProxyConnector::new(Resolver::default())
    .on_failure(|target, error| eprintln!("{target:?}: {}", straumr_proxy::WithCauses(error)));
let for_downloads = proxies.clone();
// Once the user has dealt with a refused password, for all clones:
proxies.clear_refusals();
# let _ = for_downloads;
```

On a `shared` connector `clear_refusals()` is for the whole process. Through an
`HttpConnector` it is `connector.proxies().clear_refusals()`.

### Without certificates

`shared_system()` fails on a machine whose trust is a bundle of roots, if none is
installed. A program that can do without TLS goes on with
`HttpConnector::shared_without_roots()`, which makes no TLS connection to a proxy or an origin,
whichever roots are compiled in. One to an `https` proxy or origin fails before it is dialled. A
PAC script at an `https` location is still fetched as for `shared()`.

### Tunnels and forwarding

`HttpConnector` defaults to `CONNECT` even for plain HTTP. Call
`HttpConnector::new(proxies).forward_http()` for proxies that require
absolute-form plain HTTP/1.1 requests (HTTPS origins, HTTP/2 with prior
knowledge, address overrides, custom `CONNECT` headers, and connection-bound authentication still
use tunnels). Call `refusals_as_responses()` to receive forwarded `407` replies
as HTTP responses instead of errors.

For non-HTTP protocols, open a stream directly with `connect_blocking`, async
`connect` (executor-agnostic), or `connect_tokio` (with the `tokio` feature):

```rust,no_run
use straumr_proxy::{ProxyConnector, Target};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let target = Target::new("imap", "mail.example.com", 143)?;
let mut stream = ProxyConnector::shared().connect_blocking(&target)?;
stream.set_read_timeout(straumr_proxy::Timeout::After(std::time::Duration::from_secs(60)));
// Speak IMAP, and say at the end that it is meant.
stream.close()?;
# Ok(())
# }
```

`ProxyConnector::with_limits` takes `Limits::new(HandshakeBudget { head_bytes, total_bytes, login_requests })`.
The defaults allow 16 KiB per CONNECT response head, 128 KiB read across one
tunnel handshake including reconnections, and six CONNECT requests including
the first. Use `with_socks_addresses` to change how many origin addresses a
locally resolving SOCKS 5 tunnel can try (four by default).

## Features

| Feature | Default | What it enables |
| --- | --- | --- |
| `http-connector` | yes | `HttpConnector`, the `Connector` for HTTP and WebSocket clients |
| `webpki-roots` | yes | Bundled Mozilla root certificates |
| `public-suffix` | yes | Wildcard certificates do not match names directly under a public suffix (such as `co.uk`) |
| `native-roots` | no | Root certificates installed on Unix; elsewhere only `SSL_CERT_FILE` / `SSL_CERT_DIR` |
| `system-trust` | no | `shared_system` of both connectors, and `Trust::system` for `TlsPolicy::with_trust` |
| `tokio` | no | `ProxyConnector::connect_tokio` on Tokio sockets |
| `pac` | no | Enables `http-connector` and portable PAC script evaluation (see [PAC scripts](#pac-scripts)) |

The portable WPAD search also uses `public-suffix` to stop before an ICANN
public suffix. With this feature off on `straumr-proxy`, it searches only
domains with at least three labels, even if another crate enables the list
for TLS. That limit cannot identify every multi-label public suffix.

## Proxy discovery and `NO_PROXY`

`Resolver::default()` resolves routes in order:

1. Environment variables: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and
   `NO_PROXY` (uppercase first; empty or whitespace-only values count as unset).
   If any proxy variable is set, the environment decides alone. When
   `REQUEST_METHOD` is set (CGI), `HTTP_PROXY` is ignored; on Unix the lowercase
   `http_proxy` still counts.
2. System settings: Internet Options on Windows, System Configuration on macOS,
   and GNOME, MATE, KDE, or NetworkManager on Unix. PAC/auto-discovery takes
   precedence over manual proxies; `NO_PROXY` still applies.
3. Direct.

For fixed configuration without environment or system discovery, use
`Resolver::explicit`, `Resolver::pac_url`, `Resolver::pac_script`,
`Resolver::routes`, `Resolver::direct`, or `Resolver::builder()` (which also
supports custom environments, `settings(SettingsSource::Disabled)`,
`settings(SettingsSource::reader(read))`, `clock`, and
default `login` credentials).

Malformed proxy settings fail the targets they cover instead of silently going
direct. Call `Resolver::validate()` to inspect the snapshot or
`validate_with_settings()` to include a settings read at startup.

`NO_PROXY` supports domain names (`example.com`, `.example.com`,
`*.example.com`, all matching the domain and subdomains), IP addresses, CIDR
ranges, optional ports, `*`, globs, and scheme prefixes (such as `https://`).
Discovered settings bypass loopback unless `NO_PROXY` contains `<-loopback>`;
`Resolver::explicit` has no implicit loopback exception.

`socks4://` and `socks5://` resolve the target hostname locally; `socks4a://`
and `socks5h://` delegate DNS resolution to the proxy.

## TLS and authentication

- **TLS**: Compiled-in root sets are trusted for both `https` proxies and
  `HttpConnector` origin connections; without any root source, both fail before
  dialing. Configure both with `ProxyConnector::with_tls`, or each by itself with
  `with_proxy_tls` and `with_origin_tls`. `connect` and its variants never speak
  TLS to the origin.
- **Basic, Digest, and SOCKS logins**: Credentials in proxy URLs or configured
  via `ResolverBuilder::login` are sent as HTTP Basic, HTTP Digest (RFC 7616,
  SHA-256 preferred over MD5, `qop=auth`), or SOCKS4/5 logins. On plain `http`
  and SOCKS proxies, Basic and SOCKS credentials cross the network in the clear.
- **Negotiate and NTLM**: Provide a `LoginProvider` via
  `ProxyConnector::with_login`: `Sspi` on Windows (Negotiate/NTLM) or `Ntlm`
  (NTLMv2 in pure Rust on all platforms, using `DOMAIN\user` credentials). Both
  authenticate only to proxies allowed by their `LoginPolicy`, which refuses an
  entry that is no host; plain HTTP
  requires explicit opt-in outside loopback.
- **Refusal memory**: Refused credentials are remembered and not re-sent until
  cleared. Use `ProxyConnector::clear_refusal(&proxy)` for one blocked login
  or `clear_refusals()` for the entire table.
  `HandshakeError::AuthenticationRejected` identifies a blocked password. A refused caller
  header (`HeaderRejected`) or an exchange refused without evidence against
  the password (`ExchangeRejected`) leaves it unblocked. For `LoginDenied`,
  check `identity.is_configured()`.
  Credentials are never forwarded to the origin or printed in errors or `Debug`.

## PAC scripts

Windows (WinHTTP) and macOS (CFNetwork) evaluate system PAC scripts natively.
On other platforms, enable the `pac` feature; without it, a
system-configured PAC script fails and WPAD discovery finds nothing.
A script given as text (`Resolver::pac_script`, `PacSource::inline`) runs natively
on macOS and requires `pac` on every other platform, Windows included.

The portable interpreter runs a subset of JavaScript in the application.
Each worker has a 32 MiB script heap covering parsing, globals and calls,
a 16 MiB stack and separate bounds on inputs, DNS and output. Unsupported
syntax fails to load. Check your script with the portable interpreter before
enabling discovery. With WPAD auto-discovery enabled, the script URL may come from DHCP
or unauthenticated `http://wpad.<domain>/wpad.dat`. Leave `pac` or discovery
disabled on untrusted networks.

The portable engine fetches its own scripts. `Resolver::with_pac_tls(policy)` says whom to trust for one at an
`https` location, such as a server with a certificate of a private authority. What is set for
proxies and origins does not apply to it.

When a system PAC script is unreachable, resolution falls back to manual proxies
and then direct by default; set `PacFailure::Error` to forbid fallback. Script
evaluation errors, TLS failures and inconclusive lookups of the script server
always fail discovery. A proxy name lookup that gets no answer can leave
another route in the list to try, but never marks that proxy down.

## Errors, failover, and custom I/O

`connect`, `connect_tokio`, `connect_blocking`, `check`, and `on_failure`
report `ConnectError`, which carries the terminal `ConnectFailure`, the `RouteTaken`
(without credentials), and as `others` the `FailedRoute`s that were tried beside it.
`Display` describes one layer; `WithCauses` prints it with every cause behind it, though
not with the `others`:

```rust
# fn show(error: &straumr_proxy::ConnectError) {
eprintln!("{}", straumr_proxy::WithCauses(error));
# }
```

An error of somebody else in the chain, such as that of a login provider, prints whatever its
author wrote. [Reading errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md#reading-errors)
says more about that.

Failover tries the next route only when a proxy never sends a byte (unreachable,
dial failure, or silent before answering). Refusals, malformed replies, failed
proxy TLS after a reply, and local errors are final. A SOCKS 4 proxy, which cannot
carry an IPv6 address, is passed over for a target that has no other. Clones of `ProxyConnector`
share what is known of refused logins and of proxies that did not answer. Such a proxy goes
behind the others for a while (`with_down_ttl`), and is still asked if one of those refuses.

For in-memory tests or custom transports, pass a `Network` to
`ProxyConnector::with_network`, or drive the sans-IO `Handshake` directly (with
`drive` and `TimedSocket` for blocking sockets).

## Guides

- [Proxy discovery](https://github.com/folknor/straumr/blob/main/docs/proxy-discovery.md):
  the rules on each platform, PAC and WPAD, failover, and logins
- [TLS trust](https://github.com/folknor/straumr/blob/main/docs/tls-trust.md)
- [Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md)
- [Security](https://github.com/folknor/straumr/blob/main/docs/security.md)

## License

Dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`).
See `NOTICE` (and `LICENSES/`) for third-party attributions (`coqui-proxy` and
`rama`).
