# straumr-dial

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository. None of them is for this crate: what a peer sends
is read by `straumr-tls` and `straumr-http-core`, which have theirs. Those of the HTTP
client and of the WebSocket connect through it, over streams in memory and
without its sockets, lookups or TLS.

The way from an origin to a connected and secured transport: name lookup, the race
between addresses, the TLS policy, and the connectors that HTTP, WebSocket and proxy
clients share. It knows no requests, responses, bodies, pools or retries.

Most programs need no dependency on it. `straumr-http`, `straumr-proxy` and
`straumr-ws` (with `dial`) export it whole as `straumr_dial`, and take the same
`Connector` and `TlsPolicy`. It is for a connector of your own, and for a client of
another protocol that begins with HTTP.

## Opening a connection

Build an `OriginHost` from the URL and a `Target` with a `DialContext`, driver,
deadline and protocol. Call `Target::connect` to enforce the deadline and
check the returned route and security. Use `Target::connect_tunnel` for an
upgrade. It refuses forwarding and requires the exact requested protocol.

For example, this opens a stream for an HTTP/1.1 upgrade. The caller supplies
the same deadline whether the connector goes directly or through a proxy.

```rust
use straumr_dial::{
    ConnectResult, Connector, Cutoff, DialContext, Driver, HttpProtocol,
    OriginHost, RouteRequirement, Target, TunnelParts,
};

async fn open(
    origin: OriginHost,
    connector: &dyn Connector,
    driver: Driver,
    deadline: Cutoff,
) -> ConnectResult<TunnelParts> {
    let target = Target {
        origin,
        address: None,
        preferred_protocol: HttpProtocol::Http1,
        context: DialContext::new(Default::default()),
        driver,
        deadline,
        requirement: RouteRequirement::Tunnel,
    };
    target.connect_tunnel(connector).await
}
```

`Direct` uses the host resolver unless you supply a `Resolver`. A pinned
socket address changes where the socket connects. It leaves the origin name
for TLS intact. A proxy connector can use `Target::plan` to prepare the
origin TLS session before opening its tunnel. Only a plain HTTP origin can
use a forward proxy, whose credentials belong to the forwarding exchange.

`ConnectError` records the stage, reason, classification and underlying
cause. `tls()` identifies the TLS peer when known. The `telemetry` module
reports lookup waits, address attempts, trust loads and established TLS.

## Features

- `blocking` (default) and `tokio` select socket drivers. Without one of them there
  are only the types of events.
- `webpki-roots` and `public-suffix` are on by default. `native-roots` and
  `system-trust` are optional. Without a root source every TLS connection with the
  default policy fails before it is dialled. Give `TlsPolicy::with_trust` the trust then.

The caller selects the preferred protocol, HTTP/2 included, and `RouteRequirement` says what it can use.
Nothing here speaks either. HTTP/1.1 is the only offer for WebSocket upgrades.

## Guides

- [TLS trust](https://github.com/folknor/straumr/blob/main/docs/tls-trust.md)
- [Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md)
- [Security](https://github.com/folknor/straumr/blob/main/docs/security.md)

## License

Dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`).
