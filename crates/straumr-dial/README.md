# straumr-dial

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository.

Shared connectors, address racing and TLS for HTTP, WebSocket and proxy clients.

Use the client of your protocol for normal connections. `straumr-http`,
`straumr-proxy` and `straumr-ws` (with `dial`) export this crate as `straumr_dial`.
They take the same `Connector` and `TlsPolicy`.

## Opening a connection

Build an `OriginHost` from the URL and a `Target` with a `DialContext`, driver,
deadline and protocol. Call `Target::connect` to enforce the deadline and
check the returned route and security. Use `Target::connect_tunnel` for an
upgrade. It refuses forwarding and requires the exact requested protocol.

For example, this opens a stream for an HTTP/1.1 upgrade. The caller supplies
the same deadline whether the connector goes directly or through a proxy.

```rust
use straumr_dial::{
    ConnectResult, Connector, Cutoff, DialContext, Driver, OriginHost,
    Protocol, RouteRequirement, Target, TunnelParts,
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
        preferred_protocol: Protocol::Http1,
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

- `blocking` (default) and `tokio` select socket drivers. Enable at least one
  to use the connector API.
- `h2` permits an HTTP/2 offer. The caller selects the preferred protocol.
  HTTP/1.1 remains the only offer for WebSocket upgrades.
- `webpki-roots` and `public-suffix` are on by default. `native-roots` and
  `system-trust` are optional. Supply explicit trust when no usable roots
  are configured.
