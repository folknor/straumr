# HTTP client

## CLI-071 - Ownership of outbound transports

HTTP, WebSocket and proxy now share the `straumr-http/connector` feature.
It builds without the pool, request evidence, body codecs or serialization.
PAC fetches select the full client. HTTP schemes live in HTTP core and SOCKS
outcomes in `straumr-time`.

Owner decision — should the family publish a separate outbound transport
crate with its own release and dependency boundary? That would move the
drivers, DNS, TLS policy, connector contracts and connection errors out of
`straumr-http`. The feature currently shares the error vocabulary with HTTP.
A separate crate would need its own connection error type and a conversion
at the HTTP boundary, with forwarding optional.
