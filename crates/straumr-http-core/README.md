# straumr-http-core

The HTTP/1.1 message layer that straumr-server and straumr-http share, with
no I/O and no dependencies: the RFC 9110 field grammar (`grammar`), methods,
status codes, versions, header and limit types, head parsing and message
framing (RFC 9112), chunked bodies, HTTP dates, and the sans-IO connection
state machines.

`ServerConn` is the server side of a connection. The `client` feature adds
`ClientConn`, `Request`, and response heads with their parser. Both sides run
the same scanner, framing rules, and body decoder, so they refuse the same
smuggling shapes for the same reasons.

```rust
use straumr_http_core::{Response, ServerConn, ServerEvent};

let mut conn = ServerConn::new();
let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
let mut out = Vec::new();
while !matches!(conn.poll()?, ServerEvent::RequestEnd) {}
conn.respond(&Response::text(200, "ok"), &mut out)?;
# Ok::<(), straumr_http_core::HttpError>(())
```

The protocol conformance and property suites run directly against the core
with its `client` feature enabled. Driver integration suites run in the crates
that use these engines.

## Borrowed code

The engine comes from http-net and the byte grammar from parse-net; see
[NOTICE](NOTICE).
