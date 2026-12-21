# straumr-http-core

Shared sans-IO HTTP engines for clients and servers. The `h2` module contains
HTTP/2 connections, framing and HPACK. The HTTP/1.1 engine includes
the RFC 9110 field grammar (`grammar`), methods,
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
conn.respond(&Response::text(straumr_http_core::FinalStatus::OK, "ok"), &mut out)?;
# Ok::<(), std::io::Error>(())
```

The protocol conformance and property suites run directly against the core
with its `client` feature enabled. Driver integration suites run in the crates
that use these engines.

## Borrowed code

The HTTP engines use code from http-net, h2-net, rama and parse-net. See
[NOTICE](NOTICE).
