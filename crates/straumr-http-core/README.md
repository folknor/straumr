# straumr-http-core

Pure-Rust, sans-IO HTTP/1.1 and HTTP/2 protocol engines shared by `straumr-http`
and `straumr-server`, with no `unsafe` code. If you want a ready-to-use HTTP
client or server with I/O drivers, use `straumr-http` or `straumr-server`
instead.

- **HTTP/1.1** (crate root): RFC 9110 field grammar (`grammar`), methods,
  status codes, versions, header and limit types, head parsing and message
  framing (RFC 9112), chunked bodies, HTTP dates, and sans-IO connection state
  machines.
- **HTTP/2** (`h2` module): framing (`h2::frame`), HPACK (`h2::hpack`), and
  sans-IO client and server connection engines (`h2::conn`).

## Features

No features are enabled by default.

- `client` -- adds the HTTP/1.1 client side: `ClientConn`, `ClientEvent`,
  `ClientLeniency`, `Request`, `ResponseHead`, `ParsedResponse`, and
  `parse_response_head`. Both `ServerConn` and `ClientConn` run the same
  scanner, framing rules, and body decoder, so they refuse the same smuggling
  shapes for the same reasons.

## Example

```rust
use straumr_http_core::{FinalStatus, Response, ServerConn, ServerEvent};

let mut conn = ServerConn::new();
let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
let mut out = Vec::new();
while !matches!(conn.poll()?, ServerEvent::RequestEnd) {}
conn.respond(&Response::text(FinalStatus::OK, "ok"), &mut out)?;
# Ok::<(), std::io::Error>(())
```

## Sending a response

A `Head` holds a final status and application fields. Add all the bytes with
`head.body(bytes)`, or supply them after the head with `head.content_length(n)`
or `head.chunked()`. The latter two are for drivers that handle the body plan.
On HEAD and 304 a declared length describes the representation alone.
Both engines check the declaration against the request method and status.

Use `Response::switching_protocols(product)` for a 101 and
`Response::tunnel()` for a successful CONNECT. A 426 advertises protocols
with `Response::upgrade_required(products)`. Inspect products with
`upgrade_protocol()`. Only the HTTP/1 writer generates the paired fields.

## License and acknowledgements

Dual-licensed under MIT or Apache-2.0, at your option.

The HTTP engines include adapted code from `http-net`, `parse-net`, `h2-net`,
and `rama` (including `hyper`). See [NOTICE](NOTICE) for details and upstream
commit attribution.
