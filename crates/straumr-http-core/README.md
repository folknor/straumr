# straumr-http-core

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository.

Pure-Rust, sans-IO HTTP/1.1 and HTTP/2 protocol engines shared by `straumr-http`
and `straumr-server`, with no `unsafe` code. If you want a ready-to-use HTTP
client or server with I/O drivers, use `straumr-http` or `straumr-server`
instead.

- **What both share** (crate root): RFC 9110 field grammar (`grammar`), methods,
  status codes, header and limit types, HTTP dates, and the messages.
- **HTTP/1.1** (`h1`): versions, head parsing and message framing (RFC 9112), chunked
  bodies, and sans-IO client and server connection engines. `ServerConn` and `ClientConn` run
  the same scanner, framing rules and body decoder, so they refuse the same smuggling
  shapes for the same reasons. `UpgradeRequest` and `UpgradeAnswer` write the heads of an
  upgrade for a protocol with a handshake of its own.
- **HTTP/2** (`h2`, with the feature of that name): framing (`h2::frame`), HPACK (`h2::hpack`), and
  sans-IO client and server connection engines (`h2::conn`).

## Message heads

Both engines expose `RequestMessage` and `ResponseMessage`. A request's
`host()` gives its effective authority. `headers()` iterates regular fields
in order, including each Cookie field separately. An HTTP/2 authority
does not insert a Host field. Extended CONNECT keeps its method and path.
`body_size()` distinguishes an empty body, a known positive size and a
stream of unknown size. `content_length()` preserves an explicit zero.

An owned request lends the message through `view()`. Use `http1()` for
the optional wire view with its start line, persistence and framing.
HTTP/2 keeps scheme, protocol and indexing marks on the stream event.
Use the forwarding APIs to retain those marks or join cookies for HTTP/1.

The section budget charges the actual field lines on HTTP/1. For structured
requests it charges method and target plus 12, each field name and value
plus 4, and 2 for the end. Authority is counted once as Host, split
cookies as one value with two bytes per separator, and an open upload
without a length reserves one field of 28 bytes. These charges preserve
the forwarding limits without inserting fields into the message.
HTTP/2 also bounds compressed blocks and decoded HPACK field lists.

## Features

No features are enabled by default.

- `h2` -- adds the module `h2`, with both sides of HTTP/2.

## Example

```rust
use straumr_http_core::{FinalStatus, Response, h1::{ServerConn, ServerEvent}};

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

A proxy makes its answer with `Response::forward_from(&head)`, as it makes its request with
`h1::Request::forward_from`. It leaves out what belongs to one hop, and keeps the declared length where the
status lets there be one.

## Driving HTTP/2

Enable `h2`. Choose `ClientConfig` or `ServerConfig` in `h2::conn`. Ask `send_state` for
DATA capacity and `output_full` before starting another field section.
Call `consume_output` with the exact number of bytes the transport took. It refuses
a number larger than the output and changes nothing then.

A client can keep the handle from `request_output` across a stream reset.
It records when the first byte leaves and when the write through END_STREAM
finishes. A server that retains work after streams close supplies those
stream IDs to `reserve_work` before polling. The engine counts each slot
once, even when the last response bytes also await a write.
After the transport flushes, call `flushed` so `reply_pending` and
`reply_timeouts` reflect what remains in the transport.

A request can still arrive after its response has ended. If nobody reads it any
more, call `end_exchange`: the client is told with `NO_ERROR` to stop sending.

## License and acknowledgements

Dual-licensed under MIT or Apache-2.0, at your option.

The HTTP engines include adapted code from `http-net`, `parse-net`, `h2-net`,
and `rama` (including `hyper`). See [NOTICE](NOTICE) for details and upstream
commit attribution.
