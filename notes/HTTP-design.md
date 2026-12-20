# HTTP client link plan

The chain lives in straumr-http. The workspace wildcard includes it. No
consumer, server, proxy or TLS changes belong to these links.

1. Import the http-net and h2-net sans-IO engines and their protocol tests.
   Both compile for older Rust than the workspace. rsnetwork requires 1.101
   and git rstypes. Its pool is attractive but the HTTP/1 client lacks the
   await-100 path. Keep parse-net at http-net's exact grammar pin. Keep
   upstream peer support for round trips. Do not depend on straumr-server.
2. Extend the HTTP/2 client with a single outstanding PING. Charge duplicate
   or unsolicited ACKs to the flood budget. A quiet connection triggers
   probes, write progress buys time to send one. Require the matching ACK.
   Keep the per-stream receive window at 65535 and the connection window
   above twice the sum of 32 windows because updates are batched by half.
   Hold reservations through response consumption. Retry pending output
   after draining the wire buffer even without a WINDOW_UPDATE.
3. Share the session and nonblocking pump across both drivers. Poll reads
   during uploads and retire early HTTP/1 refusals. Keep successful duplex
   uploads active. Bound body queues and never wait on one stream inside
   the pump. The blocking facade runs the pump in the background and
   isolates blocking readers. Tokio supplies sockets and tasks via compat.
   A connector owns the route, trust configuration and protocol negotiation.
   Plain TCP rejects HTTPS. The later proxy can return a tunnel. Absolute
   form and proxy credentials belong to that item's forward proxy decision.
4. Pool by normalized origin within one immutable client and protocol policy.
   Serialize potential H2 dials, recheck the pool on admission, let H1
   dial independently. Bound waits by deadlines. Reject unsolicited H1
   bytes, never pipeline, never automatically replay. Distinguish a peer
   refusal before a response from ambiguous failures for bifrost.
5. Layer policy over streams. Direct and manual by default for natle, with
   address overrides independent of authority. Follow relative redirects
   with limits, HTTPS policy and cross-origin scrubbing for ratatoskr.
   Keep 308 without Location visible. Bifrost owns provider sequencing and
   retry decisions. Supply exact chunks, progress and probe primitives,
   identity ranges and validated resume. Stream multipart files for natle,
   JSON, forms, query and compressed downloads for jaerlogg. Use incremental
   decoders with byte and window limits.
6. Verify using imported vectors and property tests, scripted hostile and
   delayed peers, cancellation and pool contention, and Node HTTP/1 and h2c.
   Exercise the optional driver separately before the full workspace gate.

## Implementation record

All six links are implemented in this chain. The source map is
`src/h1` and `src/h2` for codecs and connection state, `session.rs` for
stream admission, deadlines, credit and pumping, `transport.rs` for dialing,
`client.rs` for the pool and request policy, and `body.rs`, `decode.rs` and
`resume.rs` for streaming and representation handling.

The HTTP/2 engine keeps inbound and outbound header blocks separate. With
one scratch buffer a send between HEADERS and CONTINUATION replaced the
received prefix with locally encoded fields. The split-point test also
checks dynamic table reuse on the next response. A quiet connection gets
one numbered probe at a time. Only its matching ACK escapes the control
budget. Stream admission stays bounded when completed bodies remain unread.
The pool opens another connection at capacity and fails admission before
encoding at the configured connection cap. Cancellation of a dial drops
the reservation and unlocks the origin. Concurrent waiters share a failed
HTTP/2 dial. Idle HTTP/1 sockets remain readable by the pump so an extra
response or FIN retires the connection. No dispatch is retried internally.

The blocking worker reads at most a bounded buffer ahead of the network.
An arbitrary synchronous source blocked inside Read must return before its
worker can be reclaimed. Resume always uses the remote offset. Exact readers
retain the last byte until confirming EOF. HTTP content decoding is
incremental, with concatenated gzip members and a 16 MiB zstd window cap.
Range requests suppress decoding. Strong-validator resume refuses a 200
restart, a different validator or an unexpected byte interval. Keep each
partial download provisional until EOF validates the byte count.

Use the default and tokio package checks, the separate doctest invocation
and the workspace gate. The Node tests run when Node is installed and
exercise independent HTTP/1.1 and prior-knowledge HTTP/2 servers. The
scripted peers cover failure paths. TLS, ALPN and proxy setup remain with
their assigned items.
