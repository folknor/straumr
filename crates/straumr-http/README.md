# straumr-http

The default client speaks plain HTTP/1.1. Select `Protocol::Http2` for the
cleartext HTTP/2 connection preface (prior knowledge). The built-in connector
refuses HTTPS. No environment proxies or automatic retries are used.

```rust,no_run
use straumr_http::{BlockingClient, Request, Result};

fn download() -> Result<()> {
    let client = BlockingClient::default();
    let mut response = client.send(Request::get("http://localhost/archive")?)?;
    if response.status.is_success() {
        std::io::copy(&mut response, &mut std::io::stdout())?;
    }
    Ok(())
}
```

Enable the optional `tokio` feature to use the Tokio driver within a runtime
with socket support.

```rust,no_run
# #[cfg(feature = "tokio")]
async fn fetch() -> straumr_http::Result<()> {
    use straumr_http::{Client, Config, Method, Protocol, Request};
    let client = Client::tokio(Config {
        protocol: Protocol::Http2,
        ..Config::default()
    });
    let request = Request::new(Method::POST, "http://localhost/events")?
        .json(&["one", "two"])?;
    let mut response = client.send(request).await?;
    while let Some(chunk) = response.chunk().await? {
        println!("{} bytes", chunk.len());
    }
    Ok(())
}
```

## Streaming and lifetimes

Clone the client to share its pool. A blocking connection has one background
thread. A Tokio connection has one task. Both drive the same HTTP engines.
The blocking reader adapter reads ahead on a worker. Dropping an upload
cannot interrupt an arbitrary synchronous read already in progress.
Use an owned, finite reader for a known length, including each multipart
file. The reader must reach EOF at the promised length.

A response implements streaming reads. Keep reading through EOF to observe
framing and decoder errors. Drop it to abandon the exchange. An unfinished
HTTP/1.1 response retires its connection. HTTP/2 cancels the stream.
Holding an unread response also holds a reservation. The pool opens another
connection on saturation until the origin cap, then fails admission. Set
`max_idle_per_host` to zero to disable reuse. The body limit counts bytes
delivered after decoding. Use a smaller per-request limit for untrusted JSON.

The connect timeout includes name resolution. Head and idle timers begin at
dispatch. Waiting for the application to consume buffered bytes suspends
the idle timeout. The total deadline covers the redirect chain and reads.
The continue timer permits upload when a peer ignores the expectation.

## Policy

Redirects default to manual. Follow mode refuses HTTPS downgrades, strips
credentials and custom headers across origins, and returns the original
response when following would require replaying a stream or sending a body
to another origin. A 308 without Location remains a response.
`retry_after` takes the caller's clock. `NotSent` indicates failed admission
before encoding. `Refused` reports an HTTP/2 refusal before a response.
Treat ambiguous connection failures as potentially processed.

`resume::download` sends an identity range with a strong validator and
requires a matching 206, ETag, Content-Range and byte count. On a resume
error do not append further. Start over if the representation changed.
For uploads pass a reader restricted to one chunk to `resume::upload`.
Use the server's acknowledged offset after each attempt, with
`resume::probe` for a Drive-style status query or `resume::next_expected`
for Graph. Never advance on the basis of local read progress.

## Integration

`h1::ClientConn` and `h2::conn::ClientConn` are the sans-IO protocol engines.
A custom `Connector` establishes the route and returns a `Transport` with an
origin stream implementing futures-io and the negotiated protocol.
Use separate clients for different trust or proxy policies. Address
overrides affect dialing only. The URL retains the logical authority.
