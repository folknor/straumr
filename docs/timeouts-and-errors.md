# Timeouts, errors, and diagnostics

Conventions shared across the straumr crates, and where they differ from other
Rust networking stacks. For the full error contract that binds every crate, see
[the error model](../reference/error-model.md).

HTTP/2 settings and stream errors below require the `h2` feature of the crate in question.

## Setting a time limit

Use `straumr_base::time::Timeout::Off` to turn a timer off. Every
`Timeout::After(duration)` is finite, including `Duration::MAX`. A deadline
beyond the clock's range clamps to its last representable point. A driver
waits at most `straumr_base::time::MAX_WAIT` at a time and checks again. A request
with no override inherits the client setting. With no separate idle budget
the server charges idle time to the head deadline.

The same rule applies to socket adapters, blocking proxy tunnels and
WebSocket dial streams. Use `Readiness::wait()` for an indefinite signer wait.
For a media reply use `reply.write_timeout(Timeout::Off)`. Other replies
keep the server setting. A server that owns the TCP socket clears its
Linux or Android user timeout for the pause. It stays cleared until the next
reply or a takeover, as the system may still hold the end of the paused one.
The connection lifetime, shutdown and source silence limits still apply.
On HTTP/2 the longest live reply allowance sets the kernel timer. A finite
reply can still time out the whole connection if the peer blocks shared output.

For a blocking driver choose a clock that can advance while its thread
sleeps. A current-thread Tokio clock depends on its executor and is
rejected for blocking waits. Only `StopToken::wait` and `ContextInfo::wait_stop`
of `straumr-server`, for synchronous handlers of a Tokio server, take one:
they measure the wait by the system's clock instead. For an async driver use the same clock
handle to create and arm a deadline. Use `Cutoff::project` to move the
remaining budget onto a different clock.

There are two exceptions to keep in mind:

- **`straumr-sftp` session timeouts.** `SessionOptions` takes `SessionTimeout`
  values, which must be positive and at most one day; `Duration::MAX` is
  rejected. What a silent server does cannot be told from a hang without them, and so none can
  be turned off. (`Sftp::set_deadline(Timeout::Off)` does remove a session's overall
  deadline, which is an addition to them.)
- **Retry pauses in `straumr-server`.** Each listener that fails to accept and each
  blocking poll loop starts with its own configured pause, limited to one day.
  Repeated failures double that pause up to one second. A longer initial pause
  stays fixed. A successful accept or poll resets its own delay. Shutdown and
  earlier deadlines still take precedence over a poll pause.

## Process limits

<!-- guide_tables process -->

| Resource | Limit | Scope |
| --- | --- | --- |
| Child reservations | 256 | Fixed across the process. |
| Reaper reports | 256 | Queued independently of child reservations. The last reporter start failure and omission counts are kept separately. |
| Reaper warning | 5 s | Time after a kill request with the child still unreaped. |
| DNS lookups | 16 | Shared default. `DialOptions::dns` can select an independent pool. |
| DNS waiters | 1,024 | Per pool. |
| Configured root loads | 16 | Process-wide in dial. `TlsPolicy::lazy` can impose a further group limit. Direct PKI calls are outside these pools. |
| Root waiters | 1,024 | Separately for each admission queue and each shared load. |
| TLS workers | 1,024 | Async drivers share these threads between blocking verifier checks and signer descriptor waits until the handshake is woken. At capacity a check fails with `Error::VerifierUnavailable` and a signer wait with `Error::Worker`. |
| Guaranteed TLS workers | 64 each | Neither purpose can take the other's share. At most 960 workers for checks and 960 for signer waits. |
| Abandoned checks | 64 | At this threshold new checks fail with `Error::VerifierUnavailable`. |
| Idle TLS workers | 32 | Retained for up to 5 s. |

<!-- /guide_tables process -->

## Timeouts and limits by crate

The tables have what a caller can set, with its default. What a crate goes by besides, such as
the sizes of its buffers, is in a file `tuning.rs` or `limits.rs` of its source.

### `straumr-http`

Configured on `Config` (validated with `Config::validate`, `BlockingClient::try_new`,
or `Client::try_tokio`). Set a timeout to `Timeout::Off` to turn it off.
`connect_timeout`, `ping_interval`, `ping_timeout` and `IdlePool::timeout` are of the type
`Timeout<NonZeroDuration>`, so none of them can be zero.

<!-- guide_tables http -->

| Setting | Default | What it counts |
| --- | --- | --- |
| `connect_timeout` | 10 s | Pool wait, DNS lookup, dial, TLS handshake, and proxy handshake (capped by `total_timeout` and any caller `Cutoff`). |
| `head_timeout` | 120 s | Time from admission on a connection until the final response head arrives. Overridable per request with `RequestBuilder::head_timeout`. |
| `idle_timeout` | 30 s | Time without progress during a request upload or response body (bytes sent, received, or released by the body reader). Waiting only for the final head uses `head_timeout`. |
| `total_timeout` | 600 s | Whole call: queueing, DNS, dial, redirects, response head, and reading the response body to EOF. Overridable per request with `RequestBuilder::timeout`. |
| `continue_timeout` | 1 s | With `RequestBuilder::expect_continue`, the wait for `100 Continue` starts when the connection takes the request. If the wait expires while the head is still going out, the body can follow immediately. |
| `ping_interval` / `ping_timeout` | 30 s / 10 s | HTTP/2 only, on idle pooled connections too. After `ping_interval` without any incoming byte the client sends a `PING`. `ping_timeout` is the time for its answer, and starts again with each write until the `PING` has gone out. Nothing else that comes in counts as the answer. Without one the connection ends (`ErrorKind::PingTimeout`). A `ping_interval` of `Timeout::Off` sends none. |
| `idle_pool` (`IdlePool::timeout`) | 60 s | How long an idle connection may stay in the pool. `Timeout::Off` removes this time limit. Pool limits still apply. A connection over `IdlePool::max_per_host` has at most 1 s to find room or be used again. Setting `idle_pool` to `None` disables reuse. |
| `dial.keepalive` | 60 s | OS TCP keepalive idle time (not on `Config::clock`). `Timeout::Off` keeps the OS default. Finite settings fail as unsupported on OpenBSD, Haiku and Vita. Elsewhere the idle time is rounded up to a positive whole second (Windows: millisecond) and capped at 32,767 s, the most that Linux takes. Windows also sets a one-second probe interval. A failed idle setter can leave probes enabled. |
| `dial.attempt_delay` | 250 ms | Delay before starting the next concurrent attempt at another address of the origin or, through `HttpConnector`, of a proxy. With `Timeout::Off` the next attempt waits for a failure. |

<!-- /guide_tables http -->

While the body reader has buffered bytes to take, the idle limit does not
end the exchange. The total limit still applies. On HTTP/2, bytes of an
incomplete DATA frame or field block count for the receiving stream as soon
as the frame header identifies it.

On HTTP/2 a request can have to wait on its connection until earlier output has
gone out. If the server takes none of that output for `idle_timeout`, or leaves no
room for another request for `head_timeout`, the connection takes no more requests.
Those that wait fail with `ErrorKind::ConnectionClosed`, with the `IdleTimeout` or
`HeadTimeout` as source, and `unprocessed()` is true for them. Exchanges under way
go on under their own timeouts.

To bound a call by an outer deadline, pass a `Cutoff` to
`BlockingClient::send_within` or `Client::send_within`. Both preserve dispatch
evidence on timeout. With the default Tokio clock, call `Driver::Tokio.try_clock()`
in the runtime that will send the request. It returns `ClockError` if the runtime or its timers are unavailable. With a configured clock, use its
time source for the cutoff too.

### `straumr-http-core`

The engines have limits and no timeouts: whoever drives them keeps the time. The client and the
servers make these settings from their own. So the first table holds for a connection that you
drive yourself with `straumr_http_core::Limits`, and for the servers, where it is
`ExchangeConfig::limits`. A server has no use for the settings about interim responses. A
setter whose name begins with `try_` returns an `InvalidLimit` for a value outside of the range
that `Setting::bounds` gives.

For `Limits`, supply `ByteCount(usize)` for lines, sections and the `for_head` preset,
`FieldCount(usize)` for header and trailer counts, `InterimCount(u16)` for the number of
informational responses and `BodyLimit(u64)` for the body. The getters return the same
units. The HTTP/2 decoded list size includes a charge for every field and has its own setting.

<!-- guide_tables messages -->

| Limit | Default | What determines it |
| --- | --- | --- |
| `Limits::try_with_max_start_line` | 8 KiB | The setting. |
| `Limits::try_with_max_header_bytes` | 16 KiB | The setting, for all field lines of a head together. |
| `Limits::try_with_max_headers` | 100 | The setting. |
| `Limits::try_with_max_field_line` | 8 KiB | The setting, for each line in a head or in trailers. |
| `Limits::try_with_max_head_bytes` | 24 KiB | The start line and the header bytes together, or what is set if that is less. |
| `Limits::try_with_max_trailer_bytes` | 16 KiB | Until it is set, no more than the header bytes. |
| `Limits::try_with_max_trailer_fields` | 100 | Until it is set, no more than the headers. |
| `Limits::try_with_max_chunk_line` | 8 KiB | Until it is set, no more than the start line. |
| `Limits::try_with_max_chunk_extension_bytes` | 16 KiB | For one message. Until it is set, no more than the header bytes. |
| `Limits::try_with_max_interim_bytes` | 16 KiB | For one request, on HTTP/1.1. Until it is set, no more than the header bytes. |
| `Limits::with_max_interim` | 16 | The setting, for one request. |
| `Limits::with_max_body` | 1 MiB | HTTP/1.1 bodies and HTTP/2 request bodies, including requests without a declared length. |

<!-- /guide_tables messages -->

Lowering only `max_head_bytes` leaves the separate settings unchanged. Until explicitly
set, the chunk line follows a lower `max_start_line`, trailer fields follow a lower
`max_headers`, and trailer bytes, chunk extension bytes and interim bytes follow a lower
`max_header_bytes`. Raising those settings does not raise the dependent defaults.

The shared settings of `h2::conn::Config` apply to `ServerConfig` and `ClientConfig`.
`web::Http2` in `straumr-server` has setters of the same names for most of them. [Security](security.md#http2-negotiation-and-limits) says what each
is for, and what the client and the servers use in place of these defaults.

<!-- guide_tables h2 -->

| HTTP/2 setting | Default | What determines it |
| --- | --- | --- |
| `Config::message_limits` | `Limits::new()` | Both roles apply section limits to incoming heads and trailers alongside the HPACK list size limit. |
| `Config::try_max_concurrent_streams` | 100 | Server admission and default budget sizing. Client admission defaults to the peer limit. |
| `Config::try_stream_window` | 256 KiB | The setting. With `Connection::poll_at` it is where the adaptive window starts. |
| `Config::try_connection_window` | 1 MiB | As the stream window. |
| `Config::try_max_frame_size` | 16 KiB | The setting. |
| `Config::try_header_table_size` | 4 KiB | The setting. |
| `Config::try_encoder_table_size` | 4 KiB | The setting. |
| `Config::try_max_header_list_size` | 39,424 B | Until it is set, as much as the request limits need. |
| `Config::try_max_header_block` | 64 KiB | Until it is set, 64 KiB, or the header list size if that is more. |
| `Config::max_continuations` | 36 | Until it is set, 32 and one more for each full 16 KiB of the header block. |
| `ClientConfig::max_interim` | 16 | The setting. It does not follow the request limits. |
| `Config::reset_budget` | 200, 4 for each response | Until it is set, 2 for each concurrent stream, as if there were at least 100. |
| `Config::control_budget` | 1000, 10 for each piece of work | Until it is set, 10 for each concurrent stream, as if there were at least 100. |
| `Config::try_max_unread_answers` | 1000 | As the control budget. |
| `Config::try_max_output` | 256 KiB | The setting. Body data has to fit. A field section, of up to 256 KiB decoded, may begin below it and go over it. |

<!-- /guide_tables h2 -->

### `straumr-server`

Every timeout in the first table accepts `Timeout::Off` to disable it.
A zero budget expires immediately when the operation needs it. For example,
a zero body budget still lets a request through if it has no body.

Check listener settings with `blocking::Config::validate()`,
`web::blocking::Server::validate()` or `web::runtime::Server::validate(count)`.
The last takes the number of listeners. The servers also check automatically.
`blocking::Server` checks its `Config` before binding. For a handler with a context,
pass the same `Monitoring` to `Config::validate_context` before binding and to
`serve_with_context` when serving. Both reject `Monitoring::Disconnect` when
`exchange.keep_alive` is on. Validation returns an `InvalidSetting`. A bind, serve
or single connection driver that fails for that reason returns an `io::Error` of
kind `InvalidInput`, with the reason available through `InvalidSetting::of(&error)`.
An incompatible ALPN list gives `tls::AcceptorError::Setting`, which preserves the
same payload on conversion to `io::Error`.

<!-- guide_tables server -->

| Setting | Default | What it counts |
| --- | --- | --- |
| `TransportConfig::connection_timeout` | off | Whole connection lifetime from acceptance through queueing, TLS handshake, every exchange, and upgrades. A connection that waits for a request then, its first or another, is closed without a `Failure`, unless the head of one has begun. The web servers and `web::serve_connection` drop an async handler that still waits then. Synchronous code cannot be interrupted. |
| `TransportConfig::write_timeout` | 10 s | Time waiting for the peer per 16 KiB of output or final partial block. The count spans partial writes and flushes. It begins anew once the peer has taken everything there was, as with an event stream that is quiet. What that is taken from: that TCP has sent it all on Linux and Android, that the socket has room again elsewhere, and a flush for a stream that you drive yourself. Time producing the body is excluded. `web::Reply::write_timeout` overrides it for one reply. HTTP/2 measures stream and connection windows separately from the socket. Only DATA counts towards window progress. The shortest waiting reply allowance governs a shared resource. Interim responses also obey the upload deadline. |
| `TransportConfig::linger_timeout` | 1 s | Time to drain suspected unread client bytes during closing. `Duration::ZERO` disables discarding. On HTTP/2 also the time a client has to answer the `PING` that asks if it has read everything, see [below](#the-end-of-an-http2-connection). |
| `TransportConfig::tcp` (`keepalive`, `user_timeout_floor`) | 60 s, 90 s | TCP keepalive idle time and Linux/Android `TCP_USER_TIMEOUT` floor. `keepalive: Timeout::Off` leaves keepalive to the OS. For finite writes the server rounds the larger of the floor and the write timeout up to a positive whole millisecond and caps it at 2,147,483,647 ms. Turning off the write timeout clears the user timeout. |
| `HeadTimeouts::head` | 10 s (`ExchangeConfig::default`) / 30 s (`ExchangeConfig::streaming`, used by `web::Config`) | Time to receive a complete request head once the connection has its slot and any handshake is done. On HTTP/2, the time to the first request, and for each field block that comes in parts, until the server takes no more requests. A block that is late ends the connection, but not the requests that are open on it: see [below](#the-end-of-an-http2-connection). |
| `HeadTimeouts::idle` | `None` / `Some(60 s)` (`streaming`) | Separate wait for the first byte between keep-alive requests. When `None`, `head` covers that wait too. On HTTP/2 it runs while the connection is [idle](#the-end-of-an-http2-connection) and no field block is on its way, and only a request starts it again: a `PING` does not. |
| `Admission::admission_timeout` | 5 s | Time an accepted connection may wait in the queue for a slot (capped by `connection_timeout`). |
| `Admission::handshake_timeout` | 10 s | TLS handshake (or Tokio accept hook), starting once the connection has its slot. |
| `Admission::head_grace` | 2 s | Time a peer waiting for a head may hold its slot before being evicted for a queued peer. `Timeout::Off` evicts only idle connections. More may be evicted than were needed in the end, because one that is slow to leave is not counted on for peers that come later; the places are free for the next ones. |
| `Admission::drain_timeout` | 30 s | Time for admitted exchanges to finish after graceful `shutdown()`, or after the `shutdown` future of a Tokio server. It counts from the stop on every server. |
| `blocking::Config::body_timeout` | 30 s | Total time to collect an admitted request body, including interim responses. |
| `web::Config::upload_timeout` | 30 s | Wait for each `straumr_server::PROGRESS_BYTES` bytes (16 KiB) of decoded request body progress. It runs from a read that finds nothing until the next bytes or the end of the body come, also if that read was given up, for example by a `select`. It is checked when something comes or the body is read again. On HTTP/2 it no longer counts once the handler has answered. |
| `web::Config::upload_total` | off | Total time to read a request body. |
| `web::App::request_timeout` | not installed | The rest of the layers, the upload and the handler of one request, from where it is registered. On expiry the layer returns a 503 marked by `Reply::outcome().timed_out()`. Futures must yield. A running synchronous handler keeps its worker slot until it returns. A reply that streams and an upgraded connection have their own time. Only the Tokio server and `App::call` in the process can keep it. `web::blocking::Server` and `web::serve_connection` refuse to serve an app that has it, also one with `Timeout::Off`. An app that is called by a handler or layer of another one is not seen then: if the request came by one of those two, or by `App::call_blocking`, the layer answers with a 500 and runs nothing behind it. `Reply::outcome().failure()` has `InvalidSetting::RequestTimeoutWithoutTokio`. |
| `web::blocking::Stream::set_read_timeout` | 1 day | Each read of a connection that was taken over with `Reply::takeover`. Zero only looks for input. The reads of a parked session (`Reply::session`) do not wait. For both kinds of stream, `try_set_write_timeout` defaults to `TransportConfig::write_timeout`. It bounds the wait per 16 KiB across writes and flushes including close, and begins anew once the peer has taken everything. A takeover can retry on timeout. A parked session ends on timeout. Already queued output keeps its own allowance. The setter returns an I/O result because it also updates TCP. |
| `tls::Stream` (`set_read_timeout`, `set_write_timeout`) | 1 day | Each read, and each write or the close, of a stream from `tls::Acceptor::accept`. |
| `web::Concurrency::queue` (`timeout`) | set by the caller | Wait until this caller takes a place under the limit. A release wakes everyone waiting. A later caller can take the place first, and the time between wake and poll counts. If the wait expires, the answer is 503, and the server reports [`Refused`](#requests-without-room). `connection_timeout` and `drain_timeout` count this wait as well. |
| `web::Config::silence` | 60 s | Per-read silence limit for async response body sources (including filters). |
| `web::Config::heartbeat` | 15 s | Interval for automatic SSE heartbeats on quiet async event streams (shortened to half of `silence` if smaller; `Timeout::Off` disables heartbeats). |
| `blocking::Config::worker_idle_timeout` | 10 s | How long an idle connection worker remains available for reuse. |
| `web::blocking::Server::worker_idle_timeout` | 10 s | How long to keep an idle worker available for reuse. |
| `web::runtime::Server::worker_idle_timeout` | 10 s | How long to keep an idle worker for synchronous work. |
| `web::Threads::new` | 10 s (`Threads::default`, and `Threads::shared` of the process) | The same for work that no server drives. |

<!-- /guide_tables server -->

Without a configured monotonic clock the Tokio server needs a running runtime with timers.
If that clock is unavailable, the listener returns an I/O error with `straumr_host::TokioUnavailable`
and `web::runtime::serve_connection` reports an internal failure during setup. Tokio can panic
when registering a timer without a driver. The panic hook still runs and a build with
`panic = "abort"` needs the driver enabled.

A Tokio takeover inherits the same per-block write budget. An outstanding
write counts until completion or timeout, even if the application pauses
polling. Expiry returns `TimedOut`. Use `web::runtime::Stream::try_set_write_timeout`
to change it. Taking the raw transport with `downcast` requires `Timeout::Off`.
On OpenBSD, Haiku and Vita the default leaves keepalive to the OS because
the idle time cannot be set.

These intervals control how often the server checks or retries something.
`Duration::MAX` does not turn off the checks.

<!-- guide_tables retries -->

| Interval | Default | What it controls |
| --- | --- | --- |
| `TransportConfig::read_slice` | 100 ms | Interval at which a blocking read looks for what cannot end its wait (capped at one day): a stop of your own on a connection that you drive yourself, the calls of a stream that was taken over, and a clock that does not keep the system's time. |
| `Admission::accept_retry` | 25 ms | First pause on the affected listener after an accept that failed for want of a resource of the host or for an unknown reason. A connection that was aborted before it was accepted causes none. Other listeners can progress. Zero is rejected. |
| `blocking::HostRetries::listener_poll_retry` | 25 ms | First pause across all blocking listeners after a recoverable listener poll failure. The web connection poller uses its own `poll_retry`. |
| `blocking::HostRetries::worker_retry` | 25 ms | Pause across all blocking listeners when no worker could be reserved. The failed connection is released before the pause. |
| `blocking::Disconnect::poll_interval` | 5 ms | With `Monitoring::Disconnect`, how long a waiting handler leaves its client alone after something has come from it that is not its end, or while TLS has something for it that finds no room, and how often it looks for that end if the system has no descriptor left to wait for the client with. A failed wake descriptor or poll also triggers sampling. `ServerStats::sampled_waits` counts these waits. `HandlerSampling` tells of the first of a streak, and `Recovered` from `Streak::HandlerWait` that a later wait had its descriptor again. Otherwise the end wakes it at once. |
| `web::blocking::Server::poll_retry` | 25 ms | First pause after a failed poll. Deferred dispatch and checks of connections the poller cannot watch keep the fixed interval. |

<!-- /guide_tables retries -->

A stop of a blocking server ends the reads of its connections that wait for a request at once, or on Windows within a tenth of a second,
and an abort or the end of the drain time does the same with a handler in `blocking::Context::wait`. A read that has to look for a stop hears of it only at the next
`read_slice`. Neither bounds how long a stop takes: work of the application cannot be interrupted, and other waits have
their own steps.

These are the sizes and counts.

<!-- guide_tables resources -->

| Limit | Default | What it bounds |
| --- | --- | --- |
| `TransportConfig::linger_bytes` | 1 MiB | Input that is thrown away during closing, within `linger_timeout`. It is no allowance for a request body. |
| `Admission::max_connections` | 256 | Connections at once, with handshakes and upgrades. Zero rejects all. |
| `Admission::max_pending` | 16 | Accepted connections that wait for a slot. Zero disables the queue. |
| `ExchangeConfig::limits` | `Limits::new()`; without a limit on the body in `ExchangeConfig::streaming`, used by `web::Config` | One message, see [`straumr-http-core`](#straumr-http-core). |
| `blocking::Config::collection_limit` | 1 MiB | The body that is collected for a callback. It does not follow `ExchangeConfig::limits`. |
| `web::Config::idle_buffer_bytes` | 1 KiB | What each buffer of a connection may keep between two requests. A larger one is released as soon as the connection has to wait for the next. |
| `web::Config::http2` | on | HTTP/2, with the limits of `web::Http2`. The setting requires the `straumr-server/h2` feature. |
| `web::blocking::Server::session_output` | 32 MiB | Output that a parked session can leave to the server. |
| `web::App::max_workers` | 256 | Synchronous handlers, layers and body sources that run on other threads at once, for one app on all its servers. |
| `web::Workers::new` | 256 (what a reply gets that no app has yet) | The same for the bodies of replies that share it. |
| `web::multipart::Limits::parts` | 64 | Parts of one form. |
| `web::multipart::Limits::header` | 8 KiB | The headers of one part. |
| `web::multipart::Limits::part` | 50 MiB | One part. |
| `web::multipart::Limits::total` | 52 MiB | The whole form as it is sent. The `BodyLimit` of the route holds as well. |
| `web::Compression::min_length` | 256 B | When the client accepts identity, shorter bodies of known length stay plain, as do buffered bodies up to 16 KiB that do not shrink. If identity is excluded, neither check prevents compression. |
| `stub::DEFAULT_RETAINED_CALLS` | 64 | Calls that a stub keeps to be looked at. |

<!-- /guide_tables resources -->

### `straumr-tls`

A TLS stream has no timeout, for its handshake or after it. The caller limits both:

- On a blocking transport the timeouts of the transport hold for single reads and writes, so a peer
  that sends a little at a time can draw out a handshake. `TlsStream::new` also waits for a
  signer that works elsewhere for as long as it takes. `TlsStream::new_awaiting` leaves that wait to
  you, and `Readiness::wait_timeout` bounds one. `Readiness::wait_timeout(straumr_base::time::Timeout::Off)` waits indefinitely for the signer.
- On an async driver put your timeout around the future of the whole handshake. If that ends it, a
  check by a verifier that blocks [goes on by itself](tls-trust.md#checks-that-hang).

`straumr-http`, `straumr-server`, `straumr-ws` and `straumr-proxy` do this for the connections
that they make or accept, under the timeouts above and below.

These can be set, in `ClientConfigBuilder`, `ServerConfigBuilder`, `ClientAuth` and `OcspCheckOptions`:

<!-- guide_tables tls -->

| Setting | Default | What it bounds |
| --- | --- | --- |
| `record_size_limit` | not sent | The records that the peer may send, by `RecordSizeLimit`. |
| `ClientConfigBuilder::max_certificate_message`, `ClientAuth::max_certificate_message` | 128 KiB | The Certificate message of a server or of a client, with the whole chain and what is stapled to it. From 1 KiB to 512 KiB. A longer one is `TlsLimit::CertificateMessage`, and the peer hears `certificate_unknown`. |
| `OcspCheckOptions::with_max_age` | 1 day (`OcspCheckOptions::DEFAULT_MAX_AGE`) | Age of an OCSP response that names no `nextUpdate`, when you check it yourself. A handshake always goes by the default. |

<!-- /guide_tables tls -->

No setting changes the other bounds of the engines and drivers. A connection that reaches one has failed
with `Error::Limit`, whose `TlsLimit` names it, unless the table says otherwise.
[HANDSHAKE.md](../crates/straumr-tls/HANDSHAKE.md#limits) has more on them, and
[TLS trust](tls-trust.md#path-limits-and-search-budgets) has those on certificates.

<!-- guide_tables bounds -->

| Bound | Value | What it bounds |
| --- | --- | --- |
| Handshake message | 128 KiB | Any message but a ClientHello and a Certificate that is due, by the length that its header gives. |
| ClientHello | 64 KiB | The message, with its header. |
| Version selection | 64 KiB | What a client that offers both versions keeps until the ServerHello is complete. |
| Retry cookie | 8 KiB | The cookie of a HelloRetryRequest. |
| Extensions | 64 | Extensions in one list. |
| Quiet bytes | 1 MiB | Bytes in a row from the peer that bring the driver no application data. |
| Quiet messages | 1,024 | Messages in a row without application data. |
| Empty records | 32 | A nonempty application record or a handshake fragment resets this count. Only nonempty application data resets the quiet-message count. |
| Key updates | 64 | Key updates of the peer in a row. |
| Unread plaintext | 4 MiB | Received data that nobody has taken from the `Connection`. |
| Pending output | 4 MiB | Sealed bytes after `Connection::send` adds to a nonempty queue. On `Error::OutputBufferFull` nothing was accepted. Drain and retry the whole write. An empty queue accepts one larger write. This limit does not apply to handshake output. |
| Input during a signature | 512 KiB | After so much a driver that waits for a signer reads no more until it is done. No error. |
| Signer polling | 50 µs to 10 ms | Without a descriptor the driver waits before asking again. Each pause grows by 1/8 up to the stated maximum. |
| Skipped early data | 32 KiB | Early data that a server has declined. |

<!-- /guide_tables bounds -->

### `straumr-ws`

<!-- guide_tables ws -->

| Setting | Default | What it counts |
| --- | --- | --- |
| `Dialer::with_timeout` (`straumr-ws/dial` feature) | 30 s | Opening handshake from DNS lookup through proxy, TLS, and verified `101` response. (A connector such as `ProxyConnector` may enforce a shorter limit.) |
| `accept`, `accept_with`, `connect`, `connect_with` | 10 s (`OPENING_TIMEOUT`) | The whole opening handshake on a stream of your own. `accept_until` and `connect_until` take any other time. Blocking servers take a `Punctual` stream. Blocking clients take any `BoundedIo`, including an explicit `blocking::Untimed` wrapper for streams without deadline support. |
| The end of a refused opening, after any `accept` | 1 s, not adjustable | Once the refusal is out, the server ends its output and throws away what still comes until the client closes too: 1 MiB at most, as the socket has it on the blocking driver, and as the stream you gave does on Tokio. Without that a reset could take the refusal along, as it still can for a client that goes on past these limits. It counts towards the time for the opening. The call returns `Error::Request` when it is over, also if either time ran out. |
| `Dialer::with_tcp_keepalive` (`straumr-ws/dial` feature) | 60 s | OS TCP keepalive idle time on dialled sockets. |
| `Dialer::with_attempt_delay` (`straumr-ws/dial` feature) | 250 ms | As `dial.attempt_delay` of `straumr-http`. |
| `Keepalive::with_ping_interval` | off | Silence without any incoming byte before queueing a Ping. Never zero, by its type. |
| `Keepalive::with_idle_timeout` | off | Silence without any incoming byte before failing with `WsError::IdleTimeout` (queues Close 1001). |
| `Keepalive::with_close_timeout` | 5 s (`Keepalive::DEFAULT_CLOSE_TIMEOUT`) | Wait for the closing handshake, final writes, or shutdown after either side starts closing or a failure occurs (`WsError::CloseTimeout`). |
| `ConnectionOptions::with_write_timeout` | off | Output, or a flush, for which the stream has no room and has taken nothing meanwhile: `WsError::WriteTimeout`, and nothing more is sent. It covers the Pongs and Pings that a receive writes. Over TLS it can last up to twice as long. |
| `Keepalive::with_message_timeout` | 60 s (`Keepalive::DEFAULT_MESSAGE_TIMEOUT`) | Time a data message, frame header, or control frame may remain incomplete (`WsError::MessageTimeout`, queues Close 1008). Raise it along with `Limits::with_max_message`. |

<!-- /guide_tables ws -->

The engine measures time in nanoseconds from a fixed origin per connection.
Samples and finite deadlines saturate at `Moment::MAX` (about 584 years).
Keepalive Pings still carry elapsed whole milliseconds.
A write timeout ends the connection when another attempt still finds no room.
Elapsed time alone cannot tell whether the stream is writable again.

The WebSocket `Limits` setters use bytes. Pass the result to `ConnectionOptions::with_limits`, beside
`with_keepalive` and `with_write_timeout`, and the options to `with_connection` of `AcceptPolicy` or
`ClientOptions`. `Connection::set_limits` changes them later.

<!-- guide_tables frames -->

| Setter | Default | Controls |
|---|---:|---|
| `try_with_max_frame` | 16 MiB | Incoming frame payload |
| `with_max_message` | 16 MiB | Reassembled message |
| `try_with_send_frame` | 1 MiB | Outgoing data fragment |
| `with_max_output` | 32 MiB | Pending output before control headroom |
| `try_with_input_buffer` | 64 KiB | Input buffer (256 B to 1 MiB) |
| `with_retain` | 64 KiB | Capacity that the input, reassembly and output buffers each keep after use |
| `with_send_ahead` | 64 KiB | Tokio queued message allowance |
| `ConnectionOptions::with_close_search` | 1 MiB | Input searched for Close after the close timeout, charged at least 1 KiB per read |
| `ServerOpening::try_new` | 16 KiB | Request head received |
| `ClientOptions::try_with_max_request_head` | 16 KiB | Request head sent |
| `ClientOptions::try_with_max_response_head` | 64 KiB | Response head including informational responses |

<!-- /guide_tables frames -->

The HTTP heads of the opening have budgets of their own, from 256 B to 16 MiB. A response
over the client limit is rejected with `ResponseRejected::HeadTooLarge` whatever its status, also a refusal that
would be `Error::Refused` otherwise. A parsed head of an HTTP server or client, as for
`AcceptPolicy::upgrade`, has only the limits of whoever read it. One that is put together from
single fields (`ServerHandshake::from_request`, `ClientHandshake::verify`) may have a start line of
16 MiB, 16 MiB of fields and 65,536 of them.

`Dialer` also accepts `with_address`, `with_resolver`, `with_dns_pool`, `with_clock`,
`with_entropy` and `with_connector`.

`Dialer::with_timeout` covers only the opening handshake. On the blocking driver
`accept_until` and `connect_until` take a `&Cutoff` whose clock advances independently of
the caller. An executor-dependent clock returns `Error::Io` with `InvalidInput` before I/O.
The Tokio forms also take a `&Cutoff`. Both drivers keep its clock after the opening.
The Tokio constructors that need the current runtime return `Error::Runtime` if its timers
are unavailable. This includes `WebSocket::from_upgraded`.

- `set_keepalive` replaces the `Keepalive` of an open connection, in both drivers. On
  Tokio both halves have it after `split`, and a receive that waits goes by the new one at
  once. Ping, idle and incomplete input timers restart then. A Close deadline already
  running stays in force. The write timeout is independent.
- On the **blocking driver**, the timers run while a call waits, with no timeout set on the
  stream, if the stream takes part: a `TimedSocket`, also under a blocking `TlsStream`, the
  stream that `blocking::dial` returns, that of a `Reply::takeover` or of
  `tls::Acceptor::accept` in `straumr-server`, and any transport that asks its
  `straumr_host::stream::transport::TransportWaits` how long it may wait. The read and write timeouts of such a stream
  are for a call that is to return before that. With `blocking::Untimed`, for example around a bare
  `TcpStream`, the driver can check timers and the opening cutoff only between calls. Give
  it a read timeout and a write timeout, and loop on `read`. The stream of a parked session
  (`Reply::session`) has no call to interrupt: its reads do not wait, and the timers are looked at
  whenever the session is called.
- `shutdown` ends a blocking WebSocket and its stream, including a stream taken over
  from `straumr-server`. For custom streams, `shutdown_with` passes the callback
  the stream and the required shutdown confirmation. After both Close frames,
  the blocking and Tokio drivers accept ordinary peer departure, including a TLS peer that leaves
  without `close_notify`. Until both Closes are through, TLS truncation is an error.
- When a blocking server stops, one read of a session that took over ends early.
  `Error::is_timeout` holds for that too. The `cause` of `Error::interruption` tells it from the
  silence of the peer, and so does `straumr_host::stream::after_read` for whoever reads the stream itself.
- On the **Tokio driver**, there is no background task: `recv` drives automatic
  Pongs, Close echoes, and `Keepalive` timers. Split the socket (`split`) so a
  slow send does not stall `recv`. The write timeout is judged by whichever half
  finds no room. Both halves expose the limits and the state and counters through
  the last completed poll. Sample `SendHalf::stats` while a receive waits to see
  fragments and Pings even when no message finishes. Use `RecvHalf::reunite` for
  access to the stream.
- During a receive poll, `SendHalf` can accept one `Sink::start_send` item into
  a buffer. The engine tries to queue it at the end of that poll. A Close starts
  its deadline on successful queueing under the rules then in force. A refusal
  reaches the next sending operation, even after reunion. Flush to check the result.
  A `CloseCode` is always one that may be on the wire, and `OwnedCloseFrame::new`
  checks the 123-byte reason limit, so neither error can be deferred by
  contention or depend on the state of the connection. The engine checks the role
  when queueing, so a server's refusal to initiate Close with code 1010 can be deferred.

### `straumr-proxy`

<!-- guide_tables proxy -->

| Setting | Default | What it counts |
| --- | --- | --- |
| `ProxyConnector::with_timeout` | 9 s | Whole connection attempt from route lookup to open stream, without what the request waits in the pool of an HTTP client between the two. The wait for the login of a forwarded request has as much for itself. Bounded by any shorter HTTP/caller deadline. Each route gets an equal share of the time left among routes yet to start. If the network is silent when that share expires, [the next route can start beside it](proxy-discovery.md#failover-between-routes). A local wait or a proxy that has answered keeps the remaining time. With no deadline, silence alone never starts another route. Default is 1 s under `straumr-http`'s 10 s `connect_timeout` so proxy timeouts report themselves first. |
| `ProxyConnector::with_down_ttl` | 300 s | How long a proxy that did not answer goes behind the other proxies of its group, for all targets or for one. [Proxy discovery](proxy-discovery.md#failover-between-routes) says when, and that it is still asked if another one refuses. |
| `ProxyConnector::with_login_backoff` | 64 s | Maximum wait after password attempts that received no clear verdict. |
| `ProxyConnector::with_limits` | 16 KiB per head, 128 KiB total, 6 requests | `Limits` for a [tunnel handshake](proxy-discovery.md#tunnels-http-forwarding-and-failover). Total reads include reconnections. Head and request counts apply to CONNECT, including the initial request. |
| `ProxyConnector::with_socks_addresses` | 4 | Origin addresses actually tried with local DNS and SOCKS 5. A skipped family costs no attempts. |
| `ProxyConnector::with_keepalive` | 60 s | OS TCP keepalive idle time (overridden by `straumr-http`'s `dial.keepalive` when used through `HttpConnector`). |
| `ResolverBuilder::lookup_timeout` | 3 s | Time allowed for system proxy settings reads and PAC lookups, including script fetching and evaluation. |
| `ResolverBuilder::refresh` | 60 s | How long to cache a successful read of system proxy settings. `Timeout::Off` keeps the first one. |
| `ResolverBuilder::settings_failure_ttl` | 30 s | How long a failed system-settings read is cached. A read that failed for want of a reader, a thread or a process is tried again at once. |
| `PacScriptTuning` (`straumr-proxy/pac` feature) | `dns_timeout` 2 s, `dns_ttl` 30 s, `quarantine` 30 s | Name lookups and the quarantine of one script on the portable PAC engine, for a `PacScript` and as `PacTuning::script`; any field may be `Timeout::Off`. |
| `PacTuning` (`straumr-proxy/pac` feature) | `script_ttl` 300 s, `failure_ttl` 30 s | How long a resolver keeps a script on that engine, and a failure to load one; both may be `Timeout::Off`. |

<!-- /guide_tables proxy -->

### `straumr-sftp`

With `over_ssh`, you supply a connected stream and handle the dial timeout.
The four timeouts in `SessionOptions` each take a `SessionTimeout`.

<!-- guide_tables sftp -->

| Setting | Default | What it counts |
| --- | --- | --- |
| `connect_timeout` | 30 s | From connected stream handoff through SSH handshake, login, subsystem startup and SFTP version and limits negotiation. |
| `idle_timeout` | 60 s | Wait without a complete reply or a complete SSH packet of SFTP output written to the stream. SSH control traffic does not count as progress. Local file I/O and time between calls are free. |
| `shutdown_timeout` | 5 s | Flushing output and waiting for the peer after settling outstanding requests in `close`. The session deadline can shorten this wait. On expiry the driver drops the transport. This alone does not fail `close` because every request already has an answer. |
| `last_words_timeout` | 2 s | Waiting for subsystem exit and stderr after channel EOF during close. The remaining shutdown budget also applies. |

<!-- /guide_tables sftp -->

`Sftp::set_deadline(timeout)` sets a deadline from now on the session clock, in addition
to `idle_timeout`. Time between calls counts, but an unused session only notices expiry
when asked to do work. The deadline can wake a pending async transfer. It cannot
interrupt a blocking local read or write. Calling it again replaces the deadline.
Pass `Timeout::Off` to remove it.

The other numeric settings in `SessionOptions` control transfers and directory
listings. Use `Sftp::transfer_limits()` to see the negotiated ceilings.

<!-- guide_tables sftp-transfer -->

| Setting | Default | What it limits |
| --- | --- | --- |
| `chunk_size` | 32 KiB | Data per read or write request. Accepts up to 261,867 B. Peer limits and packet space can reduce the effective size. |
| `window` | 64 | Requests in flight per transfer. Accepts up to 512. |
| `max_entries` | 1,000,000 | Entries in one directory listing. |
| `max_listing_bytes` | 256 MiB | Entry structures, filenames and extended attributes in one listing, excluding spare capacity and allocator overhead. |

<!-- /guide_tables sftp-transfer -->

These fixed limits apply across transfers in the same session.

<!-- guide_tables sftp-limits -->

| SFTP limit | Value | What it counts |
| --- | --- | --- |
| `session::MAX_OUTSTANDING` | 1,024 | Request slots, including uncollected replies. Cleanup has a separate reserve. |
| `session::REPLY_BYTES` | 64 MiB | Checked replies waiting for collection. |
| `session::MAX_OPEN_FILES` | 4,096 | High-level file handles awaiting release. |
| `proto::MAX_PACKET` | 256 KiB | Message size excluding the length prefix. |
| `proto::MAX_HANDLE` | 256 B | Handle size. |

<!-- /guide_tables sftp-limits -->

### `straumr-ssh`

The handshake and login limits in `straumr_ssh::limits` run inside the SFTP connect budget.
For example, a slow handshake leaves less time for login. Raising
`connect_timeout` gives the phases more time in total but leaves each SSH
limit in force. Key renewal has its own deadline even during login.

<!-- guide_tables ssh -->

| SSH limit | Value | When it applies |
| --- | --- | --- |
| `HANDSHAKE` | 30 s | Initial identification and key exchange through host verification. |
| `LOGIN` | 60 s | From starting login until the SFTP channel is ready, including time in the signer. |
| `SIGNER_RETRY` | 10 ms | The blocking driver polls a pending signer again after this interval. |
| `KEY_AGE` | 3600 s | Key renewal becomes due. After a long idle period the next turn starts renewal. |
| `REKEY_BYTES` | 1 GiB | Wire bytes under one key in either direction that trigger renewal. Packet counters or a peer request may trigger it sooner. |
| `REKEY` | 30 s | Time to complete a renewal once it starts. |

<!-- /guide_tables ssh -->

The SSH channel carries a stream. One SFTP message can span several SSH
packets, so the channel data limit does not cap the SFTP chunk size.

<!-- guide_tables ssh-limits -->

| SSH limit | Value | What it counts |
| --- | --- | --- |
| `ATTEMPTS` | 6 | Credentials in one login plan. |
| `PACKET` | 256 KiB | SSH packet length including padding, excluding the length field and authentication tag. |
| `WINDOW` | 2 MiB | Initial receive window in bytes, shared by channel data and stderr. |
| `CHANNEL_DATA` | 32 KiB | Channel data in one SSH message. |
| `STDERR_TAIL` | 16 KiB | Most recent stderr retained for diagnostics. |

<!-- /guide_tables ssh-limits -->

### HTTP client defaults

<!-- guide_tables client -->

| Setting | Default |
| --- | --- |
| `limits` | `ClientLimits::default()` |
| `clock` | system clock for blocking, current runtime clock for Tokio |
| `protocol` | HTTP/1.1 |
| `connect_timeout` | 10 s |
| `head_timeout` | 120 s |
| `idle_timeout` | 30 s |
| `total_timeout` | 600 s |
| `continue_timeout` | 1 s |
| `dial` | `DialOptions::default()` |
| `ping_interval` | 30 s |
| `ping_timeout` | 10 s |
| `idle_pool` | 60 s for up to 8 idle connections per host |
| `max_connections_per_host` | 64 across the 256 total connections allowed by default |
| `addresses` | empty |
| `connector` | direct |
| `redirects` | manual |
| `replay` | never |
| `scheme_policy` | any HTTP or HTTPS origin |
| `wire_limit` | 2 GiB |
| `decode` | enabled |
| `decoded_limit` | 2 GiB |
| `user_agent` | none |
| `limits.origins` | 256 |
| `limits.request_fields` | 1,024 |
| `limits.url_bytes` | 64 KiB |
| `limits.request_field_bytes` | 64 KiB |
| `limits.response_head_bytes` | 64 KiB |
| `limits.response_fields` | 100 |
| `limits.interim` | 16 |
| `limits.h2_response_header_list_size` | 64 KiB |
| `limits.h1_read_ahead` | 65,535 B |
| `limits.h2_streams` | 32 |
| `limits.h2_stream_window` | 65,535 B |
| `limits.h2_connection_window` | 8 MiB |
| `limits.buffered_body` | 32 MiB |
| `limits.connections` | 256 total, with 64 per host by default |
| `limits.pending_dials` | 1,024 |
| `dial.resolver` | none |
| `dial.dns` | the 16 that are shared |
| `dial.attempt_delay` | 250 ms |
| `dial.keepalive` | 60 s |

<!-- /guide_tables client -->

## Deadlines and clocks

Import the shared types from `straumr_base::time`. The system and Tokio clocks,
blocking timers, waits and socket adapters live in `straumr_host`.

For a clock field, wrap the reference with `straumr_base::Shared::new(Arc::new(clock))`.
Clones refer to the same clock. The handle contains a panic when it drops the last
reference, including during unwinding. Clock methods still have to meet their
driver's requirements. The application remains responsible for any raw references it keeps.

- **`Deadline`** is an optional monotonic end (`Deadline::At`, `Deadline::after`,
  `Deadline::Never`). A bare `Deadline` is meaningful only on one known clock.
  `Deadline::share` divides the remaining time and keeps `Deadline::Never`
  unlimited. Comparisons and elapsed time calculations return `None` for
  readings on unrelated timelines. A blocking timer, sleeper or server callback wait
  reports `WrongClock` for a deadline from another timeline. `TimedSocket::read_until`
  and `write_until` return `InvalidInput` for a finite deadline outside the system timeline.
- **`Clock`** supplies monotonic timestamps (`now`) and wakeups (`sleep_until`,
  called at most `MAX_WAIT` ahead). Drivers provide defaults:
  `straumr_host::SystemClock` (OS clock, with one timer thread for the process) for
  blocking code, and `straumr_host::TokioClock` (with the `tokio` feature) for Tokio. A
  blocking driver needs a clock whose timers advance while its thread is
  blocked; do not pass a Tokio runtime's clock to a blocking client or session.
  If the system refuses the timer thread, polling a system sleep can block for up to a millisecond
  before asking for another poll. Other pending sleeps can count that pause too.
- **`WallClock`** tells the time by the calendar (`unix`, a `UnixTime`: a second since 1970
  and the part of it that has passed), or that it has none. `SystemClock` is one too. Without a time a certificate is refused, a server
  adds no `Date` to a response that has none, and the NTLM login of a proxy that sends no
  time of its own bears 1970.
- **`Cutoff`** pairs a `Deadline` with its `straumr_base::Shared<dyn Clock>` so deadlines cross
  between crates and tasks without mixing clocks (`Cutoff::after`, `within`,
  `share`, `race`). Both HTTP `send_within` methods check that the cutoff and
  client read the same source. Separate readers of one Tokio runtime share
  a timeline. Blocking clients default to the system clock. A
  different source fails with `ErrorKind::Invalid`.

Each crate plugs into clocks at its configuration boundary: `straumr-http` via
`Config::clock`, `straumr-proxy` via `ResolverBuilder::clock` and
`ProxyConnector::new_with_clock` (through `HttpConnector`, connections run on
the HTTP client's or WebSocket dialer's clock), `straumr-ws` via
`Dialer::with_clock`, `WebSocket::from_upgraded_with_clock` and the `Cutoff` of
`accept_until` and `connect_until` in both drivers, with a `Moment` supplied to the sans-IO
`Connection::at` and `Connection::on_time` (the blocking upgrade constructor takes a
`straumr_host::BlockingClock`),
`straumr-sftp` via `SessionOptions::clock` (blocking local readers/writers still keep to real time), and `straumr-server`
via `TransportConfig::clocks` (`Clocks { monotonic, wall }`, where `wall`
supplies the HTTP `Date` header) and `Acceptor::accept_with_clock`. Certificates are judged by
the `WallClock` of the TLS configuration (`clock` of its builders, and
`TlsPolicy::with_clock` in `straumr-http`), unless the trust fixes a `verification_time`. A server does not pass its own on to its
acceptor, so give both the same one.

Some waits go by the system's clock whatever is configured, since they are about the
system: a pause before another try for a thread, a descriptor or a socket, or for the lock of a socket
path that another process has, the pauses between questions to a signer and between looks at a
process where nothing tells of its end, the end of an idle worker thread, and the looks at a Unix socket that
has no room, since Linux does not tell a writer that there will never be any. A `web::Concurrency` limit can be
shared by several servers, so its timeout does as well. A thread that reads from a socket or writes to one
cannot be woken by a clock, so on one that does not keep the system's time the blocking
servers look up now and then: every `read_slice` in a read, and at least every tenth of a second in a write. A handler in
`blocking::Context::wait` is woken by the clock.

A server asks its clocks from any thread and in the middle of its work, so they must
not panic, wait for anything, or use a connection or a request's body. They may call
`ShutdownHandle::shutdown` or `abort`, but not again from the call those make to it.

## Blocking sockets: use `TimedSocket`, not bare `TcpStream` timeouts

Do not rely on `TcpStream::set_read_timeout` or `set_write_timeout` for
blocking code:

- **Signals reset OS timeouts on Unix.** On Linux, a signal interrupts a timed
  socket call even with `SA_RESTART`, and stopping/continuing the process does
  too. Because `read_exact`, `io::copy`, and straumr's blocking drivers retry `Interrupted`
  immediately, signals arriving faster than the timeout postpone it forever.
- **Windows invalidates the socket after a timeout.** A bare `TcpStream` on
  Windows reports `TimedOut` and is unusable afterwards.
- **Layered protocols can deadlock.** A blocking `straumr_tls::TlsStream` may
  need to write before reading; if the send buffer is full, waiting for a write
  or read timeout on a bare socket cannot look for incoming bytes at the same
  time. In `straumr-ws`, a blocking `read()` flushes pending outgoing frames
  first; without joint wait support, a peer waiting for the rest of an outgoing
  message before replying stalls both sides.

Wrap the socket in `straumr_host::socket::TimedSocket` (enable `straumr-host` with
`features = ["socket"]`; also re-exported as `straumr_ws::blocking::TimedSocket`):

- It puts the underlying `TcpStream` (or `UnixStream` on Unix) into
  non-blocking mode and enforces each call's timeout once across interruptions.
- When a timeout passes, it returns `WouldBlock` and leaves the socket usable on
  every OS. On reads, it checks for input after the deadline passes before
  reporting `WouldBlock`.
- If a full turn of attempts in a row is interrupted, also before the deadline,
  the call returns an `Other` error, which `straumr_host::stream::after_read` and `after_write` call `Deferred`. Return control
  and retry on a later turn. Signals that only interrupt the wait for the peer, such as those of
  a profiler, do not count, however many there are. The blocking WebSocket dial stream does the same for
  repeated yields. Use `Error::interruption()` to resume a WebSocket operation. The
  opening of a WebSocket [cannot be resumed](#telling-whether-a-request-may-be-sent-again).
- When the OS itself reports that the connection timed out and died,
  `TimedSocket` turns it into `ConnectionAborted` (via `straumr_host::stream::over`), so
  callers do not mistake a dead socket for a recoverable timeout.
- A driver with timers of its own, such as that of `straumr-ws`, can have a call return in
  time for them, through a `TlsStream` too (`straumr_host::stream::Operation`). The caller's
  timeout is still there once.
- It participates in `straumr_host::stream::without_waiting` and `exchange`, allowing a
  blocking `TlsStream` to check for input when writes have no room and a
  blocking `straumr-ws` `read()` to wait for incoming bytes and send-buffer room
  together.

Do not change the underlying socket's blocking mode after wrapping it, and do
not wrap two clones of the same socket in separate `TimedSocket`s.

## Polled streams under blocking code: `Blocking`

`straumr_host::stream::Blocking` (enable `straumr-host` with `features = ["blocking"]`) makes a blocking stream of one that
has the traits of `futures-io`. Its timeouts go by the clock it is given, and it takes part in everything that the list above
says of a driver with timers and of a TLS stream without room. What `straumr_ws::blocking::dial` returns runs over one.

It takes only a stream that says, as a `SelfDriven`, that it goes on by itself. After a poll that gave nothing the thread is parked, so
nothing that leads to the wake may need that thread: a stream of a Tokio runtime which that very thread drives would
never wake it. Nobody can check this, and the traits of the stream do not tell.

## Unix sockets on Tokio and async-io: not the bare socket

Linux does not wake a writer that waits for room in a Unix socket if the peer shuts down
reading and keeps the socket, or if the write side was shut down. Over a bare
`tokio::net::UnixStream` such a write waits until a timeout ends it, and for ever without one.
Nothing above the socket can find out: not a WebSocket, TLS, or the HTTP client or server.

Put the socket into one of these before anything else is done with it, and TLS over that. They
try again every tenth of a second, and the write fails with `BrokenPipe`:

- On Tokio `straumr_host::socket::tokio::UnixStream` (enable `straumr-host` with
  `features = ["tokio-socket"]`; also re-exported as `straumr_ws::tokio::UnixStream` and
  `straumr_server::web::runtime::UnixStream`).
- On async-io `straumr_host::socket::async_io::UnixStream` (with `features = ["async-io-socket"]`), for a connector of
  your own on the blocking driver.

The connector `straumr_http::straumr_dial::Unix` does this by itself, on both drivers and for
`straumr-ws` as well, and so do the Unix listeners of `straumr-server`. The HTTP client then still
[waits a moment for an answer](#an-answer-after-a-failed-write).

## Reading errors

All crates follow [the error model](../reference/error-model.md):

- **`Display` describes one layer only.** The underlying cause lives in
  `std::error::Error::source()`, with no repeated text. So `{error}` or
  `error.to_string()` alone leaves the reason out. Print an error with its causes, and choose
  the printer by who reads it:

```rust
use straumr_http::{OperatorError, WithCauses};

fn report(error: &straumr_http::Error) {
    // For a log.
    eprintln!("sending the report: {}", OperatorError::new(error));
    // For the person whose own request it was.
    eprintln!("sending the report: {}", WithCauses(error));
}
```

`OperatorError` writes one escaped line of at most 512 bytes. It shows errors by their `Debug`, and only
those whose type promises that this quotes nobody, and the kinds and codes of I/O errors. Anything else is
`(not shown)`. It can name a cause twice. `WithCauses` writes the sentences: `{}` of the error and of each
`source()`, separated by `: `, whatever they say and however long they are. For a `Box<dyn Error>`, write
`WithCauses(&*boxed)` and `OperatorError::new(&*boxed)`. Every crate with errors exports both at its root,
from `straumr_base`. What is not a cause is not in the text: the origin of an
HTTP request (`origin()`), other attempts and routes (`lost_attempts()`,
`others()`). SFTP errors can include paths and server text. Use `error.metadata()` for a log without this text.

- **A chain can hold text that is not straumr's.** Messages of straumr omit URLs, header
  values, credentials, and bodies. Those of `straumr-sftp` have operation paths and escaped
  messages of the server. But any error in the chain, the first one included, can be
  one of your application or of a library: of a request handler, a body reader, a TLS
  factory, a login provider, or a certificate verifier that could not do its check. Such an
  error prints whatever its author wrote, line breaks included, and an `io::Error` around it
  prints the same. So use `WithCauses` only where all of that may go. The outer straumr
  error alone, as `{error}`, can include escaped SFTP messages.
- **Review the destination before logging errors.** SFTP Debug can include server text. The shared formatter shows a foreign
  payload inside an `io::Error` (up to sixteen levels), as its `io::ErrorKind` only, unless its type is a
  `straumr_base::QuotesNobody`. For an error of your own whose `Debug` quotes nobody, implement that and put
  `straumr_base::quotes_nobody!()` into its `impl Error`. Then it is shown where straumr holds it as a cause. `source()` keeps the original error. The
  `Debug` of an `io::Error` itself shows its payload.
- **Borrow a retained I/O cause to inspect it.** Both `straumr_base::IoCause` and
  `straumr_base::Shared<io::Error>` dereference to the original error. Its `kind()`,
  `raw_os_error()` and `get_ref()` describe that error even when the outer report has
  a different kind. Construct a cause with `error.into()`. Cloning a shared cause keeps
  the same payload and protects its final release against an unwinding destructor.
  Taking the original with `IoCause::into_io()`, `ConnectionError::into_inner()` or
  `Reported::into_inner()` gives the caller responsibility for dropping it.
- **Branch on types and accessors, not strings.**
  - A proxy that did not take the login: `login_refusal()` of the errors of `straumr-http`, `straumr-dial`, `straumr-proxy` and `straumr-ws`. Ask it before any
    retry, also after a timeout: it sees a refusal that came as the total timeout ran out.
  - `straumr-dial` gives a `ConnectError` with `reason()`, `kind()`, `stage()`, `tls()` and the original `source()`.
    For a SOCKS refusal the version and reply code are in `straumr_proxy::HandshakeError::Socks` in the cause chain.
  - `straumr-http`: `error.reason()`, `error.kind()`, `error.connector()`, `error.dial()`, `origin()`, `connect_stage()`, `stream()`,
    `tls()`, `peer_goaway()`, `lost_attempts()`. `peer_goaway()` has the latest HTTP/2
    `GOAWAY` known when the request was done with its connection, whatever the failure
    looked like. `connection_ended_without_input()` says that the connection is known to have
    ended before HTTP got a single byte from it. `false` also means that it is not known, and
    over TLS a connection that breaks without a goodbye never counts.
    With `?` an `io::Error` becomes the client's own error again only if its
    payload is one that a `Response` gave as a reader. Any other is
    `ErrorKind::Io` with the original as its source.
    Both `PoolFull` and `Limit` map to `io::ErrorKind::QuotaExceeded`, as do
    worker capacity failures. A writer can report the same kind. After
    `io::copy`, use `straumr_http::Error::from(error).kind()` to distinguish
    a response limit from an ordinary disk quota error.
  - `straumr-dial` and `straumr-http` report a failure to get a TLS worker or its result as
    `ErrorKind::Local(LocalKind::TlsWorker(why))`, including the worker that loads trust roots.
    Other local TLS failures, such as missing randomness or verification time, give
    `ErrorKind::Local(LocalKind::Tls)`. Both reach a WebSocket dial as `DialError::Connect`.
    When TLS supplied an error, `tls()` gives it with the peer, even for a failure while
    preparing the session. HTTP and proxy I/O errors use `QuotaExceeded` for
    `straumr_tls::TlsWorkerFault::Capacity` and `Other` for the remaining local TLS failures.
  - `straumr-tls`: `tls::Error::of(&io_err)` checks only the direct payload of
    a `TlsStream` error; `straumr_tls::transport_error(&io_err)` unwraps a
    transport failure beneath TLS (for example, proxy TLS beneath origin TLS).
    `peer_alert()` on the TLS error gives the alert, if one of the peer ended the connection.
    The kind of the `io::Error` is `UnexpectedEof` if the connection was cut, `InvalidData` if it did not work
    out with this peer, and `Other` if this side could not do its part: a signer that failed, no randomness, no
    time, a verifier that could not check, or no thread for a verifier or a signer (`Error::Worker`, with a
    `straumr_tls::model::TlsWorkerFailure`). `tls::Error::into_io` makes the same of an error of
    your own `Connection`.
    Code that does not depend on `straumr-tls` can ask the payload with
    `straumr_base::SaidByPeer::marks`.
  - `straumr-proxy`: `ConnectError::error()` gives the terminal `ConnectFailure`.
    A failed lookup carries a `LookupError`. A failed route carries a `RouteError`,
    which can in turn hold a `HandshakeError`. `route()` gives
    a reference to the affected `RouteTaken` when there is one. A route lookup failure
    or a deadline reached before the next attempt gives `None`. `others()` lists
    the other failed routes in the order tried. Some may have started after the reported route.
  - `straumr-server`: `FailureCause` and `Phase` on `ConnectionError` and
    `ListenerEvent::Failure`; `ReceiveError::of(&io_err)` on callback body reads
    and `BodyError::of(&io_err)` on web body reads. On Unix, `UnixBindError::of(&io_err)`
    identifies the server's own checks on a socket path. Use
    `InvalidSetting::of(&io_err)` on what fails before anybody is served;
    `Reply::outcome().refusal()` for why a request found no room.

On HTTP/2 a failure of one request is reported like that of a connection, with the
`id` of the connection, which goes on. A client that cancels a request is
`Cancelled::PeerReset(code)`, and the payload of the `io::Error`
beside that is the `h2::conn::ResetCause::Peer` with the code the client gave. A client
that breaks the protocol is `FailureCause::Http2`: `Http2Error::Connection` ends the
connection, `Http2Error::Request` and `Http2Error::Stream` end one request.
`Http2Error::ResetsSpent` says that the connection takes no more requests since the client has
cancelled too many, or had too many refused, for the responses that were completed. Those that are
open go on. See `reset_budget` in [Security](security.md#http2-negotiation-and-limits).

If the connection or the request ends while a handler still reads the body, the
`BodyError::Receive(ReceiveError::Io(_))` it gets has that same error as its source: the reset, the failure of TLS,
the time that ran out, or the `Cancelled` that says how the server ended it. That
holds over HTTP/1.1 too, also for synchronous code that outlives its connection.
`BodyError::Unavailable` means that the reply or the work on the request was over first, or
that the request was refused at its head.

If the connection or the request ends under synchronous code that writes a reply, as in
`Reply::writer`, the first flush that finds nobody to take it, or a write once a block is full,
gives the error that ended it:
`Cancelled::ConnectionDeadline` for `connection_timeout`, for one, and not that the client has
left. A bare `ErrorKind::BrokenPipe` from a worker means that nobody reads the reply any more
and that no such error is known to be the reason, for example because a layer has dropped its reader.
A layer that takes the body out of the reply of `Next::run` with `Reply::into_reader` and gives that
reader, as it is, to `Reply::stream` or `Reply::sse` takes nothing away: the worker still hears what
has ended the request, also if that was a filter. A worker that `into_reader` has started for a reply
that no app had yet belongs to no request, and hears only that nobody reads.

An HTTP/2 upload that had arrived in full has not failed when its stream or its
connection ends. If `on_disconnect` lets the handler go on, it can read the rest until the
work on its request is done. Of the uploads of requests that a client has cancelled, the server
keeps one of any size, or several that take up to 1 MiB of memory together. The rest of any
other is lost, and a read of it fails with the reset, unless something else such as
`upload_total` has ended the body by then. If the work is dropped as well, synchronous code that still
reads gets the error that ended the request.

### An answer after a failed write

A server can refuse an upload and read no more of it. The write of the client fails then, and the
answer that says why, a `413` for one, can still be on its way. So once `straumr-http` finds that a
write has failed, whatever the failure, it sends nothing more, begins no other request on that
connection, and reads on:

- The head of the final response has one second to be complete. Interim responses and parts of a
  head do not add to that.
- After the head the body may go on for as long as something of it comes at least every second.
  Over HTTP/1.1 the time stands still while the client reads nothing because you have not
  taken what is there.
- On HTTP/2 each request waits for its own answer, and other frames give it no more time.

If the time is up, the request fails with the error of the write, usually `ErrorKind::Transport`, and so it
does if `head_timeout` or `idle_timeout` is over first. The total timeout is still a `TotalTimeout`. No
setting makes the wait longer, and a server that sends nothing is not waited for any longer with all
timeouts off. A connection that ends in both directions, as TCP does after a reset, ends the wait at
once.

All of this holds over `https` and through an `https` proxy too. TLS can also find out in a read that
nothing goes out any more, since it has questions of the peer to answer there. The client takes that for
a failed write. For other callers an asynchronous `TlsStream` that has lost its output ends its reads soon after
it finds no more input. One with a limit of its own can read through `straumr_host::stream::ask_past_loss`, as the client does.

`straumr-ws` waits as long, on Tokio and on blocking streams:

- A client's opening whose request cannot be written has one second for the server's refusal to be complete, and
  no more than is left of the whole opening. Then the error of the write is told, or the timeout if the time
  of the whole opening is over by then. If the input has ended too, nothing is waited for.
- On an open WebSocket a receive goes on after a failed write, and gives every message that comes and the
  peer's Close. That ends one second after the first receive that needed more input, whatever
  has come meanwhile, and what is there at the end is still read. `close_timeout` can end it sooner, and behind
  that only the Close is still looked for, as at any other end. Nothing else times the peer meanwhile. Then the receive gives the error of the write. An alert of a TLS peer is told in its place.
- `finish` and `shutdown` do not wait for an answer, since nobody would get it. A send fails at once.

A blocking read can only be ended by its stream. So a blocking WebSocket waits only over one that keeps to
the time: a `TimedSocket`, TLS over that, the stream of `dial`, or any other `straumr_host::stream::BoundedIo`. The driver checks
`bounded()` before waiting, including after an upgrade elsewhere. An `Untimed` stream or a
parked session of `straumr-server` reports the write failure without another read.

`RequestBuilder::expect_continue` gives a server the chance to refuse a request before its body goes out.

### How the client ends a connection

If a dial finishes too late or nobody takes the connection, dropping its
`Transport` tries `poll_close` once without waiting, except while unwinding.
The stream goes before the route. No forward proxy login turn has been taken.
After `into_parts` or a successful `connect_tunnel`, the driver owns shutdown.
Dropping the parts alone makes no such attempt, including when a connection
thread cannot start.

When a connection of `straumr-http` is over and its transport still works, the client tries to
close that before it drops it. Over TLS this sends a `close_notify`, by which the peer can tell
that the end was meant. That is so at the end of the idle time, for a connection that makes room
for another one, for a dropped client, for a request that was given up, and also if the peer
broke the protocol or ended first. The requests have their answers before that. The client
does not wait for the peer to close as well, unless it has a reason to give on HTTP/2, which the
next section describes. It sends nothing more of a request, but what the transport had already
taken can still go out.

Usually the first attempt is enough. If it is not, for instance because the peer does not
read what was sent before, the client goes on for at most a second. The connection counts towards
`ClientLimits::connections` until then. It is dropped at once if a request waits for that place,
or if another one may wait for the outcome of a proxy login on it. Then, and if the process
exits or the Tokio runtime ends first, the `close_notify` may not get out. The stream of a
connector of yours is closed with its `poll_close`.

A connection to an `https` proxy can come to its end before there is one of the client's: the
proxy refuses the tunnel, a login needs a new connection, TLS with the origin fails in the tunnel,
the time runs out, or you drop the future. If TLS with the proxy was established by then,
`straumr-proxy` tries once to send a `close_notify`, and drops the connection without any wait. It
does not try after that TLS stream has failed in either direction, nor while a part of what it had
written still waits to go out, since that can hold a password. Once you have a `Tunnel` its end is
yours to announce, with a close: `close` of futures-io, `shutdown` of tokio, or
`BlockingTunnel::close`. Do that also after a read has given the end.

A dial of `straumr-ws` can also fail once its connector has handed over the connection: the
server refuses the upgrade or answers wrongly, the time runs out, or you drop the future of
`tokio::dial`. The dialer then tries once to close the connection, and does not wait. Over TLS the
server can get a `close_notify` by that, and so can an `https` proxy on the way, but neither is
sure to. The dialer does not try after a read, a write or a flush has failed, nor while a part of
the opening request may still wait to go out. The stream of a connector of yours gets this one
call of `poll_close`, also from the drop of the future. Once you have the WebSocket its end is
yours. So is that of a stream you give to `connect`, `connect_with` or `connect_until` yourself: if
they fail they drop it without a close.

### The end of an HTTP/2 connection

When the client ends a connection because the server broke the protocol, went over a limit
of the whole connection or did not answer a `PING` in time, it sends a `GOAWAY` with the
reason. The requests have their errors before that. It then waits at most a second for the
server to close as well, and the connection counts towards `ClientLimits::connections` until
then. A request that was told `Dispatch::NotSent` is not sent any more.

Before the server closes an HTTP/2 connection that has nothing under way, it makes
sure that the client has read its last reply. Unless an earlier answer says so
already, it asks with a `PING` and waits for the answer. While the client can
still send, a stop sends one even if there was no reply. If the last reply
comes after that, the server asks again. No thread waits. The server reports
no failure if the client leaves during that wait or if `connection_timeout`
ends it.
After these times the server closes the connection without an answer, and what the
client has not read by then can be lost:

- at a stop, after the client's own `GOAWAY`, and after the one request that a
  connection takes with `ExchangeConfig::keep_alive` off: `linger_timeout`. If a
  reply is still unconfirmed, `write_timeout` from when the connection became idle, if
  that is later. `drain_timeout` ends it all at a stop.
- if another peer needs the place, or no request came in time: `linger_timeout` from
  when the connection became idle. One that has been idle for longer, or has
  confirmed its last reply, is closed at once. That no request came in time is no
  failure, and nothing is reported.

If a field block is late (`HeadTimeouts::head`) while requests are open, the server reports
the timeout and takes no more requests, as at a stop, unless the server has stopped or the
place is wanted by the time that it is noticed. The client can send nothing else before it
has finished that block, neither the rest of a body nor room for a reply. So the open
requests go on under their own times, such as `upload_timeout` and `write_timeout`. Once
the last of them is done and the system has its reply, the client has at most `linger_timeout`
to say that it has read that. No other block has a time from then on. Set
`connection_timeout` if a handler can take for ever.

A connection is idle once no request has work under way and the system has taken all of the
replies.

Once the server sees the end of the client's sending side, it sends no more
probes. With the default `OnDisconnect::Ignore`, it continues sending replies
as far as the remaining flow-control windows allow. With `OnDisconnect::EndReply` handlers
go on as well, and replies that are ready are sent. Only a stream whose reply waits for its
source, then or later, is reset with `CANCEL`, and that stream alone is reported, as
`Cancelled::InputEnded`. `OnDisconnect::EndRequest` treats the same EOF as a disconnect: the
connection ends with all that is open on it.

## Telling a timeout from a lost connection

On a blocking stream, a write, flush, or close can be repeated only after
`WouldBlock`; a read can be repeated after `WouldBlock` or `TimedOut`, except that
on Unix a `TimedOut` with a code of the system is a dead connection. Any
other error ends that direction, except those with a mark of ours: a call that was put off
can be made again later, and so can a read that was given up to tell of lost output, or
that a server ended early because it stops. `TimedSocket`, the stream of a `Reply::takeover`, that of
`tls::Acceptor::accept` and the one that `blocking::dial` returns say `WouldBlock` of their own
timeouts, for a read too. A blocking `TlsStream` passes on what its transport says of a read.
`straumr_host::stream::after_read` and `straumr_host::stream::after_write` decide all of this for a given error. Whenever a timeout ends a stream (for example,
an OS-reported timeout on a dead connection, a polled stream returning
`TimedOut`, or a write timeout on `TlsStream`), `straumr_host::stream::over` wraps it as
`io::ErrorKind::ConnectionAborted` with the original timeout in `source()`
(`straumr_host::stream::ended_by` recovers it).

How each crate separates its own time limits from a broken connection:

- **`straumr-http`:** `error.is_timeout()` is `true` only when one of the
  client's own limits fired (`ConnectTimeout`, `HeadTimeout`, `IdleTimeout`,
  `TotalTimeout`, `PingTimeout`). An OS-timed-out or dropped socket is
  `Connect`, `Transport`, or `Truncated`, with `is_timeout() == false`. A
  response body reader never returns `io::ErrorKind::TimedOut`.
- **`straumr-ws`:** `error.is_timeout()` is `true` for a recoverable blocking
  stream timeout (`WouldBlock` or `TimedOut`, leaving the open connection
  intact) and for an opening timeout. A dead
  socket whose timeout ended the stream is `Error::Io` with
  `ConnectionAborted` (`is_timeout() == false`). Keepalive, close, message and write
  expiries are terminal `Error::Protocol(WsError::IdleTimeout | CloseTimeout |
  MessageTimeout | WriteTimeout)`. Dial timeouts are `DialError::ConnectorTimeout` or `DialError::UpgradeTimeout`.
- **`straumr-server`:** `FailureCause::Timeout` marks a timeout;
  `Cancelled::InputEnded`, `Cancelled::PeerReset(_)` and `Cancelled::PeerDisconnected(_)`
  mark a lost client. A transport failure alone need not mean the client left.
  When a callback's disconnect check fails without establishing departure, the callback
  gets `Cancelled::ProbeFailed(kind)` and the listener gets the underlying failure.
  `Cancelled::ConnectionDeadline` marks `connection_timeout`.
  The server sends `408 Request Timeout` only for its own head and body budgets,
  never for an OS timeout on a dead socket, nor for a timeout that a stream of
  yours returns, whichever connection it came from. On HTTP/2 a client that is late with a
  head gets a `GOAWAY` instead. A connection whose time is up while no head has begun was
  idle, also before its first request and whether `HeadTimeouts::idle`,
  `HeadTimeouts::head` or `connection_timeout` ended that wait. It ends without an answer, and that is no failure
  on either version. Only a head that has begun and does not come in time is reported,
  as a timeout in `Phase::Head`, or as `Cancelled::ConnectionDeadline` if the time of the connection
  was up first.
- **`straumr-proxy`** reports an attempt timeout as
  `RouteError::Timeout { step, limit, waiting }`. A dial records what it was waiting
  for. An earlier caller deadline gives `TimeLimit::Caller`. The connector's own
  deadline gives `TimeLimit::Connector`, including a tie. `CallerShare` and
  `ConnectorShare` identify a route's share of the corresponding budget.
  An attempt can continue alongside another route after its share runs out.
  `ConnectFailure::LookupTimeout` and `ConnectFailure::BeforeNextRoute` distinguish
  a lookup timeout from running out of time between attempts.
  When driving a blocking handshake yourself, `Ok(Progress::NotReady(suspended))`
  means you can call `drive` again with the same stream and handshake. `Suspended` says why it
  stopped: `Input` for a read that found nothing in its time, `Room` for a write or flush that found
  no room, `Deferred` if the stream has put the call off, as a `TimedSocket` does after a full turn of
  interruptions, and `Recalled` or `NewsOfLoss` if it ended a read for another reason.
  After `Deferred`, call `drive` on a later turn and not at once. A write or
  flush that returns `TimedOut` ends the handshake, and so does a dead connection.
- **`straumr-sftp`** reports `Error::TimedOut { limit, failure }` with
  `Expired::Connect(timeout)`, `Expired::Deadline` or `Expired::Idle(timeout)`.
  `limit.duration()` returns the configured time or `None` for an overall
  deadline. During setup, `Expired::Connect` means the SFTP connect budget
  ran out. If the SSH handshake or login limit expires first, the driver
  returns `Error::Connect` with the SSH timeout in the subsystem report.
  The first session-ending error is returned once and
  later calls return `Error::Disconnected`.

## Telling whether a request may be sent again

No crate makes an application request again unless you ask for it, and no error kind
implies that doing so is safe. `Replay::StaleConnection` of `straumr-http` is the one
setting that asks.

- **`straumr-http`:** Check `error.unprocessed()`. It is `true` only when it is
  certain nobody acted on the HTTP request (it could not be built, no byte of
  it was sent, or an HTTP/2 server confirmed it did not process it). It is
  always `false` after any response, including interim responses and redirects.
  `error.dispatch()` reports `Some(Dispatch::NotSent | MaybeSent | Sent)`, or
  `None` when the error is not about a known request - never treat `None` as
  `NotSent`. `unprocessed()` covers only the HTTP request, not a proxy
  `CONNECT`/login before it or reads already taken from a streaming request
  body.

  A server can close an idle connection just as a request starts on it. Set
  `Config::replay` or `RequestBuilder::replay` to `Replay::StaleConnection`, and the client makes
  such a request again, once, on a connection that came into the pool after that one was
  lost, and within the same total timeout. Each redirect that is followed can be made again
  too. It does so only if the connection came from the pool, nothing had come that is known
  to belong to an answer to this request, the body is `Body::empty` or `Body::bytes`, and
  the method is idempotent or the attempt is known to be unprocessed. A repeated `DELETE`
  can return 404 because the first attempt succeeded. Check `unprocessed()` on the lost
  attempt to see whether the client can rule out processing. A connection handed over
  after another caller stopped polling counts as pooled, even on its first exchange.
  The response or error records each such failure in `lost_attempts()`.

  If you repeat requests yourself, do not take `ErrorKind::Truncated` with
  `connection_reused() == Some(true)` for a request that nobody had looked at. The server can
  have sent a part of its answer's head by then, and no error tells that apart on a connection that
  had been used. A request that
  was given a pooled connection and never began on it has `connection_reused() == None`, with
  `ErrorKind::ConnectionClosed`.
- **`straumr-ws`** gives a close code only for a terminal `WsError` (`Error::Protocol` in a driver), and only if that calls for a Close.
  A failed `Event::to_message` copy gives `AllocationFailed` and leaves the connection alone.
  A refused send queues nothing. Drain pending output before retrying `SendRefusal::Busy`.
  `SendRefusal::TooLarge` exceeds the budget even with an empty queue.
  On the blocking driver, `Error::interruption()` gives both the next operation in
  `resume` and the reason in `cause`. A server recall (`InterruptionCause::Recalled`)
  says nothing about peer silence. `Resume::RestartOpening` needs a fresh stream.
  `InterruptionCause::Timeout` covers a stream that would block and an expired deadline.
  With `InterruptionCause::Deferred`, control returned early. During opening the client
  then skips the final check for a server answer. `Error::Io` carries the operation and
  original shared error. A recall can also satisfy `is_timeout()`, so use `cause` to
  recognize it before retrying.
  `Resume::RetryRead` and `Resume::Teardown` let you repeat the same call.
  With `Resume::FlushAccepted` the message was already accepted. Call `flush()`.
  Repeating `send` can send a second message. Repeating `close` returns `Error::Closed`. On Tokio,
  `feed` either queued the message or left the connection untouched, while a
  dropped `send` may have queued it already. So do not put a timeout around `send`:
  `with_write_timeout` ends the connection instead, and leaves nothing in doubt but what the
  peer has read.
- **`straumr-sftp`:** If the session ends before a sent change is answered,
  look for `Error::Unconfirmed` in the error chain. Upload data and operations
  on an atomic upload's temporary file are exceptions. With `upload_with`,
  `UploadCheckpoint::offset()` gives the acknowledged prefix. More may have
  reached the server. Plain `upload` discards its checkpoint. An unanswered
  final rename in `upload_atomic` gives `Error::CommitUnknown`.
  `CommitUnknown` can also come from a session that is still usable: the server
  refused the rename, but then had no temporary file to remove. Check
  `interrupted_upload()` for leftover temporary files, and keep
  `DownloadCheckpoint` / `UploadCheckpoint` to resume transfers. On Tokio,
  dropping a future does not cancel an in-flight request: call
  `take_dropped_changes()` to inspect outcomes before closing.
  `close()` returns `Error::Unsettled` for uncollected changes that failed or have an
  unknown outcome, or if the driver lost track of any. For a dropped atomic upload,
  an unknown outcome or a remaining temporary file counts. A `RemoteFile` that
  was open for writing and is dropped, rather than passed to `close_file`, is
  closed by the next operation, and a refusal of that close is reported in the
  same two places, with its path. It can mean that data was not stored.
- **`straumr-proxy`:** `ProxyConnector` fails over to the next route only when a
  proxy never sent a byte (unreachable, dial failure, silent before
  answering, or not dialled since SOCKS 4 cannot carry an IPv6 target), or to one that was [passed over](proxy-discovery.md#failover-between-routes)
  before. Refused credentials stay blocked until `clear_refusal(&proxy)`
  or `clear_refusals()` so retries do not lock accounts.

## Connecting `straumr-diagnostics` and server events

### Process-wide diagnostics (`straumr-diagnostics`)

The networking crates depend on `straumr-diagnostics` with no features
enabled, so event dispatch compiles away by default. Enable a feature in your
application's `Cargo.toml`:

```toml
[dependencies]
straumr-diagnostics = { version = "0.0.3", features = ["observer"] }
```

- `observer` enables `set_observer`, which takes a function or a closure. Install it once, before
  starting drivers. It runs synchronously on the emitting thread, and stays until the process ends
  with all that it holds:

```rust
use std::{sync::mpsc, thread};
use straumr_diagnostics::Level;

let (sender, events) = mpsc::sync_channel(1024);
straumr_diagnostics::set_observer(move |event| {
    if event.level() != Level::Debug {
        // Without waiting: one that finds no room is lost.
        let _ = sender.try_send(event.retain());
    }
})
.expect("the only observer");
thread::spawn(move || {
    for event in events {
        eprintln!("{event:?}");
    }
});
```

- `log` (which enables `observer`) forwards every event to the `log` crate with
  target `straumr`, using `Event::level()` (`Debug`, `Warn`, or `Error`).

One rule holds for the observer and for the application's logger, its `enabled` included. An event is
told in the middle of the work, and a connection, a handshake or all tasks of a runtime's thread can wait
until the call returns. So be quick and do not panic. Calls can come from several threads at once,
and one within another. Neither have straumr do any work there nor wait for some: a request can need the
very connection, dial or thread that is telling the event, and would wait for itself. What only
computes, such as `Event::level()`, is fine. Hand what has to be sent to a thread or a task of your
own, without waiting for room. That one can use everything, and has to leave out the events that it
causes itself, or it never comes to an end.

The one exception is for an observer or logger that needs a proxy: a synchronous lookup, with a `Resolver` or a
`PacScript`, also with the one that the event is about. It takes its time, and whoever waits for
the logger waits for that. [Events of a lookup](proxy-discovery.md#events-of-a-lookup) says when
those are told and what such a lookup can wait for.

The observer receives a borrowed `straumr_diagnostics::EventRef`. Call `retain()` to own the event. Each emitting crate defines
its own `telemetry::Event`. Use `get` to copy a report of the requested type, or
`downcast_ref` to borrow it. A different producer gives `None`.
For example, `event.get::<straumr_sftp::telemetry::Event>()` selects the SFTP
reports. Timer, thread and process reports come from `straumr_host::telemetry::Event`.

`Event` values carry typed fields only (numbers of connections and sessions, stages, counts, numeric
protocol codes, `straumr_base::IoCode`) and no peer-provided text, credentials, URLs,
paths, message bodies, or raw errors. The one exception is `HttpInvariant`, which
names the place in straumr's source where the HTTP client broke an invariant of its
own. That is a bug here. The error of the request, `LocalKind::Invariant`, has the
place as its source, or what the protocol engine said.

For example, the `kind` field of `ServerAcceptRetry` and `ServerAcceptFailed` is a
`straumr_base::IoCode`. Its `kind` is the operation's `io::ErrorKind`. Its `raw` is the
optional system code, including through host socket operation labels. A synthetic
failure has no system code. Interpret codes on the platform that produced them.

The parsers and engines of `straumr-http-core` report nothing. They return their errors, and
whoever drives them decides about that. A server reports what a client got wrong as
`ServerFailed`, with the same phase and `FailureCause` as in
[its own events](#server-events-straumr-server), including the exact HTTP rule. An HTTP client reports the end of a
connection as `HttpConnectionRetired`, with the kind of failure. A response that it refuses
while an HTTP/2 connection goes on is only in the error of its request. A server that sends more HTTP/2
frames than the client puts up with has reached a limit and need not have broken a rule: the error and the event
name the `LimitKind`, such as `H2ControlFrames`.

A decoder rejection is also reported as `HttpDecodeRejected`, even though the caller
receives the error. Its exchange gives the connection, the one-based request ordinal and
the HTTP/2 stream where applicable. The decoder may reject bytes before framing ends.

Observer installation assumes one linked copy of `straumr-diagnostics` and
number allocation one copy of `straumr-base`. Separate versions or independently linked libraries can
have separate callbacks and overlapping counters.

A `connection` in an event is a number that no other connection in that instance has, of a client or
of a server. A client's connection has it from its dial on, so the events of a lookup, of the routes of
a proxy, of HTTP and of a WebSocket on it can be put together. `straumr_http::Error::connection()`
gives the connection that a request was given, or that of the dial that failed,
so an error in a log leads to the events about it. A connector or `Network` of your own finds it in the
`DialContext` that it gets.

`Event::subject()` identifies the most specific subject known to the event, such as a
connection on a server. It returns `None` when there is no single numbered subject
or its number is unknown. Connections, SFTP sessions, certificate judgements
and servers have separate number spaces. Keep the `EventSubject` variant with the
number when grouping events. No event names a host.
Keep the name beside the number if you need it.

straumr-proxy fetches a PAC script with an HTTP client of its own, whose events come to the same observer. So
the events of a client, and the error of a request, have a `ClientConnection`: the number as its `id`, and a
`purpose`, which says whose client it is. It is `PacScript` for that one, for each connection of a fetch or of a search for a script,
also after a redirect, and `Application` for everything else. `Event::client_connection()` gives it. Go by it if you count
connections, or the versions of TLS that your origins speak:

```rust
use straumr_diagnostics::Event;
use straumr_http::straumr_dial::{ClientPurpose, telemetry::Event as DialEvent};

/// The version of TLS with an origin of this application.
fn version(event: &Event) -> Option<u16> {
    let connection = event.client_connection()?;
    match event.get::<DialEvent>()? {
        DialEvent::DialTlsEstablished { handshake, .. }
            if connection.purpose == ClientPurpose::Application =>
        {
            Some(handshake.version().as_u16())
        }
        _ => None,
    }
}
```

The purpose is that of the client and not of a single request. A reader of settings that asks a client of yours is
the application too. The events of a WebSocket have the number alone.

What a call returns to the code that made it is not told as an event too. What is shared or can outlive its
caller tells how it ended, once: a dial of the HTTP client's pool, a connection, a judgement. A single
attempt within something larger, which can still succeed, tells its own failure, as a route of a proxy
does. So a request of the HTTP client that runs out of time, finds no place in the pool (`PoolFull`)
or gets a redirect that is not followed (`Response::redirect_refused`) has no event of its own: count
those where you make the requests. And one connection that could not be made can give a `ProxyRouteFailed` for each route and one
`HttpDialFailed`, and the sum of them counts nothing.

TLS has the same words everywhere. `ServerFailed` has a `FailureCause::Tls`, and an `HttpFailure` an
`OriginTls`, `ProxyTls` or `PacTls`, with a `TlsFailure`. If the server of a PAC script is refused, the connection to it has an
`HttpDialFailed` with `OriginTls` and the purpose `PacScript`, since that server is its origin, and the dial that needed the script one
with `PacTls`. A `TlsFailure` is an alert of the peer, a refused certificate,
nothing in common, a broken rule and so on. `straumr-tls` itself reports no failure as such, since only
who runs the connection knows which one it was. `tls::Error::diagnostic()` gives the same for an
error of your own connection. `TlsFailure::class()` says of either what it is evidence of: that it did
not work out with the peer, that this side could not do its part, or that the connection was cut. A failure of this side, such as a signer that did not answer, makes
the event a warning, and one of its key or of the TLS engine an error.
Local TLS limits warn, as do HTTP local and TLS setup failures and proxy local socket,
login capacity and entropy failures, and a proxy lookup that found no place or that this host could not do. Settings of the system that were read and cannot be made
sense of are a `ProxySettingsRead` at warning level. Each affected connection reports its own failure,
even when the underlying resource emitted a separate warning. Proxy and server invariant
failures are errors. A proxy being marked down always warns.

Reports that have to wait do so in bounded queues, in order. A queue that is full keeps the most
severe: a debug report that finds no room is dropped, and a warning or an error takes the place of the latest among the
least severe reports there, unless all of them are more severe. So the first failures stay, and the
last one is there as well unless more severe ones have taken all the room. An error that finds
only warnings leaves the last of them, if there is another one to drop.
`event.get::<straumr_diagnostics::ReportsOmitted>()` says what was dropped: the queue is its `source`,
and `debug`, `warnings` and `errors` count what that queue has lost of each level since it last said so.
The counts stop at `usize::MAX`. It comes when the queue delivers again, and is a warning unless all that was
lost was at debug, since a peer can cause any number of those. The sources are
`gather` for a batch of up to 256, `resolver` for settings reads, `websocket`
for a Tokio turn and `process` for the reaper. The channel for the events of a server is the application's
own and has [an event of its own](#server-events-straumr-server).

The log adapter prints `Event::line()`, at most 512 bytes with the subject first when
known. An observer gets the complete event.

An SFTP driver reports `SftpStarted` when the session is ready for use and `SftpEnded` once
when it ends. Every event of a session has its number, `session`, which is unique in the process.
`Sftp::session()` gives it, and `straumr_sftp::Error::session()` for an error that ended a session or
kept one from opening once the driver began transport setup. An attempted connection that fails
ends the numbered attempt even before the first handshake byte. An opening that fails
during the handshake has only the end, with the same SSH verdict or connect timeout as the
error. If you drop the future of a connect on Tokio during the handshake, the end is `Dropped`,
or what had ended the opening by then. A session that opened can end while a call still has a successful answer to return.
The first end counts, even if somebody closes or drops the client later. A close that runs
out of time also has `SftpShutdownTimedOut`. An unsuccessful subsystem exit after
confirmed replies produces `SftpUnsuccessfulExit`. Use `close_with_report` to
inspect exit and stderr collection separately. A failed copy of the retained tail to a caller's
sink produces `SftpDiagnosticsFailed`.


To follow a certificate check, observe both `straumr_pki::telemetry::Event` for the search
and `straumr_tls::telemetry::Event` for the handshake. The `judgement` number links them.

- `TlsPeerRefused`: a handshake judged the certificate of its peer and refused it, whether that was
  the built-in verification, Windows or macOS, a rule of `straumr-pki` on top of theirs, or a verifier of
  yours. It has the kind of `cause`, the `alert`, and the places of the certificate that the failed check was
  about and of a stapled OCSP response in the chain that the peer sent, as `CertificateError` does. `role` is that of this
  side. It is the end of that judgement and says nothing of the connection: a check that hung can
  refuse long after its handshake was given up. A verifier that could not check refuses nobody.
  `NotYetValid` is apart from `Expired`, since a wrong clock on this side is a common cause of it.
  `OutsideValidity` is for a verifier that does not say which of the two it was. For an issuer
  certificate that the peer sent and that is unusable, `cause` is the fault of that certificate, at its
  own `index`.
- `PkiSystemVerdict` comes before that if `SystemTrust` had an answer of Windows or macOS, with the
  codes of its refusal. If the system trusted the server, or accepted it below an extra root, then one
  of the [checks after its verdict](tls-trust.md#windows-and-macos-verifiers-systemtrust-and-platform_verifier)
  has refused it.
- `PkiCertificateRejected`, `PkiPathRejected` and `PkiCrlSkipped` are details of a search for a path,
  which can still succeed. A list is named by its place in `CrlStore::iter`, or as the
  one that the server stapled. A search tells each different detail once, and then
  `PkiDetailOmitted` if there are more than 32, since the peer decides how many there are.
- `PkiStapleSkipped` is a detail of the checks after Windows or macOS has trusted a server by itself. A
  stapled OCSP response, named by its place in the chain, could not say whether a certificate is revoked,
  and `cause` says why. The built-in verification would have refused the server for it. Here the system
  decides, so it mostly comes for servers that are accepted. The number of these checks is their `search`.

All of these have a number, `judgement`. A handshake judges its peer once, so the number holds together what
is said about one peer. `CertificateError::judgement()` has it too, and so has the event of the connection
that failed for it. `Event::judgement()` finds it in either. The details also have the number of their `search`, since a verifier of
yours can have the same peer checked against several policies, each with its own store of CRLs. If you ask a
`CertificatePolicy` directly, its details have a number of their own, and only the error
says how it ended.

A WebSocket server also reports a policy judgement. Each call to `AcceptPolicy::check` that
refuses a valid request reports `WsRefused`, including checks made by `accept` and `upgrade`.
Its `cause` is the same `PolicyRefusal` as in `RequestRefusal::Policy`. Checking the same request
twice can give two events. Parsing a malformed request or writing a refusal gives none of these.
The event says nothing about whether a reply reached the client.

`WsFailed` reports once when the WebSocket engine fails a live connection, even if a driver
returns an earlier write error. It gives the local `role` and the `cause`. A buffer allocation
that ends the connection is a warning. A refused send that leaves the connection usable gives
no such event. `WsCloseTimeout` and `WsWriteTimeout` report separate deadlines, so a connection
can have both a failure and a timeout while draining. A failed final shutdown at the
deadline counts toward the single `WsCloseTimeout` for that connection. Expiry while
waiting only for peer EOF is silent. The Tokio driver collects engine and policy
events during a poll and delivers them after the outermost poll returns the connection, in no guaranteed order.

Every event of a WebSocket has the number of its connection, which `straumr_ws::Connection::id()` gives
as well. For one that `straumr-ws` dialled it is that of the dial. Pass the `id` of the HTTP server's
connection (`req.info().connection.id` in `straumr-server`) to `AcceptPolicy::upgrade`, and the events of the
WebSocket go on under the number that the server's have. `None` there gives a new number, and so does an opening on a
stream of your own, unless you make the `ServerOpening` or the `ClientOpening` with one. The Tokio driver keeps up to 64 reports of a turn, including those of nested
connections, and sends one `ReportsOmitted` for those that it had to drop.
`WsEntropyUnavailable` identifies a failed mask refill on a live connection.

Some events say what no error does:

- `HttpConnectionOpened`: the client has a connection to run HTTP on. If it `preferred` HTTP/2 and the
  `protocol` is HTTP/1.1, then the server did not choose HTTP/2 over TLS, or a connector of your own
  decided so.
- `HttpConnectionRetired` comes once for each of those, by the same number, and is complete in itself. It has the
  `protocol`, how many `requests` began on the connection, and the `code` of the peer's last `GOAWAY`. Its `end`
  is `Retired` with the reason that first kept it from taking more requests, or `Failed` with the
  `failure`, and with the `earlier` reason if there was one. `ResetsSpent` means that the server got too many
  responses wrong, and `OutputStalled` that it took the output too slowly for another request to go out. The requests under way
  go on after both. All requests but the first of each connection used it again, so the sum of `requests` less the
  number of connections that had any is how often that happened. A connection that a lookup of a proxy
  opened can be told as retired first, since the events of a lookup come after it.
- `HttpDialFailed`: a dial of the client's pool gave no connection, with the `stage` if the connector
  said one, and the `cause`. It comes once, however many requests waited for that dial. Each of the others that fail with it has a
  `HttpDialFailureReused`, with the same number. A dial that is given up, as when the time of its only
  request is over, can end without an event.
- `straumr_dial::telemetry::Event::DialTlsEstablished`: a dial of the client or of a WebSocket got a connection in time on which TLS with the
  origin is set up, also through a proxy. `handshake` has the cipher suite and the group of the key exchange, and whether
  there was a HelloRetryRequest. The suite settles the version of TLS, which `version()` gives. It
  comes once for each such dial, and not for a connection that is used again. The connection can still come to
  nothing after that. The server of a PAC script is told like this too, with the purpose `PacScript`.
- `ProxyTlsEstablished`: the same for TLS with an `https` proxy, with the `route`. It comes for each handshake that was
  completed, so several times for one route if a login needs a new connection. It does not say that the route
  opened: the proxy can still refuse, the time can be over, or another route can be used. It can come after the
  `ProxyRouteFailed` of its route, or after the dial has ended.
- `ServerTlsEstablished`: the same for a client of a listener of `straumr-server`, with the numbers of the connection. A
  handshake that failed or was done too late has none.

  `event.fact::<straumr_tls::tls::Negotiated>()` gives the `handshake` of any of these three. They say which version the two sides agreed on, so
  they show who still ends up with TLS 1.2. That can also be the highest version that this side was set to use. With TLS
  1.3 a client is done before it can hear that its certificate is refused, so a failure for that comes after the
  event. For a handshake that you run yourself, `HandshakeInfo::negotiated` gives the same facts, and with ureq
  `TlsConnector::on_handshake` says more.
- `HttpOriginEvicted`: the pool had as many origins as `limits.origins` permits and forgot one. It has the
  count of `connections` that were there for it, and each that was open is also retired as
  `EvictedForOriginLimit`.
- `HttpReplay`: the client is about to make a request again under `Replay::StaleConnection`.
  `failure` is the kind of failure of the first attempt. The response, or the error if the
  second attempt fails too, has that failure in `lost_attempts()`.
- `straumr_dial::telemetry::Event::DialLookupQueued`: a host lookup waits because as many as `dial.dns` permits are
  under way.
- `ProxyMarkedDown`, `ProxyAnsweredAgain`, `ProxySilentForTarget` and `ProxyFailedOver`: what
  [failover](proxy-discovery.md#failover-between-routes) does. An HTTP client that got through does
  not say otherwise that a proxy had failed before.
- `ProxySettingsRead` and `ProxyBypassEntrySkipped`: which kind of settings the system has, and what
  cannot be read of a [bypass list](proxy-discovery.md#checking-startup-settings). The first is at `Debug`, and
  at `Warn` if its `state` is `Unreadable`, since then every proxied target is refused.
- `ProxyPasswordBackoff` and `ProxyPacWorkerQuarantined`: a password or a PAC script is not used
  again for so long (`wait`).
- `ProxyPasswordBackoffSkipped` means the login clock panicked while setting
  a delay. The next attempt can proceed immediately.
- `ProxyLoginExhausted`: a login can make no further answer for its proxy, which has not
  refused it.
- `ProxyHelperSelected` records the helper invocation and process ID at `Debug`.
  Its `directory` counts from zero among the absolute entries in the helper's `PATH`.
- `ProxyHelperMissing` and `ProxyHelperFailed`: `gsettings` or `nmcli` was not found, or ended
  with that exit `code`, and counts as having nothing to say about what was asked (`helper.query`).
- `ProxyPacShortage`: a portable PAC script had to do without something, such as a name that was not
  looked up in time, and can have given [other routes](proxy-discovery.md#names-that-a-script-asks-for)
  for it.
- `ThreadStartFailed`: the system refused a thread. `role` says which. Its `thread_name()` is the
  name that the thread would have had. Whatever needed it reports its
  own failure, or goes on without it. This comes for each thread. A server that keeps threads tells its own
  listener of it as well, as `NoThread`, once until a thread has started again.
- `RsaFault`, at `Error`: a private RSA operation gave a wrong result, which was not
  released. The key is damaged in memory, or the machine miscomputed.
- `PkiBundledRootsSkipped` reports how many Mozilla roots were refused when the
  shared bundle was initialized. `RootCertStore::mozilla_report()` retains the details.
- `PkiInstalledRootsSkipped`: files or entries of the system's trust store could
  not be used, or the load was stopped (`aborted`). See [TLS trust](tls-trust.md#native-roots).
- `TlsVerifierLimitReached`, at `Warn`: a handshake was refused a thread for a verifier that blocks,
  because of one of the limits on [checks that hang](tls-trust.md#checks-that-hang). That handshake
  has the same in its error. The event is for whoever runs the process. It comes for the first
  refusal, and after that for the first that is a minute or more after the last event. `refused` counts
  all since then, this one included, and `since` says how long ago that was. The refusals after the last
  event of a bad time are only counted in the next one, which can be days later.
- `TlsSignerWaitLimitReached`, at `Warn`: the same for a handshake that got no thread to wait for the
  descriptor of its signer. The error of that handshake is `Error::Worker`.
- `TlsKeyLogFailed`, at `Warn`: a [key log](tls-trust.md#key-logs) lost a line or takes no more of
  them. `sink` is its `KeyLogId`, unique in the process, which `KeyLogStatus::sink` has too. The
  `KeyLogFailure` is `Write`, `Flush` or `Both` with the error kinds, or `Ended`: `Exhausted` when
  the allowance is spent, and `Unwound` when the writer or an observer panicked. Lines that fail
  alike are told once, until the error changes or a line succeeds. The end is told once.
- `TlsKeyLogEnabled`: a configuration was built that [logs its keys](tls-trust.md#key-logs).
- `SftpShutdownTimedOut`: the final wait in `close` ran out of time. The event gives the
  effective `timeout`, the shorter of `shutdown_timeout` and the time left under the session
  deadline when that wait began. It logs at Debug since every request had its answer.
- `ProcessOutlivesKill`, at `Warn`: a process is still there five seconds after its kill. Once for
  each, with its `pid` and the `count` of all that are waited for and were seen to outlive theirs. At most 256 reports wait to be told, including late reap failures.
  The `owner` says whose process it is, and names a helper program.
- `ProcessCapacity`, at `Warn`: no settings helper was started, since as many processes as the
  `limit` are there or are still waited for after a kill. It comes for each refusal. The error of whoever
  wanted one is `WorkerFailure::Capacity` in straumr-proxy.
- `ReportsOmitted` from `process` counts the reports for which there was no room, and refusals of the system to
  start the thread that tells them. The latest of those comes as `ThreadStartFailed` and takes no room.
- `ServerPathLockUnavailable` means a Unix socket bind or cleanup could not lock the path.
  `WouldBlock` indicates that the one-second wait ran out. Without the lock, bind can
  claim only a free name and cleanup leaves the socket in place. A restart then gets
  `AddrInUse` while the lock remains unavailable. Once the lock is available, bind can
  check for a stale socket and replace it.
- `ServerSocketCleanupFailed`: the file of a Unix socket is still there although its server
  has ended.

### Server events (`straumr-server`)

Every server listener accepts a bounded `mpsc::SyncSender<ListenerEvent>` via
`with_events(tx)` (single-connection `serve_connection` takes an `EventSink`,
those of the web layer inside `web::Resources`, and returns the connection-ending `ConnectionError` directly, never both).
Sending is non-blocking (`try_send`): a slow or dropped receiver loses events
without blocking the server, and `dropped_events()` (on `ServerStats` or `EventSink`) counts every
event that found no room or no receiver. That a channel is full is told to the diagnostics as
`ServerEventsDropped`, at `Warn` and with the `server`: for the first event that is lost so, and then each time that
their number, the `total`, has doubled. A
receiver that is gone is not told of, since dropping it was the application's doing.

Give each server a channel of its own. Events about a connection have its `id`, which no other
connection in the process has, but the others do not say which server they are from.

A `ServerStats` has the numbers of a server, for a monitor: `ShutdownHandle::stats()` gives that of a
blocking server, and `web::runtime::Server::stats()` that of a Tokio server. Beside what was rejected, refused
or lost, `connections()` says how many connections have a place now (`open`), and how many of
those are between two requests and were not told to make room (`idle`). Both are of one moment. The others need not have a
request in progress: they can shake hands, have yet to send a request, or be on their way out.

What ends a connection of a listener is told before its place is given back, also if the system had no
thread for it. So whoever sees `open` go down finds that event in the channel, if there was room for
it. Two things can come later: a `TaskPanicked`, which is found once the task is gone, and what the
work on a request of HTTP/2 still has to tell when its connection is over.

```rust,no_run
use std::{net::TcpListener, sync::mpsc};
use straumr_server::{FailureCause, ListenerEvent, OperatorError, web::{App, blocking::Server}};

# fn main() -> std::io::Result<()> {
let (tx, events) = mpsc::sync_channel(64);
let server = Server::new(App::default())
    .tcp(TcpListener::bind("127.0.0.1:8080")?)
    .with_events(tx);
std::thread::spawn(move || {
    for event in events {
        if let ListenerEvent::Failure { info, phase, cause: FailureCause::Application, error, .. } = event {
            eprintln!("connection {:?}, {phase:?}: {}", info.id, OperatorError::new(&*error));
        }
    }
});
server.serve()?;
# Ok(())
# }
```

A request body that failed by a timeout or a limit is a `Failure` in `Phase::Body`, also if its
handler panics or is dropped after that. The panic or the end of the connection is an event of
its own. A client that leaves in the middle of its upload, and takes the request along with that,
is one event.

A client need not wait for the server to close as well. If the server finds it gone as it closes
the connection, as one is that sends its `close_notify` and leaves, there is no
event. That says nothing about whether the last reply has arrived. What
goes wrong with the closing otherwise, such as a client that does not take the end in time, is
a `Failure` in `Phase::Linger`, unless the server stops. A streamed reply without a length to an HTTP/1.0 client is only whole
with the end of the connection, so if that fails it is a `Failure` in `Phase::Response`.

Every `ListenerEvent` emitted by `straumr-server` (`Listening`, `Rejected`, `AcceptFailed`,
`AcceptRetry`, `Recovered`, `Failure`, `Panicked`, `LingerLimit`, `Refused`, `PollWaitFailed`,
`PollWaitFatal`, `PollPanicked`, `PollRegistrationFailed`, `PollRemovalFailed`, `HandlerSampling`,
`NoThread`, `Evicted`, `Stopping`, `Drained`, `TaskPanicked`) is also
reported in redacted form to `straumr-diagnostics` (`ServerListening`, one for each listener,
`ServerRejected`, `ServerAcceptFailed`, `ServerAcceptRetry`, `ServerRecovered`, `ServerFailed`,
`ServerPanicked`, `ServerLingerLimit`, `ServerRefused`, `ServerPollWaitFailed`,
`ServerPollWaitFatal`, `ServerPollPanicked`, `ServerPollRegistrationFailed`,
`ServerPollRemovalFailed`, `ServerHandlerSampling`, `ServerNoThread`, `ServerEvicted`, `ServerStopping`,
`ServerDrained`, `ServerTaskPanicked`). An `Evicted` has the connections that were chosen at once, and
there is a `ServerEvicted` for each of them. `ServerNoThread` identifies the pool by server once per streak.
`ThreadStartFailed` still reports individual failed starts. Use `straumr-diagnostics` for unified
stack-wide metrics and logs, and `with_events` when you need the server's
`Peer`, `FailureCause`, or full `io::Error` cause chain. The error in an event is a `Reported`: dereference it to get
the `io::Error`. Its `Debug` leaves out the text of an error that may be anybody's, so an event can be logged with `{:?}`.

Some things only the diagnostics hear. `ServerAccepted` comes for each connection that got a
place, and in a small channel would take the room of the failures. The same goes for `ServerTlsEstablished`, which
comes once the server has done the TLS handshake of a connection in time, before it handles a request. There is none for
a handshake of the application's own, with `Acceptor::accept` or another stack. In the hook of `tcp_with` that of
`Opening::accept_tls` counts as the server's, once the hook has returned it in time and for the same connection. Your code finds the same in `tls::Info::handshake`. `ServerRequestTimeout` comes from
the layer of `App::request_timeout`, with the numbers of the server, the listener and the connection on which the request came,
also if a layer has put another request in its place. A request made in the process has no server. `ServerEventsDropped` is above, and
`ServerIdentityAges` [below](#a-certificate-that-ages). `ServerPathLockUnavailable` and
`ServerSocketCleanupFailed` are about a path, and `EntropyUnavailable` can come before there is a
server.

A process can have several servers, also with one `App`. These numbers tell them apart:

- The `ConnectionId` in `req.info().connection.id` is unique in the process. The same value appears in events. So the log
  of an application and the diagnostics can be joined by it alone.
- `server`, in the diagnostics, is the number of a server in the process. `ServerStats::server()` has it, and `ServerListening` says which ports it has. It is `None` for a
  `serve_connection`, which has no server.
- `ListenerId` numbers the listeners of one server. The first is the `listener` field of either web server or what
  `blocking::Server::with_listener` was given. It defaults to `ListenerId(0)`. Set it if the listeners of
  several servers have to be told apart by it.

For a connection of your own pass its ID, listener number and peer in `ConnectionInfo`
or `web::ContextInfo::connection`. `ConnectionId::next()` gives an ID that no server has given or will give. The
default has an in-process peer, no connection ID and listener number zero.

`Listening` says that a server is ready to accept, and on what. It is one event with all listeners,
in which `Security::Hook` is a listener of `tcp_with`, whose hook may or may not do TLS. A stop can follow at once.
A server that cannot start returns its error and has no events, not even of its end. As any event it is
lost if there is no room, so it is no substitute for a check that the server answers.

`AcceptFailed` says that a listener is broken and accepts nobody any more. The others go
on. Only when the last one has failed does the server drain its connections and return the
error. `ServeFailure::of` finds it there, as `error` with a `ListenerError` in it, and beside it the
`DrainReport` in `drain`, also if nobody received the `Drained` event. A blocking server that cannot
wait for its listeners any more ends in the same way, with the system's own error in `error`. A server that
never began to serve has nothing to drain and returns its error as it is.

Both drivers check for inherited positive TCP linger before a socket can enter the
admission queue. If they cannot check or clear it, they drop the socket and report
`Failure` in `Phase::Setup`. The listener continues accepting. This setup failure
does not count towards `ServerStats::rejected()`. For a socket operation that failed during setup,
`FailureCause::Socket` identifies the operation in both the local event and `ServerFailed`.
Timeouts and peer departures retain their usual causes. The original I/O error remains in the local event.

`Stopping` says that the server takes nobody any more, and with `forced` that it cuts off whoever is left.
The second can follow the first, or come alone, as after an `abort()`. A server that is stopped or aborted before it
serves tells it once as it begins, with `forced` if there was an abort, and then ends. `Drained` comes last of what
the run of a server tells: how many connections there still were as it stopped waiting for them. A Tokio server has ended the tasks of those by then, so their failures come
before it. The threads of a blocking server can go on, and have more to report. A server whose run
was dropped or has panicked has no `Drained`. Peers that still waited for a place are each
`Rejected` however the server ends.

An interrupted listener poll is tried again immediately. Resource shortages including a lack of
buffers on Windows trigger the listener retry delay. Losing the wake channel ends the wait permanently.
With `PollWaitFatal` the system cannot wait for the listeners at all, and a blocking server
ends with that error. After a `PollWaitFailed` it tries again: `waits_for` says whether it could
not wait for new connections (`WaitsFor::Listeners`) or for those that are parked without a thread
(`WaitsFor::Connections`). `PollRegistrationFailed` says that the system does not watch the socket
of a parked connection, which is then looked at now and then instead. The first failure of each kind is reported
per listener until the next successful registration there. A wait failure is reported once until
a wait succeeds. A contained panic of the poller produces `PollPanicked` once until it makes progress.
Each listener reports the first `AcceptRetry` until it accepts again. If the connection was aborted, reset or
refused before it was accepted, only that peer is concerned, and the listener goes on with the next one at once. After
any other recoverable error the listener backs off, starting at `Admission::accept_retry`. The host may
lack descriptors or memory, its network may be down, or the reason may be unknown. Both kinds of
failure belong to the same reporting streak. Only failures that pause the listener grow its delay.

`Recovered` identifies the streak that ended, including a pool that can start workers again,
a handler wait that has its wake descriptor again (`Streak::HandlerWait`, after `HandlerSampling`) and
the number of failed registrations for each listener and error kind. The channel never has it before
the failure that it ends, whichever threads found the two. Diagnostics reports recovery
at warning level. Elapsed time includes any interval without an attempt to use the resource.

`ServerFailed.cause` preserves the failure category without payloads.
Application and internal failures log at Warn, a failure of TLS as said above, and other connection
failures at Debug.

#### A certificate that ages

A server serves its certificate whatever the date is: the clock of its host can be what is wrong. If the
leaf is not valid yet, has less than a tenth of its time left or is over, the diagnostics have a
`ServerIdentityAges`, at `Warn`, with that `stage` and both ends of its validity. `tls::Acceptor` looks when it
gets a certificate and when a handshake begins, by the clock of its `ServerConfig`. It tells each stage
once for as long as it keeps the leaf, whatever else is replaced, such as a staple. An acceptor
can be that of several servers, so no `ListenerEvent` says this. One that nobody connects to
does not look, so renew by a timer and not by this event. The certificates above the leaf do not count.

#### Requests without room

`Rejected` is about a connection that got no place on the server. A request can find no
room as well: no worker under `App::max_workers`, no thread to make one or to receive the upload, no place under a
`Concurrency` limit, or, on HTTP/2, no stream, because work goes on for others that the client
has cancelled. It gets a 503, or its stream is refused before the application sees it. That is
no failure of anybody's code, so there is no `Failure` for it but a `Refused`, with a
`web::Refusal` that says which of these it was. `refused()` counts them, on
`ServerStats` or `EventSink`, with or without a channel.

Each request counts once, for the first reason that comes up. A layer finds that reason in
`Reply::outcome().refusal()`, by which it knows this 503 from one of the application's own, and may answer
with something else: the request still counts. So the count is that of requests that the server
or its limits had no room for, and not that of the 503s that were sent. These do not count:

- a `NoPlace` or `NoWorker` that the application deals with itself, and a call of another `App`
  within a handler whose reply it does not use
- a wait that is given up, because the client has left or the time for the request is over. If
  that comes at the same moment as the refusal, either can be first
- a stream that is refused since the server stops or the connection has lost its place

An upload that found no thread to be received on is a `Refusal::Upload`. Whoever reads the body gets
`BodyError::NoThread`, which becomes that refusal if it is returned as the reply, and `Reply::outcome().upload`
has it too.

`NoThread` says that the system gives a server no more threads. The server goes on: what
needs one is refused or tried again, on the blocking web server after `poll_retry`. A new connection
is refused with a `Failure` in `Phase::Spawn`, unless a thread is idle that nobody waits for. It comes once, and again only
after a thread has started in between. It is about the threads of this server alone, and not about
those of `Threads::shared`, `web::Resources` or `Request::set_threads`, which are for work outside
of it.
