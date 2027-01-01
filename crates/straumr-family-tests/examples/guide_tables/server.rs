use super::{Tables, bytes, count, optional, time};
pub(super) fn tables(out: &mut Tables) {
    use straumr_server::{
        Admission, ExchangeConfig, PROGRESS_BYTES, TransportConfig, blocking, stub, web,
    };
    let t = TransportConfig::default();
    let a = Admission::default();
    let b = blocking::Config::default();
    let w = web::Config::default();
    let sync = web::blocking::Server::new(web::App::default());
    let runtime = web::runtime::Server::new(web::App::default());
    let normal = ExchangeConfig::default().head_timeouts;
    let streaming = ExchangeConfig::streaming().head_timeouts;
    let day = straumr_base::time::MAX_WAIT;
    let m = web::multipart::Limits::default();
    let table = format!(
        "| Setting | Default | What it counts |
| --- | --- | --- |
| `TransportConfig::connection_timeout` | {connection_timeout} | Whole connection lifetime from acceptance through queueing, TLS handshake, every exchange, and upgrades. A connection that waits for a request then, its first or another, is closed without a `Failure`, unless the head of one has begun. The web servers and `web::serve_connection` drop an async handler that still waits then. Synchronous code cannot be interrupted. |
| `TransportConfig::write_timeout` | {write_timeout} | Time waiting for the peer per {progress} of output or final partial block. The count spans partial writes and flushes. It begins anew once the peer has taken everything there was, as with an event stream that is quiet. What that is taken from: that TCP has sent it all on Linux and Android, that the socket has room again elsewhere, and a flush for a stream that you drive yourself. Time producing the body is excluded. `web::Reply::write_timeout` overrides it for one reply. HTTP/2 measures stream and connection windows separately from the socket. Only DATA counts towards window progress. The shortest waiting reply allowance governs a shared resource. Interim responses also obey the upload deadline. |
| `TransportConfig::linger_timeout` | {linger_timeout} | Time to drain suspected unread client bytes during closing. `Duration::ZERO` disables discarding. On HTTP/2 also the time a client has to answer the `PING` that asks if it has read everything, see [below](#the-end-of-an-http2-connection). |
| `TransportConfig::tcp` (`keepalive`, `user_timeout_floor`) | {tcp} | TCP keepalive idle time and Linux/Android `TCP_USER_TIMEOUT` floor. `keepalive: Timeout::Off` leaves keepalive to the OS. For finite writes the server rounds the larger of the floor and the write timeout up to a positive whole millisecond and caps it at {cap} ms. Turning off the write timeout clears the user timeout. |
| `HeadTimeouts::head` | {head} | Time to receive a complete request head once the connection has its slot and any handshake is done. On HTTP/2, the time to the first request, and for each field block that comes in parts, until the server takes no more requests. A block that is late ends the connection, but not the requests that are open on it: see [below](#the-end-of-an-http2-connection). |
| `HeadTimeouts::idle` | {idle} | Separate wait for the first byte between keep-alive requests. When `None`, `head` covers that wait too. On HTTP/2 it runs while the connection is [idle](#the-end-of-an-http2-connection) and no field block is on its way, and only a request starts it again: a `PING` does not. |
| `Admission::admission_timeout` | {admission_timeout} | Time an accepted connection may wait in the queue for a slot (capped by `connection_timeout`). |
| `Admission::handshake_timeout` | {handshake_timeout} | TLS handshake (or Tokio accept hook), starting once the connection has its slot. |
| `Admission::head_grace` | {head_grace} | Time a peer waiting for a head may hold its slot before being evicted for a queued peer. `Timeout::Off` evicts only idle connections. More may be evicted than were needed in the end, because one that is slow to leave is not counted on for peers that come later; the places are free for the next ones. |
| `Admission::drain_timeout` | {drain_timeout} | Time for admitted exchanges to finish after graceful `shutdown()`, or after the `shutdown` future of a Tokio server. It counts from the stop on every server. |
| `blocking::Config::body_timeout` | {body_timeout} | Total time to collect an admitted request body, including interim responses. |
| `web::Config::upload_timeout` | {upload_timeout} | Wait for each `straumr_server::PROGRESS_BYTES` bytes ({progress}) of decoded request body progress. It runs from a read that finds nothing until the next bytes or the end of the body come, also if that read was given up, for example by a `select`. It is checked when something comes or the body is read again. On HTTP/2 it no longer counts once the handler has answered. |
| `web::Config::upload_total` | {upload_total} | Total time to read a request body. |
| `web::App::request_timeout` | not installed | The rest of the layers, the upload and the handler of one request, from where it is registered. On expiry the layer returns a 503 marked by `Reply::outcome().timed_out()`. Futures must yield. A running synchronous handler keeps its worker slot until it returns. A reply that streams and an upgraded connection have their own time. Only the Tokio server and `App::call` in the process can keep it. `web::blocking::Server` and `web::serve_connection` refuse to serve an app that has it, also one with `Timeout::Off`. An app that is called by a handler or layer of another one is not seen then: if the request came by one of those two, or by `App::call_blocking`, the layer answers with a 500 and runs nothing behind it. `Reply::outcome().failure()` has `InvalidSetting::RequestTimeoutWithoutTokio`. |
| `web::blocking::Stream::set_read_timeout` | {set_read_timeout} | Each read of a connection that was taken over with `Reply::takeover`. Zero only looks for input. The reads of a parked session (`Reply::session`) do not wait. For both kinds of stream, `try_set_write_timeout` defaults to `TransportConfig::write_timeout`. It bounds the wait per {progress} across writes and flushes including close, and begins anew once the peer has taken everything. A takeover can retry on timeout. A parked session ends on timeout. Already queued output keeps its own allowance. The setter returns an I/O result because it also updates TCP. |
| `tls::Stream` (`set_read_timeout`, `set_write_timeout`) | {tls_timeout} | Each read, and each write or the close, of a stream from `tls::Acceptor::accept`. |
| `web::Concurrency::queue` (`timeout`) | set by the caller | Wait until this caller takes a place under the limit. A release wakes everyone waiting. A later caller can take the place first, and the time between wake and poll counts. If the wait expires, the answer is 503, and the server reports [`Refused`](#requests-without-room). `connection_timeout` and `drain_timeout` count this wait as well. |
| `web::Config::silence` | {silence} | Per-read silence limit for async response body sources (including filters). |
| `web::Config::heartbeat` | {heartbeat} | Interval for automatic SSE heartbeats on quiet async event streams (shortened to half of `silence` if smaller; `Timeout::Off` disables heartbeats). |
| `blocking::Config::worker_idle_timeout` | {worker_idle_timeout} | How long an idle connection worker remains available for reuse. |
| `web::blocking::Server::worker_idle_timeout` | {web_worker_idle_timeout} | How long to keep an idle worker available for reuse. |
| `web::runtime::Server::worker_idle_timeout` | {runtime_web_worker_idle_timeout} | How long to keep an idle worker for synchronous work. |
| `web::Threads::new` | {threads} | The same for work that no server drives. |",
        connection_timeout = time(t.connection_timeout),
        write_timeout = time(t.write_timeout),
        progress = bytes(PROGRESS_BYTES),
        linger_timeout = time(t.linger_timeout),
        cap = count(straumr_host::socket::USER_TIMEOUT_MAX.as_millis()),
        tcp = format_args!("{}, {}",time(t.tcp.keepalive),time(t.tcp.user_timeout_floor)),
        head = format_args!("{} (`ExchangeConfig::default`) / {} (`ExchangeConfig::streaming`, used by `web::Config`)",time(normal.head),time(streaming.head)),
        idle = format_args!("{} / {} (`streaming`)",optional(normal.idle),optional(streaming.idle)),
        admission_timeout = time(a.admission_timeout),
        handshake_timeout = time(a.handshake_timeout),
        head_grace = time(a.head_grace),
        drain_timeout = time(a.drain_timeout),
        body_timeout = time(b.body_timeout),
        upload_timeout = time(w.upload_timeout),
        upload_total = time(w.upload_total),
        set_read_timeout = time(day),
        tls_timeout = time(day),
        silence = time(w.silence),
        heartbeat = time(w.heartbeat.get()),
        worker_idle_timeout = time(b.worker_idle_timeout),
        web_worker_idle_timeout = time(sync.worker_idle_timeout),
        runtime_web_worker_idle_timeout = time(runtime.worker_idle_timeout),
        threads = format_args!("{} (`Threads::default`, and `Threads::shared` of the process)",time(web::DEFAULT_WORKER_IDLE_TIMEOUT))
    );
    out.push(("server", table));
    let table = format!(
        "| Interval | Default | What it controls |
| --- | --- | --- |
| `TransportConfig::read_slice` | {read_slice} | Interval at which a blocking read looks for what cannot end its wait (capped at one day): a stop of your own on a connection that you drive yourself, the calls of a stream that was taken over, and a clock that does not keep the system's time. |
| `Admission::accept_retry` | {accept_retry} | First pause on the affected listener after an accept that failed for want of a resource of the host or for an unknown reason. A connection that was aborted before it was accepted causes none. Other listeners can progress. Zero is rejected. |
| `blocking::HostRetries::listener_poll_retry` | {listener_poll_retry} | First pause across all blocking listeners after a recoverable listener poll failure. The web connection poller uses its own `poll_retry`. |
| `blocking::HostRetries::worker_retry` | {worker_retry} | Pause across all blocking listeners when no worker could be reserved. The failed connection is released before the pause. |
| `blocking::Disconnect::poll_interval` | {poll_interval} | With `Monitoring::Disconnect`, how long a waiting handler leaves its client alone after something has come from it that is not its end, or while TLS has something for it that finds no room, and how often it looks for that end if the system has no descriptor left to wait for the client with. A failed wake descriptor or poll also triggers sampling. `ServerStats::sampled_waits` counts these waits. `HandlerSampling` tells of the first of a streak, and `Recovered` from `Streak::HandlerWait` that a later wait had its descriptor again. Otherwise the end wakes it at once. |
| `web::blocking::Server::poll_retry` | {poll_retry} | First pause after a failed poll. Deferred dispatch and checks of connections the poller cannot watch keep the fixed interval. |",
        read_slice = time(t.read_slice.get()),
        accept_retry = time(a.accept_retry.get()),
        listener_poll_retry = time(b.retries.listener_poll_retry.get()),
        worker_retry = time(b.retries.worker_retry.get()),
        poll_interval = time(blocking::Disconnect::default().poll_interval.get()),
        poll_retry = time(sync.poll_retry.get())
    );
    out.push(("retries", table));
    let table = format!(
        "| Limit | Default | What it bounds |
| --- | --- | --- |
| `TransportConfig::linger_bytes` | {linger_bytes} | Input that is thrown away during closing, within `linger_timeout`. It is no allowance for a request body. |
| `Admission::max_connections` | {max_connections} | Connections at once, with handshakes and upgrades. Zero rejects all. |
| `Admission::max_pending` | {max_pending} | Accepted connections that wait for a slot. Zero disables the queue. |
| `ExchangeConfig::limits` | `Limits::new()`; without a limit on the body in `ExchangeConfig::streaming`, used by `web::Config` | One message, see [`straumr-http-core`](#straumr-http-core). |
| `blocking::Config::collection_limit` | {collection_limit} | The body that is collected for a callback. It does not follow `ExchangeConfig::limits`. |
| `web::Config::idle_buffer_bytes` | {idle_buffer_bytes} | What each buffer of a connection may keep between two requests. A larger one is released as soon as the connection has to wait for the next. |
| `web::Config::http2` | {http2} | HTTP/2, with the limits of `web::Http2`. The setting requires the `straumr-server/h2` feature. |
| `web::blocking::Server::session_output` | {session_output} | Output that a parked session can leave to the server. |
| `web::App::max_workers` | {max_workers} | Synchronous handlers, layers and body sources that run on other threads at once, for one app on all its servers. |
| `web::Workers::new` | {workers} | The same for the bodies of replies that share it. |
| `web::multipart::Limits::parts` | {parts} | Parts of one form. |
| `web::multipart::Limits::header` | {header} | The headers of one part. |
| `web::multipart::Limits::part` | {part} | One part. |
| `web::multipart::Limits::total` | {total} | The whole form as it is sent. The `BodyLimit` of the route holds as well. |
| `web::Compression::min_length` | {min_length} | When the client accepts identity, shorter bodies of known length stay plain, as do buffered bodies up to {eager} that do not shrink. If identity is excluded, neither check prevents compression. |
| `stub::DEFAULT_RETAINED_CALLS` | {DEFAULT_RETAINED_CALLS} | Calls that a stub keeps to be looked at. |",
        linger_bytes = bytes(t.linger_bytes),
        max_connections = count(a.max_connections),
        max_pending = count(a.max_pending),
        collection_limit = bytes(b.collection_limit.0),
        idle_buffer_bytes = bytes(w.idle_buffer_bytes),
        http2 = if w.http2.is_some() {"on"} else {"off"},
        session_output = bytes(sync.session_output),
        max_workers = count(web::DEFAULT_MAX_WORKERS),
        workers = format_args!("{} (what a reply gets that no app has yet)",web::SHARED_WORKERS),
        parts = count(m.parts.0),
        header = bytes(m.header.0),
        part = bytes(m.part.0),
        total = bytes(m.total.0),
        eager = bytes(web::EAGER_COMPRESSION),
        min_length = bytes(web::Compression::default().min_length),
        DEFAULT_RETAINED_CALLS = count(stub::DEFAULT_RETAINED_CALLS)
    );
    out.push(("resources", table));
}
