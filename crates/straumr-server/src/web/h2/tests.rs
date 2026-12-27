mod head_timeouts;
mod refusals;
mod shutdown;
mod uploads;

use super::*;
use crate::clock::{hand, system};
use crate::{BodyLimit, FinalStatus, Method, Response, h2::conn::ClientConn, web::body::Feed};
use futures_lite::future::block_on;
use std::time::Duration;
use straumr_http_core::{
    Authority, OriginForm,
    h2::{
        conn::{RequestMarks, RequestParts, Scheme},
        frame::{self, Frame, SettingId},
    },
};

/// The preface is refused as before unless the application vouches for it.
#[test]
fn an_exchange_in_memory_speaks_what_the_input_does() {
    let mut app = App::default();
    app.route(Method::GET, "/a", BodyLimit(0), |req| async move {
        let host = req.head.view().header("host").unwrap().to_vec();
        Response::new(FinalStatus::OK).body(host)
    });
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let mut ask = |path: &str| {
        let parts = RequestParts {
            method: Method::GET,
            scheme: Scheme::Http,
            authority: Authority::parse("example.com").unwrap(),
            path: OriginForm::parse(path),
            fields: &[],
            marks: RequestMarks::default(),
        };
        client.send_request(&parts, true).unwrap()
    };
    let streams = [ask("/a"), ask("/b")];
    let input = client.output().to_vec();
    client.consume_output(input.len());

    let refused = block_on(app.exchange(&input, Config::default())).unwrap();
    assert!(refused.starts_with(b"HTTP/1.1 505 "), "{refused:?}");

    let http2 = Http2::default().with_prior_knowledge(true);
    // All of the input is there at once, and its end is nobody's departure.
    let config = Config {
        http2: Some(http2),
        on_disconnect: OnDisconnect::EndRequest,
        ..Config::default()
    };
    let mut output = &block_on(app.exchange(&input, config)).unwrap()[..];
    let (mut statuses, mut body) = (Vec::new(), Vec::new());
    while !output.is_empty() {
        let taken = client.feed(output);
        output = &output[taken..];
        while let Some(event) = client.poll().unwrap() {
            match event {
                Event::Response { stream, status, .. } => {
                    statuses.push((stream, status.status.as_u16()));
                }
                Event::Data { stream, data, .. } if stream == streams[0] => {
                    body.extend_from_slice(data);
                }
                _ => {}
            }
        }
    }
    statuses.sort_unstable_by_key(|(stream, _)| stream.value());
    assert_eq!(statuses, [(streams[0], 200), (streams[1], 404)]);
    assert_eq!(body, b"example.com");
}

fn conn<'a>(
    app: &'a App,
    cfg: Config,
    info: &'a ContextInfo,
    threads: &'a Threads,
    since: Instant,
) -> Conn<'a> {
    Conn::new(Start {
        app,
        cfg,
        http2: Http2::default(),
        info,
        whose: Whose::default(),
        threads,
        input: Vec::new(),
        since,
    })
}
fn parts(method: Method) -> RequestParts<'static> {
    RequestParts {
        method,
        scheme: Scheme::Http,
        authority: Authority::parse("example.com").unwrap(),
        path: OriginForm::parse("/"),
        fields: &[],
        marks: RequestMarks::default(),
    }
}

/// Replies wait while the client has no window for the connection. That it
/// opens one for as long as no stream can use it, or for a byte, is no progress.
#[test]
fn a_window_opened_for_a_moment_does_not_renew_the_time() {
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), |_| async {
        Response::new(FinalStatus::OK).body(vec![7; 200_000])
    });
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = Config::default();
    cfg.transport.clocks = hand::clocks();
    cfg.transport.write_timeout = Duration::from_secs(10);
    let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
    let mut link = crate::web::drive::memory_link();
    let mut client = ClientConn::new(
        crate::h2::conn::Config::default()
            .try_stream_window(65_535)
            .unwrap()
            .try_connection_window(65_535)
            .unwrap(),
    );
    for _ in 0..2 {
        client.send_request(&parts(Method::GET), true).unwrap();
    }
    let mut step = |conn: &mut Conn<'_>, input: &[u8]| {
        let mut cx = Context::from_waker(Waker::noop());
        conn.input.extend_from_slice(input);
        loop {
            let mut moved = conn.hear(&cx);
            digest(conn, &mut link);
            moved |= conn.fill();
            moved |= conn.write(&mut link, &mut cx).unwrap();
            if !moved {
                return conn.settle(&mut link);
            }
        }
    };
    let window = |size| {
        let mut wire = Vec::new();
        let settings = [(SettingId::INITIAL_WINDOW_SIZE, size)];
        frame::settings_frame(&settings, 16_384, &mut wire).unwrap();
        wire
    };
    assert!(matches!(step(&mut conn, client.output()), Turn::Wait(_)));
    assert_eq!(conn.engine.connection_send_window(), 0);

    hand::pass(Duration::from_secs(6));
    let mut opened = window(0);
    let update = Frame::WindowUpdate {
        stream: StreamId::ZERO,
        increment: 1,
    };
    frame::encode(&update, 16_384, &mut opened).unwrap();
    assert!(matches!(step(&mut conn, &opened), Turn::Wait(_)));
    assert_eq!(conn.engine.connection_send_window(), 1);
    assert!(matches!(step(&mut conn, &window(65_535)), Turn::Wait(_)));
    assert_eq!(conn.engine.connection_send_window(), 0);

    hand::pass(Duration::from_secs(6));
    assert!(matches!(
        step(&mut conn, &[]),
        Turn::Over(Over { result: Err(_), .. })
    ));
}

/// The socket has no room, or every call on it is interrupted.
struct Stuck<L>(L, bool);
impl<L: Link> Stuck<L> {
    fn call<T>(&self) -> Poll<io::Result<T>> {
        if self.1 {
            Poll::Ready(Err(io::ErrorKind::Interrupted.into()))
        } else {
            Poll::Pending
        }
    }
}
impl<L: Link> Stay for Stuck<L> {
    fn alive(&self) -> Result<(), Cancelled> {
        self.0.alive()
    }
    fn phase(&mut self, phase: Phase) {
        self.0.phase(phase);
    }
    fn poll_wait(&mut self, cx: &mut Context<'_>, end: Deadline) -> Poll<()> {
        self.0.poll_wait(cx, end)
    }
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_stop(cx)
    }
}
impl<L: Link> Link for Stuck<L> {
    type Wire = L::Wire;
    type Left = L::Left;
    fn wire(&mut self) -> &mut Self::Wire {
        self.0.wire()
    }
    fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        self.call()
    }
    fn poll_write(&mut self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        self.call()
    }
    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.call()
    }
    fn poll_evicted(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_evicted(cx)
    }
    fn release(self) -> L::Left {
        self.0.release()
    }
}

/// The client sends nothing more, and stays. With what was written.
struct Quiet<L>(L, Vec<u8>);
impl<L: Link> Stay for Quiet<L> {
    fn alive(&self) -> Result<(), Cancelled> {
        self.0.alive()
    }
    fn phase(&mut self, phase: Phase) {
        self.0.phase(phase);
    }
    fn poll_wait(&mut self, _: &mut Context<'_>, end: Deadline) -> Poll<()> {
        if end.passed(hand::now()) {
            return Poll::Ready(());
        }
        Poll::Pending
    }
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_stop(cx)
    }
}
impl<L: Link> Link for Quiet<L> {
    type Wire = L::Wire;
    type Left = L::Left;
    fn wire(&mut self) -> &mut Self::Wire {
        self.0.wire()
    }
    fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_write(&mut self, _: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        self.1.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_flush(cx)
    }
    fn poll_evicted(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_evicted(cx)
    }
    fn release(self) -> L::Left {
        self.0.release()
    }
}

/// Writes are accepted into a transport buffer but have not reached the socket.
struct Buffered<L>(L);
impl<L: Link> Stay for Buffered<L> {
    fn alive(&self) -> Result<(), Cancelled> {
        self.0.alive()
    }
    fn phase(&mut self, phase: Phase) {
        self.0.phase(phase);
    }
    fn poll_wait(&mut self, cx: &mut Context<'_>, end: Deadline) -> Poll<()> {
        self.0.poll_wait(cx, end)
    }
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_stop(cx)
    }
}
impl<L: Link> Link for Buffered<L> {
    type Wire = L::Wire;
    type Left = L::Left;
    fn wire(&mut self) -> &mut Self::Wire {
        self.0.wire()
    }
    fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_write(&mut self, _: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
    fn poll_evicted(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_evicted(cx)
    }
    fn release(self) -> L::Left {
        self.0.release()
    }
}

#[test]
fn h2_reply_remains_busy_until_flushed() {
    let app = App::default();
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cx = Context::from_waker(Waker::noop());
    for oversized in [false, true] {
        let mut cfg = Config::default();
        cfg.transport.write_timeout = Duration::ZERO;
        let mut conn = conn(&app, cfg.clone(), &info, &threads, Instant::now());
        if oversized {
            conn.engine = ServerConn::new(
                crate::h2::conn::Config::default()
                    .try_max_header_list_size(64)
                    .unwrap(),
            );
        }
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        client.send_request(&parts(Method::GET), true).unwrap();
        conn.input = client.output().to_vec();
        let mut link = Buffered(crate::web::drive::memory_link());
        digest(&mut conn, &mut link);
        conn.fill();
        while conn.hear(&cx) {
            conn.fill();
        }
        assert!(conn.owed > 0);
        assert_eq!(conn.phase(), Phase::Response);
        conn.write(&mut link, &mut cx).unwrap();
        assert!(conn.engine.output().is_empty());
        assert!(!conn.flushed);
        conn.heads(&mut link, Instant::now()).unwrap();
        assert!(conn.idle.is_none());
        let Turn::Over(Over {
            result: Err(failed),
            ..
        }) = conn.settle(&mut link)
        else {
            panic!("expected a write timeout");
        };
        assert_eq!(failed.phase, Some(Phase::Response));
        assert_eq!(failed.cause, crate::FailureCause::Timeout);
    }
}

fn clocked() -> Config {
    let mut cfg = Config::default();
    cfg.transport.clocks = hand::clocks();
    cfg
}
fn later(time: Duration) -> Instant {
    hand::pass(time);
    hand::now()
}
fn digest(conn: &mut Conn<'_>, link: &mut impl Link) {
    let mut cx = Context::from_waker(Waker::noop());
    conn.digest(link, &mut cx).unwrap();
}
/// Take `input`, and answer all there is of it.
fn answer(conn: &mut Conn<'_>, link: &mut impl Link, input: &[u8]) {
    let mut cx = Context::from_waker(Waker::noop());
    conn.input = input.to_vec();
    digest(conn, link);
    conn.fill();
    while conn.hear(&cx) {
        conn.fill();
    }
    conn.write(link, &mut cx).unwrap();
}

/// Everything that has been said, as the client reads it: the statuses and resets.
fn read(client: &mut ClientConn, mut wire: &[u8]) -> Vec<(u32, Result<u16, ErrorCode>)> {
    let mut seen = Vec::new();
    while !wire.is_empty() {
        wire = &wire[client.feed(wire)..];
        while let Some(event) = client.poll().unwrap() {
            match event {
                Event::Response { stream, status, .. } => {
                    seen.push((stream.value(), Ok(status.status.as_u16())));
                }
                Event::Reset {
                    stream,
                    cause: ResetCause::Peer(code),
                    ..
                } => seen.push((stream.value(), Err(code))),
                _ => {}
            }
        }
    }
    seen
}

#[test]
fn listener_settings_preserve_dependent_engine_defaults() {
    let requests = crate::Limits::new().with_max_body(BodyLimit(123));
    let limits = Http2::default()
        .try_max_concurrent_streams(321)
        .unwrap()
        .try_max_header_list_size(100_000)
        .unwrap()
        .limits(requests);
    assert_eq!(limits.get_request_limits().max_body(), BodyLimit(123));
    assert_eq!(limits.get_max_header_block(), 100_000);
    assert_eq!(limits.get_max_unread_answers(), 3210);
    assert!(!limits.get_auto_release());
    assert!(!limits.get_connect_protocol());
    assert_eq!(limits.get_max_output(), 2 * crate::tuning::web::OUTPUT);
}
