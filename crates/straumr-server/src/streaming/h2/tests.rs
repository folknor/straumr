mod head_timeouts;
mod refusals;
mod shutdown;
mod uploads;

use super::*;
use crate::clock::{hand, system};
use crate::{
    BodyLimit, FinalStatus, Method, Response, h2::conn::ClientConn, streaming::body::Feed,
};
use futures_lite::future::block_on;
use mail::Part;
use std::{
    collections::VecDeque,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};
use straumr_base::time::Reading;
use straumr_http_core::Scheme;
use straumr_http_core::h2::conn::OutputEnd;
use straumr_http_core::{
    Authority, HeaderField, OriginForm,
    h2::{
        conn::{
            AfterHeaders, ReplyHead, RequestMarks, RequestParts, RequestTarget, ResetOutcome,
            SendProgress,
        },
        frame::{self, Frame, Parameter, WindowSize},
    },
};

impl Input {
    fn extend(&mut self, more: &[u8]) {
        *self = [self.rest(), more].concat().into();
    }
    fn pop(&mut self) -> Option<u8> {
        let mut rest = self.rest().to_vec();
        let last = rest.pop();
        *self = rest.into();
        last
    }
}

/// The head of a stream without a length has no field that says so.
#[test]
fn a_request_made_from_the_head_of_an_open_stream_has_the_body_it_is_given() {
    let mut app = App::default();
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(9),
        crate::web::Handler::future(|req| async move {
            let head = req.into_head();
            assert_eq!(
                head.view().body_size(),
                straumr_http_core::BodySize::Unmeasured
            );
            for body in ["", "abc"] {
                let made = Request::new(head.clone(), body.into()).unwrap();
                assert_eq!(made.head().content_length(), Some(body.len() as u64));
                assert_eq!(
                    made.head().body_size(),
                    straumr_http_core::BodySize::known(body.len() as u64)
                );
            }
            Response::new(FinalStatus::OK)
        }),
    );
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    client
        .send_request(&parts(Method::POST), AfterHeaders::More)
        .unwrap();
    let mut cfg = clocked();
    cfg.http2 = Some(Http2::default().with_prior_knowledge(true));
    let wire = block_on(app.exchange(&said(&mut client), cfg)).unwrap();
    assert_eq!(client.feed(&wire), wire.len());
    let mut status = None;
    while let Some(event) = client.poll().unwrap() {
        if let Event::Response { head, .. } = event {
            status = Some(head.status().as_u16());
        }
    }
    assert_eq!(status, Some(200));
}

/// The preface is refused as before unless the application vouches for it.
#[test]
fn an_exchange_in_memory_speaks_what_the_input_does() {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/a",
        BodyLimit(0),
        crate::web::Handler::future(|req| async move {
            assert_eq!(req.head().header("host"), None);
            let host = req.head().host().unwrap().as_bytes().to_vec();
            Response::new(FinalStatus::OK).body(host)
        }),
    );
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let mut ask = |path: &str| {
        let parts = RequestParts {
            target: RequestTarget::origin(
                Method::GET,
                Scheme::Http,
                Authority::parse("example.com").unwrap(),
                OriginForm::parse(path).unwrap(),
            )
            .unwrap(),
            fields: &[],
            marks: RequestMarks::default(),
        };
        client.send_request(&parts, AfterHeaders::End).unwrap()
    };
    let streams = [ask("/a"), ask("/b")];
    let input = client.output().to_vec();
    client.consume_output(input.len()).unwrap();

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

#[test]
fn memory_sources_ignore_silence_on_both_protocols() {
    struct Delayed(u8);
    impl futures_lite::AsyncRead for Delayed {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            self.0 += 1;
            match self.0 {
                1 => {
                    later(Duration::from_millis(1));
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                2 => {
                    buf[0] = b'x';
                    Poll::Ready(Ok(1))
                }
                _ => Poll::Ready(Ok(0)),
            }
        }
    }
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            crate::streaming::Reply::stream(FinalStatus::OK, Some(1), Delayed(0))
        }),
    );
    let mut cfg = clocked();
    cfg.silence = straumr_base::time::Timeout::After(Duration::ZERO);
    cfg.http2 = Some(Http2::default().with_prior_knowledge(true));
    let wire = block_on(app.exchange(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", cfg.clone()))
        .unwrap();
    assert!(wire.ends_with(b"\r\n\r\nx"));
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    let wire = block_on(app.exchange(&said(&mut client), cfg)).unwrap();
    assert_eq!(client.feed(&wire), wire.len());
    let mut body = Vec::new();
    while let Some(event) = client.poll().unwrap() {
        if let Event::Data { data, .. } = event {
            body.extend_from_slice(data);
        }
    }
    assert_eq!(body, b"x");
}

fn conn<'a>(
    app: &'a App,
    cfg: Config,
    info: &'a ContextInfo,
    threads: &'a Threads,
    since: Reading,
) -> Conn<'a> {
    Conn::new(
        &crate::life::Life::default(),
        &Http2::default(),
        Start {
            terms: Some(crate::streaming::quiet::Patience::terms(&cfg)),
            app,
            cfg,
            info,
            threads,
            input: Vec::new(),
            since,
        },
    )
}
pub(in crate::streaming) fn parts(method: Method) -> RequestParts<'static> {
    RequestParts {
        target: RequestTarget::origin(
            method,
            Scheme::Http,
            Authority::parse("example.com").unwrap(),
            OriginForm::parse("/").unwrap(),
        )
        .unwrap(),
        fields: &[],
        marks: RequestMarks::default(),
    }
}

/// Replies wait while the client has no window for the connection. That it
/// takes one byte leaves the original deadline in force.
#[test]
fn a_byte_of_progress_does_not_renew_the_time() {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            Response::new(FinalStatus::OK).body(vec![7; 200_000])
        }),
    );
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = Config::default();
    cfg.transport.clocks = hand::clocks();
    cfg.transport.write_timeout = straumr_base::time::Timeout::After(Duration::from_secs(10));
    let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
    let mut link = crate::streaming::drive::memory_link();
    let mut client = ClientConn::new(
        crate::h2::conn::Config::default()
            .try_stream_window(65_535)
            .unwrap()
            .try_connection_window(65_536)
            .unwrap(),
    );
    for _ in 0..2 {
        client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
    }
    let mut step = |conn: &mut Conn<'_>, input: &[u8]| {
        let mut cx = Context::from_waker(Waker::noop());
        conn.input.extend(input);
        loop {
            let mut moved = conn.hear(&cx);
            digest(conn, &mut link);
            moved |= conn.fill();
            moved |= conn.write(&mut link, &mut cx).unwrap();
            if !moved {
                return conn.settle(&mut link, &mut cx);
            }
        }
    };
    let window = |size| {
        let mut wire = Vec::new();
        let settings = [Parameter::InitialWindowSize(WindowSize::new(size).unwrap())];
        frame::settings_frame(&settings, 16_384, &mut wire).unwrap();
        wire
    };
    assert!(matches!(step(&mut conn, client.output()), Turn::Wait(_)));
    assert_eq!(conn.engine.connection_send_window(), 0);

    hand::pass(Duration::from_secs(6));
    let mut opened = window(0);
    let update = Frame::WindowUpdate {
        stream: frame::FlowTarget::Connection,
        increment: frame::Increment::new(1).unwrap(),
    };
    frame::encode(&update, 16_384, &mut opened).unwrap();
    assert!(matches!(step(&mut conn, &opened), Turn::Wait(_)));
    assert_eq!(conn.engine.connection_send_window(), 1);
    assert!(matches!(step(&mut conn, &window(65_535)), Turn::Wait(_)));
    assert_eq!(conn.engine.connection_send_window(), 0);

    hand::pass(Duration::from_secs(4));
    assert!(matches!(
        step(&mut conn, &[]),
        Turn::Over(Over { result: Err(_), .. })
    ));
}

#[test]
fn a_stream_window_that_takes_one_byte_still_expires() {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            Response::new(FinalStatus::OK).body(vec![7; 200_000])
        }),
    );
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = clocked();
    cfg.transport.write_timeout = Duration::from_secs(10).into();
    let mut conn = conn(&app, cfg, &info, &threads, hand::now());
    let mut link = Script::open();
    let mut client = ClientConn::new(
        crate::h2::conn::Config::default()
            .try_stream_window(65_536)
            .unwrap()
            .try_connection_window(1_000_000)
            .unwrap(),
    );
    let stream = client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    link.give(said(&mut client));
    assert!(run(&mut conn, &mut link).is_pending());
    let before = link.wrote.len();
    hand::pass(Duration::from_secs(9));
    let mut more = Vec::new();
    frame::encode(
        &Frame::WindowUpdate {
            stream: frame::FlowTarget::Stream(stream),
            increment: frame::Increment::new(1).unwrap(),
        },
        16_384,
        &mut more,
    )
    .unwrap();
    link.give(more);
    assert!(run(&mut conn, &mut link).is_pending());
    assert!(link.wrote.len() > before);
    assert_eq!(conn.streams.len(), 1);
    hand::pass(Duration::from_secs(1));
    assert!(run(&mut conn, &mut link).is_pending());
    assert!(!conn.has_requests());
}

#[test]
fn a_paused_reply_can_wait_for_the_connection_and_socket() {
    for socket in [true, false] {
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            crate::web::Handler::future(|_| async {
                crate::streaming::Reply::from(Response::new(FinalStatus::OK).body(vec![7; 200_000]))
                    .write_timeout(Timeout::Off)
            }),
        );
        let (info, threads) = (ContextInfo::default(), Threads::shared());
        let mut cfg = clocked();
        cfg.transport.write_timeout = Duration::from_secs(10).into();
        let mut conn = conn(&app, cfg, &info, &threads, hand::now());
        let mut link = Script::open();
        let mut client = ClientConn::new(
            crate::h2::conn::Config::default()
                .try_stream_window(1_000_000)
                .unwrap()
                .try_connection_window(65_535)
                .unwrap(),
        );
        let _stream = client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
        if socket {
            link.room = Room::None;
        }
        link.give(said(&mut client));
        assert!(run(&mut conn, &mut link).is_pending());
        assert_eq!(conn.tcp_limit, Timeout::Off);
        if socket {
            assert!(link.stuck > 0);
        } else {
            assert_eq!(conn.engine.connection_send_window(), 0);
        }
        hand::pass(Duration::from_secs(120));
        assert!(run(&mut conn, &mut link).is_pending());
        assert_eq!(conn.streams.len(), 1);
    }
}

/// A small reply can leave the stream map before any of it reaches TCP.
/// Its override ends with that output. The next reply must make a block.
#[test]
fn a_paused_socket_resumes_and_the_next_reply_expires_despite_one_byte() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let first = AtomicBool::new(true);
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(move |_| {
            let pause = first.swap(false, Ordering::Relaxed);
            async move {
                let reply = crate::streaming::Reply::from(Response::new(FinalStatus::OK));
                if pause {
                    reply.write_timeout(Timeout::Off)
                } else {
                    reply
                }
            }
        }),
    );
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = clocked();
    cfg.transport.write_timeout = Duration::from_secs(10).into();
    let mut conn = conn(&app, cfg, &info, &threads, hand::now());
    let mut link = Script::open();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let mut ask = |link: &mut Script| {
        let _stream = client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
        link.room = Room::None;
        link.give(said(&mut client));
    };
    ask(&mut link);
    assert!(run(&mut conn, &mut link).is_pending());
    assert_eq!(conn.tcp_limit, Timeout::Off);
    hand::pass(Duration::from_secs(100));
    assert!(run(&mut conn, &mut link).is_pending());
    link.room = Room::All;
    assert!(run(&mut conn, &mut link).is_pending());
    // The system may still hold all of it.
    assert_eq!(conn.tcp_limit, Timeout::Off);
    ask(&mut link);
    assert!(run(&mut conn, &mut link).is_pending());
    assert_eq!(conn.tcp_limit, Timeout::After(Duration::from_secs(10)));
    hand::pass(Duration::from_secs(9));
    let before = link.wrote.len();
    link.byte = true;
    assert!(run(&mut conn, &mut link).is_pending());
    assert_eq!(link.wrote.len(), before + 1);
    hand::pass(Duration::from_secs(1));
    assert!(matches!(
        run(&mut conn, &mut link),
        Poll::Ready(Over { result: Err(_), .. })
    ));
}

/// The answers to its PINGs go out, but none of the reply that waits for its window.
#[test]
fn a_client_without_a_window_buys_no_time_with_pings() {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            Response::new(FinalStatus::OK).body(vec![7; 200_000])
        }),
    );
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = clocked();
    cfg.transport.write_timeout = Duration::from_secs(10).into();
    let mut conn = conn(&app, cfg, &info, &threads, hand::now());
    let mut link = Script::open();
    let mut client = ClientConn::new(
        crate::h2::conn::Config::default()
            .try_stream_window(1_000_000)
            .unwrap()
            .try_connection_window(65_535)
            .unwrap(),
    );
    let _stream = client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    link.give(said(&mut client));
    assert!(run(&mut conn, &mut link).is_pending());
    assert_eq!(conn.engine.connection_send_window(), 0);
    let ping = Frame::Ping {
        ack: false,
        payload: [7; 8],
    };
    for ends in [false, false, true] {
        hand::pass(Duration::from_secs(4));
        let before = link.wrote.len();
        let mut wire = Vec::new();
        frame::encode(&ping, 16_384, &mut wire).unwrap();
        link.give(wire);
        assert_eq!(run(&mut conn, &mut link).is_ready(), ends);
        assert!(link.wrote.len() > before, "it is answered");
    }
}

#[test]
fn a_reply_can_wait_for_its_window_without_extending_the_next_reply() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut app = App::default();
    let count = AtomicUsize::new(0);
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(move |_| {
            let n = count.fetch_add(1, Ordering::Relaxed);
            async move {
                let reply = crate::streaming::Reply::from(
                    Response::new(FinalStatus::OK).body(vec![7; 100_000]),
                );
                match n {
                    0 => reply.write_timeout(straumr_base::time::Timeout::Off),
                    1 => reply.write_timeout(Duration::from_secs(2)),
                    _ => reply,
                }
            }
        }),
    );
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut cfg = clocked();
    cfg.transport.write_timeout = Duration::from_secs(10).into();
    let mut conn = conn(&app, cfg, &info, &threads, hand::now());
    let mut link = Script::open();
    let mut client = ClientConn::new(
        crate::h2::conn::Config::default()
            .try_stream_window(65_535)
            .unwrap()
            .try_connection_window(1_000_000)
            .unwrap(),
    );
    for _ in 0..3 {
        let _stream = client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
    }
    link.give(said(&mut client));
    for (seconds, live) in [(0, 3), (2, 2), (8, 1), (30, 1)] {
        hand::pass(Duration::from_secs(seconds));
        assert!(run(&mut conn, &mut link).is_pending());
        assert_eq!(conn.streams.len(), live);
    }
}

/// Each event waits for most of the time, and all of it is taken then: by a window that opens, or
/// by a socket that has room again. One that is behind by what the system holds, or by an event
/// that is there already, has the time for a block and no more.
#[test]
fn a_client_that_takes_each_event_has_the_time_anew_for_the_next() {
    use futures_lite::StreamExt as _;
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Case {
        Window,
        Socket,
        Behind,
        Trickle,
    }
    const EVENT: usize = 150;
    for case in [Case::Window, Case::Socket, Case::Behind, Case::Trickle] {
        let (events, source) = async_channel::unbounded::<Vec<u8>>();
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            crate::web::Handler::future(move |_| {
                let source = Box::pin(source.clone()).map(Ok);
                async { crate::streaming::Reply::chunks(FinalStatus::OK, None, source) }
            }),
        );
        let (info, threads) = (ContextInfo::default(), Threads::shared());
        let mut cfg = clocked();
        cfg.silence = Timeout::Off;
        cfg.transport.write_timeout = Duration::from_secs(10).into();
        let mut conn = conn(&app, cfg, &info, &threads, hand::now());
        let mut link = Script::open();
        link.behind = case == Case::Behind;
        let by_window = matches!(case, Case::Window | Case::Trickle);
        // So that no event completes a block.
        const WINDOW: u32 = 70_000;
        let config = crate::h2::conn::Config::default().try_stream_window(WINDOW);
        let mut client = ClientConn::new(config.unwrap());
        let stream = client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
        link.give(said(&mut client));
        assert!(run(&mut conn, &mut link).is_pending());
        if by_window {
            events.try_send(vec![7; WINDOW as usize - 100]).unwrap();
            for _ in 0..8 {
                assert!(run(&mut conn, &mut link).is_pending());
            }
        }
        if case == Case::Trickle {
            events.try_send(vec![7; EVENT * 4]).unwrap();
        }
        let mut lived = 0;
        for _ in 0..4 {
            if !by_window {
                link.room = Room::None;
            }
            if case != Case::Trickle {
                events.try_send(vec![7; EVENT]).unwrap();
            }
            if run(&mut conn, &mut link).is_ready() {
                break;
            }
            hand::pass(Duration::from_secs(6));
            link.room = Room::All;
            if by_window {
                let mut more = Vec::new();
                let update = Frame::WindowUpdate {
                    stream: frame::FlowTarget::Stream(stream),
                    increment: frame::Increment::new(EVENT.try_into().unwrap()).unwrap(),
                };
                frame::encode(&update, 16_384, &mut more).unwrap();
                link.give(more);
            }
            // The answer to a PING goes out in any case.
            link.give(PING);
            if run(&mut conn, &mut link).is_ready() || !conn.has_requests() {
                break;
            }
            hand::pass(Duration::from_secs(60 * u64::from(case != Case::Trickle)));
            lived += 1;
        }
        let expected = match case {
            Case::Window | Case::Socket => 4,
            // There was room for the second one, but the third has to wait.
            Case::Behind => 2,
            Case::Trickle => 1,
        };
        assert_eq!(lived, expected, "{case:?}");
    }
}

/// The window comes as the time for it is up, and with it the reply goes on. A client is not
/// late with what has been read.
#[test]
fn a_window_that_comes_just_in_time_counts() {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            Response::new(FinalStatus::OK).body(vec![7; 200_000])
        }),
    );
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let cfg = clocked();
    // Whichever turn it comes in.
    for round in 0..ROUNDS {
        let mut conn = conn(&app, cfg.clone(), &info, &threads, hand::now());
        let mut link = Script::open();
        let window = crate::h2::conn::Config::default()
            .try_stream_window(65_535)
            .unwrap();
        let mut client = ClientConn::new(window);
        let stream = client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
        link.give(said(&mut client));
        assert!(run(&mut conn, &mut link).is_pending());
        let before = link.wrote.len();
        assert!((65_535..200_000).contains(&before));

        later(cfg.transport.write_timeout.expect("finite test budget"));
        let mut more = Vec::new();
        let update = Frame::WindowUpdate {
            stream: frame::FlowTarget::Stream(stream),
            increment: frame::Increment::new(65_535).unwrap(),
        };
        frame::encode(&update, 16_384, &mut more).unwrap();
        link.give(more);
        conn.round = round;
        assert!(run(&mut conn, &mut link).is_pending(), "{round}");
        assert!(link.wrote.len() >= before + 65_535);
    }
}

/// The socket has no room, or every call on it is interrupted.
struct Stuck<L>(L, bool);
impl<L: Link> Stuck<L> {
    fn call<T>(&self) -> Operation<T> {
        if self.1 {
            Poll::Ready(Ok(Step::Interrupted))
        } else {
            Poll::Pending
        }
    }
}
impl<L: Link> Stay for Stuck<L> {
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
    fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Operation<usize> {
        self.call()
    }
    fn poll_write(&mut self, _: &mut Context<'_>, _: &[u8]) -> Operation<usize> {
        self.call()
    }
    fn poll_flush(&mut self, _: &mut Context<'_>) -> Operation<()> {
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
    fn poll_wait(&mut self, _: &mut Context<'_>, end: Deadline) -> Poll<()> {
        if end.passed(hand::now()).unwrap_or(true) {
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
    fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Operation<usize> {
        Poll::Pending
    }
    fn poll_write(&mut self, _: &mut Context<'_>, data: &[u8]) -> Operation<usize> {
        self.1.extend_from_slice(data);
        Poll::Ready(Ok(Step::Done(data.len())))
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Operation<()> {
        self.0.poll_flush(cx)
    }
    fn poll_evicted(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_evicted(cx)
    }
    fn release(self) -> L::Left {
        self.0.release()
    }
}

/// What a [`Script`] does with output.
#[derive(Default)]
enum Room {
    #[default]
    None,
    All,
    /// The peer is gone.
    Broken,
}
/// A socket that does what the test says, and notes what the place of the connection hears. The
/// default has lost the place to somebody else, has nothing to read and no room.
#[derive(Default)]
struct Script {
    life: crate::life::Life,
    /// One for each read. Behind them there is nothing yet. An empty one is the end.
    reads: VecDeque<io::Result<Vec<u8>>>,
    room: Room,
    wrote: Vec<u8>,
    /// Permit exactly one byte even if the socket otherwise has no room.
    byte: bool,
    /// How many writes found no room.
    stuck: usize,
    /// The system has yet to send some of what was written.
    behind: bool,
}
impl Script {
    /// It has its place, and room for everything.
    fn open() -> Self {
        Self {
            life: crate::life::Life::script(true, false),
            room: Room::All,
            ..Self::default()
        }
    }
    fn give(&mut self, input: impl Into<Vec<u8>>) {
        self.reads.push_back(Ok(input.into()));
    }
    fn room<T>(&mut self, all: T) -> Operation<T> {
        match self.room {
            Room::None => {
                self.stuck += 1;
                Poll::Pending
            }
            Room::All => Poll::Ready(Ok(Step::Done(all))),
            Room::Broken => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}
impl crate::streaming::drive::Sources for Script {
    fn patience(&self) -> crate::streaming::quiet::Terms {
        None
    }
    type Inline = std::convert::Infallible;
}
impl Wire for Script {
    type Http2 = std::convert::Infallible;
    async fn multiplex(self, never: Self::Http2, _: Start<'_>) -> Result<(), Failed> {
        match never {}
    }
    type Handoff = std::convert::Infallible;
    fn takes(
        &self,
        upgrade: crate::streaming::Upgrade,
    ) -> Result<Self::Handoff, crate::streaming::Upgrade> {
        Err(upgrade)
    }
    fn life(&self) -> &crate::life::Life {
        &self.life
    }
    async fn read(&mut self, _: &mut [u8], _: crate::time::Wait) -> Transfer<usize> {
        Ok(0)
    }
    async fn write(&mut self, _: &[u8], _: &mut crate::blocking::WriteLimit) -> Transfer<()> {
        Ok(())
    }
    async fn close(&mut self, _: Goodbye) -> Result<(), Failed> {
        Ok(())
    }
}
impl Stay for Script {
    fn poll_wait(&mut self, _: &mut Context<'_>, _: Deadline) -> Poll<()> {
        Poll::Pending
    }
    fn poll_stop(&mut self, _: &mut Context<'_>) -> Poll<()> {
        if self.life.stopping() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}
impl Link for Script {
    type Wire = Self;
    type Left = Self;
    fn wire(&mut self) -> &mut Self {
        self
    }
    fn poll_read(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Operation<usize> {
        let Some(read) = self.reads.pop_front() else {
            return Poll::Pending;
        };
        Poll::Ready(crate::time::step(read.map(|input| {
            buf[..input.len()].copy_from_slice(&input);
            input.len()
        })))
    }
    fn poll_write(&mut self, _: &mut Context<'_>, data: &[u8]) -> Operation<usize> {
        if std::mem::take(&mut self.byte) {
            self.wrote.push(data[0]);
            return Poll::Ready(Ok(Step::Done(1)));
        }
        let wrote = self.room(data.len());
        if let Poll::Ready(Ok(_)) = wrote {
            self.wrote.extend_from_slice(data);
        }
        wrote
    }
    fn poll_flush(&mut self, _: &mut Context<'_>) -> Operation<()> {
        self.room(())
    }
    fn has_left(&self) -> bool {
        !self.behind
    }
    fn poll_evicted(&mut self, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
    fn release(self) -> Self {
        self
    }
}
/// As often as it goes on by itself.
fn run(conn: &mut Conn<'_>, link: &mut Script) -> Poll<Over> {
    conn.poll(link, &mut Context::from_waker(Waker::noop()), Conn::turn)
}
/// The bytes that the client has to say now.
fn said(client: &mut ClientConn) -> Vec<u8> {
    let wire = client.output().to_vec();
    client.consume_output(client.output().len()).unwrap();
    wire
}
const PING: [u8; 17] = [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
/// DATA on stream zero.
const BROKEN: [u8; 10] = [0, 0, 1, 0, 0, 0, 0, 0, 0, 9];

/// Writes are accepted into a transport buffer but have not reached the socket.
struct Buffered<L>(L);
impl<L: Link> Stay for Buffered<L> {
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
    fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Operation<usize> {
        Poll::Pending
    }
    fn poll_write(&mut self, _: &mut Context<'_>, data: &[u8]) -> Operation<usize> {
        Poll::Ready(Ok(Step::Done(data.len())))
    }
    fn poll_flush(&mut self, _: &mut Context<'_>) -> Operation<()> {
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
        cfg.transport.write_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
        let mut conn = conn(&app, cfg.clone(), &info, &threads, Reading::system());
        if oversized {
            conn.engine = ServerConn::new(
                crate::h2::conn::Config::default()
                    .try_max_header_list_size(64)
                    .unwrap(),
            );
        }
        let mut client = ClientConn::new(crate::h2::conn::Config::default());
        client
            .send_request(&parts(Method::GET), AfterHeaders::End)
            .unwrap();
        conn.input = client.output().to_vec().into();
        let mut link = Buffered(crate::streaming::drive::memory_link());
        digest(&mut conn, &mut link);
        conn.fill();
        while conn.hear(&cx) {
            conn.fill();
        }
        assert!(conn.engine.reply_end() > OutputEnd::default());
        assert_eq!(conn.phase(), Phase::Response);
        conn.write(&mut link, &mut cx).unwrap();
        assert!(conn.engine.output().is_empty());
        assert!(conn.engine.flush_pending());
        conn.heads(&mut link, &mut cx, Reading::system()).unwrap();
        assert!(conn.idle.is_none());
        let Turn::Over(Over {
            result: Err(failed),
            ..
        }) = conn.settle(&mut link, &mut cx)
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
fn later(time: Duration) -> Reading {
    hand::pass(time);
    hand::now()
}
fn digest(conn: &mut Conn<'_>, link: &mut impl Link) {
    let mut cx = Context::from_waker(Waker::noop());
    conn.digest(link, &mut cx).unwrap();
}
fn heads(conn: &mut Conn<'_>, link: &mut impl Link, now: Reading) -> Option<Deadline> {
    conn.heads(link, &mut Context::from_waker(Waker::noop()), now)
}
fn settle(conn: &mut Conn<'_>, link: &mut impl Link) -> Turn<Over> {
    conn.settle(link, &mut Context::from_waker(Waker::noop()))
}
/// Take `input`, and answer all there is of it.
fn answer(conn: &mut Conn<'_>, link: &mut impl Link, input: &[u8]) {
    let mut cx = Context::from_waker(Waker::noop());
    conn.input = input.to_vec().into();
    digest(conn, link);
    conn.fill();
    while conn.hear(&cx) {
        conn.fill();
    }
    conn.write(link, &mut cx).unwrap();
}

/// Everything that has been said, as the client reads it: the statuses and resets. What
/// it answers can only be to what the client has sent by then.
fn read(client: &mut ClientConn, mut wire: &[u8]) -> Vec<(u32, Result<u16, ErrorCode>)> {
    client.consume_output(client.output().len()).unwrap();
    let mut seen = Vec::new();
    while !wire.is_empty() {
        wire = &wire[client.feed(wire)..];
        while let Some(event) = client.poll().unwrap() {
            match event {
                Event::Response { stream, status, .. } => {
                    seen.push((stream.value(), Ok(status.status.as_u16())));
                }
                Event::Reset { stream, outcome } => {
                    if let ResetCause::Peer(code) = outcome.cause() {
                        seen.push((stream.value(), Err(code)));
                    }
                }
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
    assert_eq!(limits.get_message_limits().max_body(), BodyLimit(123));
    assert_eq!(limits.get_max_header_block(), 100_000);
    assert_eq!(limits.get_max_unread_answers(), 3210);
    assert!(!limits.get_auto_release());
    assert!(!limits.get_connect_protocol());
    assert_eq!(limits.get_max_output(), crate::tuning::streaming::OUTPUT);
}

/// The streams that the DATA in the output is of, which is taken away.
fn served(conn: &mut Conn<'_>) -> Vec<u32> {
    let wire = conn.engine.output().to_vec();
    conn.engine.consume_output(wire.len()).unwrap();
    let (mut rest, mut all) = (&wire[..], Vec::new());
    while let Some((&[a, b, c, kind, _, stream @ ..], more)) = rest.split_first_chunk::<9>() {
        if kind == 0 {
            all.push(u32::from_be_bytes(stream));
        }
        let length = u32::from_be_bytes([0, a, b, c]);
        rest = &more[usize::try_from(length).unwrap()..];
    }
    all
}

#[test]
fn the_urgent_go_first_and_equals_take_turns() {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            let head = FinalStatus::OK;
            crate::streaming::Reply::chunks(
                head,
                None,
                futures_lite::stream::pending::<io::Result<&[u8]>>(),
            )
        }),
    );
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    let mut link = Script::open();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let urgent = [HeaderField::new(b"priority", b"u=1")];
    for fields in [&[][..], &[], &[], &[], &[], &urgent] {
        let parts = RequestParts {
            fields,
            ..parts(Method::GET)
        };
        client.send_request(&parts, AfterHeaders::End).unwrap();
    }
    answer(&mut conn, &mut link, &said(&mut client));
    assert!(served(&mut conn).is_empty());
    let give = |conn: &mut Conn<'_>, stream: u32, n| {
        let stream = StreamId::new(stream).unwrap();
        let block = vec![1; n];
        conn.streams.get_mut(&stream).unwrap().block = block;
        conn.streams.get_mut(&stream).unwrap().at = 0;
    };

    // There is no room for more than four of them at a time.
    conn.turns[3] = StreamId::new(3);
    for stream in [1, 3, 5, 7, 9, 11] {
        give(&mut conn, stream, BLOCK);
    }
    assert!(conn.fill());
    assert_eq!(conn.turns[3], StreamId::new(9));
    // Nothing is looked at while there is none.
    assert!(!conn.fill());
    assert_eq!(served(&mut conn), [11, 5, 7, 9]);
    for stream in [5, 7, 9] {
        give(&mut conn, stream, BLOCK);
    }
    assert!(conn.fill());
    assert_eq!(served(&mut conn), [1, 3, 5, 7]);

    // One that has more at once goes behind the others.
    give(&mut conn, 9, 0);
    for stream in [1, 3, 11] {
        give(&mut conn, stream, 5);
        let part = Part {
            block: vec![2; 5],
            ..Part::default()
        };
        assert!(
            block_on(
                conn.streams[&StreamId::new(stream).unwrap()]
                    .request
                    .mail
                    .publish(part)
            )
            .is_ok()
        );
    }
    assert!(conn.fill());
    assert_eq!(served(&mut conn), [11, 11, 1, 3, 1, 3]);
}

/// Whatever a connection waits for, and whatever it has said before.
#[test]
fn a_connection_that_waits_has_no_block_for_input() {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            let pieces = futures_lite::stream::pending::<io::Result<&[u8]>>();
            crate::streaming::Reply::chunks(FinalStatus::OK, None, pieces)
        }),
    );
    let (info, threads) = (ContextInfo::default(), Threads::shared());
    let mut conn = conn(&app, clocked(), &info, &threads, hand::now());
    let mut link = Script::open();
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let hello = said(&mut client);
    client
        .send_request(&parts(Method::GET), AfterHeaders::End)
        .unwrap();
    let get = said(&mut client);
    let mut shared = None;
    for input in [&hello[..], &PING, &get, &PING, &[]] {
        if !input.is_empty() {
            link.give(input);
        }
        assert!(run(&mut conn, &mut link).is_pending());
        assert_eq!(conn.input.block.capacity(), 0);
        // The next connection of the thread gets the same, and nothing of this one with it.
        let block = READ_INTO.take();
        assert_eq!(block, [0; BLOCK]);
        assert_eq!(block.as_ptr(), *shared.get_or_insert(block.as_ptr()));
        READ_INTO.set(block);
    }
    assert_eq!(conn.streams.len(), 1);
    // There is nothing more to read behind the end of it.
    link.give([]);
    assert!(run(&mut conn, &mut link).is_pending());
    assert_eq!(conn.input.block.capacity(), 0);
}

/// What the engine has no room for stays with its connection, and is not wiped or lent.
#[test]
fn input_that_is_left_keeps_its_block() {
    let mut input = Input::default();
    input.room()[..3].copy_from_slice(b"abc");
    input.came(3);
    input.take(1);
    input.release();
    assert_eq!(input.rest(), b"bc");
    let mut other = Input::default();
    other.room()[0] = b'x';
    other.came(1);
    assert_eq!(input.rest(), b"bc");
    for input in [&mut input, &mut other] {
        input.take(input.rest().len());
        input.release();
        assert_eq!(input.block.capacity(), 0);
    }
    assert_eq!(READ_INTO.take(), [0; BLOCK]);
    // What another driver has read is as long as it is.
    let mut leftover = Input::from(b"abc".to_vec());
    leftover.take(3);
    leftover.release();
    assert_eq!(READ_INTO.take().capacity(), 0);
}

#[cfg(test)]
use crate::web::App;

use crate::web::Request;
