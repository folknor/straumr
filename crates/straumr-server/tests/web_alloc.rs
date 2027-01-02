//! Allocation proofs for the web layer, with a counting global allocator.
//!
//! Each test pins a buffer the web layer reuses rather than allocating per
//! request, so a change that brings the allocation back fails here. The
//! counters are per thread.

use straumr_server::BLOCK;
use straumr_test_base::{Counting, measure};
#[cfg(all(feature = "tokio", feature = "h2"))]
use straumr_test_server::bind;
#[cfg(all(feature = "tokio", feature = "h2"))]
use straumr_test_server::dial;

/// A block of an upload, as `a_packet_goes_back_to_be_filled_again` sends it.
const PACKET: usize = 512;

#[global_allocator]
static GLOBAL: Counting = Counting;

#[cfg(feature = "compression")]
mod compression {
    use super::measure;
    use futures_lite::{AsyncReadExt, future::block_on};
    use straumr_http_core::h1::{ServerConn, ServerEvent};
    use straumr_server::{OwnedRequestHead, web::Reply};

    fn head(coding: &str) -> OwnedRequestHead {
        let mut c = ServerConn::new();
        let msg = format!("GET / HTTP/1.1\r\nHost: example\r\nAccept-Encoding: {coding}\r\n\r\n");
        assert_eq!(c.feed(msg.as_bytes()), msg.len());
        let Ok(ServerEvent::Request(h)) = c.poll() else {
            panic!("no request")
        };
        h.to_owned()
    }

    fn compress(h: &OwnedRequestHead, data: &[u8], take: Option<usize>) -> Vec<u8> {
        let reply = Reply::stream(
            straumr_server::FinalStatus::OK,
            Some(data.len() as u64),
            futures_lite::io::Cursor::new(data.to_vec()),
        )
        .compress(&h.view());
        let mut out = Vec::with_capacity(64 * 1024);
        let mut reader = reply.into_reader().unwrap();
        match take {
            None => {
                block_on(reader.read_to_end(&mut out)).unwrap();
            }
            Some(n) => {
                out.resize(n, 0);
                block_on(reader.read_exact(&mut out)).unwrap();
            }
        }
        out
    }

    /// A compressed response takes a spare encoder and gives it back: the second one
    /// allocates none of the window, hash or
    /// symbol tables, and its output is byte for byte the first one's, even
    /// after an encoder was abandoned half way, and on another thread.
    #[test]
    fn test_compressed_responses_reuse_their_encoder() {
        // More than a block of either, so that something comes out before the end.
        let data = b"{\"name\":\"tile\",\"zoom\":12,\"x\":2047,\"y\":1361}\n".repeat(3100);
        for coding in ["gzip", "zstd"] {
            let h = head(coding);
            let (first, cold) = measure(|| compress(&h, &data, None));
            let _ = compress(&h, &data, Some(8));
            let again = || measure(|| compress(&h, &data, None));
            let (second, warm) = std::thread::scope(|s| s.spawn(again).join().unwrap());
            assert_eq!(first, second, "{coding}: reused encoder changed the output");
            assert!(first.len() < data.len() / 10, "{coding}: not compressed");
            // The data copy, the output buffer and the reply are what is left.
            let floor = 2 * data.len() + 64 * 1024;
            assert!(
                cold.peak_bytes > floor + 64 * 1024,
                "{coding}: a new encoder should cost its tables ({cold:?})"
            );
            assert!(
                warm.peak_bytes <= floor + 16 * 1024,
                "{coding}: the encoder was allocated again ({warm:?}, cold {cold:?})"
            );
        }
    }
}

mod drive {
    use super::{BLOCK, measure};
    use futures_lite::{future::block_on, io::Cursor};
    use straumr_server::{
        BodyLimit, Response,
        web::{App, Config, Reply},
    };

    /// A streamed reply goes through a 16 KiB block. Nothing of that is left once the server
    /// waits for the next request, nor after whatever comes that is none.
    #[cfg(feature = "tokio")]
    #[test]
    fn a_connection_that_waits_has_let_go_of_its_buffers() {
        use futures_lite::future::poll_once;
        use straumr_server::{
            FinalStatus, Method,
            web::runtime::{Opening, serve_connection},
        };
        use straumr_test_base::live_bytes as live;
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::stream(FinalStatus::OK, Some(2), Cursor::new(b"ok"))
            }),
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let get = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        for retained in [0, 1024, 1 << 20] {
            let cfg = || Config {
                idle_buffer_bytes: retained,
                ..Config::default()
            };
            let serve = |stream| {
                serve_connection(
                    Opening::new(cfg()).cleartext(stream),
                    &app,
                    Default::default(),
                    Default::default(),
                )
            };
            let check = async {
                // The thread keeps the buffers of this one for the other.
                let (mut early, server) = duplex(4096);
                let mut first = std::pin::pin!(serve(server));
                early.write_all(get).await.unwrap();
                assert!(poll_once(&mut first).await.is_none());

                let (mut peer, server) = duplex(4096);
                let mut serving = std::pin::pin!(serve(server));
                assert!(poll_once(&mut serving).await.is_none());
                let before = live();
                peer.write_all(get).await.unwrap();
                assert!(poll_once(&mut serving).await.is_none());
                let kept = live().saturating_sub(before);
                if retained > BLOCK {
                    assert!(kept > BLOCK, "{kept}");
                } else {
                    // The reply is still in the pipe, and each buffer may be as large as allowed.
                    assert!(kept < 1024 + 3 * retained, "{kept} of {retained}");
                }
                // The lone CR must survive that.
                for bytes in [b"\r\n".as_slice(), b"\r", b"\n"] {
                    peer.write_all(bytes).await.unwrap();
                    assert!(poll_once(&mut serving).await.is_none());
                    assert!(live() <= before + kept + 1024);
                }
                peer.write_all(get).await.unwrap();
                peer.shutdown().await.unwrap();
                assert!(serving.await.unwrap().is_none());
                let mut replies = String::new();
                peer.read_to_string(&mut replies).await.unwrap();
                assert_eq!(replies.matches("HTTP/1.1 200 OK").count(), 2, "{replies}");
            };
            measure(|| rt.block_on(check));
        }
    }

    /// A busy connection waits for a moment between any two requests. The buffers of a streamed
    /// reply are not made again for each of them.
    #[cfg(feature = "tokio")]
    #[test]
    fn a_connection_that_waits_for_a_moment_gets_its_buffers_back() {
        use futures_lite::future::poll_once;
        use straumr_server::{
            FinalStatus, Method,
            web::runtime::{Opening, serve_connection},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

        static BODY: [u8; BLOCK] = [b'a'; BLOCK];
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::stream(FinalStatus::OK, None, Cursor::new(&BODY))
            }),
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let run = |requests: usize| {
            let (mut peer, server) = duplex(2 * BLOCK);
            let mut got = vec![0; 2 * BLOCK];
            let work = async {
                let mut serving = std::pin::pin!(serve_connection(
                    Opening::new(Config::default()).cleartext(server),
                    &app,
                    Default::default(),
                    Default::default()
                ));
                for _ in 0..requests {
                    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                        .await
                        .unwrap();
                    let mut n = 0;
                    while !got[..n].ends_with(b"\r\n0\r\n\r\n") {
                        assert!(poll_once(&mut serving).await.is_none());
                        if let Some(read) = poll_once(peer.read(&mut got[n..])).await {
                            n += read.unwrap();
                        }
                        tokio::task::yield_now().await;
                    }
                    assert!(n > BLOCK);
                    // It finds that there is nothing more to read.
                    assert!(poll_once(&mut serving).await.is_none());
                }
            };
            measure(|| rt.block_on(work)).1.at_least(BLOCK)
        };
        assert!(run(1) > 0, "no block allocations observed");
        assert_eq!(run(40), run(10));
    }

    /// On HTTP/2 as well, also after a client that asks for nothing has said something.
    #[cfg(feature = "tokio")]
    #[test]
    #[cfg(feature = "h2")]
    fn an_idle_http2_connection_has_let_go_of_its_buffers() {
        use futures_lite::future::poll_once;
        use straumr_http_core::{
            Authority, OriginForm, Scheme,
            h2::conn::{ClientConn, Config as Engine, Probe, RequestMarks, RequestParts},
        };
        use straumr_server::{
            FinalStatus, Method,
            web::Http2,
            web::runtime::{Opening, serve_connection},
        };
        use straumr_test_base::live_bytes as live;
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Response::new(FinalStatus::OK).body(vec![b'a'; 3 * BLOCK])
            }),
        );
        let cfg = Config {
            http2: Some(Http2::default().with_prior_knowledge(true)),
            idle_buffer_bytes: 0,
            ..Config::default()
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let check = async {
            let (mut peer, server) = duplex(8 * BLOCK);
            let mut serving = Box::pin(serve_connection(
                Opening::new(cfg).cleartext(server),
                &app,
                Default::default(),
                Default::default(),
            ));
            let mut client = ClientConn::new(Engine::default());
            let mut wire = vec![0; 8 * BLOCK];
            let mut exchange = async |client: &mut ClientConn| {
                peer.write_all(client.output()).await.unwrap();
                client.consume_output(client.output().len()).unwrap();
                assert!(poll_once(&mut serving).await.is_none());
                let mut all = 0;
                while let Some(read) = poll_once(peer.read(&mut wire)).await {
                    let n = read.unwrap();
                    all += n;
                    let mut rest = &wire[..n];
                    while !rest.is_empty() {
                        rest = &rest[client.feed(rest)..];
                        while client.poll().unwrap().is_some() {}
                    }
                    assert!(poll_once(&mut serving).await.is_none());
                }
                all
            };
            let get = RequestParts {
                target: straumr_http_core::h2::conn::RequestTarget::origin(
                    Method::GET,
                    Scheme::Http,
                    Authority::parse("a").unwrap(),
                    OriginForm::parse("/").unwrap(),
                )
                .unwrap(),
                fields: &[],
                marks: RequestMarks::default(),
            };
            let mut held = Vec::new();
            for asks in [true, true, false, false, true] {
                if asks {
                    client
                        .send_request(&get, straumr_http_core::h2::conn::AfterHeaders::End)
                        .unwrap();
                } else {
                    assert_eq!(client.ping(), Probe::Queued);
                }
                let came = exchange(&mut client).await;
                assert_eq!(came > 3 * BLOCK, asks, "{came}");
                // The server hears of the windows that this has opened.
                exchange(&mut client).await;
                client.shrink_idle_above(0);
                held.push(live());
            }
            let (first, rest) = held.split_first().unwrap();
            for later in rest {
                assert!(later.abs_diff(*first) < 1024, "{held:?}");
            }
            // The client and the pipe have buffers too, and stay. This is the server's part, and
            // most of it are the futures.
            let before = live();
            drop(serving);
            let part = before - live();
            assert!(part < BLOCK, "{part}");
            drop(peer);
        };
        measure(|| rt.block_on(check));
    }

    /// What the futures of a connection and of a request take up. An argument that is stored
    /// twice, or something rare that every connection has room for, is not seen anywhere else.
    #[cfg(feature = "tokio")]
    #[test]
    #[cfg(feature = "h2")]
    fn connections_and_requests_of_the_tokio_server_are_small() {
        use crate::{bind::Loopback as _, dial::Dial as _};
        use straumr_http_core::{
            Authority, OriginForm, Scheme,
            h2::conn::{ClientConn, Config as Engine, RequestMarks, RequestParts},
        };
        use straumr_server::{FinalStatus, Method, web::Http2, web::runtime::Server};
        use straumr_test_base::live_bytes as live;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        fn get(client: &mut ClientConn) -> Vec<u8> {
            let get = RequestParts {
                target: straumr_http_core::h2::conn::RequestTarget::origin(
                    Method::GET,
                    Scheme::Http,
                    Authority::parse("a").unwrap(),
                    OriginForm::parse("/").unwrap(),
                )
                .unwrap(),
                fields: &[],
                marks: RequestMarks::default(),
            };
            client
                .send_request(&get, straumr_http_core::h2::conn::AfterHeaders::End)
                .unwrap();
            let wire = client.output().to_vec();
            client.consume_output(wire.len()).unwrap();
            wire
        }
        // The heap of the thread after so many requests on each of so many connections.
        let run = |h2: bool, connections: usize, requests: usize, retained: usize| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let ((idle, peers, stop, serving), allocations) = measure(|| {
                rt.block_on(async {
                    let mut app = App::default();
                    app.routes.add(
                        Method::GET,
                        "/",
                        BodyLimit(0),
                        straumr_server::web::Handler::future(|_| async {
                            Response::new(FinalStatus::OK).body("ok")
                        }),
                    );
                    let mut server = Server::new(app);
                    server.config.http2 = Some(Http2::default().with_prior_knowledge(h2));
                    server.config.idle_buffer_bytes = retained;
                    let listener = TcpListener::loopback();
                    let address = listener.local_addr().unwrap();
                    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
                    let stats = server.stats();
                    let serving = tokio::spawn(server.tcp(listener, async { drop(stopped.await) }));
                    let mut peers = Vec::with_capacity(connections);
                    for _ in 0..connections {
                        let mut peer = TcpStream::dial(address).await.unwrap();
                        let mut client = ClientConn::new(Engine::default());
                        for _ in 0..requests {
                            let asked = if h2 {
                                get(&mut client)
                            } else {
                                b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec()
                            };
                            peer.write_all(&asked).await.unwrap();
                            // The content is what comes last.
                            let (mut buf, mut n) = ([0; 512], 0);
                            while !buf[..n].ends_with(b"ok") {
                                let more = peer.read(&mut buf[n..]).await.unwrap();
                                assert!(more > 0);
                                n += more;
                            }
                        }
                        peers.push(peer);
                    }
                    straumr_test_wait::eventually_async("all connections idle", async || {
                        let now = stats.connections();
                        usize::try_from(now.open).unwrap() == connections && now.idle == now.open
                    })
                    .await;
                    (live(), peers, stop, serving)
                })
            });
            // A clean HTTP/2 goodbye allocates a close future. A reset can
            // skip it. Neither is part of serving the requests.
            drop(peers);
            drop(stop);
            rt.block_on(serving).unwrap().unwrap();
            (idle, allocations)
        };
        for (h2, most) in [(false, 8 << 10), (true, 11 << 10)] {
            let (few, _) = run(h2, 1, 2, 0);
            let (many, _) = run(h2, 65, 2, 0);
            let each = (many - few) / 64;
            assert!(each <= most, "{each} bytes for each connection, {h2}");
            // The buffers stay here, so what is left is the futures.
            let (_, few) = run(h2, 1, 10, 1 << 20);
            let (_, many) = run(h2, 1, 40, 1 << 20);
            let more = |bytes| many.at_least(bytes) - few.at_least(bytes);
            assert_eq!(more(4096), 0, "{h2}: {few:?}, {many:?}");
            assert!(more(2048) <= 30, "{h2}: {few:?}, {many:?}");
        }
    }

    /// Uploads of 64 bytes in chunks of this many, echoed back as a streamed
    /// reply.
    fn requests(n: usize, chunk: usize) -> Vec<u8> {
        let body = "ab".repeat(32);
        let mut chunks = String::new();
        for part in body.as_bytes().chunks(chunk) {
            let part = std::str::from_utf8(part).unwrap();
            chunks.push_str(&format!("{chunk}\r\n{part}\r\n"));
        }
        let one = format!(
            "POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n{chunks}0\r\n\r\n"
        );
        one.repeat(n).into_bytes()
    }

    /// A connection keeps its response buffers, the wire bytes and the block a
    /// streamed reply is read through, from one request to the next. A whole
    /// block needs both at full size, which tells them from the futures of a
    /// request: those are allocated for each, and are smaller.
    #[test]
    fn a_connection_reuses_its_response_buffers() {
        static BODY: [u8; BLOCK] = [b'a'; BLOCK];
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                let response = straumr_server::Head::new(straumr_server::FinalStatus::OK);
                Reply::stream(response, None, Cursor::new(&BODY))
            }),
        );
        let run = |n: usize| {
            let input = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".repeat(n);
            let (out, m) = measure(|| block_on(app.exchange(&input, Config::default())));
            let out = String::from_utf8(out.unwrap()).unwrap();
            assert_eq!(out.matches("HTTP/1.1 200").count(), n);
            assert!(out.len() > n * BLOCK);
            m
        };
        // The thread keeps the buffers of the first one for the others.
        run(1);
        let (few, many) = (run(10), run(40));
        assert!(few.at_least(BLOCK) > 0, "no block allocations observed");
        // The output collected here has to double twice more.
        let more = many.at_least(BLOCK) - few.at_least(BLOCK);
        assert!(
            more < 4,
            "{more} more for 30 more replies ({few:?}, {many:?})"
        );
    }

    /// Neither a list for each request nor the layers of others.
    #[test]
    fn a_route_pays_for_its_own_layers_alone() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use straumr_server::{FinalStatus, Method, web::Routes};
        let ran = Arc::new(AtomicUsize::new(0));
        let run = |app_wide: usize, own: usize, others: usize| {
            let handler = |_| async { Response::new(FinalStatus::OK) };
            let mut app = App::default();
            for _ in 0..app_wide {
                let ran = Arc::clone(&ran);
                app.routes.layer(move |req, next| {
                    ran.fetch_add(1, Ordering::Relaxed);
                    next.run(req)
                });
            }
            for (path, layers) in [("/", own), ("/other", others)] {
                let mut set = Routes::default();
                for _ in 0..layers {
                    let ran = Arc::clone(&ran);
                    set.layer(move |req, next| {
                        ran.fetch_add(1, Ordering::Relaxed);
                        next.run(req)
                    });
                }
                set.add(
                    Method::GET,
                    "/",
                    BodyLimit(0),
                    straumr_server::web::Handler::future(handler),
                );
                app.routes.mount(path, set);
            }
            let input = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".repeat(10);
            let (out, m) = measure(|| block_on(app.exchange(&input, Config::default())));
            let out = String::from_utf8(out.unwrap()).unwrap();
            assert_eq!(out.matches("HTTP/1.1 200").count(), 10);
            assert_eq!(ran.swap(0, Ordering::Relaxed), 10 * (app_wide + own));
            m.requests()
        };
        // The first one also pays for what the thread keeps.
        run(0, 0, 0);
        let bare = run(0, 0, 0);
        assert_eq!(run(0, 0, 8), bare);
        // The task of each and nothing else, wherever it is registered.
        let one = run(0, 1, 0) - bare;
        assert_eq!(one % 10, 0);
        for (app_wide, own) in [(1, 0), (8, 0), (0, 8), (3, 4)] {
            assert_eq!(run(app_wide, own, 0) - bare, (app_wide + own) * one);
        }
    }

    /// The chunks of an upload that arrive together cost nothing each.
    #[test]
    fn chunks_that_arrive_together_are_joined() {
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::POST,
            "/echo",
            BodyLimit(1 << 20),
            straumr_server::web::Handler::future(|r| async move {
                let data = r.body().collect(BodyLimit(128)).await.unwrap();
                Reply::stream(straumr_server::FinalStatus::OK, None, Cursor::new(data))
            }),
        );
        let run = |n: usize, chunk: usize| {
            let input = requests(n, chunk);
            let (out, m) = measure(|| block_on(app.exchange(&input, Config::default())));
            let out = String::from_utf8(out.unwrap()).unwrap();
            assert_eq!(out.matches("HTTP/1.1 200").count(), n, "{out}");
            assert_eq!(out.matches(&"ab".repeat(32)).count(), n);
            m
        };
        let few = run(10, 2);
        let many = run(40, 2);
        let allocations = (many.requests() - few.requests()) / 30;
        // What a request and its streamed reply cost whatever the chunks, the box
        // of the stream that keeps every other reply small included.
        // On Apple's systems the standard library also allocates every mutex
        // when it is first locked, which no change here can help.
        let most = if cfg!(target_vendor = "apple") {
            48
        } else {
            33
        };
        assert!(
            allocations < most,
            "{allocations} allocator requests per HTTP request ({few:?}, {many:?})"
        );
        // The same requests in twice as many chunks, 32 more for each.
        let split = run(40, 1);
        let more = split.requests().saturating_sub(many.requests()) / 40;
        assert!(
            more < 4,
            "{more} more allocator requests for 32 more chunks ({many:?}, {split:?})"
        );
    }

    /// Hands its driver one chunk of an upload for each read, or what there is
    /// room for.
    struct Chunks {
        input: std::collections::VecDeque<Vec<u8>>,
        output: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
    }
    impl straumr_server::blocking::Stream for Chunks {
        fn write_policy(&self) -> straumr_server::blocking::WritePolicy {
            straumr_server::blocking::WritePolicy::Whole
        }
        fn has_left(&self) -> bool {
            true
        }
        fn read_within(
            &mut self,
            buf: &mut [u8],
            _: Wait,
            _: straumr_server::blocking::Bounds<'_>,
        ) -> std::io::Result<usize> {
            let Some(next) = self.input.front_mut() else {
                return Ok(0);
            };
            let n = std::io::Read::read(&mut next.as_slice(), buf)?;
            next.drain(..n);
            if next.is_empty() {
                self.input.pop_front();
            }
            Ok(n)
        }
        fn write_within(
            &mut self,
            data: &[u8],
            _: straumr_server::blocking::Bounds<'_>,
        ) -> std::io::Result<usize> {
            self.output.borrow_mut().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush_within(&mut self, _: straumr_server::blocking::Bounds<'_>) -> std::io::Result<()> {
            Ok(())
        }
        fn finish_writing(
            &mut self,
            _: straumr_server::blocking::Bounds<'_>,
        ) -> std::io::Result<()> {
            Ok(())
        }
    }
    type Wait = std::time::Duration;

    /// What the application holds for all replies is not copied for one, also not
    /// behind a filter, but for the block that is under way.
    #[test]
    fn a_reply_of_shared_bytes_copies_no_body() {
        use straumr_server::{Bytes, FinalStatus, Method, web::BodyFilter};
        const LEN: usize = 8 * BLOCK + 3;
        struct Same;
        impl BodyFilter for Same {
            fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> std::io::Result<()> {
                out.extend_from_slice(data);
                Ok(())
            }
        }
        let content: Vec<u8> = (0..=250).cycle().take(LEN + 1).collect();
        let shared = Bytes::from_owner(std::sync::Arc::<[u8]>::from(content.as_slice())).slice(1..);
        for filtered in [false, true] {
            let mut app = App::default();
            let shared = shared.clone();
            app.routes.add(
                Method::GET,
                "/",
                BodyLimit(0),
                straumr_server::web::Handler::future(move |_| {
                    let reply = Reply::from(Response::new(FinalStatus::OK).body(shared.clone()));
                    let bytes = reply.body_bytes().unwrap();
                    assert!(std::ptr::eq(bytes, &*shared));
                    std::future::ready(if filtered {
                        reply.filter_body(Same)
                    } else {
                        reply
                    })
                }),
            );
            let output = std::rc::Rc::new(std::cell::RefCell::new(Vec::with_capacity(2 * LEN)));
            let stream = Chunks {
                input: [b"GET / HTTP/1.0\r\nHost: a\r\n\r\n".to_vec()].into(),
                output: std::rc::Rc::clone(&output),
            };
            let (done, m) = measure(|| {
                let info = straumr_server::web::ContextInfo::default();
                let (cfg, own) = (Config::default(), Default::default());
                let served = straumr_server::web::serve_connection(stream, &app, cfg, info, own);
                served.map(|upgraded| upgraded.is_none())
            });
            assert!(done.unwrap());
            let output = output.borrow();
            let end = output.windows(4).position(|at| at == b"\r\n\r\n").unwrap() + 4;
            let (head, body) = output.split_at(end);
            let head = std::str::from_utf8(head).unwrap();
            assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
            let length = format!("content-length: {LEN}\r\n");
            assert_eq!(head.contains(&length), !filtered, "{head}");
            assert!(body == &content[1..], "filtered={filtered}");
            assert_eq!(m.at_least(8 * BLOCK), 0, "filtered={filtered}: {m:?}");
        }
    }

    /// An upload arrives in packets, and the one the handler has emptied
    /// takes the next.
    #[test]
    fn a_packet_goes_back_to_be_filled_again() {
        use super::PACKET;
        use futures_lite::AsyncReadExt;
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::POST,
            "/",
            BodyLimit(1 << 20),
            straumr_server::web::Handler::future(|mut r| async move {
                let mut buf = [0; PACKET + 1];
                let (mut total, mut whole) = (0, 0);
                loop {
                    let n = r.reader().read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    // Joined with the next, one packet would do for many.
                    let chunk = total / PACKET;
                    assert!(n <= PACKET - total % PACKET);
                    whole += usize::from(n == PACKET);
                    assert!(buf[..n].iter().all(|byte| usize::from(*byte) == chunk));
                    total += n;
                }
                let chunks = format!("{:03} {whole:03}", total / PACKET);
                assert_eq!(total % PACKET, 0);
                Response::text(straumr_server::FinalStatus::OK, &chunks)
            }),
        );
        let run = |packets: u8| {
            let head = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
            let mut input = std::collections::VecDeque::from([head.to_vec()]);
            for packet in 0..packets {
                let mut chunk = format!("{PACKET:x}\r\n").into_bytes();
                chunk.extend([packet; PACKET]);
                chunk.extend(b"\r\n");
                input.push_back(chunk);
            }
            input.push_back(b"0\r\n\r\n".to_vec());
            let output = std::rc::Rc::default();
            let stream = Chunks {
                input,
                output: std::rc::Rc::clone(&output),
            };
            let (done, m) = measure(|| {
                let info = straumr_server::web::ContextInfo::default();
                let served = straumr_server::web::serve_connection(
                    stream,
                    &app,
                    Config::default(),
                    info,
                    Default::default(),
                );
                served.map(|upgraded| upgraded.is_none())
            });
            assert!(done.unwrap());
            let out = String::from_utf8(output.take()).unwrap();
            let (_, body) = out.split_once("\r\n\r\n").unwrap();
            let (chunks, whole) = body.split_once(' ').unwrap();
            assert_eq!(chunks, format!("{packets:03}"));
            (m, whole.parse::<usize>().unwrap())
        };
        let ((few, some), (many, whole)) = (run(32), run(64));
        // Some are split, where the parser's buffer ends.
        assert!(whole - some >= 16, "{some} and {whole} came whole");
        let more = many.at_least(PACKET).saturating_sub(few.at_least(PACKET));
        assert!(
            more < 4,
            "{more} more for 32 more packets ({few:?}, {many:?})"
        );
    }
}
