//! Allocation proofs for the web layer, with a counting global allocator.
//!
//! Each test pins a buffer the web layer reuses rather than allocating per
//! request, so a change that brings the allocation back fails here. The
//! counters are per thread.
#![cfg(feature = "web")]

use straumr_server::BLOCK;
use straumr_test_support::{Counting, measure};

/// A block of an upload, as `a_packet_goes_back_to_be_filled_again` sends it.
const PACKET: usize = 512;

#[global_allocator]
static GLOBAL: Counting = Counting;

#[cfg(feature = "compression")]
mod compression {
    use super::measure;
    use futures_lite::{AsyncReadExt, future::block_on};
    use straumr_http_core::{ServerConn, ServerEvent};
    use straumr_server::{OwnedRequestHead, Response, web::Reply};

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
            Response::new(straumr_server::FinalStatus::OK),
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

    /// A streamed reply leaves a 16 KiB block behind. Check the live
    /// allocation while the server is still waiting for the next request.
    #[cfg(feature = "tokio")]
    #[test]
    fn empty_lines_do_not_extend_buffer_retention() {
        use futures_lite::future::poll_once;
        use std::time::Duration;
        use straumr_server::{FinalStatus, Method, web::runtime::serve_connection};
        use straumr_test_support::live_bytes as live;
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

        let mut app = App::default();
        app.route(Method::GET, "/", BodyLimit(0), |_| async {
            Reply::stream(Response::new(FinalStatus::OK), Some(2), Cursor::new(b"ok"))
        });
        let mut cfg = Config::default();
        cfg.exchange.head_timeouts.idle = None;
        cfg.idle_buffer_timeout = Duration::from_secs(1);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let check = async |readable_at_expiry: bool| {
            let (mut peer, server) = duplex(4096);
            let mut serving = std::pin::pin!(serve_connection(
                server,
                &app,
                cfg.clone(),
                Default::default(),
                Default::default()
            ));
            let get = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
            // Time before the first request cannot age the reply's buffers.
            peer.write_all(b"\r\n").await.unwrap();
            assert!(poll_once(&mut serving).await.is_none());
            tokio::time::advance(Duration::from_secs(2)).await;
            peer.write_all(get).await.unwrap();
            assert!(poll_once(&mut serving).await.is_none());
            // Half a block leaves room for small allocations in the runtime.
            let warm = live();
            for bytes in [b"\r\n".as_slice(), b"\r"] {
                tokio::time::advance(Duration::from_millis(400)).await;
                peer.write_all(bytes).await.unwrap();
                assert!(poll_once(&mut serving).await.is_none());
                assert!(live() + 8192 > warm, "freed the block early");
            }
            tokio::time::advance(Duration::from_millis(400)).await;
            if readable_at_expiry {
                // Input wins over a ready timer. Poll between timer ticks
                // so a new zero-duration sleep would still be pending.
                tokio::time::advance(Duration::from_micros(500)).await;
                peer.write_all(b"\n\r").await.unwrap();
            }
            assert!(poll_once(&mut serving).await.is_none());
            assert!(
                live() + 8192 < warm,
                "still holding the block after 1.2 s, readable={readable_at_expiry}"
            );

            // The lone CR must survive shrinking.
            peer.write_all(b"\n").await.unwrap();
            peer.write_all(get).await.unwrap();
            peer.shutdown().await.unwrap();
            assert!(serving.await.unwrap().is_none());
            let mut replies = String::new();
            peer.read_to_string(&mut replies).await.unwrap();
            assert_eq!(replies.matches("HTTP/1.1 200 OK").count(), 2, "{replies}");
        };
        for readable in [false, true] {
            measure(|| rt.block_on(check(readable)));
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
        app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
            let response = Response::new(straumr_server::FinalStatus::OK);
            Reply::stream(response, None, Cursor::new(&BODY))
        });
        let run = |n: usize| {
            let input = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".repeat(n);
            let (out, m) = measure(|| block_on(app.exchange(&input, Config::default())));
            let out = String::from_utf8(out.unwrap()).unwrap();
            assert_eq!(out.matches("HTTP/1.1 200").count(), n);
            assert!(out.len() > n * BLOCK);
            m
        };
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
                app.layer(move |req, next| {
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
                set.route(Method::GET, "/", BodyLimit(0), handler);
                app.mount(path, set);
            }
            let input = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".repeat(10);
            let (out, m) = measure(|| block_on(app.exchange(&input, Config::default())));
            let out = String::from_utf8(out.unwrap()).unwrap();
            assert_eq!(out.matches("HTTP/1.1 200").count(), 10);
            assert_eq!(ran.swap(0, Ordering::Relaxed), 10 * (app_wide + own));
            m.allocations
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
        app.route(
            straumr_server::Method::POST,
            "/echo",
            BodyLimit(1 << 20),
            |r| async move {
                let data = r.body.collect(BodyLimit(128)).await.unwrap();
                Reply::stream(
                    Response::new(straumr_server::FinalStatus::OK),
                    None,
                    Cursor::new(data),
                )
            },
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
        let allocations = (many.allocations - few.allocations) / 30;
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
            "{allocations} allocations per request ({few:?}, {many:?})"
        );
        // The same requests in twice as many chunks, 32 more for each.
        let split = run(40, 1);
        let more = split.allocations.saturating_sub(many.allocations) / 40;
        assert!(
            more < 4,
            "{more} more allocations for 32 more chunks ({many:?}, {split:?})"
        );
    }

    /// Hands its driver one chunk of an upload for each read, or what there is
    /// room for.
    struct Chunks {
        input: std::collections::VecDeque<Vec<u8>>,
        output: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
    }
    impl straumr_server::blocking::Stream for Chunks {
        fn read_within(&mut self, buf: &mut [u8], _: Wait, _: Wait) -> std::io::Result<usize> {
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
        fn write_within(&mut self, data: &[u8], _: Wait) -> std::io::Result<usize> {
            self.output.borrow_mut().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush_within(&mut self, _: Wait) -> std::io::Result<()> {
            Ok(())
        }
        fn finish_writing(&mut self, _: Wait) -> std::io::Result<()> {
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
            app.route(Method::GET, "/", BodyLimit(0), move |_| {
                let reply = Reply::from(Response::new(FinalStatus::OK).body(shared.clone()));
                let bytes = reply.response().body_bytes().unwrap();
                assert!(std::ptr::eq(bytes, &*shared));
                std::future::ready(if filtered {
                    reply.filter_body(Same)
                } else {
                    reply
                })
            });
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
        app.route(
            straumr_server::Method::POST,
            "/",
            BodyLimit(1 << 20),
            |mut r| async move {
                let mut buf = [0; PACKET + 1];
                let (mut total, mut whole) = (0, 0);
                loop {
                    let n = r.body.read(&mut buf).await.unwrap();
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
            },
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
