//! Allocation proofs for the web layer, with a counting global allocator.
//!
//! Each test pins a buffer the web layer reuses rather than allocating per
//! request, so a change that brings the allocation back fails here. The
//! counters are per thread, as in `upstream_alloc.rs`.
#![cfg(feature = "web")]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

struct Counting;

struct Counters {
    measuring: Cell<bool>,
    allocations: Cell<usize>,
    bytes: Cell<usize>,
    live: Cell<usize>,
    peak: Cell<usize>,
}

thread_local! {
    static COUNTERS: Counters = const {
        Counters {
            measuring: Cell::new(false),
            allocations: Cell::new(0),
            bytes: Cell::new(0),
            live: Cell::new(0),
            peak: Cell::new(0),
        }
    };
}

fn record(new_allocation: bool, grown: usize, shrunk: usize) {
    let _try_with_result = COUNTERS.try_with(|c| {
        if !c.measuring.get() {
            return;
        }
        if new_allocation {
            c.allocations.set(c.allocations.get() + 1);
        }
        c.bytes.set(c.bytes.get() + grown);
        let live = (c.live.get() + grown).saturating_sub(shrunk);
        c.live.set(live);
        c.peak.set(c.peak.get().max(live));
    });
}

// SAFETY: every method forwards to `System` with the caller's arguments
// unchanged; the counters have no effect on the memory returned.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(true, layout.size(), 0);
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(true, layout.size(), 0);
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record(false, 0, layout.size());
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(true, new_size, layout.size());
        // SAFETY: forwarded unchanged.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

#[derive(Debug)]
struct Measured {
    allocations: usize,
    /// Every byte allocated or grown, freed or not.
    bytes: usize,
    #[cfg(feature = "compression")]
    peak_bytes: usize,
}

fn measure<T>(f: impl FnOnce() -> T) -> (T, Measured) {
    COUNTERS.with(|c| {
        c.allocations.set(0);
        c.bytes.set(0);
        c.live.set(0);
        c.peak.set(0);
        c.measuring.set(true);
    });
    let value = f();
    let measured = COUNTERS.with(|c| {
        c.measuring.set(false);
        Measured {
            allocations: c.allocations.get(),
            bytes: c.bytes.get(),
            #[cfg(feature = "compression")]
            peak_bytes: c.peak.get(),
        }
    });
    (value, measured)
}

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

    /// A compressed response takes its encoder from the thread's spares and
    /// gives it back: the second one allocates none of the window, hash or
    /// symbol tables, and its output is byte for byte the first one's, even
    /// after an encoder was abandoned half way.
    #[test]
    fn test_compressed_responses_reuse_their_encoder() {
        let data = b"{\"name\":\"tile\",\"zoom\":12,\"x\":2047,\"y\":1361}\n".repeat(1500);
        for coding in ["gzip", "zstd"] {
            let h = head(coding);
            let (first, cold) = measure(|| compress(&h, &data, None));
            let _ = compress(&h, &data, Some(8));
            let (second, warm) = measure(|| compress(&h, &data, None));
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
    use super::measure;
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
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

        let mut app = App::default();
        app.route(Method::GET, "/", BodyLimit(0), |_| async {
            Reply::stream(Response::new(FinalStatus::OK), Some(2), Cursor::new(b"ok"))
        });
        let mut cfg = Config::default();
        cfg.transport.clocks.monotonic = || tokio::time::Instant::now().into_std();
        cfg.exchange.head_timeouts.idle = None;
        cfg.idle_buffer_timeout = Duration::from_secs(1);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let check = async |readable_at_expiry: bool| {
            let (mut peer, server) = duplex(4096);
            let mut serving =
                std::pin::pin!(serve_connection(server, &app, cfg, Default::default()));
            let get = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
            // Time before the first request cannot age the reply's buffers.
            peer.write_all(b"\r\n").await.unwrap();
            assert!(poll_once(&mut serving).await.is_none());
            tokio::time::sleep(Duration::from_secs(2)).await;
            peer.write_all(get).await.unwrap();
            assert!(poll_once(&mut serving).await.is_none());
            // Half a block leaves room for small allocations in the runtime.
            let live = || super::COUNTERS.with(|c| c.live.get());
            let warm = live();
            for bytes in [b"\r\n".as_slice(), b"\r"] {
                tokio::time::sleep(Duration::from_millis(400)).await;
                peer.write_all(bytes).await.unwrap();
                assert!(poll_once(&mut serving).await.is_none());
                assert!(live() + 8192 > warm, "freed the block early");
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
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

    /// An upload of many chunks, echoed back as a streamed reply.
    fn requests(n: usize) -> Vec<u8> {
        let mut chunks = String::new();
        for _ in 0..32 {
            chunks.push_str("2\r\nab\r\n");
        }
        let one = format!(
            "POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n{chunks}0\r\n\r\n"
        );
        one.repeat(n).into_bytes()
    }

    /// A connection keeps its response buffers (the wire bytes and the 16 KiB
    /// block a streamed reply is read through) from one request to the next,
    /// and an upload's packets go back to the connection to be filled again
    /// rather than being allocated for every chunk.
    #[test]
    fn test_connection_reuses_response_and_upload_buffers() {
        let mut app = App::default();
        app.route(
            straumr_server::Method::POST,
            "/echo",
            BodyLimit(1 << 20),
            |r| async move {
                let data = r.body.collect(BodyLimit(128)).await.unwrap_or_default();
                Reply::stream(
                    Response::new(straumr_server::FinalStatus::OK),
                    None,
                    Cursor::new(data),
                )
            },
        );
        let run = |n: usize| {
            let input = requests(n);
            let (out, m) = measure(|| block_on(app.exchange(&input, Config::default())));
            let out = String::from_utf8(out.unwrap()).unwrap();
            assert_eq!(out.matches("HTTP/1.1 200").count(), n, "{out}");
            assert_eq!(out.matches(&"ab".repeat(32)).count(), n);
            m
        };
        let few = run(10);
        let many = run(40);
        let per_request = (many.bytes - few.bytes) / 30;
        let allocations = (many.allocations - few.allocations) / 30;
        assert!(
            per_request < 8 * 1024,
            "{per_request} bytes allocated per request ({few:?}, {many:?})"
        );
        // 32 chunks per upload: one allocation per chunk would show here.
        assert!(
            allocations < 32,
            "{allocations} allocations per request ({few:?}, {many:?})"
        );
    }
}
