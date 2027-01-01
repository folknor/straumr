use futures_lite::{AsyncReadExt, future::block_on};
use std::{
    io::{Read, Write},
    process::Command,
    sync::mpsc,
    thread,
};
use straumr_server::{
    BodyLimit, OwnedRequestHead,
    web::{App, Reply, blocking::Server},
};
use straumr_test_wait::{child, patience};

fn decode(tool: &str, packed: &[u8], complete: bool) -> Vec<u8> {
    let result =
        child::exchange(Command::new(tool).arg("-dc"), packed, 2 << 20, patience()).unwrap();
    // A decoder can report premature EOF while giving all flushed bytes.
    if complete {
        result.success().unwrap();
    }
    result.into_stdout()
}

fn head(coding: &str) -> OwnedRequestHead {
    OwnedRequestHead::build(
        &straumr_server::Method::GET,
        "/",
        [
            ("Host", b"example".as_slice()),
            ("Accept-Encoding", coding.as_bytes()),
        ],
        &Default::default(),
    )
    .unwrap()
}
pub(super) fn independent(coding: &str) {
    let h = head(coding);
    let data = b"abcdefghijk".repeat(100000);
    let mut out = vec![];
    let reply = Reply::reader(
        straumr_server::FinalStatus::OK,
        Some(data.len() as u64),
        std::io::Cursor::new(data.clone()),
    )
    .compress(&h.view());
    assert_eq!(
        reply.response().header_value("content-encoding").unwrap(),
        coding.as_bytes()
    );
    block_on(reply.into_reader().unwrap().read_to_end(&mut out)).unwrap();
    assert!(out.len() < data.len() / 10);
    assert!(decode(coding, &out, true) == data);
}
pub(super) fn progress() {
    for coding in ["gzip", "zstd"] {
        let h = head(coding);
        use straumr_server::FinalStatus;
        use straumr_test_server::coding::{Source, progress as check};
        check(
            coding,
            |source, turns| {
                let reply = match source {
                    Source::Reader => Reply::reader(FinalStatus::OK, None, turns),
                    Source::Writer => {
                        Reply::writer(FinalStatus::OK, None, move |out| turns.write(out))
                    }
                    Source::Stream => Reply::chunks(FinalStatus::OK, None, turns.chunks()),
                };
                reply.compress(&h.view()).into_reader().unwrap()
            },
            |wire, plain| !wire.is_empty() && decode(coding, wire, false) == plain,
            |wire, plain| decode(coding, wire, true) == plain,
        );
    }
}

pub(super) fn writer() {
    let mut app = App::default();
    app.max_workers(0);
    let (tx, rx) = mpsc::channel();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |req| {
            let (tx, handler) = (tx.clone(), thread::current().id());
            Reply::writer(straumr_server::FinalStatus::OK, None, move |out| {
                tx.send(handler == thread::current().id()).unwrap();
                out.write_all(b"in place")
            })
            .compress(&req.head())
        }),
    );
    let (listener, addr) = straumr_test_server::loopback();
    let server = Server::new(app).tcp(listener);
    let server =
        straumr_test_server::Running::on_thread(addr, server.shutdown_handle(), move || {
            server.serve().unwrap().survivors()
        });
    let reply = server.ask(b"HEAD / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.1 200"));
    assert!(reply.contains("content-encoding: gzip"));
    let mut peer = server.connect();
    peer.write_all(
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nAccept-Encoding: gzip\r\n\r\n",
    )
    .unwrap();
    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).unwrap();
    assert!(wire.starts_with(b"HTTP/1.1 200"));
    assert!(wire.ends_with(b"\r\n0\r\n\r\n"));
    let answer = straumr_test_wire::http1::answer(&wire, b"GET", None).unwrap();
    assert!(answer.complete && answer.consumed == wire.len());
    assert_eq!(decode("gzip", &answer.data, true), b"in place");
    assert!(rx.recv().unwrap());
    assert!(rx.try_recv().is_err(), "HEAD ran the body");
    server.finish();
}
