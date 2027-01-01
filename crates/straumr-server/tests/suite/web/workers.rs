use super::{head, wire};
use futures_lite::future::block_on;
use std::sync::Arc;
use straumr_server::{BodyLimit, Response, web::*};
#[test]
fn synchronous_tile_requests_reuse_the_only_worker_slot() {
    let mut app = App::default();
    app.permissive_cors();
    app.routes.add(
        straumr_server::Method::GET,
        "/tiles/:z/:x/:y",
        BodyLimit(0),
        straumr_server::web::Handler::limited(&straumr_server::web::Concurrency::new(1), |r| {
            assert_eq!(r.param("z").map(RawPath::as_str), Some("3"));
            assert_eq!(r.param("x").map(RawPath::as_str), Some("2"));
            assert_eq!(r.param("y").map(RawPath::as_str), Some("1"));
            Response::new(straumr_server::FinalStatus::OK)
                .header("content-encoding", "br")
                .body(&b"tile"[..])
        }),
    );
    let app = Arc::new(app);
    let out = wire(
        &app,
        &"GET /tiles/3/2/1 HTTP/1.1\r\nHost: example\r\nAccept-Encoding: br\r\n\r\n".repeat(16),
    );
    assert_eq!(out.matches("HTTP/1.1 200").count(), 16);
    assert_eq!(out.matches("access-control-allow-origin: *").count(), 16);
    assert_eq!(out.matches("content-encoding: br").count(), 16);
}

#[test]
fn synchronous_response_sources_share_the_apps_worker_limit() {
    use std::io::{self, Cursor};

    let mut app = App::default();
    app.max_workers(0);
    app.routes.add(
        straumr_server::Method::GET,
        "/path",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Reply::reader(straumr_server::FinalStatus::OK, Some(1), Cursor::new(b"x"))
        }),
    );
    block_on(async {
        let reply = app.call(Request::new(head(""), Vec::new()).unwrap()).await;
        let error = reply.into_reader().err().unwrap();
        assert!(error.get_ref().unwrap().is::<NoWorker>());
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    });
}
