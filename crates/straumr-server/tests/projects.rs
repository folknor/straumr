//! Combinations used by the HTTP services, over local transports.

#[path = "support/bind.rs"]
mod bind;
use crate::bind::Loopback as _;
#[path = "support/dial.rs"]
mod dial;
use crate::dial::Dial as _;
use straumr_server::{
    BodyLimit, Response,
    web::{runtime::Server, *},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

#[tokio::test(flavor = "current_thread")]
async fn shared_receiver_on_two_listeners() {
    let mut app = App::default();
    app.request_timeout(straumr_base::time::Timeout::After(
        std::time::Duration::from_secs(5),
    ));
    app.routes.layer(|req, next| async move {
        assert!(matches!(req.info().connection.peer,Peer::Tcp(addr) if addr.ip().is_loopback()));
        assert!(req.info().connection.id.is_some());
        assert!(headers::require_bearer(&req.head(), b"test").is_ok());
        next.run(req).await
    });
    app.routes.add(
        straumr_server::Method::POST,
        "/v1/events",
        BodyLimit(1 << 20),
        straumr_server::web::Handler::future(|mut req| async move {
            let event = req
                .json::<serde_json::Value>(BodyLimit(1 << 20))
                .await
                .unwrap();
            Reply::json(straumr_server::FinalStatus::OK, &event).unwrap()
        }),
    );
    let first = Server::new(app);
    let mut second = Server::new(App::default());
    second.app = std::sync::Arc::<_>::clone(&first.app);
    let mut servers = Vec::new();
    for server in [first, second] {
        let l = TcpListener::loopback();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        servers.push((
            addr,
            tx,
            tokio::spawn(server.tcp(l, async { rx.await.unwrap() })),
        ));
    }
    for (addr, stop, running) in servers {
        let mut s = TcpStream::dial(addr).await.unwrap();
        s.write_all(b"POST /v1/events HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 7\r\n\r\n{\"n\":7}").await.unwrap();
        let mut text = String::new();
        s.read_to_string(&mut text).await.unwrap();
        assert!(text.starts_with("HTTP/1.1 200") && text.ends_with(r#"{"n":7}"#));
        stop.send(()).unwrap();
        running.await.unwrap().unwrap();
    }
}

#[cfg(all(feature = "files", unix))]
#[tokio::test(flavor = "current_thread")]
async fn portal_over_unix() {
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::POST,
        "/api/login",
        BodyLimit(128),
        straumr_server::web::Handler::future(|mut req| async move {
            let fields = req
                .form::<std::collections::HashMap<String, String>>(BodyLimit(128))
                .await
                .unwrap();
            assert_eq!(fields["name"], "Portal User");
            Response::new(straumr_server::FinalStatus::NO_CONTENT).header(
                "set-cookie",
                headers::SessionCookie::new(
                    "sid",
                    headers::CookieTransport::Secure,
                    headers::Lifetime::Session,
                )
                .unwrap()
                .encode("example")
                .unwrap(),
            )
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/assets/*path",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move {
            assert_eq!(headers::cookie(&req.head(), "sid"), Ok(Some("example")));
            assert_eq!(req.param("path").map(RawPath::as_str), Some("index.html"));
            files::Embedded::new(
                straumr_server::web::MediaType::new("text/html").unwrap(),
                [files::Asset {
                    data: b"<p>hello</p>",
                    encoding: straumr_http_core::ContentCoding::Identity,
                    etag: straumr_http_core::StrongTag::parse(b"\"page\"").unwrap(),
                }],
            )
            .unwrap()
            .serve(req.conditions())
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/api/events",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            let (mut tx, reply) = runtime::sse();
            tx.write_all(
                sse::Event::new("ready")
                    .id("1")
                    .unwrap()
                    .encode()
                    .as_bytes(),
            )
            .await
            .unwrap();
            reply
        }),
    );
    let scratch = straumr_test_support::Scratch::new("portal-flow");
    let path = scratch.path().join("s.sock");
    let listener = runtime::Local::bind(&path).await.unwrap();
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(listener.serve(Server::new(app), async { rx.await.unwrap() }));
    let mut peer = tokio::net::UnixStream::connect(&path).await.unwrap();
    peer.write_all(concat!(
        "POST /api/login HTTP/1.1\r\nHost: local\r\nContent-Length: 16\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nname=Portal+User",
        "GET /assets/index.html HTTP/1.1\r\nHost: local\r\nCookie: sid=example\r\nRange: bytes=3-7\r\n\r\n",
        "GET /api/events HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n"
    ).as_bytes()).await.unwrap();
    let mut out = String::new();
    peer.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 204"));
    assert!(out.contains("set-cookie: sid=example; Path=/; HttpOnly; SameSite=Lax; Secure"));
    assert!(out.contains("HTTP/1.1 206") && out.contains("\r\n\r\nhelloHTTP/1.1 200"));
    assert!(out.ends_with("id: 1\ndata: ready\n\n\r\n0\r\n\r\n"));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[cfg(feature = "multipart")]
#[tokio::test(flavor = "current_thread")]
async fn gateway_upload_sizes() {
    const FILE: usize = 50 << 20;
    const JSON: usize = 70 << 20;
    const PRE: &str =
        "--file\r\nContent-Disposition: form-data; name=doc; filename=invoice.pdf\r\n\r\n";
    const END: &str = "\r\n--file--\r\n";
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::POST,
        "/documents",
        BodyLimit(52 << 20),
        straumr_server::web::Handler::future(|mut req| async move {
            let mut upload = req.multipart(multipart::Limits::default()).unwrap();
            let mut n = 0;
            let mut count = 0;
            while let Some(mut part) = upload.next().await.unwrap() {
                assert_eq!(part.name, "doc");
                assert_eq!(part.filename.as_deref(), Some("invoice.pdf"));
                while let Some(chunk) = part.data().await.unwrap() {
                    n += chunk.len();
                }
                count += 1;
            }
            assert_eq!((n, count), (FILE, 1));
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    app.routes.add(
        straumr_server::Method::POST,
        "/sync",
        BodyLimit(JSON as u64),
        straumr_server::web::Handler::future(|mut req| async move {
            let value = req
                .json::<serde_json::Value>(BodyLimit(JSON as u64))
                .await
                .unwrap();
            assert_eq!(value["ok"], true);
            Response::new(straumr_server::FinalStatus::NO_CONTENT).close()
        }),
    );
    let (mut peer, s) = tokio::io::duplex(64 << 10);
    let send = async {
        for (path, ty, prefix, n, suffix) in [
            (
                "documents",
                "multipart/form-data; boundary=file",
                PRE,
                FILE,
                END,
            ),
            ("sync", "application/json", "", JSON - 11, r#"{"ok":true}"#),
        ] {
            let len = prefix.len() + n + suffix.len();
            peer.write_all(format!("POST /{path} HTTP/1.1\r\nHost: gateway\r\nContent-Type: {ty}\r\nContent-Length: {len}\r\n\r\n{prefix}").as_bytes()).await.unwrap();
            let data = vec![b' '; 32768];
            for _ in 0..n / data.len() {
                peer.write_all(&data).await.unwrap();
            }
            peer.write_all(&data[..n % data.len()]).await.unwrap();
            peer.write_all(suffix.as_bytes()).await.unwrap();
        }
        let mut replies = String::new();
        peer.read_to_string(&mut replies).await.unwrap();
        assert_eq!(replies.matches("HTTP/1.1 204").count(), 2, "{replies}");
    };
    let (result, ()) = straumr_test_support::join_woken!(
        runtime::serve_connection(
            runtime::Opening::new(Config::default()).cleartext(s),
            &app,
            ContextInfo::default(),
            Default::default()
        ),
        send
    );
    result.unwrap();
}
