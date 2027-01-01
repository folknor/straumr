//! What the writer of a body hears that a layer has taken out of its reply.
use super::*;
use futures_lite::AsyncRead;

/// GET / over HTTP/2: the preface, empty SETTINGS and a HEADERS frame that ends the stream.
#[cfg(feature = "h2")]
const HTTP2: &[u8] =
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0\0\0\x06\x01\x05\0\0\0\x01\x82\x86\x84\x41\x01a";

/// Writes two bytes at a time until that fails, and tells of the error.
fn writer(len: Option<u64>, told: mpsc::Sender<io::Error>) -> Reply {
    Reply::writer(FinalStatus::OK, len, move |out| {
        let error = loop {
            if let Err(error) = out.write_all(b"ab").and_then(|()| out.flush()) {
                break error;
            }
        };
        told.send(error).unwrap();
        Ok(())
    })
}
fn failing(reply: Reply) -> Reply {
    let push = |_: &[u8], _: &mut Vec<u8>| {
        Err(io::Error::other(UsageError::BodyIncomplete {
            remaining: 1,
        }))
    };
    reply.filter_body(filter(push, done, unknown).0)
}
fn taken(reply: Reply) -> impl AsyncRead + Unpin + Send + 'static {
    reply.into_forwarded_reader().unwrap()
}
fn stream(reply: Reply) -> Reply {
    Reply::stream(FinalStatus::OK, None, taken(reply))
}

/// The driver finds that a filter has failed or that there is too much, or has it from a
/// reader further in. The writer hears it all the same.
#[test]
fn a_writer_hears_why_a_body_has_failed_that_was_sent_on() {
    type Layer = fn(Reply) -> Reply;
    let layers: [(&str, Option<u64>, Layer); 8] = [
        ("a filter", None, |reply| failing(stream(reply))),
        ("a filter of events", None, |reply| {
            failing(Reply::sse(taken(reply)))
        }),
        ("further in", None, |reply| stream(failing(stream(reply)))),
        ("twice", None, |reply| {
            stream(stream(failing(Reply::sse(taken(reply)))))
        }),
        ("too much", Some(1), stream),
        ("boxed", Some(1), |reply| {
            Reply::stream(FinalStatus::OK, None, Box::new(taken(reply)))
        }),
        ("too much for events", Some(1), |reply| {
            Reply::sse(taken(reply))
        }),
        ("too much further in", Some(1), |reply| {
            stream(stream(reply))
        }),
    ];
    let app = |len, layer: Layer, told: &mpsc::Sender<io::Error>| {
        let mut app = App::default();
        app.routes
            .layer(move |req, next| async move { layer(next.run(req).await) });
        let told = told.clone();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| {
                let reply = writer(len, told.clone());
                async { reply }
            }),
        );
        app
    };
    for (what, len, layer) in layers {
        let (tx, told) = mpsc::channel();
        for server in [false, true] {
            let (mut peer, finish) = serve(app(len, layer, &tx), server, Config::default());
            peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
                .unwrap();
            let error = told.recv_timeout(patience()).unwrap();
            assert!(mismatched(&error), "{what} {server}: {error:?}");
            let mut out = Vec::new();
            peer.read_to_end(&mut out).unwrap();
            assert!(out.starts_with(b"HTTP/1.1 200 ") && out.ends_with(b"\r\n\r\n"));
            finish();
        }
        #[cfg(feature = "h2")]
        {
            let config = Config {
                http2: Some(web::Http2::default().with_prior_knowledge(true)),
                ..Config::default()
            };
            block_on(app(len, layer, &tx).exchange(HTTP2, config)).unwrap();
            let error = told.recv_timeout(patience()).unwrap();
            assert!(mismatched(&error), "{what} over HTTP/2: {error:?}");
        }
    }
}

/// The application has the error, and may keep the reader. The writer is free at once, and
/// hears only that nobody reads any more, also behind readers that were sent on.
#[test]
fn a_reader_that_fails_for_the_application_lets_go_of_the_writer() {
    for (len, sent_on) in [(Some(1), false), (Some(1), true), (None, true)] {
        let (tx, told) = mpsc::channel();
        let mut reply = writer(len, tx);
        if sent_on {
            reply = stream(reply);
        }
        if len.is_none() {
            reply = failing(reply);
        }
        let mut reader = reply.into_reader().unwrap();
        let error = block_on(reader.read_to_end(&mut Vec::new())).unwrap_err();
        assert!(mismatched(&error));
        let error = told.recv_timeout(patience()).unwrap();
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
        assert!(error.get_ref().is_none());
        assert!(block_on(reader.read(&mut [0])).is_err());
    }
    // Here the writer runs in the call, which counts for it.
    let (tx, told) = mpsc::channel();
    assert!(mismatched(&write(writer(Some(1), tx)).unwrap_err()));
    assert!(mismatched(&told.recv().unwrap()));
}
