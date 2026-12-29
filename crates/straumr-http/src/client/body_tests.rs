use super::*;

/// One setting is for whatever is made of field lines and chunk extensions, also
/// where it is above what the core has for them by itself.
#[test]
fn the_limits_of_a_response_head_hold_for_all_that_goes_by_them() {
    for (bytes, fields) in [(2, 0), (1 << 20, 5_000)] {
        let mut config = Config::default();
        config.limits.h1_response_head_bytes = bytes;
        config.limits.h1_response_fields = fields;
        let h1 = Settings::new(config).unwrap().h1;
        assert_eq!(h1.max_header_bytes(), bytes);
        assert_eq!(h1.max_trailer_bytes(), bytes);
        assert_eq!(h1.max_chunk_extension_bytes(), bytes);
        assert_eq!(h1.max_interim_bytes(), bytes);
        assert_eq!(h1.max_headers(), fields);
        assert_eq!(h1.max_trailer_fields(), fields);
    }
}

/// The connection can go on to learn that all was sent. A failure that was
/// already reported does not change with it.
#[test]
fn a_reported_failure_keeps_its_progress() {
    let progress = Arc::new(session::Progress::new(ClientConnection::next(
        ClientPurpose::Application,
    )));
    let url = Url::parse("http://a.test/").unwrap();
    let cutoff = Cutoff::after(Driver::Blocking.clock(), Duration::MAX);
    let limit = crate::BufferedBytes(1);
    let mut response = Response {
        hop: History {
            origin: Arc::new(url.origin()),
            progress: Some(Arc::clone(&progress)),
            earlier: Default::default(),
            lost: None,
        },
        status: StatusCode::OK,
        url,
        protocol: Protocol::Http1,
        handshake: None,
        headers: HeaderMap::new(),
        redirect_refused: None,
        body: ResponseBody::Reading(Reading {
            reader: Box::new(futures_lite::io::Cursor::new(b"ab")),
            total: cutoff.alarm(),
            budget: BodyBudget::new(crate::DecodedBytes(1), None, limit),
        }),
    };
    let first = block_on(response.chunk()).unwrap_err();
    assert_eq!(first.kind(), ErrorKind::Limit(LimitKind::DecodedBody));
    assert_eq!(first.dispatch(), Some(Dispatch::MaybeSent));
    progress.finish(Dispatch::Sent);
    let again = block_on(response.chunk()).unwrap_err();
    assert_eq!(again.kind(), ErrorKind::Limit(LimitKind::DecodedBody));
    assert_eq!(again.dispatch(), Some(Dispatch::MaybeSent));
}

#[test]
fn a_probed_empty_reader_is_not_retried_on_a_stale_connection() {
    use std::{io::Write, net::TcpListener};
    use straumr_test_support::{Peer, patience, read_head};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let peer = std::thread::spawn(move || {
        let mut peer = Peer::accept_within(&listener, patience());
        drop(listener);
        read_head(&mut peer);
        peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        assert!(read_head(&mut peer).starts_with("PUT / "));
    });
    let client = BlockingClient::try_new(Config {
        replay: Replay::StaleConnection,
        total_timeout: patience(),
        ..Config::default()
    })
    .unwrap();
    let warm = client.send(Request::get(&url).unwrap()).unwrap();
    assert!(warm.bytes().unwrap().is_empty());
    let request = Request::new(Method::PUT, &url)
        .unwrap()
        .body(Body::stream(futures_lite::io::empty(), Some(0)));
    let error = client.send(request).err().unwrap();
    peer.join().unwrap();
    assert!(matches!(
        error.kind(),
        ErrorKind::Truncated | ErrorKind::Transport
    ));
    assert_eq!(error.connection_reused(), Some(true));
    assert!(error.lost_attempts().is_empty());
}
