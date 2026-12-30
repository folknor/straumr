use super::*;

/// One setting is for whatever is made of field lines and chunk extensions, also
/// where it is above what the core has for them by itself.
#[test]
fn the_limits_of_a_response_head_hold_for_all_that_goes_by_them() {
    for (bytes, fields) in [(2, 0), (1 << 20, 5_000)] {
        let mut config = Config::default();
        config
            .limits
            .h1_response_head_bytes(crate::H1ResponseHeadBytes(bytes))
            .unwrap();
        config
            .limits
            .h1_response_fields(crate::H1ResponseFields(fields))
            .unwrap();
        let h1 = Settings::new(config).unwrap().limits.http1();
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
    let cutoff = Cutoff::after(Driver::Blocking.clock(), straumr_time::Timeout::Off);
    let limit = crate::BufferedBytes(1);
    let mut response = Response {
        coding: BodyCoding::Identity,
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
