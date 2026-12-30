use super::*;

#[test]
fn test_connect_success_keeps_data_open_in_both_directions() {
    let (mut c, mut s) = pair(Config::new());
    let request = tunnel_request();
    let bad = RequestParts {
        fields: &[HeaderField::new(b"content-length", b"1")],
        ..request.clone()
    };
    assert_eq!(
        c.send_request(&bad, AfterHeaders::More),
        Err(SendError::BodyForbidden)
    );
    let stream = c.send_request(&request, AfterHeaders::More).unwrap();
    pump(&mut c, &mut s);
    assert_eq!(
        s.send_headers(
            stream,
            crate::status::OK,
            &[HeaderField::new(b"Content-Length", b"0")],
            AfterHeaders::More
        ),
        Err(SendError::Field(
            crate::FieldSection::Response.field(0),
            Malformed::ContentLength
        ))
    );
    assert_eq!(
        s.send_headers(stream, crate::status::NO_CONTENT, &[], AfterHeaders::More),
        Ok(ResponsePlan::Tunnel)
    );
    assert_eq!(
        pump(&mut c, &mut s).0,
        [C::Response {
            stream: 1,
            status: 204,
            end: false
        }]
    );
    assert_eq!(
        c.send_data(stream, DataOffer::End(b"in"))
            .map(SendProgress::accepted),
        Ok(2)
    );
    assert_eq!(
        s.send_data(stream, DataOffer::End(b"out"))
            .map(SendProgress::accepted),
        Ok(3)
    );
    let (ce, se) = pump(&mut c, &mut s);
    assert_eq!(
        ce,
        [C::Data {
            stream: 1,
            data: b"out".to_vec(),
            end: true
        }]
    );
    assert_eq!(
        se,
        [S::Data {
            stream: 1,
            data: b"in".to_vec(),
            end: true
        }]
    );
}

fn tunnel_request() -> RequestParts<'static> {
    RequestParts {
        target: crate::h2::conn::RequestTarget::connect(
            crate::Authority::parse("example.com:443").unwrap(),
        )
        .unwrap(),
        ..get("/")
    }
}

#[test]
fn connect_payload_waits_for_success() {
    for final_status in [crate::status::OK, crate::status::FORBIDDEN] {
        let (mut c, mut s) = pair(Config::new());
        let id = c
            .send_request(&tunnel_request(), AfterHeaders::More)
            .unwrap();
        pump(&mut c, &mut s);
        for status in [crate::status::EARLY_HINTS, final_status] {
            assert_eq!(
                c.send_data(id, DataOffer::More(b"pending"))
                    .map(SendProgress::accepted),
                Err(SendError::BodyForbidden)
            );
            assert!(c.output().is_empty());
            let plan = if status.is_informational() {
                ResponsePlan::Interim
            } else if status == crate::status::OK {
                ResponsePlan::Tunnel
            } else {
                ResponsePlan::Body
            };
            assert_eq!(
                s.send_headers(id, status, &[], AfterHeaders::More),
                Ok(plan)
            );
            pump(&mut c, &mut s);
        }
        if final_status == crate::status::OK {
            assert_eq!(
                c.send_data(id, DataOffer::End(b"in"))
                    .map(SendProgress::accepted),
                Ok(2)
            );
        } else {
            assert_eq!(
                c.send_data(id, DataOffer::End(b"in"))
                    .map(SendProgress::accepted),
                Err(SendError::BodyForbidden)
            );
            s.send_trailers(id, &[]).unwrap();
            assert_eq!(
                pump(&mut c, &mut s).0,
                [C::Trailers {
                    stream: 1,
                    fields: 0
                }]
            );
            assert_eq!(
                c.send_data(id, DataOffer::End(b""))
                    .map(SendProgress::accepted),
                Ok(0)
            );
        }
    }
}

/// The `2xx` that makes it a tunnel can already be on its way, and the server
/// would reset the stream for `HEADERS` on that.
#[test]
fn a_pending_connect_takes_no_trailers() {
    let (mut c, mut s) = pair(Config::new());
    let id = c
        .send_request(&tunnel_request(), AfterHeaders::More)
        .unwrap();
    pump(&mut c, &mut s);
    assert_eq!(c.send_trailers(id, &[]), Err(SendError::TunnelTrailers));
    assert!(c.output().is_empty());
    // It can still give up its side with DATA.
    assert_eq!(
        c.send_data(id, DataOffer::End(b""))
            .map(SendProgress::accepted),
        Ok(0)
    );
}

#[test]
fn tunnels_end_with_data_and_never_trailers() {
    let (mut c, mut s) = pair(Config::new());
    let id = c
        .send_request(&tunnel_request(), AfterHeaders::More)
        .unwrap();
    pump(&mut c, &mut s);
    assert_eq!(
        s.send_headers(id, crate::status::OK, &[], AfterHeaders::More),
        Ok(ResponsePlan::Tunnel)
    );
    pump(&mut c, &mut s);
    assert_eq!(c.send_trailers(id, &[]), Err(SendError::TunnelTrailers));
    assert_eq!(s.send_trailers(id, &[]), Err(SendError::TunnelTrailers));
    assert!(c.output().is_empty() && s.output().is_empty());

    let mut wire = vec![];
    frame::encode(
        &Frame::Headers {
            stream: id,
            end_stream: true,
            end_headers: true,
            priority: None,
            fragment: &[],
            padding: None,
        },
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut wire,
    )
    .unwrap();
    feed_all(&mut c, &wire);
    feed_all(&mut s, &wire);
    assert!(matches!(
        drain_client(&mut c).last(),
        Some(C::Reset {
            outcome: ResetOutcome::Other(ResetCause::Local(StreamError::Fields(
                Rejection::Malformed(Malformed::TunnelHeaders)
            ))),
            ..
        })
    ));
    assert_eq!(drain_server(&mut s), [S::Reset { stream: 1 }]);
}

/// Past the end of what the server sends, `HEADERS` are refused as on any
/// other stream that is half closed.
#[test]
fn headers_after_the_end_of_a_tunnel_are_on_a_closed_stream() {
    let (mut c, mut s) = pair(Config::new());
    let id = c
        .send_request(&tunnel_request(), AfterHeaders::More)
        .unwrap();
    pump(&mut c, &mut s);
    assert_eq!(
        s.send_headers(id, crate::status::OK, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    pump(&mut c, &mut s);
    let events = headers(
        &mut c,
        &mut initial_encoder(),
        id.value(),
        &[(b"x", b"1")],
        true,
    );
    assert_eq!(
        events,
        [C::Reset {
            stream: 1,
            outcome: ResetOutcome::Other(ResetCause::Local(StreamError::StreamClosed)),
        }]
    );
}

#[test]
fn empty_offers_distinguish_a_noop_from_an_end() {
    let (mut c, _) = pair(Config::new());
    let id = c
        .send_request(&tunnel_request(), AfterHeaders::More)
        .unwrap();
    assert_eq!(
        c.send_data(id, DataOffer::More(&[])),
        Ok(SendProgress::Taken(0))
    );
    assert_eq!(
        c.send_data(id, DataOffer::End(&[])),
        Ok(SendProgress::Ended(0))
    );
}

#[test]
fn declared_zero_is_still_framing_on_connect() {
    let mut client = ClientConn::new(Config::new());
    let request = RequestParts {
        fields: &[HeaderField::new(b"content-length", b"0")],
        ..tunnel_request()
    };
    let before = client.output().to_vec();
    for after in [AfterHeaders::More, AfterHeaders::End] {
        assert_eq!(
            client.send_request(&request, after),
            Err(SendError::BodyForbidden)
        );
        assert_eq!(client.output(), before);
    }
}
