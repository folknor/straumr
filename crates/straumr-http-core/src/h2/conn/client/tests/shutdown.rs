use super::*;

#[test]
fn test_goaway_refuses_unprocessed_streams() {
    let (mut c, mut s) = pair(Config::new());
    for path in ["/a", "/b", "/c"] {
        c.send_request(&get(path), AfterHeaders::End).unwrap();
    }
    pump(&mut c, &mut s);
    // A server that processed stream 1 only.
    let mut wire = vec![];
    frame::encode(
        &Frame::GoAway {
            last_stream: Some(sid(1)),
            code: ErrorCode::NO_ERROR,
            debug: b"",
        },
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut wire,
    )
    .unwrap();
    feed_all(&mut c, &wire);
    let ce = drain_client(&mut c);
    assert_eq!(
        ce,
        [
            C::GoAway(ErrorCode::NO_ERROR),
            C::Reset {
                stream: 3,
                outcome: ResetOutcome::Excluded {
                    code: ErrorCode::NO_ERROR,
                    last_stream: Some(sid(1))
                },
            },
            C::Reset {
                stream: 5,
                outcome: ResetOutcome::Excluded {
                    code: ErrorCode::NO_ERROR,
                    last_stream: Some(sid(1))
                },
            }
        ]
    );
    assert_eq!(c.open_streams(), 1);
    assert_eq!(
        c.send_request(&get("/d"), AfterHeaders::End),
        Err(SendError::GoingAway)
    );
}

/// Four streams, of which 3 had an interim head and 7 a final one. Being left
/// out says that nothing was done with the request, and a head says otherwise.
#[test]
fn a_later_goaway_leaves_out_more_streams_under_its_own_code() {
    let mut c = client_with_stream("GET");
    for _ in 0..3 {
        c.send_request(&get("/"), AfterHeaders::End).unwrap();
    }
    let mut enc = initial_encoder();
    headers(&mut c, &mut enc, 3, &[(b":status", b"103")], false);
    headers(&mut c, &mut enc, 7, &[(b":status", b"200")], false);
    feed_all(&mut c, &goaway(7, ErrorCode::NO_ERROR));
    assert_eq!(drain_client(&mut c), [C::GoAway(ErrorCode::NO_ERROR)]);
    feed_all(&mut c, &goaway(1, ErrorCode::ENHANCE_YOUR_CALM));
    let code = ErrorCode::ENHANCE_YOUR_CALM;
    let last_stream = Some(sid(1));
    let answered = ResetOutcome::Other(ResetCause::GoAway { code, last_stream });
    let excluded = ResetOutcome::Excluded { code, last_stream };
    assert_eq!(
        drain_client(&mut c),
        [(3, answered), (5, excluded), (7, answered)]
            .map(|(stream, outcome)| C::Reset { stream, outcome })
    );
    assert_eq!(c.open_streams(), 1);

    // What was left out may be on its way elsewhere by now.
    feed_all(&mut c, &goaway(3, ErrorCode::NO_ERROR));
    let raised = ConnErrorKind::Protocol(Violation::GoAwayRaised);
    assert_eq!(drain_client(&mut c), [C::Error(raised)]);
}

#[test]
fn test_server_graceful_shutdown_seen_by_a_client() {
    let (mut c, mut s) = pair(Config::new());
    let stream = c.send_request(&get("/a"), AfterHeaders::End).unwrap();
    pump(&mut c, &mut s);
    s.shutdown();
    let (ce, _) = pump(&mut c, &mut s);
    assert_eq!(ce, [C::GoAway(ErrorCode::NO_ERROR)]);
    assert_eq!(
        s.send_headers(stream, crate::status::NO_CONTENT, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    let (ce, _) = pump(&mut c, &mut s);
    assert_eq!(
        ce,
        [C::Response {
            stream: 1,
            status: 204,
            end: true
        }]
    );
    assert!(s.is_done());
    assert!(c.is_done());
}

#[test]
fn test_client_shutdown() {
    let (mut c, mut s) = pair(Config::new());
    let stream = c.send_request(&get("/a"), AfterHeaders::End).unwrap();
    c.shutdown();
    assert_eq!(
        c.send_request(&get("/b"), AfterHeaders::End),
        Err(SendError::GoingAway)
    );
    let (_, se) = pump(&mut c, &mut s);
    assert!(matches!(se.first(), Some(S::Request { .. })));
    assert!(!c.is_done());
    assert_eq!(
        s.send_headers(stream, crate::status::NO_CONTENT, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    pump(&mut c, &mut s);
    assert!(c.is_done());
}

#[test]
fn shutdown_still_requires_the_first_settings() {
    let mut c = ClientConn::new(Config::new());
    c.send_request(&get("/"), AfterHeaders::End).unwrap();
    c.shutdown();
    let mut wire = vec![];
    frame::encode(
        &Frame::Ping {
            ack: false,
            payload: [0; 8],
        },
        frame::DEFAULT_MAX_FRAME_SIZE,
        &mut wire,
    )
    .unwrap();
    feed_all(&mut c, &wire);
    assert_eq!(
        drain_client(&mut c),
        [C::Error(ConnErrorKind::Protocol(Violation::SettingsFirst))]
    );
}
