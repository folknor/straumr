use super::*;

#[test]
fn driver_h2_framing_floods_and_refusal() {
    assert_eq!(
        h2_result(frame(3, 0, 1, &7u32.to_be_bytes()))
            .unwrap_err()
            .kind(),
        ErrorKind::Reset(h2::ErrorCode::REFUSED_STREAM)
    );
    assert_eq!(
        h2_result(frame(7, 0, 0, &[0; 8])).unwrap_err().kind(),
        ErrorKind::GoAway(h2::ErrorCode::NO_ERROR)
    );
    assert_eq!(
        h2_result(frame(3, 0, 1, &8u32.to_be_bytes()))
            .unwrap_err()
            .kind(),
        ErrorKind::Reset(h2::ErrorCode::CANCEL)
    );
    let hints = frame(1, 4, 1, b"\x48\x03\x31\x30\x33");
    assert_eq!(
        h2_result(hints.repeat(20)).unwrap_err().kind(),
        ErrorKind::Limit(LimitKind::InterimResponses)
    );
    // Without a head both say that nothing was done with the request.
    for (head, unprocessed) in [
        (Vec::new(), true),
        (hints, false),
        (frame(1, 4, 1, b"\x88"), false),
    ] {
        for (refusal, kind) in [
            (
                frame(3, 0, 1, &7u32.to_be_bytes()),
                ErrorKind::Reset(h2::ErrorCode::REFUSED_STREAM),
            ),
            (
                frame(7, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 11]),
                ErrorKind::GoAway(h2::ErrorCode::ENHANCE_YOUR_CALM),
            ),
        ] {
            let error = h2_result([head.as_slice(), &refusal].concat()).unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(error.unprocessed(), unprocessed);
            if matches!(kind, ErrorKind::GoAway(_)) {
                // Even after a response the frame can leave this stream out.
                // It says nothing about when the whole connection will close.
                assert_eq!(
                    error.to_string(),
                    "the server's GOAWAY excluded this stream (ENHANCE_YOUR_CALM)"
                );
            }
            assert_eq!(error.connection_reused(), Some(false));
            let source = std::error::Error::source(&error).unwrap();
            assert!(source.is::<h2::conn::ResetCause>());
        }
    }
    let mut oversized = vec![0x88];
    oversized.extend_from_slice(&[0x90; 3000]);
    for bytes in [
        frame(1, 5, 1, &oversized),
        frame(1, 5, 1, b"\x88\x0f\x0d\x01\x33"),
        frame(1, 4, 1, b"\x88"),
        frame(0, 1, 1, b"no head"),
        frame(6, 0, 0, &[0; 8]).repeat(1100),
        [frame(1, 1, 1, &[0x88]), frame(9, 0, 1, &[]).repeat(40)].concat(),
    ] {
        assert!(h2_result(bytes).is_err());
    }
}
/// The peer has a body on its way that nobody reads any more, and looks for the
/// reason only once that is written.
#[test]
fn driver_h2_a_server_is_told_why_the_connection_ends() {
    let (url, peer) = h2_peer(|s| {
        // DATA on a stream that was never opened, and a lot behind it.
        s.write_all(&frame(0, 0, 7, b"x")).unwrap();
        s.write_all(&vec![0; 512 * 1024]).unwrap();
        loop {
            let (ty, bytes) = read_frame(s);
            if ty == 7 {
                assert_eq!(bytes, [0, 0, 0, 0, 0, 0, 0, 1], "PROTOCOL_ERROR");
                break;
            }
        }
        until_closed(s);
    });
    let client = BlockingClient::try_new(Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        ..setup()
    })
    .unwrap();
    let error = client
        .send(Request::get(&url).build().unwrap())
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    straumr_test_wait::joined("the peer", patience(), peer);
}

#[test]
fn driver_h2_redirect_distinguishes_refusal_from_response_limit() {
    for refused in [true, false] {
        let (url, peer) = h2_peer(move |s| {
            // 303 with Location: / on stream 1.
            s.write_all(&frame(1, 5, 1, b"\x08\x03303\x6e\x01/"))
                .unwrap();
            while read_frame(s).0 != 1 {}
            let reply = if refused {
                frame(3, 0, 3, &7u32.to_be_bytes())
            } else {
                frame(1, 4, 3, b"\x48\x03103").repeat(20)
            };
            s.write_all(&reply).unwrap();
            until_closed(s);
        });
        let client = BlockingClient::try_new(Config {
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            redirects: Redirect::SameOrigin(std::num::NonZeroUsize::new(1).unwrap()),
            ..setup()
        })
        .unwrap();
        let error = client
            .send(Request::get(&url).build().unwrap())
            .err()
            .unwrap();
        assert_eq!(error.origin(), Some(&Url::parse(&url).unwrap().origin()));
        assert_eq!(error.stream(), h2::frame::StreamId::new(3));
        if refused {
            let refused = ErrorKind::Reset(h2::ErrorCode::REFUSED_STREAM);
            assert_eq!(error.kind(), refused);
            assert_eq!(error.connection_reused(), Some(true));
        } else {
            assert_eq!(error.kind(), ErrorKind::Limit(LimitKind::InterimResponses));
        }
        // Refused or not, the first request was answered.
        assert!(error.redirected() && !error.unprocessed());
        assert_eq!(error.dispatch(), Some(Dispatch::Sent));
        drop(client);
        straumr_test_wait::joined("the peer", patience(), peer);
    }
}

#[test]
fn driver_h2_total_deadline_keeps_the_assigned_stream() {
    for answered in [false, true] {
        let clock = HandClock::new();
        let timer = Arc::clone(&clock);
        let (url, peer) = h2_peer(move |s| {
            if answered {
                s.write_all(&frame(1, 4, 1, b"\x88")).unwrap();
            } else {
                // The peer can have the request before the client's write has returned, and
                // until then it is only maybe sent. The client reads, and so acknowledges
                // the SETTINGS, after that.
                while read_frame(s).0 != 4 {}
                timer.advance(T * 2);
            }
            hold(s);
        });
        let client = BlockingClient::try_new(Config {
            clock: Some(clock.handle()),
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            total_timeout: straumr_base::time::Timeout::After(T * 2),
            ..setup()
        })
        .unwrap();
        let req = Request::get(&format!("{url}private?secret"))
            .build()
            .unwrap();
        let result = client.send(req);
        assert_eq!(result.is_ok(), answered);
        if answered {
            clock.advance(T * 2);
        }
        let error = result.and_then(BlockingResponse::bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TotalTimeout);
        assert_eq!(error.dispatch(), Some(Dispatch::Sent));
        assert_eq!(error.origin(), Some(&Url::parse(&url).unwrap().origin()));
        assert_eq!(error.stream(), h2::frame::StreamId::new(1));
        assert!(!format!("{error:?}").contains("secret"));
        drop(client);
        straumr_test_wait::joined("the peer", patience(), peer);
    }
}

#[test]
fn driver_h2_ping_timeout() {
    let clock = HandClock::new();
    let timer = Arc::clone(&clock);
    let (url, t) = h2_peer(move |s| {
        // The peer's SETTINGS can restart the idle interval. Wait for
        // the acknowledgement before moving past it.
        while read_frame(s).0 != 4 {}
        let ping = timer.time() + T;
        until("the ping interval", || waiting_for(&timer, ping) > 0, || {});
        timer.advance(T);
        loop {
            let (ty, mut bytes) = read_frame(s);
            if ty == 6 {
                // The time for the answer runs from when the client's write has returned,
                // which can be after the PING is here.
                let end = timer.time() + T;
                until("the ping timeout", || waiting_for(&timer, end) > 0, || {});
                bytes[0] ^= 1;
                s.write_all(&frame(6, 1, 0, &bytes)).unwrap();
                timer.advance(T);
                break;
            }
        }
        hold(s);
    });
    let c = BlockingClient::try_new(Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        clock: Some(straumr_base::Shared::new(clock)),
        ping_timeout: straumr_base::time::Timeout::After(NonZeroDuration::new(T).unwrap()),
        ping_interval: straumr_base::time::Timeout::After(NonZeroDuration::new(T).unwrap()),
        ..setup()
    })
    .unwrap();
    let error = c.send(Request::get(&url).build().unwrap()).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::PingTimeout);
    assert_eq!(error.origin(), Some(&Url::parse(&url).unwrap().origin()));
    assert_eq!(error.stream(), h2::frame::StreamId::new(1));
    straumr_test_wait::joined("the peer", patience(), t);
}
#[test]
fn driver_h2_expect_rejected_and_cancel() {
    let (url, t) = h2_peer(|s| {
        s.write_all(&frame(1, 5, 1, b"\x08\x03\x34\x31\x37"))
            .unwrap();
        loop {
            let (ty, _) = read_frame(s);
            assert_ne!(ty, 0);
            if ty == 3 {
                break;
            }
        }
    });
    let c = BlockingClient::try_new(Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        ..setup()
    })
    .unwrap();
    let r = Request::builder(Method::PUT, &url)
        .body(Body::bytes("secret"))
        .expect_continue()
        .build()
        .unwrap();
    let response = c.send(r).unwrap();
    assert_eq!(response.status, 417);
    response.bytes().unwrap();
    straumr_test_wait::joined("the peer", patience(), t);
}

#[test]
fn driver_h2_stream_error_keeps_the_frame_error() {
    let error = h2_result(frame(8, 0, 1, &[0; 4])).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    assert!(!error.unprocessed());
    let reset = std::error::Error::source(&error).unwrap();
    assert!(reset.is::<h2::conn::ResetCause>());
    let mut cause = reset.source();
    while let Some(error) = cause {
        if let Some(frame) = error.downcast_ref::<h2::FrameError>() {
            assert_eq!(*frame, h2::FrameError::ZeroIncrement);
            return;
        }
        cause = error.source();
    }
    panic!("lost the reason for the reset");
}

/// It did not leave the stream out, so nothing but the end follows.
#[test]
fn driver_h2_truncation_keeps_the_code_of_the_goaway() {
    let goaway = |last, code| frame(7, 0, 0, &[0, 0, 0, last, 0, 0, 0, code]);
    let head = frame(1, 4, 1, b"\x88");
    for (data, code) in [
        (goaway(1, 11), Some(h2::ErrorCode::ENHANCE_YOUR_CALM)),
        (
            [head.clone(), goaway(1, 1)].concat(),
            Some(h2::ErrorCode::PROTOCOL_ERROR),
        ),
        // The later one counts, behind that of a graceful end.
        (
            [goaway(3, 0), goaway(1, 2)].concat(),
            Some(h2::ErrorCode::INTERNAL_ERROR),
        ),
        (head, None),
    ] {
        let error = h2_result(data).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Truncated);
        assert!(!error.unprocessed());
        assert!(std::error::Error::source(&error).is_none());
        assert_eq!(error.peer_goaway().map(|goaway| goaway.code), code);
        if let Some(code) = code {
            assert!(error.to_string().contains(&code.to_string()), "{error}");
        }
    }
}

/// The close reaches the client as a reset. The code is there beside what the system
/// said, whether or not the response had begun.
#[test]
fn driver_h2_a_reset_keeps_the_code_of_the_goaway() {
    let head = frame(1, 4, 1, b"\x88");
    for begun in [false, true] {
        let mut data = if begun { head.clone() } else { Vec::new() };
        data.extend(frame(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 11]));
        data.extend(frame(6, 0, 0, &[7; 8]));
        let (url, t) = h2_peer(move |s| {
            s.write_all(&data).unwrap();
            // The answer to the ping: the client has read what came before it, which
            // a reset would discard on some systems.
            while read_frame(s) != (6, vec![7; 8]) {}
            // The next one stays unread, so that the close is a reset.
            s.write_all(&frame(6, 0, 0, &[8; 8])).unwrap();
            assert_eq!(s.peek(&mut [0]).unwrap(), 1);
        });
        let error = BlockingClient::try_new(Config {
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            ..setup()
        })
        .unwrap()
        .send(Request::get(&url).build().unwrap())
        .and_then(BlockingResponse::bytes)
        .unwrap_err();
        straumr_test_wait::joined("the peer", patience(), t);
        assert_eq!(error.kind(), ErrorKind::Transport);
        let source = std::error::Error::source(&error).unwrap();
        let source = source.downcast_ref::<io::Error>().unwrap();
        assert_eq!(source.kind(), io::ErrorKind::ConnectionReset);
        let goaway = error.peer_goaway().unwrap();
        assert_eq!(goaway.code, h2::ErrorCode::ENHANCE_YOUR_CALM);
        assert!(!error.unprocessed());
    }
}
