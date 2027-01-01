use super::*;

fn sample_opening(handshake: ClientHandshake) -> ClientOpening {
    ClientOpening::new(
        handshake,
        straumr_ws::Destination::new("example.com", "/").unwrap(),
    )
    .unwrap()
}

/// What the opening goes on with.
#[track_caller]
fn more(fed: Fed<ClientOpening, straumr_ws::Opened<'_>>) -> ClientOpening {
    match fed {
        Fed::More(opening) => opening,
        Fed::Done(_) => panic!("the head is complete"),
    }
}

#[test]
fn one_shot_and_incremental_agree_at_every_interim_and_final_cut() {
    let handshake = ClientHandshake::with_nonce(*b"the sample nonce");
    for (wire, switches) in cases() {
        let end = wire.len() - 4;
        let mut opening = sample_opening(ClientHandshake::with_nonce(*b"the sample nonce"));
        for cut in 0..end {
            assert_eq!(handshake.verify_head(&wire[..cut]), Ok(None), "cut {cut}");
            if let Some(byte) = cut.checked_sub(1) {
                opening = more(opening.feed(&wire[byte..cut]).unwrap());
            }
            // In two pieces, and the second has the rest of all.
            let opening = sample_opening(ClientHandshake::with_nonce(*b"the sample nonce"));
            let opening = more(opening.feed(&wire[..cut]).unwrap());
            match opening.feed(&wire[cut..]) {
                Ok(Fed::Done(opened)) if switches => {
                    assert_eq!(opened.leftover, &wire[end..]);
                    assert!(opened.protocol.is_none());
                }
                Err(NotOpened::Refused(reply)) if !switches => {
                    assert_refused(Error::Refused(reply));
                }
                other => panic!("cut {cut}: {other:?}"),
            }
        }
        match opening.feed(&wire[end - 1..end]) {
            Ok(Fed::Done(opened)) if switches => {
                assert_eq!(opened.leftover, b"");
                assert!(opened.protocol.is_none());
            }
            Err(NotOpened::Refused(reply)) if !switches => assert_refused(Error::Refused(reply)),
            other => panic!("{other:?}"),
        }
        let (answer, consumed) = handshake.verify_head(&wire).unwrap().unwrap();
        assert_eq!(consumed, end);
        match answer {
            OpeningResponse::Opened { protocol } => {
                assert!(switches);
                assert_eq!(protocol, None);
                assert_eq!(&wire[consumed..], b"\x81\x02hi");
            }
            OpeningResponse::Refused(reply) => {
                assert!(!switches);
                assert_eq!(&wire[consumed..], b"body");
                assert_refused(Error::Refused(reply));
            }
        }
    }
}

#[test]
fn refusal_keeps_order_case_and_bytes_without_disclosing_values() {
    let handshake = ClientHandshake::with_nonce(*b"the sample nonce");
    let wire = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: first\r\nwww-authenticate: second\r\nSet-Cookie: secret\xff\r\nX-Empty:\r\n\r\n";
    let fields = [
        ("WWW-Authenticate", &b"first"[..]),
        ("www-authenticate", b"second"),
        ("Set-Cookie", b"secret\xff"),
        ("X-Empty", b""),
    ];
    let (answer, len) = handshake.verify_head(wire).unwrap().unwrap();
    assert_eq!(len, wire.len());
    assert_eq!(
        handshake.verify(straumr_http_core::status::EARLY_HINTS, fields),
        Ok(None)
    );
    assert_eq!(
        handshake
            .verify(straumr_http_core::status::UNAUTHORIZED, fields)
            .unwrap()
            .as_ref(),
        Some(&answer)
    );
    let OpeningResponse::Refused(reply) = answer else {
        panic!("unexpected upgrade")
    };
    assert_eq!(reply.headers().collect::<Vec<_>>(), fields);
    assert_eq!(reply.header("WWW-AUTHENTICATE"), Some(&b"first"[..]));
    assert!(!format!("{reply:?}").contains("secret"));
    assert_eq!(reply.headers().collect::<Vec<_>>(), fields);
}

#[test]
fn test_opening_response_budget_is_cumulative() {
    use straumr_ws::ResponseRejected;
    const MOST: usize = ClientHandshake::DEFAULT_MAX_RESPONSE_HEAD;
    let handshake = || ClientHandshake::with_nonce(*b"the sample nonce");

    let filler = b"HTTP/1.1 100 Continue\r\nX-Pad: ";
    let mut large = filler.to_vec();
    large.resize(MOST - 10, b'x');
    large.extend_from_slice(b"\r\n\r\n");
    let interim = large.len();
    large.extend_from_slice(SWITCH);
    assert!(matches!(
        handshake().verify_head(&large),
        Err(ResponseRejected::HeadTooLarge(_))
    ));
    let too_large = |opening: ClientOpening| {
        let opening = more(opening.feed(&large[..interim]).unwrap());
        let answer = opening.feed(&large[interim..]);
        matches!(
            answer,
            Err(NotOpened::Response(ResponseRejected::HeadTooLarge(_)))
        )
    };
    assert!(too_large(sample_opening(handshake())));
    let raised = || handshake().try_with_max_response_head(large.len()).unwrap();
    assert!(raised().verify_head(&large).unwrap().is_some());
    let opening = more(sample_opening(raised()).feed(&large[..interim]).unwrap());
    let opened = opening.feed(&large[interim..]).unwrap().done().unwrap();
    assert_eq!(opened.leftover, b"\x81\x02hi");
    let small = handshake().try_with_max_response_head(1000).unwrap();
    assert!(matches!(
        sample_opening(small).feed(&large),
        Err(NotOpened::Response(ResponseRejected::HeadTooLarge(_)))
    ));
}

#[test]
fn client_opening_consumes_deltas_and_transfers_the_connection() {
    use straumr_ws::{Event, Limits, Role};

    let template = ClientHandshake::template()
        .with_protocols(&["chat"])
        .unwrap()
        .with_connection(ConnectionOptions::new().with_limits(Limits::new().with_max_message(512)));
    let source = straumr_base::entropy::entropy_source(|dest| {
        if dest.len() == 16 {
            dest.copy_from_slice(b"the sample nonce");
        } else {
            dest.fill(0x73);
        }
        Ok(())
    });
    let mut opening = ClientOpening::with_entropy(
        &template,
        straumr_ws::Destination::new("example.com", "/chat").unwrap(),
        source,
    )
    .unwrap();
    let (request, len) = straumr_ws::ServerHandshake::from_head(opening.request())
        .unwrap()
        .unwrap();
    assert_eq!(len, opening.request().len());
    assert_eq!(request.target(), "/chat");
    let policy = straumr_ws::AcceptPolicy::new()
        .with_protocols(&["chat"])
        .unwrap();
    let mut reply = INTERIM.to_vec();
    policy
        .check(&request)
        .unwrap()
        .write_response(&mut reply)
        .unwrap();
    for byte in &reply[..reply.len() - 1] {
        opening = more(opening.feed(std::slice::from_ref(byte)).unwrap());
    }
    let tail = b"\n\x81\x02hi";
    let opened = opening.feed(tail).unwrap().done().unwrap();
    assert_eq!(opened.leftover, &tail[1..]);
    assert_eq!(opened.protocol.as_deref(), Some("chat"));
    let mut connection = opened.connection;
    assert_eq!(connection.role(), Role::Client);
    assert_eq!(connection.limits().max_message(), 512);
    connection.feed_all(opened.leftover);
    assert!(matches!(connection.poll(), Ok(Event::Text("hi"))));
    connection.send_text("ok").unwrap();
    assert_eq!(&connection.output()[2..6], &[0x73; 4]);
}

#[test]
fn client_opening_terminal_results_and_budget() {
    use straumr_ws::ResponseRejected;
    const MOST: usize = ClientHandshake::DEFAULT_MAX_RESPONSE_HEAD;

    let new = || sample_opening(ClientHandshake::with_nonce(*b"the sample nonce"));
    let refused = more(new().feed(INTERIM).unwrap());
    let Err(NotOpened::Refused(reply)) = refused.feed(REFUSAL) else {
        panic!("it was refused")
    };
    assert_refused(Error::Refused(reply));
    assert!(matches!(
        new().feed(b"HTTP/1.1 999\r\n\r\n"),
        Err(NotOpened::Response(ResponseRejected::HttpHead(
            straumr_http_core::HttpRule::InvalidStatus
        )))
    ));
    let large = more(new().feed(INTERIM).unwrap());
    let mut wire = b"HTTP/1.1 403\r\nX: ".to_vec();
    wire.resize(MOST - INTERIM.len(), b'a');
    assert!(matches!(
        large.feed(&wire),
        Err(NotOpened::Response(ResponseRejected::HeadTooLarge(_)))
    ));
    let mut wire = SWITCH.to_vec();
    wire.resize(4 * MOST, 0);
    let opened = new().feed(&wire).unwrap().done().unwrap();
    assert!(std::ptr::eq(opened.leftover, &wire[SWITCH.len() - 4..]));

    use std::sync::atomic::{AtomicUsize, Ordering};
    use straumr_base::entropy::{EntropyError, entropy_source};
    for fail_at in 0..2 {
        let draws = AtomicUsize::new(0);
        let source = entropy_source(move |dest| {
            if draws.fetch_add(1, Ordering::Relaxed) == fail_at {
                return Err(EntropyError::Unavailable);
            }
            dest.fill(1);
            Ok(())
        });
        let result = ClientOpening::with_entropy(
            &ClientHandshake::template(),
            straumr_ws::Destination::new("x", "/").unwrap(),
            source,
        );
        assert!(matches!(
            result,
            Err(straumr_ws::PreparationError::Setup(
                EntropyError::Unavailable
            ))
        ));
    }
}
