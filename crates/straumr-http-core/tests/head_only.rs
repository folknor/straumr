#![cfg(feature = "client")]

//! `ServerConn::respond_head_only` (A-224): the head it writes, plus the
//! body the caller sends after a `Raw` plan, is byte for byte what
//! `respond` writes, and it leaves the connection in the same state.

use proptest::prelude::*;
use straumr_http_core::{BodyPlan, Response, ServerConn, ServerEvent, UsageError};

/// A connection that has read `request` to its end.
fn ready(request: &[u8]) -> ServerConn {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(request);
    loop {
        match conn.poll() {
            Ok(ServerEvent::RequestEnd) => return conn,
            Ok(ServerEvent::Request(_) | ServerEvent::Body(_)) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// What the next poll says after the response (the follow-up state).
fn after(conn: &mut ServerConn) -> String {
    let persistence = conn.persistence();
    format!("{:?} {persistence:?}", conn.poll())
}

fn response(status: u16, body: &[u8], kind: u8) -> Response {
    let r = Response::new(straumr_http_core::FinalStatus::new(status).unwrap())
        .header("x-kind", "test");
    match kind {
        0 => r.body(body.to_vec()),
        1 => r.body(body.to_vec()).close(),
        2 => r.chunked(),
        _ => r.content_length(body.len() as u64),
    }
}

const REQUESTS: [&[u8]; 4] = [
    b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
    b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n",
    b"GET / HTTP/1.0\r\n\r\n",
    b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn prop_head_only_plus_body_equals_respond(
        request in 0usize..REQUESTS.len(),
        status in prop::sample::select(vec![200u16, 201, 204, 206, 299, 304, 404, 500, 599]),
        body in prop::collection::vec(any::<u8>(), 0..9000),
        kind in 0u8..4,
    ) {
        let r = response(status, &body, kind);

        let mut whole = ready(REQUESTS[request]);
        let mut expected = Vec::new();
        let full = whole.respond(&r, &mut expected);

        let mut split = ready(REQUESTS[request]);
        let mut got = Vec::new();
        let plan = split.respond_head_only(&r, &mut got);

        // Prepared, given up and prepared again, it is the same once more.
        let mut kept = ready(REQUESTS[request]);
        let before = kept.persistence();
        drop(kept.prepare_response(&r));
        prop_assert_eq!(kept.persistence(), before);
        let mut committed = Vec::new();
        let prepared = kept.prepare_response(&r).map(|p| (p.streams(), p.commit(None, &mut committed)));
        prop_assert_eq!(&committed, &got);
        match (prepared, plan) {
            (Ok((streams, a)), Ok(b)) => {
                prop_assert_eq!(streams, matches!(b, BodyPlan::Stream(_)));
                prop_assert_eq!(core::mem::discriminant(&a), core::mem::discriminant(&b));
                prop_assert_eq!(kept.persistence(), split.persistence());
                prop_assert_eq!(kept.progress(), split.progress());
            }
            (a, b) => prop_assert_eq!(a.err(), b.err()),
        }

        match (full, plan) {
            (Ok(full), Ok(plan)) => {
                let head = request == 1;
                match plan {
                    BodyPlan::Raw => got.extend_from_slice(r.body_bytes().expect("full body")),
                    BodyPlan::None => {
                        prop_assert!(kind <= 1 || head, "None for a streamed GET body");
                    }
                    BodyPlan::Stream(_) => {
                        prop_assert!(kind >= 2 && !head, "Stream for a full or HEAD body");
                    }
                }
                // The buffered call has already written a full body, so
                // only a stream is left for its caller.
                let left = if plan == BodyPlan::Raw { BodyPlan::None } else { plan };
                if let BodyPlan::Stream(token) = left {
                    let BodyPlan::Stream(other) = full else { panic!("expected stream") };
                    prop_assert_ne!(token, other);
                    split.send_body(token, &body, &mut got).unwrap();
                    whole.send_body(other, &body, &mut expected).unwrap();
                    split.end_body(token, &mut got).unwrap();
                    whole.end_body(other, &mut expected).unwrap();
                } else {
                    prop_assert_eq!(full, left);
                }
                prop_assert_eq!(&got, &expected);
                prop_assert_eq!(after(&mut split), after(&mut whole));
            }
            (Err(a), Err(b)) => {
                prop_assert_eq!(a, b);
                prop_assert!(got.is_empty(), "bytes written on error");
            }
            (a, b) => prop_assert!(false, "respond {a:?}, head only {b:?}"),
        }
    }
}

#[test]
fn test_head_only_plans() {
    let big = vec![b'x'; 10_000];
    let mut conn = ready(REQUESTS[0]);
    let mut out = Vec::new();
    assert_eq!(
        conn.respond_head_only(
            &Response::new(straumr_http_core::FinalStatus::OK).body(big.clone()),
            &mut out
        ),
        Ok(BodyPlan::Raw)
    );
    assert!(out.ends_with(b"content-length: 10000\r\n\r\n"));

    // HEAD: the length is announced and nothing follows.
    let mut conn = ready(REQUESTS[1]);
    let mut out = Vec::new();
    assert_eq!(
        conn.respond_head_only(
            &Response::new(straumr_http_core::FinalStatus::OK).body(big.clone()),
            &mut out
        ),
        Ok(BodyPlan::None)
    );
    assert!(out.ends_with(b"content-length: 10000\r\n\r\n"));

    // HEAD with a streamed body: framing announced, nothing to produce.
    for r in [
        Response::new(straumr_http_core::FinalStatus::OK).chunked(),
        Response::new(straumr_http_core::FinalStatus::OK).content_length(7),
    ] {
        let mut conn = ready(REQUESTS[1]);
        assert_eq!(
            conn.respond_head_only(&r, &mut Vec::new()),
            Ok(BodyPlan::None)
        );
        assert!(!ready(REQUESTS[1]).prepare_response(&r).unwrap().streams());
    }

    // Empty body, 204, and a streamed body.
    for (r, plan) in [
        (
            Response::new(straumr_http_core::FinalStatus::OK),
            BodyPlan::None,
        ),
        (
            Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
            BodyPlan::None,
        ),
    ] {
        let mut conn = ready(REQUESTS[0]);
        assert_eq!(conn.respond_head_only(&r, &mut Vec::new()), Ok(plan));
    }
    assert!(matches!(
        ready(REQUESTS[0]).respond_head_only(
            &Response::new(straumr_http_core::FinalStatus::OK).chunked(),
            &mut Vec::new()
        ),
        Ok(BodyPlan::Stream(_))
    ));
}

#[test]
fn test_head_only_errors_write_nothing() {
    // No request yet.
    let mut conn = ServerConn::new();
    let mut out = Vec::new();
    assert!(matches!(
        conn.respond_head_only(&Response::new(straumr_http_core::FinalStatus::OK), &mut out),
        Err(UsageError::InvalidState(_))
    ));
    assert!(out.is_empty());

    // A body on a 204, and a second response.
    let mut conn = ready(REQUESTS[0]);
    assert_eq!(
        conn.respond_head_only(
            &Response::new(straumr_http_core::FinalStatus::NO_CONTENT).body(&b"x"[..]),
            &mut out
        ),
        Err(UsageError::BodyNotAllowed)
    );
    assert!(out.is_empty());
    assert_eq!(
        conn.respond_head_only(&Response::new(straumr_http_core::FinalStatus::OK), &mut out),
        Ok(BodyPlan::None)
    );
    let len = out.len();
    assert!(matches!(
        conn.respond_head_only(&Response::new(straumr_http_core::FinalStatus::OK), &mut out),
        Err(UsageError::InvalidState(_))
    ));
    assert_eq!(out.len(), len);
}

/// A handoff and a forced close are decided at preparation and take effect at
/// the commit alone.
#[test]
fn test_abandoned_preparation_changes_nothing() {
    use straumr_http_core::{FinalStatus, Progress};
    const UPGRADE: &[u8] =
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n";
    for (request, given_up) in [
        (REQUESTS[0], Response::new(FinalStatus::OK).chunked()),
        (REQUESTS[0], Response::new(FinalStatus::OK).close()),
        (REQUESTS[3], Response::new(FinalStatus::OK).chunked()),
        (UPGRADE, Response::switching_protocols("x")),
    ] {
        let mut conn = ready(request);
        drop(conn.prepare_response(&given_up).unwrap());
        assert_eq!(conn.progress(), Progress::AwaitingResponse);
        assert_eq!(conn.requests_served(), 0);
        let mut out = Vec::new();
        let answer = Response::new(FinalStatus::SERVICE_UNAVAILABLE);
        let plan = conn
            .prepare_response(&answer)
            .unwrap()
            .commit(None, &mut out);
        assert_eq!(plan, BodyPlan::None);

        let mut plain = ready(request);
        let mut expected = Vec::new();
        plain.respond(&answer, &mut expected).unwrap();
        assert_eq!(out, expected);
        assert!(conn.persistence().is_keep_alive());
        assert_eq!(after(&mut conn), after(&mut plain));
    }
}
