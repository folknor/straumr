//! The head from `ServerConn::prepare_response` and the body the caller
//! sends after a `Raw` plan match the output of `respond` byte for byte.
//! Both methods leave the connection in the same state.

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

#[path = "support/request_facts.rs"]
mod facts;
use facts::{RequestFacts, request_facts};

#[derive(Debug, PartialEq, Eq)]
enum Next {
    Request(Box<RequestFacts>),
    Body(Vec<u8>),
    Trailers(Vec<(String, Vec<u8>)>),
    RequestEnd,
    NeedInput,
    AwaitingResponse,
    Upgraded,
    Closed,
}

fn after(
    conn: &mut ServerConn,
) -> (
    straumr_http_core::Persistence,
    Result<Next, straumr_http_core::PeerError>,
) {
    (
        conn.persistence(),
        conn.poll().map(|event| match event {
            ServerEvent::Request(head) => Next::Request(Box::new(request_facts(&head))),
            ServerEvent::Body(data) => Next::Body(data.to_vec()),
            ServerEvent::Trailers(fields) => {
                Next::Trailers(fields.map(|(n, v)| (n.into(), v.to_vec())).collect())
            }
            ServerEvent::RequestEnd => Next::RequestEnd,
            ServerEvent::NeedInput => Next::NeedInput,
            ServerEvent::AwaitingResponse => Next::AwaitingResponse,
            ServerEvent::Upgraded => Next::Upgraded,
            ServerEvent::Closed => Next::Closed,
        }),
    )
}

fn response(status: u16, body: &[u8], kind: u8) -> Response<straumr_http_core::Wire> {
    let r = straumr_http_core::Head::new(straumr_http_core::FinalStatus::new(status).unwrap())
        .header("x-kind", "test");
    match kind {
        0 => r.body(body.to_vec()).into_wire(),
        1 => r.body(body.to_vec()).close().into_wire(),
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
        let plan = split.prepare_response(&r).map(|prepared|prepared.commit(None,&mut got));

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

        if status == 304 && kind == 3 {
            prop_assert_eq!(plan, Ok(BodyPlan::None));
            let length = format!("content-length: {}\r\n", body.len());
            prop_assert!(got.windows(length.len()).any(|line| line == length.as_bytes()));
            prop_assert!(got.ends_with(b"\r\n\r\n"));
        }
        match (full, plan) {
            (Ok(full), Ok(plan)) => {
                let head = request == 1;
                match plan {
                    BodyPlan::Raw(_) => got.extend_from_slice(r.body_bytes().expect("full body")),
                    BodyPlan::None => {
                        prop_assert!(kind <= 1 || head || (status == 304 && kind == 3), "None for a streamed GET body");
                    }
                    BodyPlan::Stream(_) => {
                        prop_assert!(kind >= 2 && !head, "Stream for a full or HEAD body");
                    }
                }
                // The buffered call has already written a full body, so
                // only a stream is left for its caller.
                let left = if matches!(plan,BodyPlan::Raw(_)) { BodyPlan::None } else { plan };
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
        conn.prepare_response(&Response::new(straumr_http_core::FinalStatus::OK).body(big.clone()))
            .map(|prepared| prepared.commit(None, &mut out)),
        Ok(BodyPlan::Raw(10000))
    );
    assert!(out.ends_with(b"content-length: 10000\r\n\r\n"));

    // HEAD: the length is announced and nothing follows.
    let mut conn = ready(REQUESTS[1]);
    let mut out = Vec::new();
    assert_eq!(
        conn.prepare_response(&Response::new(straumr_http_core::FinalStatus::OK).body(big.clone()))
            .map(|prepared| prepared.commit(None, &mut out)),
        Ok(BodyPlan::None)
    );
    assert!(out.ends_with(b"content-length: 10000\r\n\r\n"));

    // HEAD with a streamed body: framing announced, nothing to produce.
    for r in [
        straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked(),
        straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).content_length(7),
    ] {
        let mut conn = ready(REQUESTS[1]);
        assert_eq!(
            conn.prepare_response(&r)
                .map(|prepared| prepared.commit(None, &mut Vec::new())),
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
        assert_eq!(
            conn.prepare_response(&r)
                .map(|prepared| prepared.commit(None, &mut Vec::new())),
            Ok(plan)
        );
    }
    assert!(matches!(
        ready(REQUESTS[0])
            .prepare_response(
                &straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked()
            )
            .map(|prepared| prepared.commit(None, &mut Vec::new())),
        Ok(BodyPlan::Stream(_))
    ));
}

#[test]
fn test_head_only_errors_write_nothing() {
    // No request yet.
    let mut conn = ServerConn::new();
    let mut out = Vec::new();
    assert!(matches!(
        conn.prepare_response(&Response::new(straumr_http_core::FinalStatus::OK))
            .map(|prepared| prepared.commit(None, &mut out)),
        Err(UsageError::InvalidState(_))
    ));
    assert!(out.is_empty());

    // A body on a 204, and a second response.
    let mut conn = ready(REQUESTS[0]);
    assert_eq!(
        conn.prepare_response(
            &Response::new(straumr_http_core::FinalStatus::NO_CONTENT).body(&b"x"[..])
        )
        .map(|prepared| prepared.commit(None, &mut out)),
        Err(UsageError::BodyNotAllowed)
    );
    assert!(out.is_empty());
    assert_eq!(
        conn.prepare_response(&Response::new(straumr_http_core::FinalStatus::OK))
            .map(|prepared| prepared.commit(None, &mut out)),
        Ok(BodyPlan::None)
    );
    let len = out.len();
    assert!(matches!(
        conn.prepare_response(&Response::new(straumr_http_core::FinalStatus::OK))
            .map(|prepared| prepared.commit(None, &mut out)),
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
        (
            REQUESTS[0],
            straumr_http_core::Head::new(FinalStatus::OK).chunked(),
        ),
        (
            REQUESTS[0],
            Response::new(FinalStatus::OK).close().into_wire(),
        ),
        (
            REQUESTS[3],
            straumr_http_core::Head::new(FinalStatus::OK).chunked(),
        ),
        (UPGRADE, Response::switching_protocols("x").into_wire()),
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
