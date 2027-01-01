use super::super::*;

/// 0.CL desync: a GET with `Content-Length` and a body. A hop
/// that ignores the body on GET would read it as the next request; this
/// crate honours `Content-Length` on every method, so the body stays body
/// and the pipelined request after it is the second request.
#[test]
fn test_get_with_content_length_body_then_pipelined_request_frames_both() {
    let input = b"GET /a HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nGET /GET /b HTTP/1.1\r\nHost: a\r\n\r\n";
    let events = whole_and_split(input);
    assert_eq!(targets(&events), ["/a", "/b"], "{events:?}");
    assert!(events.contains(&Ev::Body(b"GET /".to_vec())), "{events:?}");
    let Ev::Head { framing, .. } = &events[0] else {
        panic!("{events:?}");
    };
    assert_eq!(
        *framing,
        BodyFraming::Length(std::num::NonZeroU64::new(5).unwrap())
    );
}

/// 0.CL: answering before the declared body was read closes the
/// connection, so whatever the peer sends as "body" is never parsed as a
/// request.
#[test]
fn test_early_answer_with_unread_body_closes_before_smuggled_request() {
    let mut conn = ServerConn::new();
    let _feed_result = conn.feed(
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 30\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
    );
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    let mut out = Vec::new();
    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::UNAUTHORIZED),
        &mut out,
    )
    .unwrap();
    assert!(out.windows(17).any(|w| w == b"connection: close"));
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
    assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
}

/// Pipelining flood: a peer that pipelines 100,000 requests and never
/// reads a response gets exactly one request parsed. The rest waits in the
/// bounded input buffer: `feed` takes at most `Limits::buffer_capacity()`
/// bytes in all and then returns 0, and `poll` reports `AwaitingResponse`
/// until the response is written. Nothing taken is lost: once answered,
/// the next request is parsed.
#[test]
fn test_unanswered_pipelining_flood_stays_in_the_bounded_buffer() {
    let one: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let capacity = Limits::new().buffer_capacity();
    let mut conn = ServerConn::new();
    let mut taken = 0usize;
    let mut full = false;
    let mut kinds = Vec::with_capacity(100_000);
    for i in 0..100_000 {
        let n = conn.feed(one);
        if full {
            assert_eq!(n, 0, "offer {i}: feed took bytes after the buffer filled");
        }
        full |= n < one.len();
        taken += n;
        kinds.push(match conn.poll().unwrap() {
            ServerEvent::Request(_) => "Request",
            ServerEvent::RequestEnd => "RequestEnd",
            ServerEvent::AwaitingResponse => "AwaitingResponse",
            other => panic!("offer {i}: unexpected {other:?}"),
        });
    }
    assert!(full, "100,000 requests fit in the buffer");
    assert!(taken <= capacity, "took {taken} bytes, capacity {capacity}");
    assert!(conn.remaining_input().len() <= capacity);
    assert_eq!(kinds[..2], ["Request", "RequestEnd"]);
    assert!(
        kinds[2..].iter().all(|k| *k == "AwaitingResponse"),
        "{:?}",
        kinds.iter().find(|k| **k != "AwaitingResponse")
    );
    assert_eq!(conn.progress(), Progress::AwaitingResponse);

    conn.respond(
        &Response::new(straumr_http_core::FinalStatus::NO_CONTENT),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(r)) if r.path() == "/"));
}
