use super::*;

/// One after the other, so that the client never has many open.
#[test]
fn late_frames_on_a_forgotten_stream_do_not_end_the_connection() {
    let mut c = client_with_stream("GET");
    c.reset(sid(1), ErrorCode::CANCEL);
    for _ in 0..300 {
        let stream = c.send_request(&get("/"), AfterHeaders::End).unwrap();
        c.reset(stream, ErrorCode::CANCEL);
    }
    assert!(!c.recently_reset(sid(1)) && !c.recently_reset(sid(3)));
    feed_all(&mut c, &data(1, false));
    let events = drain_client(&mut c);
    assert!(events.is_empty(), "{events:?}");
    let mut enc = initial_encoder();
    let ok = [(&b":status"[..], &b"200"[..])];
    let events = headers(&mut c, &mut enc, 3, &ok, false);
    assert!(events.is_empty(), "{events:?}");

    let stream = c
        .send_request(&get("/"), AfterHeaders::End)
        .unwrap()
        .value();
    let response = C::Response {
        stream,
        status: 200,
        end: true,
    };
    assert_eq!(headers(&mut c, &mut enc, stream, &ok, true), [response]);
}

/// A server that had begun to answer a stream that its `GOAWAY` leaves out.
#[test]
fn late_data_on_a_stream_left_out_spares_the_others() {
    let mut c = client_with_stream("GET");
    c.send_request(&get("/"), AfterHeaders::End).unwrap();
    let mut enc = initial_encoder();
    let ok = [(&b":status"[..], &b"200"[..])];
    headers(&mut c, &mut enc, 3, &ok, false);
    feed_all(&mut c, &goaway(1, ErrorCode::NO_ERROR));
    assert_eq!(drain_client(&mut c).len(), 2);
    feed_all(&mut c, &data(3, true));
    let events = drain_client(&mut c);
    assert!(events.is_empty(), "{events:?}");
    let response = C::Response {
        stream: 1,
        status: 200,
        end: true,
    };
    assert_eq!(headers(&mut c, &mut enc, 1, &ok, true), [response]);
}
