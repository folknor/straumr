use super::super::*;

/// Unknown expectations are reported for any version and
/// never change framing.
#[test]
fn test_has_unknown_expectation_reported_never_frames() {
    for (input, continue_, unknown) in [
        (
            &b"PUT / HTTP/1.1\r\nHost: a\r\nExpect: 100-continuex\r\nContent-Length: 1\r\n\r\nz"[..],
            false,
            true,
        ),
        (
            b"PUT / HTTP/1.1\r\nHost: a\r\nExpect: foo\r\nContent-Length: 1\r\n\r\nz",
            false,
            true,
        ),
        (
            b"PUT / HTTP/1.0\r\nExpect: foo\r\nContent-Length: 1\r\n\r\nz",
            false,
            true,
        ),
        (
            b"PUT / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue, foo\r\nContent-Length: 1\r\n\r\nz",
            true,
            true,
        ),
        (
            b"PUT / HTTP/1.1\r\nHost: a\r\nExpect: 100-Continue\r\nContent-Length: 1\r\n\r\nz",
            true,
            false,
        ),
        (
            b"PUT / HTTP/1.1\r\nHost: a\r\nExpect:\r\nContent-Length: 1\r\n\r\nz",
            false,
            false,
        ),
        (
            b"PUT / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nz",
            false,
            false,
        ),
    ] {
        let mut conn = ServerConn::new();
        let _feed_result = conn.feed(input);
        let ServerEvent::Request(req) = conn.poll().unwrap() else {
            panic!()
        };
        assert_eq!(req.expects_continue(), continue_, "{input:?}");
        assert_eq!(req.has_unknown_expectation(), unknown, "{input:?}");
        // The one body byte is framed by Content-Length whatever Expect says.
        let events = drive_server(&[input], Limits::new());
        assert!(events.contains(&Ev::Body(b"z".to_vec())), "{input:?}");
    }
}
