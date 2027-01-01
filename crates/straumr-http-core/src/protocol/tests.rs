use super::*;

#[test]
fn a_selection_is_one_of_what_was_offered() {
    use HttpProtocol::{Http1, Http2};
    for protocol in [Http1, Http2] {
        assert_eq!(HttpProtocol::from_alpn(protocol.alpn()), Some(protocol));
        assert_eq!(protocol.offer().first(), Some(&protocol));
        assert_eq!(protocol.offer().last(), Some(&Http1));
    }
    for (offered, selection, expected) in [
        (Http1.offer(), None, Some(Http1)),
        (Http1.offer(), Some(&b"http/1.1"[..]), Some(Http1)),
        (Http1.offer(), Some(b"h2"), None),
        (Http2.offer(), None, Some(Http1)),
        (Http2.offer(), Some(b"http/1.1"), Some(Http1)),
        (Http2.offer(), Some(b"h2"), Some(Http2)),
        (&[Http2], None, None),
        (&[], None, None),
    ] {
        assert_eq!(HttpProtocol::negotiated(offered, selection), expected);
    }
    for unknown in [&b""[..], b"h3", b"H2", b"h2c", b"http/1.0", b"http/1.1 "] {
        assert_eq!(HttpProtocol::from_alpn(unknown), None);
        assert_eq!(HttpProtocol::negotiated(Http2.offer(), Some(unknown)), None);
    }
}
