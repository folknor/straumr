use super::super::*;

/// The offered protocols, `h2c` left out; empty when the
/// request is not an upgrade.
#[test]
fn test_upgrade_protocols_omit_h2c_and_need_an_upgrade() {
    let protocols = |input: &[u8]| -> Vec<Vec<u8>> {
        let mut conn = ServerConn::new();
        let _feed_result = conn.feed(input);
        let ServerEvent::Request(req) = conn.poll().unwrap() else {
            panic!()
        };
        req.upgrade_protocols().map(<[u8]>::to_vec).collect()
    };
    assert_eq!(
        protocols(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: h2c, websocket\r\n\r\n"
        ),
        [b"websocket".to_vec()]
    );
    assert_eq!(
        protocols(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: foo/2\r\nUpgrade: H2C, bar\r\n\r\n"),
        [b"foo/2".to_vec(), b"bar".to_vec()]
    );
    assert!(protocols(b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n").is_empty());
    assert!(
        protocols(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: h2c\r\n\r\n")
            .is_empty()
    );
    assert!(
        protocols(b"GET / HTTP/1.0\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n")
            .is_empty()
    );
}
