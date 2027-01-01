use super::*;

#[test]
fn bodyless_methods_reject_framing_that_can_carry_content() {
    for (line, error) in [
        ("CONNECT a:443", HttpRule::ConnectBody),
        ("TRACE /", HttpRule::TraceBody),
    ] {
        for (framing, refused) in [
            ("", false),
            ("Content-Length: 0\r\n", false),
            ("Content-Length: 1\r\n", true),
            ("Transfer-Encoding: chunked\r\n", true),
        ] {
            let head = format!("{line} HTTP/1.1\r\nHost: a:443\r\n{framing}\r\n");
            let input = head.as_bytes();
            assert_eq!(reference::request_head(input, u64::MAX).is_none(), refused);
            assert_eq!(crate::server_error(input), refused.then_some(error));
        }
    }
}
