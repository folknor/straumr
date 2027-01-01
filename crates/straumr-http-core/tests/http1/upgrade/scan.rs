//! Incremental and component-based parsers share HTTP/1 interpretation.

use straumr_http_core::{
    HttpRule, LimitKind, Limits, Method, OwnedRequestHead,
    h1::{BodyFraming, Parsed, UpgradeHeadScan},
};

#[test]
fn upgrade_offers_are_product_tokens() {
    for (line, valid) in [("x/, a/b/c", false), ("x/, a/b/c, y/2", true)] {
        let wire =
            format!("GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: {line}\r\n\r\n");
        let mut scan = UpgradeHeadScan::default();
        let Parsed::Complete { head, .. } = scan.request(wire.as_bytes(), wire.len()).unwrap()
        else {
            panic!()
        };
        let request = head.view();
        assert_eq!(request.is_upgrade(), valid);
        assert!(request.upgrade_protocols().eq(valid.then_some(&b"y/2"[..])));
        assert_eq!(request.header("upgrade"), Some(line.as_bytes()));
    }
}

#[test]
fn request_spans_and_length_at_every_cut() {
    let wire = b"GET /a HTTP/1.1\r\nHost: x\r\nA: 1\r\nB:\t two \r\n\r\nrest";
    let end = wire.len() - 4;
    for cut in 0..=wire.len() {
        let mut state = UpgradeHeadScan::default();
        if cut < end {
            assert!(matches!(
                state.request(&wire[..cut], end),
                Ok(Parsed::Partial)
            ));
        }
        let Parsed::Complete { head, len } = state.request(&wire[..cut.max(end)], end).unwrap()
        else {
            panic!("cut {cut}")
        };
        let request = head.view();
        let raw = request.raw();
        assert_eq!(
            raw.start_line().get(raw.bytes()),
            Some(&b"GET /a HTTP/1.1"[..])
        );
        assert_eq!(len, end);
        assert_eq!(
            request.headers().collect::<Vec<_>>(),
            [("Host", &b"x"[..]), ("A", b"1"), ("B", b"two")]
        );
    }
    let mut state = UpgradeHeadScan::default();
    assert!(matches!(
        state.request(b"GET / HTTP/1.1\r", 100),
        Ok(Parsed::Partial)
    ));
    assert_eq!(
        state.request(b"GET / HTTP/1.1\rx\r\n", 100).unwrap_err(),
        HttpRule::BareCr.into()
    );
}

#[test]
fn bytewise_scanning_keeps_fields_across_spill() {
    let mut wire = b"GET / HTTP/1.1\r\nHost: x\r\n".to_vec();
    let mut count = 1;
    while wire.len() < 16 * 1024 - 64 {
        wire.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
        count += 1;
    }
    let mut state = UpgradeHeadScan::default();
    for end in 1..=wire.len() {
        assert!(matches!(
            state.request(&wire[..end], 16384),
            Ok(Parsed::Partial)
        ));
    }
    let mut duplicate = state.clone();
    let mut invalid = wire.clone();
    invalid.extend_from_slice(b"Host: x\r\n\r\n");
    assert_eq!(
        duplicate.request(&invalid, 16384).unwrap_err(),
        HttpRule::InvalidHost.into()
    );
    wire.extend_from_slice(b"\r\n");
    let Parsed::Complete { head, len } = state.request(&wire, 16384).unwrap() else {
        panic!()
    };
    assert_eq!(len, wire.len());
    assert_eq!(head.view().headers().count(), count);
    assert_eq!(head.view().host(), Some("x"));
}

#[test]
fn components_cannot_inject_lines_or_hide_fields() {
    let limits = Limits::ceilings();
    for extra in [
        ("X", &b"x\r\nHost: y"[..]),
        ("X ", b"value"),
        ("Y:B", b"value"),
        ("X", b" pad"),
        ("Host", b"x"),
        ("Content-Length", b"0, 0"),
    ] {
        assert!(
            OwnedRequestHead::build(&Method::GET, "/", [("Host", &b"x"[..]), extra], &limits)
                .is_err()
        );
    }
    for target in ["/bad%2", "/x HTTP/1.1\r\nHost: y", "/x#frag"] {
        assert_eq!(
            OwnedRequestHead::build(&Method::GET, target, [("Host", &b"x"[..])], &limits),
            Err(HttpRule::InvalidTarget)
        );
    }
    let fields = [("Host", &b"x"[..]), ("Content-Length", b"00")];
    let wire = b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 00\r\n\r\n";
    let bounded = |bytes| {
        limits
            .try_with_max_head_bytes(straumr_http_core::ByteCount(bytes))
            .unwrap()
    };
    let head = OwnedRequestHead::build(&Method::GET, "/", fields, &bounded(wire.len())).unwrap();
    let request = head.http1().unwrap();
    assert_eq!(request.raw().bytes(), wire);
    assert_eq!(request.framing(), BodyFraming::None);
    assert_eq!(
        request.to_owned().view().headers().collect::<Vec<_>>(),
        fields
    );
    assert_eq!(
        OwnedRequestHead::build(&Method::GET, "/", fields, &bounded(wire.len() - 1))
            .unwrap_err()
            .limit(),
        Some(LimitKind::HeadBytes)
    );
}

#[test]
fn response_status_line_and_empty_fields() {
    for (line, status) in [
        ("HTTP/1.1 101 Switching Protocols", 101),
        ("HTTP/1.1 404", 404),
        ("HTTP/1.1 101 OK", 101),
    ] {
        let wire = format!("{line}\r\n\r\n");
        let mut state = UpgradeHeadScan::default();
        let Parsed::Complete { head, len } = state
            .response(
                wire.as_bytes(),
                wire.len(),
                straumr_http_core::h1::ResponseContext::origin(Method::GET),
            )
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(head.view().status(), status);
        assert_eq!(head.view().headers().count(), 0);
        assert_eq!(len, wire.len());
    }
    for bad in [
        "10", "1010", "-10", " 101", "101 a\0b", "999 ", "099", "600",
    ] {
        let wire = format!("HTTP/1.1 {bad}\r\n\r\n");
        assert!(
            UpgradeHeadScan::default()
                .response(
                    wire.as_bytes(),
                    100,
                    straumr_http_core::h1::ResponseContext::origin(Method::GET)
                )
                .is_err()
        );
    }
}
