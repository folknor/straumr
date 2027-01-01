use super::super::*;

/// Every variant of `HttpRule`, for the `from_error` checks below. The
/// enum is `#[non_exhaustive]`, so a new variant must be added here by hand.
const ALL_ERRORS: &[HttpRule] = &[
    HttpRule::InvalidStartLine,
    HttpRule::InvalidMethod,
    HttpRule::InvalidTarget,
    HttpRule::InvalidVersion,
    HttpRule::UnsupportedVersion,
    HttpRule::Http2Preface,
    HttpRule::InvalidStatus,
    HttpRule::BareCr,
    HttpRule::BareLf,
    HttpRule::ObsFold,
    HttpRule::InvalidHeaderName,
    HttpRule::WhitespaceBeforeColon,
    HttpRule::InvalidHeaderValue,
    HttpRule::MissingHost,
    HttpRule::InvalidHost,
    HttpRule::InvalidContentLength,
    HttpRule::DuplicateContentLength,
    HttpRule::ConflictingFraming,
    HttpRule::InvalidTransferEncoding,
    HttpRule::UnsupportedTransferEncoding,
    HttpRule::TransferEncodingInHttp10,
    HttpRule::InvalidChunkSize,
    HttpRule::InvalidChunkExtension,
    HttpRule::InvalidChunkTerminator,
    HttpRule::UnexpectedEof,
    HttpRule::UnexpectedData,
    HttpRule::UnexpectedUpgrade(straumr_http_core::UpgradeRefusal::NotOffered),
    straumr_http_core::BodyLimit(1).exceeded(),
];

/// Every refusal carries its exact status and static description.
#[test]
fn test_from_error_uses_the_status_and_static_text_of_every_variant() {
    assert_eq!(ALL_ERRORS.len(), 28);
    for e in ALL_ERRORS {
        let r = Response::from_error(e);
        assert_eq!(
            r.status().as_status(),
            straumr_http_core::RefusalStatus::for_request(*e).as_status(),
            "{e:?}"
        );
        let detail = e.message();
        assert_eq!(r.body_bytes(), Some(detail.as_bytes()), "{e:?}");
        assert!(r.closes(), "{e:?}");
    }
}

/// The answer to a refused request carries none of the refused
/// bytes, only the static text.
#[test]
fn test_error_answer_never_reflects_the_refused_bytes() {
    for (input, expected) in [
        (
            &b"GET / HTTP/1.1\r\nHost: a\r\nX-ATTACKER\x00: 1\r\n\r\n"[..],
            HttpRule::InvalidHeaderName,
        ),
        (
            b"GET /<script>ATTACKER</script> HTTP/1.1\r\nHost: a\r\n\r\n",
            HttpRule::InvalidTarget,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: ATTACKER host\r\n\r\n",
            HttpRule::InvalidHost,
        ),
    ] {
        let mut conn = ServerConn::new();
        let _feed_result = conn.feed(input);
        let err = conn.poll().unwrap_err();
        assert_eq!(err, expected);
        let mut out = Vec::new();
        conn.respond(&Response::from_error(&err), &mut out).unwrap();
        assert!(out.starts_with(b"HTTP/1.1 400 "));
        assert!(out.ends_with(err.to_string().as_bytes()));
        assert!(
            !out.windows(8).any(|w| w == b"ATTACKER"),
            "{}",
            String::from_utf8_lossy(&out)
        );
    }
}
