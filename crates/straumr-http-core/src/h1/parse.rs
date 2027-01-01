//! The stateless parsers. They run the connections' own scanner and interpretation over a
//! caller's slice, with the field records written into a caller's array: they allocate nothing.

use super::{
    ParseError, RequestHead, ResponseContext, ResponseHead,
    interpret::{RequestInfo, ResponseInfo, interpret_request, interpret_response},
    scanner::{LineScan, ScannedHead},
};
use crate::{FieldSpan, HttpRule, Limits};
use std::fmt;

/// The result of a stateless parse: a complete head and how many bytes of
/// input were taken up to its end, or `Partial` when the input ends before the head does.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{FieldSpan, Limits, h1::{Parsed, parse_request_head}};
///
/// let mut fields = [FieldSpan::default(); 16];
/// let parsed = parse_request_head(b"GET / HTTP/1.1\r\nHo", &Limits::new(), &mut fields)?;
/// assert!(matches!(parsed, Parsed::Partial));
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub enum Parsed<T> {
    /// A whole head. It ends `len` bytes into the input, where the body (if
    /// any) starts.
    Complete {
        /// The parsed head.
        head: T,
        /// The bytes of input that were taken: the head, and any empty lines
        /// before a request, which are not part of it.
        len: usize,
    },
    /// The input ends before the head does: call again with more input.
    Partial,
}

/// A request head from [`parse_request_head`], borrowing the input and the
/// caller's field array.
///
/// # Examples
///
/// See [`parse_request_head`].
#[derive(Clone, Copy)]
pub struct ParsedRequest<'a> {
    bytes: &'a [u8],
    fields: &'a [FieldSpan],
    info: RequestInfo,
}

impl ParsedRequest<'_> {
    /// The usual view of the head.
    ///
    /// # Examples
    ///
    /// See [`parse_request_head`].
    #[must_use]
    pub fn view(&self) -> RequestHead<'_> {
        RequestHead::new(self.bytes, self.fields, &self.info)
    }
}

impl fmt::Debug for ParsedRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.view(), f)
    }
}

/// Parses one request head from the start of `input`, with the rules and
/// budgets of [`ServerConn`](crate::h1::ServerConn) (the same scanner and
/// interpretation code), writing the field records into `fields`. Like it,
/// it skips empty lines before the request; the records count from the
/// request line, which [`RawHead::bytes`](super::RawHead::bytes) starts with. Allocates nothing. Unlike `ServerConn`, it does not check for the HTTP/2
/// connection preface first; call [`h2_preface`](crate::h2_preface)
/// for that.
///
/// It is stateless: given more input after `Partial`, it parses again from
/// the start. A caller that receives a head in many small pieces and needs
/// linear total work should use `ServerConn`, which resumes where it
/// stopped.
///
/// # Errors
///
/// [`ParseError::FewSlots`] if `fields` is too short for a head that is within
/// `limits`. Otherwise every request parse error `ServerConn::poll` can return for a head,
/// except `UnexpectedEof` (running out of input is `Partial` here) and
/// `Http2Preface` (the preface is reported as
/// [`HttpRule::UnsupportedVersion`]; call
/// [`h2_preface`](crate::h2_preface) first to tell them apart).
///
/// # Examples
///
/// ```
/// use straumr_http_core::{FieldSpan, Limits, h1::{Parsed, parse_request_head}};
///
/// let input = b"POST /notes HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello";
/// let mut fields = [FieldSpan::default(); 32];
/// let Parsed::Complete { head, len } = parse_request_head(input, &Limits::new(), &mut fields)? else {
///     panic!("incomplete");
/// };
/// let req = head.view();
/// assert_eq!(req.path(), "/notes");
/// assert_eq!(req.content_length(), Some(5));
/// assert_eq!(&input[len..], b"hello");
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn parse_request_head<'a>(
    input: &'a [u8],
    limits: &Limits,
    fields: &'a mut [FieldSpan],
) -> Result<Parsed<ParsedRequest<'a>>, ParseError> {
    let mut lines = LineScan::new();
    let skipped = lines.skip_empty_lines(input, limits);
    let Some(scan) = lines.read_into(&input[skipped..], limits, fields)? else {
        return Ok(Parsed::Partial);
    };
    let head = ParsedRequest::interpret(scan, limits)?;
    Ok(Parsed::Complete {
        head,
        len: skipped + scan.bytes().len(),
    })
}

impl<'a> ParsedRequest<'a> {
    pub(crate) fn interpret(scan: ScannedHead<'a>, limits: &Limits) -> Result<Self, HttpRule> {
        let info = interpret_request(scan, limits)?;
        Ok(Self {
            bytes: scan.bytes(),
            fields: scan.fields(),
            info,
        })
    }
}

/// A response head from [`parse_response_head`].
///
/// # Examples
///
/// See [`parse_response_head`].
#[derive(Clone, Copy)]
pub struct ParsedResponse<'a> {
    bytes: &'a [u8],
    fields: &'a [FieldSpan],
    info: ResponseInfo,
}

impl ParsedResponse<'_> {
    /// The usual view of the head.
    ///
    /// # Examples
    ///
    /// See [`parse_response_head`].
    #[must_use]
    pub fn view(&self) -> ResponseHead<'_> {
        ResponseHead::new(self.bytes, self.fields, &self.info)
    }
}

impl fmt::Debug for ParsedResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.view(), f)
    }
}

/// Parses one response head from the start of `input` with the rules of
/// [`ClientConn`](crate::h1::ClientConn), framed by the method of the request
/// it answers (a response to `HEAD` has no body; a 2xx to `CONNECT` is a
/// tunnel). For an informational head parse the next head after `len`,
/// except when [`ResponseHead::persistence`] indicates a protocol switch.
/// Pass
/// [`ResponseContext::absolute`] for absolute-form requests so Proxy-Connection
/// affects persistence just as it does on the connection.
/// Allocates nothing.
///
/// # Errors
///
/// Every response parse error `ClientConn::poll` can return for a head
/// (`UnexpectedEof` aside), and [`ParseError::FewSlots`] if `fields` is too short for
/// a head that is within `limits`.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{FieldSpan, Limits, Method, h1::{BodyFraming, Parsed, parse_response_head}};
///
/// let input = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n";
/// let mut fields = [FieldSpan::default(); 8];
/// let Parsed::Complete { head, .. } = parse_response_head(input, &Limits::new(), straumr_http_core::h1::ResponseContext::origin(Method::HEAD), &mut fields)? else {
///     panic!("incomplete");
/// };
/// // A response to HEAD has no body, whatever its fields say.
/// assert_eq!(head.view().framing(), BodyFraming::None);
/// assert_eq!(head.view().content_length(), Some(100));
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn parse_response_head<'a>(
    input: &'a [u8],
    limits: &Limits,
    context: ResponseContext,
    fields: &'a mut [FieldSpan],
) -> Result<Parsed<ParsedResponse<'a>>, ParseError> {
    let Some(scan) = LineScan::new().read_into(input, limits, fields)? else {
        return Ok(Parsed::Partial);
    };
    let head = ParsedResponse::interpret(scan, limits, context)?;
    Ok(Parsed::Complete {
        head,
        len: scan.bytes().len(),
    })
}

impl<'a> ParsedResponse<'a> {
    pub(crate) fn interpret(
        scan: ScannedHead<'a>,
        limits: &Limits,
        context: ResponseContext,
    ) -> Result<Self, HttpRule> {
        let info = interpret_response(scan, limits, context)?;
        Ok(Self {
            bytes: scan.bytes(),
            fields: scan.fields(),
            info,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h1::StartLine;
    use crate::{
        Method, Span,
        h1::{BodyFraming, OwnedResponseHead},
        h1::{
            interpret::ResponseInfo,
            scanner::{HeadKind, ScanResult},
        },
    };

    #[test]
    fn opaque_reason_bytes_are_preserved() {
        let wire = b"HTTP/1.1 204 \xff\x80\r\n\r\n";
        let Parsed::Complete { head, .. } = parse_response_head(
            wire,
            &Limits::new(),
            ResponseContext::origin(Method::GET),
            &mut [],
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(head.view().reason(), b"\xff\x80");
        assert_eq!(head.view().body_size(), crate::BodySize::Empty);
    }

    #[test]
    fn absolute_form_context_observes_proxy_close() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nProxy-Connection: close\r\n\r\n";
        for (context, persistent) in [
            (ResponseContext::origin(Method::GET), true),
            (ResponseContext::absolute(Method::GET), false),
        ] {
            let mut slots = [FieldSpan::default(); 2];
            let Parsed::Complete { head, .. } =
                parse_response_head(wire, &Limits::new(), context, &mut slots).unwrap()
            else {
                panic!()
            };
            assert_eq!(head.view().persistence().is_keep_alive(), persistent);
        }
    }

    fn response(line: &[u8]) -> Result<ResponseInfo, HttpRule> {
        let mut msg = line.to_vec();
        msg.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let mut lines = LineScan::new();
        let mut fields: Vec<FieldSpan> = Vec::new();
        let ScanResult::Done(_) =
            lines.advance(&msg, &Limits::new(), HeadKind::Head, &mut fields)?
        else {
            panic!("incomplete");
        };
        interpret_response(
            lines.finished(&msg, &fields),
            &Limits::new(),
            ResponseContext::origin(Method::GET),
        )
    }

    #[test]
    fn test_shared_response_framing_exceptions() {
        let mut fields = [FieldSpan::default(); 4];
        let limits = Limits::new();
        let tunnel = b"HTTP/1.1 200 OK\r\nContent-Length: invalid\r\nContent-Length: 1\r\nTransfer-Encoding: invalid;\r\n\r\ntunnel";
        let Ok(Parsed::Complete { head, len }) = parse_response_head(
            tunnel,
            &limits,
            ResponseContext::origin(Method::CONNECT),
            &mut fields,
        ) else {
            panic!("successful CONNECT ignores framing fields");
        };
        assert_eq!(head.view().content_length(), None);
        assert_eq!(&tunnel[len..], b"tunnel");
        assert!(
            parse_response_head(
                tunnel,
                &limits,
                ResponseContext::origin(Method::GET),
                &mut fields
            )
            .is_err()
        );

        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: , chunked, ,\r\n\r\n";
        let Ok(Parsed::Complete { head, .. }) = parse_response_head(
            response,
            &limits,
            ResponseContext::origin(Method::GET),
            &mut fields,
        ) else {
            panic!("responses tolerate a bounded number of empty codings");
        };
        assert_eq!(head.view().framing(), BodyFraming::Chunked);
        let excessive = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: ,,,,,,,,,,,,,,,,,chunked\r\n\r\n";
        let over = Some(ParseError::Peer(HttpRule::OverLimit(
            crate::OverLimit::EMPTY_CODINGS,
        )));
        assert_eq!(
            parse_response_head(
                excessive,
                &limits,
                ResponseContext::origin(Method::GET),
                &mut fields
            )
            .err(),
            over
        );
        for n in [8, 9] {
            let wire = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: ,,,,,,,\r\nTransfer-Encoding: {}chunked\r\n\r\n",
                ",".repeat(n)
            );
            assert_eq!(
                parse_response_head(
                    wire.as_bytes(),
                    &limits,
                    ResponseContext::origin(Method::GET),
                    &mut fields
                )
                .err(),
                if n == 8 { None } else { over }
            );
        }
    }

    #[test]
    fn metadata_can_describe_other_codings_but_never_double_chunking() {
        for (method, status) in [(Method::HEAD, 200), (Method::GET, 304)] {
            for codings in [
                "gzip, chunked",
                "chunked, Chunked",
                "chunked\r\nTransfer-Encoding: chunked",
            ] {
                let wire = format!("HTTP/1.1 {status} OK\r\nTransfer-Encoding: {codings}\r\n\r\n");
                let mut fields = [FieldSpan::default(); 2];
                let result = parse_response_head(
                    wire.as_bytes(),
                    &Limits::new(),
                    ResponseContext::origin(method.clone()),
                    &mut fields,
                );
                if codings == "gzip, chunked" {
                    assert!(matches!(result, Ok(Parsed::Complete { .. })));
                } else {
                    let error = ParseError::Peer(HttpRule::InvalidTransferEncoding);
                    assert_eq!(result.unwrap_err(), error);
                }
            }
        }
    }

    #[test]
    fn test_content_free_responses_check_framing_fields() {
        let mut fields = [FieldSpan::default(); 3];
        let limits = Limits::new();
        for (method, status) in [
            (Method::GET, 204),
            (Method::HEAD, 200),
            (Method::GET, 304),
            (Method::GET, 103),
        ] {
            let msg = format!(
                "HTTP/1.1 {status}\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n"
            );
            assert_eq!(
                parse_response_head(
                    msg.as_bytes(),
                    &limits,
                    ResponseContext::origin(method),
                    &mut fields
                )
                .err(),
                Some(ParseError::Peer(HttpRule::ConflictingFraming))
            );
        }
        let msg = b"HTTP/1.1 204 Empty\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(
            parse_response_head(
                msg,
                &limits,
                ResponseContext::origin(Method::GET),
                &mut fields
            )
            .err(),
            Some(ParseError::Peer(HttpRule::InvalidTransferEncoding))
        );
        let msg = b"HTTP/1.1 204 Empty\r\nContent-Length: 9\r\n\r\nnext";
        let Parsed::Complete { head, len } = parse_response_head(
            msg,
            &limits,
            ResponseContext::origin(Method::GET),
            &mut fields,
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(head.view().framing(), BodyFraming::None);
        assert_eq!(head.view().content_length(), Some(9));
        assert_eq!(&msg[len..], b"next");
    }

    #[test]
    fn test_status_line_without_space_after_code_is_accepted() {
        let info = response(b"HTTP/1.1 200").unwrap();
        assert_eq!(info.status, 200);
        assert_eq!(info.reason, Span::new(12, 12));
        assert_eq!(response(b"HTTP/1.1 200 ").unwrap().status, 200);
        assert_eq!(response(b"HTTP/1.1 204 No Content").unwrap().status, 204);
        assert_eq!(
            response(b"HTTP/1.1 20").err(),
            Some(HttpRule::InvalidStartLine)
        );
        assert_eq!(
            response(b"HTTP/1.1 2000").err(),
            Some(HttpRule::InvalidStartLine)
        );
        assert_eq!(
            response(b"HTTP/1.1200 OK").err(),
            Some(HttpRule::InvalidStartLine)
        );
        assert_eq!(
            response(b"HTTP/1.1 600").err(),
            Some(HttpRule::InvalidStatus)
        );
    }

    /// What is built is what the parser reads from the same text, or refuses, with
    /// the same limits.
    #[test]
    fn a_built_head_is_the_one_the_wire_gives() {
        let small = Limits::new()
            .try_with_max_start_line(crate::ByteCount(16))
            .and_then(|l| l.try_with_max_header_bytes(crate::ByteCount(40)))
            .and_then(|l| l.try_with_max_field_line(crate::ByteCount(30)))
            .and_then(|l| l.try_with_max_headers(crate::FieldCount(3)))
            .and_then(|l| l.try_with_max_head_bytes(crate::ByteCount(24)))
            .unwrap();
        let long = [b'v'; 40];
        for limits in [Limits::new(), small] {
            for method in [Method::GET, Method::HEAD, Method::CONNECT] {
                for status in [101, 103, 200, 204, 304, 404] {
                    let status = crate::Status::new(status).unwrap();
                    for (name, value) in [
                        ("X", &b""[..]),
                        ("X", b"\xff \tx"),
                        ("Content-Length", b"3"),
                        ("Content-Length", b"x"),
                        ("Transfer-Encoding", b"chunked"),
                    ] {
                        for more in 0..4 {
                            for length in 0..long.len() {
                                let mut fields = vec![(name, value), ("L", &long[..length])];
                                fields.resize(2 + more, ("Y", b""));
                                let mut wire = format!("HTTP/1.1 {status} \r\n").into_bytes();
                                for (name, value) in &fields {
                                    crate::field_line::write_field(&mut wire, name, value);
                                }
                                wire.extend_from_slice(b"\r\n");
                                let mut slots = [FieldSpan::default(); 8];
                                let parsed = parse_response_head(
                                    &wire,
                                    &limits,
                                    ResponseContext::origin(method.clone()),
                                    &mut slots,
                                );
                                let built = OwnedResponseHead::build(
                                    ResponseContext::origin(method.clone()),
                                    status,
                                    fields,
                                    &limits,
                                );
                                match (built, parsed) {
                                    (Ok(built), Ok(Parsed::Complete { head, .. })) => {
                                        let (built, parsed) = (built.view(), head.view());
                                        assert_eq!(built.raw().bytes(), wire);
                                        assert_eq!(built.parts(), parsed.parts());
                                        assert_eq!(built.reason(), b"");
                                    }
                                    (built, parsed) => {
                                        assert_eq!(
                                            ParseError::Peer(built.unwrap_err()),
                                            parsed.unwrap_err()
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn no_part_of_a_built_head_can_become_another() {
        let build = |name: &str, value: &[u8]| {
            let fields = [(name, value)];
            OwnedResponseHead::build(
                ResponseContext::origin(Method::GET),
                crate::status::OK,
                fields,
                &Limits::new(),
            )
            .map(|head| assert_eq!(head.view().headers().len(), 1))
        };
        assert_eq!(build("a", b"1\r\nb: 2"), Err(HttpRule::BareCr));
        assert_eq!(build("a: 1\r\nb", b"2"), Err(HttpRule::InvalidHeaderName));
        for padded in [&b" 1"[..], b"1\t", b" "] {
            assert_eq!(build("a", padded), Err(HttpRule::InvalidHeaderValue));
        }
        // What yields fields without end is stopped.
        let endless = std::iter::repeat(("a", &b"1"[..]));
        let built = OwnedResponseHead::build(
            ResponseContext::origin(Method::GET),
            crate::status::OK,
            endless,
            &Limits::ceilings(),
        );
        assert_eq!(built.unwrap_err(), Limits::ceilings().over_headers().into());
    }

    #[test]
    fn test_stateless_response_parse_follows_what_was_asked() {
        let mut fields = [FieldSpan::default(); 4];
        let input = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        let Ok(Parsed::Complete { head, len }) = parse_response_head(
            input,
            &Limits::new(),
            ResponseContext::origin(Method::GET),
            &mut fields,
        ) else {
            panic!()
        };
        assert_eq!(
            head.view().framing(),
            crate::h1::BodyFraming::Length(std::num::NonZeroU64::new(3).unwrap())
        );
        assert_eq!(&input[len..], b"abc");
        assert_eq!(
            match head.view().raw().line() {
                StartLine::Response { status, .. } => status.get(head.view().raw().bytes()),
                _ => panic!(),
            },
            Some(&b"200"[..])
        );
        let mut fields = [FieldSpan::default(); 4];
        let Ok(Parsed::Complete { head, .. }) = parse_response_head(
            input,
            &Limits::new(),
            ResponseContext::origin(Method::CONNECT),
            &mut fields,
        ) else {
            panic!()
        };
        assert_eq!(head.view().framing(), crate::h1::BodyFraming::None);
        let mut fields = [FieldSpan::default(); 4];
        assert_eq!(
            parse_response_head(
                b"\r\nHTTP/1.1 200 OK\r\n\r\n",
                &Limits::new(),
                ResponseContext::origin(Method::GET),
                &mut fields
            )
            .err(),
            Some(ParseError::Peer(HttpRule::InvalidStartLine))
        );
        let mut fields = [FieldSpan::default(); 4];
        assert!(matches!(
            parse_response_head(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n", &Limits::new(), ResponseContext::origin(Method::GET), &mut fields),
            Ok(Parsed::Complete { head, .. }) if head.view().is_informational()
        ));
        let v = vec![b'x'; 3];
        let mut fields = [FieldSpan::default(); 4];
        assert!(matches!(
            parse_response_head(
                &v,
                &Limits::new(),
                ResponseContext::origin(Method::GET),
                &mut fields
            ),
            Ok(Parsed::Partial)
        ));
    }

    #[test]
    fn test_stateless_request_parse_complete_partial_and_errors() {
        let mut fields = [FieldSpan::default(); 4];
        let input = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET";
        let Ok(Parsed::Complete { head, len }) =
            parse_request_head(input, &Limits::new(), &mut fields)
        else {
            panic!()
        };
        assert_eq!(len, input.len() - 3);
        assert_eq!(head.view().host(), Some("a"));
        for cut in 0..len {
            let mut fields = [FieldSpan::default(); 4];
            assert!(matches!(
                parse_request_head(&input[..cut], &Limits::new(), &mut fields),
                Ok(Parsed::Partial)
            ));
        }
        let mut fields = [FieldSpan::default(); 4];
        assert_eq!(
            parse_request_head(b"GET / HTTP/1.1\r\n\r\n", &Limits::new(), &mut fields).err(),
            Some(ParseError::Peer(HttpRule::MissingHost))
        );
        assert_eq!(
            parse_request_head(
                b"GET / HTTP/1.1\nHost: a\r\n\r\n",
                &Limits::new(),
                &mut fields
            )
            .err(),
            Some(ParseError::Peer(HttpRule::BareLf))
        );
        // More fields than the caller's array holds is no fault of the peer, and
        // more than the limit allows is one, however short the array.
        let mut one = [FieldSpan::default(); 1];
        assert_eq!(
            parse_request_head(
                b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n",
                &Limits::new(),
                &mut one
            )
            .err(),
            Some(ParseError::FewSlots)
        );
        let limits = Limits::new()
            .try_with_max_headers(crate::FieldCount(1))
            .unwrap();
        let input = b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n";
        assert_eq!(
            parse_request_head(input, &limits, &mut one).err(),
            Some(ParseError::Peer(limits.over_headers().into()))
        );
        // Empty lines are taken with the head, use up its budget, and are
        // not in it. Which budget a head breaks first does not change.
        let input = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let over = |whole| {
            let limits = Limits::new()
                .try_with_max_head_bytes(crate::ByteCount(whole))
                .unwrap();
            Some(ParseError::Peer(limits.over_head().into()))
        };
        for (whole, slots, error) in [
            (26, 0, over(26)),
            (27, 0, Some(ParseError::FewSlots)),
            (27, 1, over(27)),
            (28, 0, Some(ParseError::FewSlots)),
            (28, 1, over(28)),
            (29, 1, None),
        ] {
            let limits = Limits::new()
                .try_with_max_head_bytes(crate::ByteCount(whole))
                .unwrap();
            match parse_request_head(input, &limits, &mut one[..slots]) {
                Ok(Parsed::Complete { head, len }) => {
                    assert_eq!((len, error), (input.len(), None));
                    let raw = head.view().raw();
                    assert_eq!(raw.bytes(), &input[2..]);
                    assert_eq!(raw.fields()[0].name, Span { start: 16, end: 20 });
                    assert_eq!(raw.fields()[0].value, Span { start: 22, end: 23 });
                }
                Ok(other) => panic!("{whole} {slots}: {other:?}"),
                Err(e) => assert_eq!(Some(e), error, "{whole} {slots}"),
            }
        }
        let mut none: [FieldSpan; 0] = [];
        assert!(matches!(
            parse_request_head(b"GET / HTTP/1.0\r\n\r\n", &Limits::new(), &mut none),
            Ok(Parsed::Complete { .. })
        ));
    }
}
