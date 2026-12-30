//! The head of a [`Response`] on HTTP/2, by the rules it has on HTTP/1.1.

use super::ReplyTo;
use super::{ResponsePlan, SendError, ServerConn};
use crate::headers::LowercaseFields;
use crate::message::Announced;
use crate::method::Kind;
use crate::wire::{Digits, decimal};
use crate::{HttpDate, InvalidState, Response, Status, UsageError};
use crate::{message::ResponseRules, status::ResponseKind};

/// A [`Response`] that has been checked, as an HTTP/2 head.
///
/// What [`crate::ServerConn::respond`] refuses on HTTP/1.1 is refused here too:
/// an error of the builder, or a body where the method or status allows none.
/// The framing says the same, with a `content-length` if the length is known, and
/// for `HEAD` only if it was declared, see [`Response::new`]. The connection is
/// not HTTP/1.1's to manage, so [`Response::close`] means nothing here, and a
/// `426` goes out without its `connection` and `upgrade` fields, which HTTP/2
/// does not have.
///
/// Nothing of a connection is needed to make one, so it can be done wherever
/// the response is.
///
/// Use the reply token from [super::Event::Request]. If the wire method
/// was lost to the field budget, neither content nor a length is sent.
/// A length suitable for HEAD could promise content to GET.
#[derive(Clone, Debug)]
pub struct ResponseHead {
    status: Status,
    fields: LowercaseFields,
    reply_to: ReplyTo,
    rules: ResponseRules,
    announced: Announced,
}

impl ResponseHead {
    /// The head that answers the request identified by `reply_to`. The `date` is added
    /// unless the response has its own. Without one there is none, as is right for a server
    /// that does not know the time (RFC 9110, section 6.6.1).
    ///
    /// # Errors
    ///
    /// The first error of the builder, [`UsageError::BodyNotAllowed`], or
    /// [`UsageError::InvalidState`] for a `101`, which HTTP/2 does not have, and
    /// for a `2xx` to `CONNECT`. The tunnel that one opens is no response to
    /// send a body with: see [`ServerConn::send_headers`].
    pub fn new(
        reply_to: ReplyTo,
        response: &Response<impl crate::Payload>,
        date: Option<&HttpDate>,
    ) -> Result<Self, UsageError> {
        Self::from_head(reply_to, response, response.outgoing_body(), date)
    }

    /// Prepare a driver-owned source under the same rules as a complete message.
    pub fn from_head(
        reply_to: ReplyTo,
        response: &crate::AnswerHead,
        body: crate::OutgoingBody,
        date: Option<&HttpDate>,
    ) -> Result<Self, UsageError> {
        let method = reply_to.method;
        if let Some(error) = response.error() {
            return Err(error);
        }
        let status = response.status().as_status();
        let rules = ResponseRules::new(method.unwrap_or(Kind::Head), status);
        if matches!(rules.kind, ResponseKind::HandOff(_)) {
            return Err(UsageError::InvalidState(InvalidState::Http2HandOff));
        }
        response.validate()?;
        let declared = rules.announce(body)?;
        let announced = if method.is_some() {
            declared
        } else {
            Announced::Nothing
        };
        // The longest lines that come beside those of the response, whichever do.
        let added = "content-length: 18446744073709551615\r\n".len()
            + "date: Sun, 06 Nov 1994 08:49:37 GMT\r\n".len();
        let own = response.header_fields();
        let mut fields =
            LowercaseFields::with_capacity(response.fields().len() + added, own.size_hint().0 + 2);
        if let Announced::Length(length) = announced {
            fields
                .push("content-length", decimal(length, &mut Digits::default()))
                .map_err(|r| r.at(crate::FieldSection::Generated.field(0)))?;
        }
        if let Some(date) = date.filter(|_| !response.has_date()) {
            fields.push("date", date.as_bytes()).map_err(|r|r.at(crate::FieldSection::Generated.field(usize::from(announced.length().is_some()))))?;
        }
        for (index, (name, value)) in own.enumerate() {
            let at = crate::FieldSection::Response.field(index);
            let name = std::str::from_utf8(name)
                .map_err(|_| crate::FieldRule::InvalidHeaderName.at(at))?;
            fields.push(name, value).map_err(|r| r.at(at))?;
        }
        Ok(Self {
            status,
            fields,
            reply_to,
            rules,
            announced,
        })
    }

    /// Whether a body follows, to be sent with [`ServerConn::send_data`]. There
    /// is none if the length is known to be zero: the head ends the stream then,
    /// as it does for `HEAD` and for a status without content.
    #[must_use]
    pub fn has_body(&self) -> bool {
        self.takes_body() && self.announced.has_content()
    }

    /// Whether the body that the response declares is the one that goes out,
    /// empty or not. It is not for `HEAD` and for a status without content, and
    /// whatever would produce it is not to run.
    #[must_use]
    pub fn takes_body(&self) -> bool {
        self.rules.kind == ResponseKind::Body
    }

    /// Sends the head.
    ///
    /// # Errors
    ///
    /// See [ServerConn::send_headers]. A token from another connection
    /// must never override the method of the receiving stream.
    pub fn send(&self, conn: &mut ServerConn) -> Result<ResponsePlan, SendError> {
        let stream = self.reply_to.stream;
        if let Some(actual) = conn.reply_to(stream)
            && self.reply_to != actual
        {
            return Err(SendError::WrongRequest);
        }
        let fields = super::outgoing::Fields::Prepared(&self.fields, self.rules, self.announced);
        conn.send_head(stream, self.status.into(), fields, !self.has_body())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FinalStatus, Method};
    fn token(method: &Method) -> ReplyTo {
        ReplyTo {
            stream: crate::h2::tests::sid(1),
            method: Some(Kind::from(method)),
        }
    }
    fn unknown() -> ReplyTo {
        ReplyTo {
            method: None,
            ..token(&Method::GET)
        }
    }

    fn date() -> HttpDate {
        HttpDate::from_unix_seconds(784_111_777)
    }
    fn fields(head: &ResponseHead) -> Vec<(String, String)> {
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
        let fields = head.fields.iter();
        fields
            .map(|(name, value)| (name.into(), text(value)))
            .collect()
    }

    /// The two protocols share the rules for what a response may be. One that
    /// has a body on one has it on the other, and a length is declared alike.
    #[test]
    fn test_it_agrees_with_http_1() {
        let bodies: [fn(crate::Head) -> Response<crate::Wire>; 7] = [
            |r| Response::from(r).into_wire(),
            |r| r.body(&b""[..]).into_wire(),
            |r| r.body(&b"abc"[..]).into_wire(),
            |r| r.content_length(0),
            |r| r.content_length(3),
            crate::Head::chunked,
            |r| Response::from(r.header("connection", "close")).into_wire(),
        ];
        for method in [Method::GET, Method::HEAD, Method::POST] {
            for code in 200..=599 {
                for body in bodies {
                    let response = body(crate::Head::new(FinalStatus::new(code).unwrap()));
                    let undeclared = Response::new(FinalStatus::new(code).unwrap());
                    let head = ResponseHead::new(token(&method), &response, Some(&date()));
                    let mut one = crate::ServerConn::new();
                    let request = format!("{method} / HTTP/1.1\r\nHost: a\r\n\r\n");
                    assert_eq!(one.feed(request.as_bytes()), request.len());
                    while !matches!(one.poll().unwrap(), crate::ServerEvent::RequestEnd) {}
                    let mut out = Vec::new();
                    let plan = one
                        .prepare_response(&response)
                        .map(|prepared| prepared.commit(None, &mut out));
                    match (head, plan) {
                        (Ok(head), Ok(plan)) => {
                            let out = String::from_utf8(out).unwrap();
                            let length = fields(&head)
                                .into_iter()
                                .find(|(name, _)| name == "content-length");
                            let said = out
                                .lines()
                                .find_map(|line| line.strip_prefix("content-length: "));
                            assert_eq!(length.as_ref().map(|(_, n)| &n[..]), said, "{code}");
                            // To HEAD zero has to be declared, or known of 205.
                            if method == Method::HEAD && response == undeclared.into_wire() {
                                let reset = (code == 205).then_some("0");
                                assert_eq!(said, reset, "{code}");
                            }
                            // An empty body is a stream of none there.
                            let empty = said == Some("0");
                            let follows = plan != crate::BodyPlan::None && !empty;
                            assert_eq!(head.has_body(), follows, "{method} {code}");
                            if matches!(plan, crate::BodyPlan::Stream(_)) {
                                assert!(head.takes_body(), "{method} {code}");
                            }
                        }
                        (Err(two), Err(one)) => assert_eq!(two, one, "{method} {code}"),
                        (two, one) => panic!("{method} {code} {response:?}: {two:?} {one:?}"),
                    }
                }
            }
        }
    }

    /// An ordinary response made for GET cannot open an extended CONNECT tunnel.
    #[test]
    fn a_response_for_get_cannot_open_an_extended_connect_tunnel() {
        use super::super::{Config, Event};
        use crate::h2::frame::{self, Frame};
        use crate::{HeaderField, h2::hpack::Encoder};

        let stream = crate::h2::tests::sid(1);
        let mut block = Vec::new();
        Encoder::new(crate::h2::hpack::TableSize::ZERO)
            .encode(
                [
                    HeaderField::new(b":method", b"CONNECT"),
                    HeaderField::new(b":protocol", b"websocket"),
                    HeaderField::new(b":scheme", b"https"),
                    HeaderField::new(b":authority", b"a.example"),
                    HeaderField::new(b":path", b"/"),
                ],
                &mut block,
            )
            .unwrap();
        let mut wire = crate::H2_PREFACE.to_vec();
        frame::settings_frame(&[], frame::DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
        let request = Frame::Headers {
            stream,
            end_stream: false,
            end_headers: true,
            priority: None,
            fragment: &block,
            padding: None,
        };
        frame::encode(&request, frame::DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
        let mut conn = ServerConn::new(Config::new().connect_protocol(true));
        assert_eq!(conn.feed(&wire), wire.len());
        let mut method = None;
        let mut wire_reply = None;
        while let Some(event) = conn.poll().unwrap() {
            if let Event::Request {
                request, reply_to, ..
            } = event
            {
                wire_reply = Some(reply_to);
                method = Some(request.unwrap().head().view().method());
            }
        }
        let method = method.unwrap();
        let wire_reply = wire_reply.unwrap();
        assert_eq!(method, Method::CONNECT);

        let before = conn.output().to_vec();
        for response in [
            Response::new(FinalStatus::NO_CONTENT).into_wire(),
            Response::new(FinalStatus::OK).into_wire(),
            crate::Head::new(FinalStatus::OK).chunked(),
            Response::text(FinalStatus::OK, "page").into_wire(),
        ] {
            assert!(ResponseHead::new(wire_reply, &response, Some(&date())).is_err());
            let head = ResponseHead::new(token(&Method::GET), &response, Some(&date())).unwrap();
            assert_eq!(head.send(&mut conn), Err(SendError::WrongRequest));
            assert_eq!(conn.output(), before);
        }
        let refusal = Response::text(FinalStatus::new(403).unwrap(), "no");
        let wrong = ResponseHead::new(token(&Method::HEAD), &refusal, None).unwrap();
        assert_eq!(wrong.send(&mut conn), Err(SendError::WrongRequest));
        assert_eq!(conn.output(), before);
        let head = ResponseHead::new(wire_reply, &refusal, Some(&date())).unwrap();
        assert_eq!(head.send(&mut conn), Ok(ResponsePlan::Body));
    }

    /// Nothing in it says what the method was, and nothing depends on it.
    #[test]
    fn a_response_to_an_unknown_method_is_a_head_alone() {
        let too_large = FinalStatus::REQUEST_HEADER_FIELDS_TOO_LARGE;
        for response in [
            Response::new(too_large).into_wire(),
            Response::text(too_large, "detail").into_wire(),
            Response::new(too_large).body(&b""[..]).into_wire(),
            crate::Head::new(too_large).chunked(),
        ] {
            let response = response.header("X-A", "1");
            let head = ResponseHead::new(unknown(), &response, Some(&date())).unwrap();
            assert!(!head.has_body() && !head.takes_body());
            let names: Vec<_> = fields(&head).into_iter().map(|(name, _)| name).collect();
            assert!(
                !names.iter().any(|name| name == "content-length"),
                "{names:?}"
            );
            assert_eq!(names.iter().filter(|name| *name == "date").count(), 1);
            assert!(names.iter().any(|name| name == "x-a"));
        }
        let bad = Response::new(too_large).header("a b", "1");
        assert!(ResponseHead::new(unknown(), &bad, Some(&date())).is_err());
        let switch = Response::switching_protocols("websocket");
        assert!(ResponseHead::new(unknown(), &switch, Some(&date())).is_err());
    }

    #[test]
    fn test_what_http_2_does_not_have_is_left_out_or_refused() {
        let head = Response::upgrade_required("websocket").header("X-A", "1");
        let head = ResponseHead::new(token(&Method::GET), &head.close(), Some(&date())).unwrap();
        let names: Vec<_> = fields(&head).into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, ["content-length", "date", "x-a"]);
        for (method, response) in [
            (Method::GET, Response::switching_protocols("websocket")),
            (
                Method::GET,
                Response::switching_protocols("a").without_header("upgrade"),
            ),
            (Method::CONNECT, Response::tunnel()),
        ] {
            let refused = ResponseHead::new(token(&method), &response, Some(&date())).unwrap_err();
            assert_eq!(
                refused,
                UsageError::InvalidState(InvalidState::Http2HandOff)
            );
        }
        let own = Response::new(FinalStatus::OK).header("Date", "x");
        for known in [Some(date()), None] {
            let own = ResponseHead::new(token(&Method::GET), &own, known.as_ref()).unwrap();
            assert_eq!(
                fields(&own),
                [
                    ("content-length".into(), "0".into()),
                    ("date".into(), "x".into())
                ]
            );
        }
    }

    #[test]
    fn names_are_lowercased_and_nothing_else_changes() {
        let response = crate::Head::new(FinalStatus::OK)
            .header("Set-Cookie", "A=B")
            .header("x-low", b"\xffX")
            .header("SET-cookie", "")
            .content_length(u64::MAX);
        let head = ResponseHead::new(token(&Method::GET), &response, None).unwrap();
        let all: Vec<_> = head.fields.iter().collect();
        let expected: [(&str, &[u8]); 4] = [
            ("content-length", b"18446744073709551615"),
            ("set-cookie", b"A=B"),
            ("x-low", b"\xffX"),
            ("set-cookie", b""),
        ];
        assert_eq!(all, expected);
    }

    /// RFC 9110, section 6.6.1.
    #[test]
    fn a_response_without_a_time_has_no_date() {
        let response = Response::new(FinalStatus::OK);
        for head in [
            ResponseHead::new(token(&Method::GET), &response, None),
            ResponseHead::new(unknown(), &response, None),
        ] {
            let fields = fields(&head.unwrap());
            assert!(fields.iter().all(|(name, _)| name != "date"), "{fields:?}");
        }
    }
}
