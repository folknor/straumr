//! The head of a [`Response`] on HTTP/2, by the rules it has on HTTP/1.1.

use alloc::vec::Vec;

use super::{ResponsePlan, SendError, ServerConn};
use crate::h2::frame::StreamId;
use crate::h2::hpack::HeaderField;
use crate::headers::FieldBlock;
use crate::method::Kind;
use crate::status::{ResponseKind, must_be_empty, response_kind};
use crate::{HttpDate, InvalidState, Method, OutgoingBody, Response, Status, UsageError};

/// A [`Response`] that has been checked, as an HTTP/2 head.
///
/// What [`crate::ServerConn::respond`] refuses on HTTP/1.1 is refused here too:
/// an error of the builder, or a body where the method or status allows none.
/// The framing says the same, with a `content-length` if the length is known. The
/// connection is not HTTP/1.1's to manage, so [`Response::close`] means nothing
/// here, and a `426` goes out without its `connection` and `upgrade` fields,
/// which HTTP/2 does not have.
///
/// Nothing of a connection is needed to make one, so it can be done wherever
/// the response is.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::conn::ResponseHead;
/// use straumr_http_core::{FinalStatus, HttpDate, Method, Response, UsageError};
///
/// let date = HttpDate::from_unix_seconds(784_111_777);
/// let page = Response::text(FinalStatus::OK, "hello");
/// assert!(ResponseHead::new(&Method::GET, &page, &date)?.has_body());
/// assert!(!ResponseHead::new(&Method::HEAD, &page, &date)?.has_body());
///
/// let bad = Response::new(FinalStatus::NO_CONTENT).chunked();
/// let refused = ResponseHead::new(&Method::GET, &bad, &date).unwrap_err();
/// assert_eq!(refused, UsageError::BodyNotAllowed);
/// # Ok::<(), UsageError>(())
/// ```
#[derive(Clone, Debug)]
pub struct ResponseHead {
    status: Status,
    fields: FieldBlock,
    kind: ResponseKind,
    has_body: bool,
}

impl ResponseHead {
    /// The head that answers a request with this `method`. The `date` is added
    /// unless the response has its own.
    ///
    /// # Errors
    ///
    /// The first error of the builder, [`UsageError::BodyNotAllowed`], or
    /// [`UsageError::InvalidState`] for a `101`, which HTTP/2 does not have, and
    /// for a `2xx` to `CONNECT`. The tunnel that one opens is no response to
    /// send a body with: see [`ServerConn::send_headers`].
    pub fn new(method: &Method, response: &Response, date: &HttpDate) -> Result<Self, UsageError> {
        if let Some(error) = response.error() {
            return Err(error);
        }
        let status = response.status().as_status();
        if response.upgrade && status != 101 && status != 426 {
            return Err(UsageError::InvalidState(InvalidState::UpgradeNeeds101Or426));
        }
        let kind = response_kind(Kind::from(method), status);
        if matches!(kind, ResponseKind::HandOff(_)) {
            return Err(UsageError::InvalidState(InvalidState::IncompleteUpgrade));
        }
        let framed = matches!(kind, ResponseKind::Body | ResponseKind::Head);
        let length = match response.outgoing_body() {
            OutgoingBody::Empty => Some(0),
            OutgoingBody::Full(n) | OutgoingBody::Length(n) => Some(n),
            OutgoingBody::Chunked => None,
        };
        let empty = match response.outgoing_body() {
            OutgoingBody::Empty | OutgoingBody::Full(0) => true,
            OutgoingBody::Length(0) => framed,
            _ => false,
        };
        if (!framed || must_be_empty(kind, status)) && !empty {
            return Err(UsageError::BodyNotAllowed);
        }
        let mut fields = FieldBlock::default();
        if let Some(length) = length.filter(|_| framed) {
            let digits = alloc::string::ToString::to_string(&length);
            fields.push("content-length", digits.as_bytes(), usize::MAX)?;
        }
        if !response.has_date {
            fields.push("date", date.as_bytes(), usize::MAX)?;
        }
        for (name, value) in response.header_fields() {
            // The two only come from the builders of a 101 and a 426.
            if name.eq_ignore_ascii_case(b"connection") || name.eq_ignore_ascii_case(b"upgrade") {
                continue;
            }
            let name = core::str::from_utf8(name).map_err(|_| UsageError::InvalidHeaderName)?;
            fields.push(&name.to_ascii_lowercase(), value, usize::MAX)?;
        }
        Ok(Self {
            status,
            fields,
            kind,
            has_body: kind == ResponseKind::Body && length != Some(0),
        })
    }

    /// Whether a body follows, to be sent with [`ServerConn::send_data`]. There
    /// is none if the length is known to be zero: the head ends the stream then,
    /// as it does for `HEAD` and for a status without content.
    #[must_use]
    pub fn has_body(&self) -> bool {
        self.has_body
    }

    /// Whether the body that the response declares is the one that goes out,
    /// empty or not. It is not for `HEAD` and for a status without content, and
    /// whatever would produce it is not to run.
    #[must_use]
    pub fn takes_body(&self) -> bool {
        self.kind == ResponseKind::Body
    }

    /// Sends the head.
    ///
    /// # Errors
    ///
    /// See [`ServerConn::send_headers`]; nothing is written.
    pub fn send(&self, conn: &mut ServerConn, stream: StreamId) -> Result<ResponsePlan, SendError> {
        let fields = self.fields.iter();
        let fields: Vec<HeaderField<'_>> = fields
            .map(|(name, value)| HeaderField::new(name.as_bytes(), value))
            .collect();
        conn.send_headers(stream, self.status, &fields, !self.has_body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FinalStatus;
    use alloc::string::String;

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
        let bodies: [fn(Response) -> Response; 6] = [
            |r| r,
            |r| r.body(&b"abc"[..]),
            |r| r.content_length(0),
            |r| r.content_length(3),
            Response::chunked,
            |r| r.header("connection", "close"),
        ];
        for method in [Method::GET, Method::HEAD, Method::POST] {
            for code in 200..=599 {
                for body in bodies {
                    let response = body(Response::new(FinalStatus::new(code).unwrap()));
                    let head = ResponseHead::new(&method, &response, &date());
                    let mut one = crate::ServerConn::new();
                    let request = alloc::format!("{method} / HTTP/1.1\r\nHost: a\r\n\r\n");
                    assert_eq!(one.feed(request.as_bytes()), request.len());
                    while !matches!(one.poll().unwrap(), crate::ServerEvent::RequestEnd) {}
                    let mut out = Vec::new();
                    let plan = one.respond_head_only(&response, &mut out);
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

    #[test]
    fn test_what_http_2_does_not_have_is_left_out_or_refused() {
        let head = Response::upgrade_required("websocket").header("X-A", "1");
        let head = ResponseHead::new(&Method::GET, &head.close(), &date()).unwrap();
        let names: Vec<_> = fields(&head).into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, ["content-length", "date", "x-a"]);
        for (method, response) in [
            (Method::GET, Response::switching_protocols("websocket")),
            (Method::GET, Response::new(FinalStatus::SWITCHING_PROTOCOLS)),
            (Method::CONNECT, Response::new(FinalStatus::OK)),
        ] {
            let refused = ResponseHead::new(&method, &response, &date()).unwrap_err();
            assert_eq!(
                refused,
                UsageError::InvalidState(InvalidState::IncompleteUpgrade)
            );
        }
        let own = Response::new(FinalStatus::OK).header("Date", "x");
        let own = ResponseHead::new(&Method::GET, &own, &date()).unwrap();
        assert_eq!(
            fields(&own),
            [
                ("content-length".into(), "0".into()),
                ("date".into(), "x".into())
            ]
        );
    }
}
