//! The two heads of a protocol switch, for a driver that has no connection of HTTP around
//! them: it writes the one, reads the other with an
//! [`UpgradeHeadScan`](super::UpgradeHeadScan), and then speaks the new protocol.
//!
//! Each is checked whole when it is made. Writing it cannot fail then, and its length is
//! known before a byte of it is copied.

use super::{
    CloseReason, Persistence, ResponseHeadRef, ResponseSource, Version,
    draft::Draft,
    encoder::Encoder,
    plan::{Delivery, HeadPlan},
    request::{Continue, RequestFacts},
};
use crate::{
    AnswerStatus, BodyLength, FieldSection, HandOff, HeaderField, Method, OutgoingBody, Output,
    RefusalStatus, UsageError,
    fields::check_upgrade_protocol,
    grammar::{PathAndQuery, WebAuthority},
    method::Kind,
};
use std::{fmt, iter::Once};

/// A `GET` that asks to switch to another protocol, without a body. It is what a
/// [`ClientConn`](super::ClientConn) sends for a [`Request`](super::Request) with
/// [`upgrade`](super::Request::upgrade), from borrowed parts and without an allocation.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{HeaderField, grammar::{PathAndQuery, WebAuthority}, h1::UpgradeRequest};
///
/// let fields = [HeaderField::new(b"x-version", b"7")];
/// let host = WebAuthority::parse("example.com").unwrap();
/// let target = PathAndQuery::parse("/live").unwrap();
/// let request = UpgradeRequest::new(host, target, "feed", &fields)?;
/// let mut out = Vec::with_capacity(request.size());
/// request.write(&mut out);
/// assert_eq!(out, b"GET /live HTTP/1.1\r\nhost: example.com\r\n\
///     connection: upgrade\r\nupgrade: feed\r\nx-version: 7\r\n\r\n");
/// # Ok::<(), straumr_http_core::UsageError>(())
/// ```
pub struct UpgradeRequest<'a> {
    draft: Draft<'a, Once<(usize, &'a str)>>,
    size: usize,
}

impl<'a> UpgradeRequest<'a> {
    /// The fields follow those that this writes itself, in their order.
    ///
    /// # Errors
    ///
    /// What [`Request::upgrade`](super::Request::upgrade) refuses of `protocol` and
    /// [`Request::header`](super::Request::header) of a field, `host` among them since it is
    /// written already, and [`InvalidState`](UsageError::InvalidState) for a field that
    /// expects a `100-continue`. [`UsageError::OutputTooLarge`] for a head whose length does
    /// not fit a `usize`.
    pub fn new(
        host: WebAuthority<&'a str>,
        target: PathAndQuery<'a>,
        protocol: &'a str,
        fields: &'a [HeaderField<'a>],
    ) -> Result<Self, UsageError> {
        check_upgrade_protocol(protocol.as_bytes())?;
        let mut facts = RequestFacts {
            has_host: true,
            expect: Continue::Absent,
        };
        facts.observe_all(&Method::GET, fields, FieldSection::Request, 0)?;
        let _nothing =
            OutgoingBody::Empty.announce_request(Kind::Get, facts.expect != Continue::Absent)?;
        let draft = Draft {
            method: "GET",
            target: target.as_str(),
            host: Some(host),
            lines: &[],
            offers: std::iter::once((0, protocol)),
            fields,
            encoder: Encoder::Discard,
            close: false,
            generated: &[],
        };
        let size = draft.measure().ok_or(UsageError::OutputTooLarge)?;
        Ok(Self { draft, size })
    }

    /// How many bytes [`write`](Self::write) appends.
    #[must_use]
    pub fn size(&self) -> usize {
        self.size
    }

    /// Appends the head, its blank line included.
    pub fn write(&self, out: &mut (impl Output + ?Sized)) {
        self.draft.write(out);
    }
}

/// Shows the number of fields and the length: a target and a field can hold a token.
impl fmt::Debug for UpgradeRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpgradeRequest")
            .field("fields", &self.draft.fields.len())
            .field("size", &self.size)
            .finish()
    }
}

/// The answer to an upgrade request: the switch, or a refusal without a body that closes the
/// connection. It is written by the code that writes the head of a response for a
/// [`ServerConn`](super::ServerConn), which also knows the request and refuses a switch that
/// does not answer it. Here the caller has checked that.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{RefusalStatus, h1::UpgradeAnswer};
///
/// let mut out = Vec::new();
/// UpgradeAnswer::switching("feed", &[("x-version", b"7")], &[])?.write(&mut out);
/// assert_eq!(out, b"HTTP/1.1 101 Switching Protocols\r\n\
///     connection: upgrade\r\nupgrade: feed\r\nx-version: 7\r\n\r\n");
///
/// out.clear();
/// UpgradeAnswer::refusal(RefusalStatus::FORBIDDEN, None, &[])?.write(&mut out);
/// assert_eq!(out, b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
/// # Ok::<(), straumr_http_core::UsageError>(())
/// ```
pub struct UpgradeAnswer<'a> {
    response: ResponseSource<'a>,
    plan: HeadPlan,
    size: usize,
}

impl<'a> UpgradeAnswer<'a> {
    /// A `101` to `protocol`, with the fields of its `handshake` and then those of the
    /// `application`.
    ///
    /// # Errors
    ///
    /// What [`Response::switching_protocols`](crate::Response::switching_protocols) refuses
    /// of `protocol`, and [`Response::header`](crate::Response::header) of a field. The index
    /// of a field counts on from the first slice to the second.
    pub fn switching(
        protocol: &'a str,
        handshake: &'a [(&'a str, &'a [u8])],
        application: &'a [(&'a str, &'a [u8])],
    ) -> Result<Self, UsageError> {
        let head = ResponseHeadRef {
            status: AnswerStatus::SWITCHING_PROTOCOLS,
            fields: handshake,
            body: OutgoingBody::Empty,
            close: false,
            upgrade: Some(protocol),
        };
        Self::checked(
            ResponseSource::from(head).followed_by(application),
            Persistence::HandOff(HandOff::Upgrade),
            Delivery::Suppressed(None),
        )
    }

    /// A refusal that says `content-length: 0` and `connection: close`. A `426` names the
    /// `protocols` that would do, a comma-separated list, and no other status does.
    ///
    /// # Errors
    ///
    /// [`InvalidState`](UsageError::InvalidState) for a `426` without protocols, or protocols
    /// with another status, what
    /// [`Response::upgrade_required`](crate::Response::upgrade_required) refuses of them, and
    /// [`Response::header`](crate::Response::header) of a field.
    pub fn refusal(
        status: RefusalStatus,
        protocols: Option<&'a str>,
        fields: &'a [(&'a str, &'a [u8])],
    ) -> Result<Self, UsageError> {
        let head = ResponseHeadRef {
            status: crate::FinalStatus::from(status).into(),
            fields,
            body: OutgoingBody::Empty,
            close: true,
            upgrade: protocols,
        };
        Self::checked(
            head.into(),
            Persistence::CloseAfter(CloseReason::Connection),
            Delivery::Suppressed(Some(Encoder::Length(BodyLength::new(0)))),
        )
    }

    fn checked(
        response: ResponseSource<'a>,
        persistence: Persistence,
        delivery: Delivery,
    ) -> Result<Self, UsageError> {
        let plan = HeadPlan {
            version: Version::Http11,
            has_date: response.check()?,
            persistence,
            delivery,
        };
        let size = super::draft::measured(|count| plan.write(&response, None, count))
            .ok_or(UsageError::OutputTooLarge)?;
        Ok(Self {
            response,
            plan,
            size,
        })
    }

    /// How many bytes [`write`](Self::write) appends.
    #[must_use]
    pub fn size(&self) -> usize {
        self.size
    }

    /// Appends the head, its blank line included.
    pub fn write(&self, out: &mut (impl Output + ?Sized)) {
        self.plan.write(&self.response, None, out);
    }
}

/// Shows the status and the length: a field can hold a credential.
impl fmt::Debug for UpgradeAnswer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpgradeAnswer")
            .field("status", &self.response.status)
            .field("size", &self.size)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FieldRule, InvalidState, Response,
        h1::{ClientConn, Request, ServerConn, ServerEvent},
    };

    const HOST: &str = "a.test:81";

    fn request<'a>(
        protocol: &'a str,
        fields: &'a [HeaderField<'a>],
    ) -> Result<UpgradeRequest<'a>, UsageError> {
        let target = PathAndQuery::parse("/p?q").unwrap();
        UpgradeRequest::new(WebAuthority::parse(HOST).unwrap(), target, protocol, fields)
    }

    #[test]
    fn the_request_is_the_one_a_connection_sends() {
        let fields = [
            HeaderField::new(b"X-A", b"1"),
            HeaderField::new(b"x-b", b""),
        ];
        let upgrade = request("foo/2", &fields).unwrap();
        let mut out = b"before".to_vec();
        upgrade.write(&mut out);
        assert_eq!(out.len(), b"before".len() + upgrade.size());

        let sent = Request::get("/p?q")
            .header("host", HOST)
            .upgrade("foo/2")
            .header("X-A", "1")
            .header("x-b", "");
        let mut wire = Vec::new();
        ClientConn::new().send_request(&sent, &mut wire).unwrap();
        assert_eq!(&out[b"before".len()..], wire);
    }

    #[test]
    fn a_request_refuses_what_a_connection_would() {
        let refused = |protocol: &str, field: HeaderField<'_>| {
            let fields = [HeaderField::new(b"x", b"1"), field];
            request(protocol, &fields).map(|_| ()).unwrap_err()
        };
        let fine = HeaderField::new(b"y", b"1");
        assert_eq!(refused("h2c", fine), UsageError::DeprecatedProtocol);
        for bad in ["", "a b", "a, b", "a\r\nb"] {
            assert_eq!(refused(bad, fine), UsageError::InvalidProtocol, "{bad:?}");
        }
        let at = FieldSection::Request.field(1);
        for (name, value, rule) in [
            ("host", "b", FieldRule::DuplicateHost),
            ("Content-Length", "0", FieldRule::ReservedHeader),
            ("transfer-encoding", "chunked", FieldRule::ReservedHeader),
            ("connection", "close", FieldRule::ReservedHeader),
            ("upgrade", "foo", FieldRule::ReservedHeader),
            ("a b", "1", FieldRule::InvalidHeaderName),
            ("a", "1\r\nb: 2", FieldRule::BareCr),
            ("a", " 1", FieldRule::InvalidHeaderValue),
        ] {
            let field = HeaderField::new(name.as_bytes(), value.as_bytes());
            assert_eq!(refused("foo", field), rule.at(at), "{name}");
        }
        assert_eq!(
            refused("foo", HeaderField::new(b"expect", b"100-Continue")),
            UsageError::InvalidState(InvalidState::ContinueNeedsBody)
        );
    }

    #[test]
    fn a_switch_is_the_one_a_connection_sends() {
        let handshake: [(&str, &[u8]); 1] = [("X-Accept", b"k")];
        let answer = UpgradeAnswer::switching("foo", &handshake, &[("x-b", b"")]).unwrap();
        let mut out = Vec::new();
        answer.write(&mut out);
        assert_eq!(out.len(), answer.size());

        let mut conn = ServerConn::new();
        let _taken =
            conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: foo\r\n\r\n");
        while !matches!(conn.poll(), Ok(ServerEvent::RequestEnd)) {}
        let response = Response::switching_protocols("foo")
            .header("X-Accept", "k")
            .header("x-b", "");
        let mut wire = Vec::new();
        conn.respond(&response, &mut wire).unwrap();
        assert_eq!(out, wire);
    }

    #[test]
    fn a_refusal_is_the_one_a_connection_sends() {
        for status in [RefusalStatus::UPGRADE_REQUIRED, RefusalStatus::NOT_FOUND] {
            let required = status == RefusalStatus::UPGRADE_REQUIRED;
            let fields: [(&str, &[u8]); 1] = [("retry-after", b"3")];
            let protocols = required.then_some("foo, bar/1");
            let answer = UpgradeAnswer::refusal(status, protocols, &fields).unwrap();
            let mut out = Vec::new();
            answer.write(&mut out);
            assert_eq!(out.len(), answer.size());

            let response = if required {
                Response::upgrade_required("foo, bar/1")
            } else {
                Response::from(status)
            };
            let mut conn = ServerConn::new();
            let _taken = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
            while !matches!(conn.poll(), Ok(ServerEvent::RequestEnd)) {}
            let mut wire = Vec::new();
            conn.respond(&response.header("retry-after", "3").close(), &mut wire)
                .unwrap();
            assert_eq!(out, wire);
        }
    }

    #[test]
    fn an_answer_is_checked_before_any_of_it_is_written() {
        let refused =
            |answer: Result<UpgradeAnswer<'_>, UsageError>| answer.map(|_| ()).unwrap_err();
        let at = |index| FieldSection::Response.field(index);
        let fine: [(&str, &[u8]); 1] = [("x", b"1")];
        for name in ["connection", "Upgrade", "content-length", "keep-alive"] {
            let bad: [(&str, &[u8]); 1] = [(name, b"1")];
            let rule = FieldRule::ReservedHeader;
            assert_eq!(
                refused(UpgradeAnswer::switching("foo", &bad, &fine)),
                rule.at(at(0))
            );
            assert_eq!(
                refused(UpgradeAnswer::switching("foo", &fine, &bad)),
                rule.at(at(1))
            );
            let refusal = UpgradeAnswer::refusal(RefusalStatus::CONFLICT, None, &bad);
            assert_eq!(refused(refusal), rule.at(at(0)));
        }
        assert_eq!(
            refused(UpgradeAnswer::switching("h2c", &[], &[])),
            UsageError::DeprecatedProtocol
        );
        assert_eq!(
            refused(UpgradeAnswer::switching("foo, bar", &[], &[])),
            UsageError::InvalidProtocol
        );
        for (status, protocols, state) in [
            (
                RefusalStatus::UPGRADE_REQUIRED,
                None,
                InvalidState::MissingUpgrade,
            ),
            (
                RefusalStatus::CONFLICT,
                Some("foo"),
                InvalidState::UpgradeNeeds101Or426,
            ),
        ] {
            let refusal = UpgradeAnswer::refusal(status, protocols, &[]);
            assert_eq!(refused(refusal), UsageError::InvalidState(state));
        }
    }
}
