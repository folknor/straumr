//! The allocation-free response writer: where serialized bytes go
//! ([`Output`]), a borrowed description of a response head
//! ([`ResponseHeadRef`]), and the [`ServerConn`] methods that write into any
//! `Output`.
//!
//! [`ServerConn::respond`] and this writer share one code path, so a head
//! written here is byte for byte the head `respond` would write for the same
//! response, with the same validation and framing rules.

use std::fmt;

use crate::{
    Response,
    body::BodyToken,
    date::HttpDate,
    error::UsageError,
    redact::{Hidden, Name},
    server::ServerConn,
    status::{ResponseKind, Status, must_be_empty},
};

/// Where serialized bytes go.
///
/// `Vec<u8>` is the default; a driver can write straight into its own buffer
/// instead (a zeroizing buffer that wipes on drop, a pooled slab,
/// a socket's send queue). [`put`](Self::put) cannot fail: an `Output` with a
/// fixed capacity must grow, or mark itself poisoned and have its owner close
/// the connection, because a half-written response cannot be recovered
/// anyway. [`reserve`](Self::reserve) is a hint and may be ignored.
///
/// # Examples
///
/// ```
/// use straumr_http_core::Output;
///
/// /// Counts bytes without keeping them.
/// struct Meter(usize);
///
/// impl Output for Meter {
///     fn put(&mut self, bytes: &[u8]) {
///         self.0 += bytes.len();
///     }
/// }
///
/// let mut m = Meter(0);
/// m.put(b"HTTP/1.1 ");
/// m.put(b"204 No Content\r\n");
/// assert_eq!(m.0, 25);
/// ```
pub trait Output {
    /// Appends `bytes`.
    fn put(&mut self, bytes: &[u8]);

    /// Largest representable append, independent of available memory.
    fn remaining_capacity(&self) -> usize {
        isize::MAX as usize
    }

    /// Says that about `additional` more bytes are coming; an
    /// implementation may grow once instead of several times. Optional.
    fn reserve(&mut self, additional: usize) {
        let _ = additional;
    }
}

impl Output for Vec<u8> {
    fn remaining_capacity(&self) -> usize {
        isize::MAX as usize - self.len()
    }

    #[inline]
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    #[inline]
    fn reserve(&mut self, additional: usize) {
        Vec::reserve(self, additional);
    }
}

impl<O: Output + ?Sized> Output for &mut O {
    fn remaining_capacity(&self) -> usize {
        (**self).remaining_capacity()
    }

    #[inline]
    fn put(&mut self, bytes: &[u8]) {
        (**self).put(bytes);
    }

    #[inline]
    fn reserve(&mut self, additional: usize) {
        (**self).reserve(additional);
    }
}

/// How the body of a response written with
/// [`ServerConn::write_head`] is supplied.
///
/// # Examples
///
/// ```
/// use straumr_http_core::OutgoingBody;
///
/// let body = b"hello";
/// let full = OutgoingBody::Full(body.len() as u64);
/// assert_ne!(full, OutgoingBody::Chunked);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutgoingBody {
    /// No body, and nothing said of one: `content-length: 0`, or no length
    /// for a status that never carries a body, and for `HEAD`, since what
    /// `GET` would be sent is not known (RFC 9110 section 8.6). The length of
    /// a `205` is zero for `HEAD` too.
    Empty,
    /// A body of exactly this many bytes that the caller writes itself,
    /// right after the head (for example with one vectored write of head and
    /// body); sent with `content-length`, to `HEAD` as well and also if it is
    /// zero. The response is complete once the caller has written them.
    Full(u64),
    /// A streamed body of exactly this many bytes, sent with
    /// `content-length` through `send_body` and `end_body`.
    Length(u64),
    /// A streamed body with chunked encoding (close-delimited to an
    /// HTTP/1.0 client), through `send_body` and `end_body`.
    Chunked,
}

/// What a response head says of its body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Announced {
    Nothing,
    Length(u64),
    /// A body comes, or would for `GET`, and its length is not known.
    Unmeasured,
}

impl OutgoingBody {
    /// What the head of this kind and status says of the body, on HTTP/1.1 and
    /// HTTP/2 alike, or that the response cannot have such a one.
    #[inline]
    pub(crate) fn announce(
        self,
        kind: ResponseKind,
        status: Status,
    ) -> Result<Announced, UsageError> {
        let framed = matches!(kind, ResponseKind::Body | ResponseKind::Head);
        let must_be_empty = must_be_empty(kind, status);
        let empty = match self {
            Self::Empty | Self::Full(0) => true,
            Self::Length(0) => framed,
            _ => false,
        };
        // One of unknown length is refused as well: that of a 205 is known.
        if (!framed || must_be_empty) && !empty {
            return Err(UsageError::BodyNotAllowed);
        }
        Ok(match self {
            _ if !framed => Announced::Nothing,
            // It may only be told what GET would be, and nobody has said that.
            Self::Empty if kind == ResponseKind::Head && !must_be_empty => Announced::Nothing,
            Self::Empty => Announced::Length(0),
            Self::Full(n) | Self::Length(n) => Announced::Length(n),
            Self::Chunked => Announced::Unmeasured,
        })
    }
}

/// What the caller must do after [`ServerConn::write_head`].
///
/// # Examples
///
/// ```
/// use straumr_http_core::BodyPlan;
///
/// let plan = BodyPlan::Raw(5);
/// assert!(matches!(plan, BodyPlan::Raw(5)));
/// ```
// Exhaustive: the drivers in straumr-server match every plan, and a new
// one is a change they have to make.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BodyPlan {
    /// The response is complete: there is no body left to send (an empty
    /// body, a `HEAD` request whatever body the response declares, a status
    /// without a body, an upgrade, or a full body the buffered `respond`
    /// calls already wrote into the output).
    None,
    /// Write the [`OutgoingBody::Full`] bytes as they are, right after the
    /// head; the connection already counts the response as complete.
    Raw(u64),
    /// Pass this token to [`ServerConn::send_body`] and finish with
    /// [`ServerConn::end_body`] or [`ServerConn::end_body_with_trailers`].
    Stream(BodyToken),
}

/// A response head described with borrowed data, for
/// [`ServerConn::write_head`]: nothing is copied into an owned builder and
/// nothing is allocated.
///
/// The fields are validated when the head is written, with the same rules as
/// [`Response::header`]: token names, no framing or connection fields (the
/// connection writes those), no control bytes or surrounding whitespace in
/// values. A `date` field among them stops a date passed to `write_head`
/// from being added. `upgrade` names the protocol of a `101 Switching
/// Protocols`, as [`Response::switching_protocols`] does, or those of a `426
/// Upgrade Required`, as [`Response::upgrade_required`] does.
///
/// The struct is built with a literal, so its fields are public and it is
/// not `#[non_exhaustive]`; use [`ResponseHeadRef::new`] to start from the
/// defaults.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{OutgoingBody, ResponseHeadRef};
///
/// let fields: &[(&str, &[u8])] = &[("content-type", b"text/plain")];
/// let head = ResponseHeadRef {
///     status: straumr_http_core::FinalStatus::OK,
///     fields,
///     body: OutgoingBody::Full(5),
///     close: false,
///     upgrade: None,
/// };
/// assert_eq!(head, ResponseHeadRef::new(straumr_http_core::FinalStatus::OK, fields, OutgoingBody::Full(5)));
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResponseHeadRef<'a> {
    /// The response status.
    pub status: crate::FinalStatus,
    /// The fields, in order, as `(name, value)`.
    pub fields: &'a [(&'a str, &'a [u8])],
    /// How the body is supplied.
    pub body: OutgoingBody,
    /// Close the connection after this response.
    pub close: bool,
    /// The protocol a `101` switches to, or the comma-separated ones that a
    /// `426` names without switching.
    pub upgrade: Option<&'a str>,
}

/// Shows the names of the fields and the length of every value, that of
/// `upgrade` included.
impl fmt::Debug for ResponseHeadRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Fields<'a>(&'a [(&'a str, &'a [u8])]);
        impl fmt::Debug for Fields<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                crate::redact::preview(
                    f,
                    self.0
                        .iter()
                        .map(|&(name, value)| (Name(name.as_bytes()), Hidden(value))),
                )
            }
        }
        f.debug_struct("ResponseHeadRef")
            .field("status", &self.status)
            .field("fields", &Fields(self.fields))
            .field("body", &self.body)
            .field("close", &self.close)
            .field("upgrade", &self.upgrade.map(|p| Hidden(p.as_bytes())))
            .finish()
    }
}

impl<'a> ResponseHeadRef<'a> {
    /// A head with `status`, `fields`, and `body`; no close, no upgrade.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{OutgoingBody, ResponseHeadRef};
    ///
    /// let head = ResponseHeadRef::new(straumr_http_core::FinalStatus::NO_CONTENT, &[], OutgoingBody::Empty);
    /// assert!(!head.close);
    /// ```
    #[must_use]
    pub const fn new(
        status: crate::FinalStatus,
        fields: &'a [(&'a str, &'a [u8])],
        body: OutgoingBody,
    ) -> Self {
        Self {
            status,
            fields,
            body,
            close: false,
            upgrade: None,
        }
    }
}

impl ServerConn {
    /// Writes a response head described by borrowed data into any
    /// [`Output`] and says how to send the body. Nothing is allocated; the
    /// validation, framing fields, `connection` handling, and state changes
    /// are those of [`respond`](Self::respond), and the bytes are the same
    /// as `respond` would write for the equivalent [`Response`]. `date`, when
    /// given and the fields set no `date`, is written as `date: <date>`.
    ///
    /// After [`BodyPlan::Raw`] write the [`OutgoingBody::Full`] bytes
    /// yourself (for example with one vectored write of head and body); the
    /// response then counts as complete. After [`BodyPlan::Stream`] use
    /// [`send_body`](Self::send_body) and
    /// [`end_body`](Self::end_body).
    ///
    /// # Errors
    ///
    /// As [`respond`](Self::respond), with the field errors of
    /// [`Response::header`] for `fields` and those of
    /// [`Response::switching_protocols`] for `upgrade`
    /// ([`UsageError::InvalidHeaderValue`] when it is not a protocol token,
    /// [`UsageError::UpgradeNotOffered`] for a protocol the request did not offer,
    /// [`UsageError::DeprecatedProtocol`] for `h2c`), or on a `426` those of
    /// [`Response::upgrade_required`].
    /// An `upgrade` on any other status, or a `101` without one, is
    /// [`UsageError::InvalidState`]. Nothing is written on error.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyPlan, OutgoingBody, ResponseHeadRef, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET /app.js HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    ///
    /// let body: &[u8] = b"console.log(1)";
    /// let fields: &[(&str, &[u8])] = &[("content-type", b"text/javascript")];
    /// let head = ResponseHeadRef::new(straumr_http_core::FinalStatus::OK, fields, OutgoingBody::Full(body.len() as u64));
    /// let mut out = Vec::with_capacity(256);
    /// let plan = conn.write_head(&head, None, &mut out)?;
    /// assert_eq!(plan, BodyPlan::Raw(body.len() as u64));
    /// assert_eq!(out, b"HTTP/1.1 200 OK\r\ncontent-length: 14\r\ncontent-type: text/javascript\r\n\r\n");
    /// out.extend_from_slice(body); // or one vectored write of both
    /// # Ok::<(), std::io::Error>(())
    /// ```
    ///
    /// ```
    /// use straumr_http_core::{BodyPlan, OutgoingBody, ResponseHeadRef, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET /log HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// let mut out = Vec::new();
    /// let head = ResponseHeadRef::new(straumr_http_core::FinalStatus::OK, &[], OutgoingBody::Chunked);
    /// let BodyPlan::Stream(token) = conn.write_head(&head, None, &mut out)? else { panic!("expected stream") };
    /// conn.send_body(token, b"line\n", &mut out)?;
    /// conn.end_body_with_trailers(token, &[], &mut out)?;
    /// assert!(out.ends_with(b"5\r\nline\n\r\n0\r\n\r\n"));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn write_head<O: Output + ?Sized>(
        &mut self,
        head: &ResponseHeadRef<'_>,
        date: Option<&HttpDate>,
        out: &mut O,
    ) -> Result<BodyPlan, UsageError> {
        self.start_response(head, date.map(HttpDate::as_bytes).map(|d| &d[..]), out)
    }

    /// [`respond`](Self::respond) into any [`Output`], with an optional
    /// `date` as in [`respond_with_date`](Self::respond_with_date). A full
    /// body is written after the head; after a [`BodyPlan::Stream`] the
    /// body continues with
    /// [`send_body`](Self::send_body) and
    /// [`end_body`](Self::end_body).
    ///
    /// # Errors
    ///
    /// As [`respond`](Self::respond).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Output, Response, ServerConn, ServerEvent};
    ///
    /// /// A bounded output that refuses to grow past its capacity.
    /// struct Slab { buf: [u8; 512], len: usize, overflow: bool }
    ///
    /// impl Output for Slab {
    ///     fn put(&mut self, bytes: &[u8]) {
    ///         match self.buf.get_mut(self.len..self.len + bytes.len()) {
    ///             Some(dst) => {
    ///                 dst.copy_from_slice(bytes);
    ///                 self.len += bytes.len();
    ///             }
    ///             None => self.overflow = true, // the owner closes the connection
    ///         }
    ///     }
    /// }
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// let mut slab = Slab { buf: [0; 512], len: 0, overflow: false };
    /// conn.respond_into(&Response::text(straumr_http_core::FinalStatus::OK, "hi"), None, &mut slab)?;
    /// assert!(!slab.overflow);
    /// assert!(slab.buf[..slab.len].ends_with(b"\r\n\r\nhi"));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn respond_into<O: Output + ?Sized>(
        &mut self,
        response: &Response,
        date: Option<&HttpDate>,
        out: &mut O,
    ) -> Result<BodyPlan, UsageError> {
        self.respond_dated(response, date.map(|d| &d.as_bytes()[..]), out)
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::{ServerEvent, UsageError};

    fn conn_after(request: &[u8]) -> ServerConn {
        let mut conn = ServerConn::new();
        let _taken = conn.feed(request);
        loop {
            match conn.poll() {
                Ok(ServerEvent::RequestEnd) | Err(_) => return conn,
                Ok(_) => {}
            }
        }
    }

    const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";

    #[test]
    fn test_write_head_full_body_plans_raw_and_completes() {
        let mut conn = conn_after(GET);
        let mut out = Vec::new();
        let head = ResponseHeadRef::new(
            crate::FinalStatus::OK,
            &[("x", b"1")],
            OutgoingBody::Full(3),
        );
        assert_eq!(conn.write_head(&head, None, &mut out), Ok(BodyPlan::Raw(3)));
        assert_eq!(out, b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\nx: 1\r\n\r\n");
        assert_eq!(conn.requests_served(), 1);
        assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
    }

    #[test]
    fn test_write_head_head_request_and_bodiless_plan_none() {
        let mut conn = conn_after(b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n");
        let mut out = Vec::new();
        let head = ResponseHeadRef::new(crate::FinalStatus::OK, &[], OutgoingBody::Full(9));
        assert_eq!(conn.write_head(&head, None, &mut out), Ok(BodyPlan::None));
        assert!(out.ends_with(b"content-length: 9\r\n\r\n"));

        let mut conn = conn_after(GET);
        let mut out = Vec::new();
        let head = ResponseHeadRef::new(crate::FinalStatus::NO_CONTENT, &[], OutgoingBody::Empty);
        assert_eq!(conn.write_head(&head, None, &mut out), Ok(BodyPlan::None));
        assert_eq!(out, b"HTTP/1.1 204 No Content\r\n\r\n");
        let mut conn = conn_after(GET);
        let head =
            ResponseHeadRef::new(crate::FinalStatus::NOT_MODIFIED, &[], OutgoingBody::Full(1));
        assert_eq!(
            conn.write_head(&head, None, &mut Vec::new()),
            Err(UsageError::BodyNotAllowed)
        );
    }

    #[test]
    fn test_write_head_refuses_bad_fields_and_writes_nothing() {
        for (fields, err) in [
            (
                &[("content-length", &b"5"[..])][..],
                UsageError::ReservedHeader,
            ),
            (
                &[("bad name", &b"x"[..])][..],
                UsageError::InvalidHeaderName,
            ),
            (&[("x", &b"a\r\nb"[..])][..], UsageError::BareCr),
            (&[("x", &b" pad"[..])][..], UsageError::InvalidHeaderValue),
            (&[("te", &b"trailers"[..])][..], UsageError::ReservedHeader),
        ] {
            let mut conn = conn_after(GET);
            let mut out = Vec::new();
            let head = ResponseHeadRef::new(crate::FinalStatus::OK, fields, OutgoingBody::Empty);
            assert_eq!(
                conn.write_head(&head, None, &mut out),
                Err(err.at(crate::FieldSection::Response, 0)),
                "{fields:?}"
            );
            assert!(out.is_empty());
            // Nothing changed: a normal response still goes out.
            conn.respond(&Response::new(crate::FinalStatus::NO_CONTENT), &mut out)
                .unwrap();
        }
    }

    #[test]
    fn test_write_head_upgrade_rules() {
        let upgrade_req =
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n";
        let mut conn = conn_after(upgrade_req);
        let mut out = Vec::new();
        let mut head = ResponseHeadRef::new(
            crate::FinalStatus::SWITCHING_PROTOCOLS,
            &[],
            OutgoingBody::Empty,
        );
        assert!(matches!(
            conn.write_head(&head, None, &mut out),
            Err(UsageError::InvalidState(_))
        ));
        head.upgrade = Some("irc");
        assert_eq!(
            conn.write_head(&head, None, &mut out),
            Err(UsageError::UpgradeNotOffered)
        );
        head.upgrade = Some("h2c");
        assert_eq!(
            conn.write_head(&head, None, &mut out),
            Err(UsageError::DeprecatedProtocol)
        );
        head.upgrade = Some("a b");
        assert_eq!(
            conn.write_head(&head, None, &mut out),
            Err(UsageError::InvalidHeaderValue)
        );
        let mut on_200 = ResponseHeadRef::new(crate::FinalStatus::OK, &[], OutgoingBody::Empty);
        on_200.upgrade = Some("websocket");
        assert!(matches!(
            conn.write_head(&on_200, None, &mut out),
            Err(UsageError::InvalidState(_))
        ));
        assert!(out.is_empty());
        head.upgrade = Some("WebSocket");
        assert_eq!(conn.write_head(&head, None, &mut out), Ok(BodyPlan::None));
        assert_eq!(
            out,
            b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: WebSocket\r\n\r\n"
        );
        assert!(conn.is_upgraded());
    }

    /// A 426 is framed, kept alive or closed, and followed by the next request
    /// like any other response, whatever the request was, and both writers
    /// write the same.
    #[test]
    fn test_a_426_names_its_protocols_and_stays_in_http() {
        const NAMED: &str = "connection: upgrade\r\nupgrade: websocket, foo/2\r\n";
        for (request, close, kept, connection) in [
            ("GET / HTTP/1.1\r\nHost: a\r\n\r\n", false, true, ""),
            (
                "GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
                false,
                true,
                "",
            ),
            (
                "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n",
                false,
                true,
                "",
            ),
            (
                "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
                true,
                false,
                "connection: close\r\n",
            ),
            (
                "HEAD / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
                false,
                true,
                "connection: keep-alive\r\n",
            ),
        ] {
            let bare = request.starts_with("HEAD");
            let body = if bare { "" } else { "no" };
            let expected = format!(
                "HTTP/1.1 426 Upgrade Required\r\ncontent-length: 2\r\n{connection}{NAMED}\r\n{body}"
            );
            let wire = format!("{request}GET /next HTTP/1.1\r\nHost: a\r\n\r\n");

            let mut conn = conn_after(wire.as_bytes());
            let mut out = Vec::new();
            let mut response = Response::upgrade_required("websocket, foo/2").body(&b"no"[..]);
            if close {
                response = response.close();
            }
            assert_eq!(conn.respond(&response, &mut out), Ok(BodyPlan::None));
            assert_eq!(out, expected.as_bytes(), "{request}");
            assert!(!conn.is_upgraded());
            match conn.poll() {
                Ok(ServerEvent::Request(next)) => assert!(kept && next.path() == "/next"),
                Ok(ServerEvent::Closed) => assert!(!kept, "{request}"),
                other => panic!("{request}: {other:?}"),
            }

            let mut conn = conn_after(wire.as_bytes());
            let mut out = Vec::new();
            let head = ResponseHeadRef {
                close,
                upgrade: Some("websocket, foo/2"),
                ..ResponseHeadRef::new(
                    crate::FinalStatus::UPGRADE_REQUIRED,
                    &[],
                    OutgoingBody::Full(2),
                )
            };
            if conn.write_head(&head, None, &mut out) == Ok(BodyPlan::Raw(2)) {
                out.extend_from_slice(b"no");
            }
            assert_eq!(out, expected.as_bytes(), "{request}");
            assert!(!conn.is_upgraded());
        }

        let mut conn = conn_after(GET);
        let mut head = ResponseHeadRef::new(
            crate::FinalStatus::UPGRADE_REQUIRED,
            &[],
            OutgoingBody::Empty,
        );
        let mut out = Vec::new();
        assert_eq!(
            conn.write_head(&head, None, &mut out),
            Err(UsageError::InvalidState(
                crate::InvalidState::MissingUpgrade
            ))
        );
        assert_eq!(
            conn.respond(
                &Response::new(crate::FinalStatus::UPGRADE_REQUIRED),
                &mut out
            ),
            Err(UsageError::InvalidState(
                crate::InvalidState::MissingUpgrade
            ))
        );
        for (protocols, error) in [
            ("", UsageError::InvalidHeaderValue),
            ("a\r\nX: 1", UsageError::InvalidHeaderValue),
            ("a, h2c", UsageError::DeprecatedProtocol),
        ] {
            head.upgrade = Some(protocols);
            assert_eq!(conn.write_head(&head, None, &mut out), Err(error));
        }
        assert!(out.is_empty());
    }

    #[test]
    fn test_write_head_date_unless_set() {
        let date = HttpDate::from_unix_seconds(0);
        let mut conn = conn_after(GET);
        let mut out = Vec::new();
        let head = ResponseHeadRef::new(crate::FinalStatus::NO_CONTENT, &[], OutgoingBody::Empty);
        assert_eq!(
            conn.write_head(&head, Some(&date), &mut out),
            Ok(BodyPlan::None)
        );
        assert!(
            out.windows(35)
                .any(|w| w == b"date: Thu, 01 Jan 1970 00:00:00 GMT")
        );

        let mut conn = conn_after(GET);
        let mut out = Vec::new();
        let fields: &[(&str, &[u8])] = &[("Date", b"x")];
        let head =
            ResponseHeadRef::new(crate::FinalStatus::NO_CONTENT, fields, OutgoingBody::Empty);
        assert_eq!(
            conn.write_head(&head, Some(&date), &mut out),
            Ok(BodyPlan::None)
        );
        assert!(!out.windows(4).any(|w| w == b"1970"));
    }

    #[test]
    fn test_body_token_rejects_late_calls_on_pipelined_stream() {
        let mut conn =
            conn_after(b"GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n");
        let mut out = Vec::new();
        let BodyPlan::Stream(first) = conn
            .respond(&Response::new(crate::FinalStatus::OK).chunked(), &mut out)
            .unwrap()
        else {
            panic!("expected stream")
        };
        conn.end_body(first, &mut out).unwrap();
        assert!(matches!(conn.poll(), Ok(ServerEvent::Request(h)) if h.path() == "/b"));
        assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
        let head = ResponseHeadRef::new(crate::FinalStatus::OK, &[], OutgoingBody::Chunked);
        let BodyPlan::Stream(second) = conn.write_head(&head, None, &mut out).unwrap() else {
            panic!("expected stream")
        };
        out.clear();
        assert!(matches!(
            conn.send_body(first, b"late", &mut out),
            Err(UsageError::InvalidState(_))
        ));
        assert!(matches!(
            conn.end_body(first, &mut out),
            Err(UsageError::InvalidState(_))
        ));
        assert!(matches!(
            conn.end_body_with_trailers(first, &[("x-late", b"1")], &mut out),
            Err(UsageError::InvalidState(_))
        ));
        assert!(out.is_empty());
        assert_eq!(conn.requests_served(), 1);
        assert!(matches!(conn.poll(), Ok(ServerEvent::AwaitingResponse)));
        conn.send_body(second, b"ok", &mut out).unwrap();
        conn.end_body(second, &mut out).unwrap();
        assert_eq!(out, b"2\r\nok\r\n0\r\n\r\n");
        assert_eq!(conn.requests_served(), 2);
    }

    #[test]
    fn response_length_snapshot_can_check_buffered_bytes_without_sending_them() {
        let mut conn = conn_after(GET);
        assert!(conn.response_body_length().is_none());
        let mut out = Vec::new();
        let response = Response::new(crate::FinalStatus::OK).content_length(3);
        let BodyPlan::Stream(token) = conn.respond_head_only(&response, &mut out).unwrap() else {
            panic!("expected stream")
        };
        let mut pending = conn.response_body_length().unwrap();
        pending.consume(2).unwrap();
        assert_eq!(
            pending.finish(),
            Err(UsageError::BodyIncomplete { remaining: 1 })
        );
        assert_eq!(
            pending.consume(2),
            Err(UsageError::BodyOverrun {
                remaining: 1,
                attempted: 2
            })
        );
        assert_eq!(pending.remaining(), 1);
        assert_eq!(conn.response_body_length().unwrap().remaining(), 3);
        conn.send_body(token, b"ab", &mut out).unwrap();
        assert_eq!(conn.response_body_length(), Some(pending));
        conn.send_body(token, b"c", &mut out).unwrap();
        assert!(conn.length_reached());
        conn.end_body(token, &mut out).unwrap();
        assert!(conn.response_body_length().is_none());
    }

    #[test]
    fn test_body_token_rejects_replaced_and_foreign_streams() {
        fn start(conn: &mut ServerConn) -> BodyToken {
            let response = Response::new(crate::FinalStatus::OK).content_length(1);
            let BodyPlan::Stream(token) =
                conn.respond_head_only(&response, &mut Vec::new()).unwrap()
            else {
                panic!("expected stream")
            };
            token
        }
        let mut conn = conn_after(GET);
        let old = start(&mut conn);
        conn.reset();
        assert_eq!(conn.feed(GET), GET.len());
        while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
        let current = start(&mut conn);
        let mut other = conn_after(GET);
        let foreign = start(&mut other);
        let mut out = Vec::new();
        for token in [old, foreign] {
            assert!(matches!(
                conn.send_body(token, b"x", &mut out),
                Err(UsageError::InvalidState(_))
            ));
            assert!(!conn.length_reached());
        }
        conn.send_body(current, b"y", &mut out).unwrap();
        for token in [old, foreign] {
            assert!(matches!(
                conn.end_body(token, &mut out),
                Err(UsageError::InvalidState(_))
            ));
        }
        conn.end_body(current, &mut out).unwrap();
        assert_eq!(out, b"y");
    }

    #[test]
    fn test_streaming_into_output_and_state_errors() {
        let mut conn = conn_after(GET);
        let mut out = Vec::new();
        let BodyPlan::Stream(token) = conn_after(GET)
            .respond(
                &Response::new(crate::FinalStatus::OK).chunked(),
                &mut Vec::new(),
            )
            .unwrap()
        else {
            panic!("expected stream")
        };
        assert!(matches!(
            conn.send_body(token, b"x", &mut out),
            Err(UsageError::InvalidState(_))
        ));
        let head = ResponseHeadRef::new(crate::FinalStatus::OK, &[], OutgoingBody::Length(3));
        let BodyPlan::Stream(token) = conn.write_head(&head, None, &mut out).unwrap() else {
            panic!("expected stream")
        };
        assert!(matches!(
            conn.write_head(&head, None, &mut out),
            Err(UsageError::InvalidState(_))
        ));
        conn.send_body(token, b"ab", &mut out).unwrap();
        assert_eq!(
            conn.end_body_with_trailers(token, &[], &mut out),
            Err(UsageError::BodyIncomplete { remaining: 1 })
        );
        conn.send_body(token, b"c", &mut out).unwrap();
        assert_eq!(
            conn.end_body_with_trailers(token, &[("x", b"1")], &mut out),
            Err(UsageError::TrailerNotAllowed)
        );
        conn.end_body_with_trailers(token, &[], &mut out).unwrap();
        assert!(out.ends_with(b"\r\n\r\nabc"));
    }

    #[test]
    fn test_output_by_reference_and_reserve_hint() {
        let mut v = vec![1u8];
        {
            let mut r: &mut Vec<u8> = &mut v;
            Output::reserve(&mut r, 64);
            r.put(b"23");
        }
        assert_eq!(v, b"\x0123");
        assert!(v.capacity() >= 3);
    }
}
