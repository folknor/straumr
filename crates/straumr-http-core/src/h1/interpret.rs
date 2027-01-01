//! Request and response semantics over validated lines and field spans.

use super::{
    BodyFraming, CloseReason, Persistence, ResponseContext, Version, scanner::ScannedHead,
    version::parse_version,
};
use crate::{
    HttpRule, Limits, Span, Status,
    facts::{FieldFacts, Message, Transfer, scan_fields},
    grammar::is_reason,
    memchr::find_byte,
    request::RequestData,
    status::{ResponseKind, response_kind},
    target::Destination,
};

/// RFC 9112 section 6.3. Check conflicting fields even when no body
/// follows. A successful CONNECT already skipped both fields in the scan.
fn body_framing(
    facts: &FieldFacts,
    version: Version,
    limits: &Limits,
    message: Message,
) -> Result<BodyFraming, HttpRule> {
    let response = message.response();
    if facts.transfer != Transfer::Absent {
        if version == Version::Http10 {
            return Err(HttpRule::TransferEncodingInHttp10);
        }
        if facts.content_length.is_some() {
            return Err(HttpRule::ConflictingFraming);
        }
        // Even metadata on HEAD and 304 must describe a possible coding
        // sequence. RFC 9112 section 6.1 forbids applying chunked twice.
        if facts.transfer == Transfer::RepeatedChunked
            || response.is_some_and(|kind| !kind.allows_framing_fields())
        {
            return Err(HttpRule::InvalidTransferEncoding);
        }
    }
    // A length on a 204 is tolerated on receipt. HEAD and 304 can
    // describe codings and sizes that we never need to decode or buffer.
    if response.is_some_and(|kind| kind != ResponseKind::Body) {
        return Ok(BodyFraming::None);
    }
    match facts.transfer {
        Transfer::Absent => {}
        Transfer::Chunked => return Ok(BodyFraming::Chunked),
        Transfer::OtherThenChunked => return Err(HttpRule::UnsupportedTransferEncoding),
        _ => return Err(HttpRule::InvalidTransferEncoding),
    }
    match facts.content_length {
        Some(n) if n > limits.max_body().0 => Err(limits.max_body().exceeded()),
        Some(n) => Ok(std::num::NonZeroU64::new(n).map_or(BodyFraming::None, BodyFraming::Length)),
        None if response.is_some() => Ok(BodyFraming::UntilClose),
        None => Ok(BodyFraming::None),
    }
}

/// What the fields of a message say of the connection behind it.
fn persistence(facts: &FieldFacts, version: Version, framing: BodyFraming) -> Persistence {
    Persistence::CloseAfter(if facts.close {
        CloseReason::Connection
    } else if facts.proxy_close {
        CloseReason::ProxyConnection
    } else if framing == BodyFraming::UntilClose {
        CloseReason::UntilClose
    } else if version == Version::Http10 && !facts.keep_alive {
        CloseReason::Http10
    } else {
        return Persistence::KeepAlive;
    })
}

/// Everything learned from a request head. Spans are offsets into the head
/// bytes, so the facts stay valid when the bytes are copied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RequestInfo {
    pub(crate) message: RequestData,
    pub(crate) wire: RequestWire,
}
impl std::ops::Deref for RequestInfo {
    type Target = RequestData;
    fn deref(&self) -> &Self::Target {
        &self.message
    }
}

/// Strict lookup across a list of fields. A malformed member spoils the entire list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Membership {
    Found,
    Missing,
    Malformed,
}
impl Membership {
    pub(super) fn of(malformed: bool, found: bool) -> Self {
        if malformed {
            Self::Malformed
        } else if found {
            Self::Found
        } else {
            Self::Missing
        }
    }
}
impl FieldFacts {
    fn connection_upgrade(&self) -> Membership {
        Membership::of(self.malformed_connection, self.upgrade_token)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RequestWire {
    pub(super) connection_upgrade: Membership,
    pub(super) malformed_upgrade: bool,
    pub(super) continue_requested: bool,
    pub(crate) start_line: u32,
    pub(crate) head_end: u32,
    pub(crate) version: Version,
    pub(crate) framing: BodyFraming,
    pub(crate) persistence: Persistence,
    pub(crate) upgrade: bool,
}

/// Reads a scanned request head, which starts with its `start_line` bytes of
/// request line.
pub(crate) fn interpret_request(
    scan: ScannedHead<'_>,
    limits: &Limits,
) -> Result<RequestInfo, HttpRule> {
    let (head, start_line, fields) = (scan.bytes(), scan.start(), scan.fields());
    let whole = Span::new(0, start_line);
    let line = whole.of(head);
    let sp1 = find_byte(b' ', line).ok_or(HttpRule::InvalidStartLine)?;
    let sp2 = line
        .iter()
        .rposition(|&b| b == b' ')
        .ok_or(HttpRule::InvalidStartLine)?;
    if sp2 == sp1 {
        return Err(HttpRule::InvalidStartLine);
    }
    let method = Destination::method(&line[..sp1])?;
    let version = parse_version(&line[sp2 + 1..])?;
    let destination = Destination::check(
        line,
        Span::new(0, sp1),
        method,
        Span::new(sp1 + 1, sp2),
        false,
    )?;
    let facts = scan_fields(head, fields, Message::Request)?;
    // RFC 9110 sections 9.3.6 and 9.3.8. Decide at the head, before applying body
    // limits or asking the sender to continue. A zero length is harmless.
    facts.check_content(method, false)?;
    let framing = body_framing(&facts, version, limits, Message::Request)?;
    let host = facts.host.checked(head)?;
    if host.is_none() && version == Version::Http11 {
        return Err(HttpRule::MissingHost);
    }
    Ok(RequestInfo {
        wire: RequestWire {
            connection_upgrade: facts.connection_upgrade(),
            malformed_upgrade: facts.malformed_upgrade,
            continue_requested: facts.expectations.continue_requested,
            start_line: whole.end,
            head_end: u32::try_from(head.len()).map_err(|_| limits.over_head())?,
            version,
            framing,
            persistence: persistence(&facts, version, framing),
            upgrade: version == Version::Http11 && facts.upgrade_token && facts.upgrade_offer,
        },
        message: {
            let mut expectations = facts.expectations;
            // RFC 9110 section 10.1.1 ignores 100-continue on HTTP/1.0.
            expectations.continue_requested &= version == Version::Http11;
            RequestData::new(
                destination,
                host,
                framing.into(),
                facts.content_length,
                &expectations,
            )
        },
    })
}

/// Everything learned from a response head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ResponseInfo {
    pub(super) connection_upgrade: Membership,
    pub(crate) kind: ResponseKind,
    pub(crate) status: Status,
    /// The length of the status line, which the head starts with, without its
    /// CRLF.
    pub(crate) start_line: u32,
    pub(crate) head_end: u32,
    pub(super) reason: Span,
    pub(crate) version: Version,
    pub(crate) framing: BodyFraming,
    pub(super) content_length: Option<u64>,
    pub(crate) persistence: Persistence,
}

pub(crate) fn interpret_response(
    scan: ScannedHead<'_>,
    limits: &Limits,
    context: ResponseContext,
) -> Result<ResponseInfo, HttpRule> {
    let (head, start_line, fields) = (scan.bytes(), scan.start(), scan.fields());
    let whole = Span::new(0, start_line);
    let line = whole.of(head);
    // status-line = HTTP-version SP status-code SP [ reason-phrase ]
    // The SP after the code is required of senders, but some servers omit
    // it when the reason is empty (`HTTP/1.1 200`); accepting that cannot
    // change framing, so the client does (RFC 9112 section 4).
    if line.len() < 12 || line[8] != b' ' || (line.len() > 12 && line[12] != b' ') {
        return Err(HttpRule::InvalidStartLine);
    }
    let version = parse_version(&line[..8])?;
    let code = &line[9..12];
    if !code.iter().all(u8::is_ascii_digit) {
        return Err(HttpRule::InvalidStatus);
    }
    let status = code
        .iter()
        .fold(0u16, |acc, &d| acc * 10 + u16::from(d - b'0'));
    let status = Status::new(status).ok_or(HttpRule::InvalidStatus)?;
    let reason_start = line.len().min(13);
    let reason = &line[reason_start..];
    if !is_reason(reason) {
        return Err(HttpRule::InvalidStartLine);
    }

    let kind = response_kind(context.method, status);
    // RFC 9110 section 9.3.6 ignores both framing fields on a successful CONNECT.
    // RFC 9110 section 5.6.1.2 permits a bounded number of empty list elements.
    let message = Message::Response {
        kind,
        proxy: context.via_proxy(),
    };
    let facts = scan_fields(head, fields, message)?;
    // A length on a 1xx, a 101 included, is a server's mistake (RFC 9110
    // section 8.6) and stays without effect. RFC 9112 section 6.3 ends a
    // 1xx at its blank line whatever its fields say, so readers that follow
    // it agree on where the next byte belongs. Refusing the length would
    // fail WebSocket openings to servers that send `Content-Length: 0` with
    // a 101. HTTP/2 does refuse it: there it is a malformed message.
    let framing = body_framing(&facts, version, limits, message)?;
    let persistence = match kind {
        ResponseKind::HandOff(kind) => Persistence::HandOff(kind),
        _ => persistence(&facts, version, framing),
    };
    Ok(ResponseInfo {
        connection_upgrade: facts.connection_upgrade(),
        kind,
        status,
        start_line: whole.end,
        head_end: u32::try_from(head.len()).map_err(|_| limits.over_head())?,
        reason: Span::new(reason_start, line.len()),
        version,
        framing,
        content_length: facts.content_length,
        persistence,
    })
}
