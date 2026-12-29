//! Request and response semantics over validated lines and field spans.

use super::scanner::Field;
use crate::{
    BodyFraming, CloseReason, Limits, PeerError, Persistence, Span, TargetForm, Version,
    grammar::{
        add_content_length, is_host_value, is_target_chars, is_token, is_upgrade_protocol,
        list_elements, transfer_codings,
    },
    memchr::find_byte,
    method::Kind,
    status::ResponseKind,
};
#[cfg(feature = "client")]
use crate::{grammar::is_reason, status::response_kind};

pub(crate) fn parse_version(v: &[u8]) -> Result<Version, PeerError> {
    match v {
        [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
            if major.is_ascii_digit() && minor.is_ascii_digit() =>
        {
            match (major, minor) {
                (b'1', b'0') => Ok(Version::Http10),
                (b'1', _) => Ok(Version::Http11),
                _ => Err(PeerError::UnsupportedVersion),
            }
        }
        _ => Err(PeerError::InvalidVersion),
    }
}

/// What the framing-relevant fields of a message say.
#[derive(Default)]
struct FieldFacts {
    content_length: Option<u64>,
    transfer: Transfer,
    close: bool,
    proxy_close: bool,
    keep_alive: bool,
    upgrade_token: bool,
    /// An `Upgrade` element other than `h2c`.
    upgrade_offer: bool,
    expectations: Expectations,
    host: HostField,
}

#[derive(Default)]
struct Expectations {
    continue_requested: bool,
    other: bool,
}

#[derive(Default)]
enum HostField {
    #[default]
    Absent,
    One(Span),
    Duplicate,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Transfer {
    #[default]
    Absent,
    Empty,
    Other,
    Chunked,
    OtherThenChunked,
    NonFinalChunked,
    RepeatedChunked,
}

impl Transfer {
    fn observe(self, chunked: bool) -> Self {
        use Transfer::*;
        match (self, chunked) {
            (RepeatedChunked, _) => RepeatedChunked,
            (Absent | Empty, true) => Chunked,
            (Other, true) => OtherThenChunked,
            (Absent | Empty | Other, false) => Other,
            (Chunked | OtherThenChunked | NonFinalChunked, true) => RepeatedChunked,
            (Chunked | OtherThenChunked | NonFinalChunked, false) => NonFinalChunked,
        }
    }
}

impl FieldFacts {
    fn persistence(&self, version: Version, framing: BodyFraming) -> Persistence {
        Persistence::CloseAfter(if self.close {
            CloseReason::Connection
        } else if self.proxy_close {
            CloseReason::ProxyConnection
        } else if framing == BodyFraming::UntilClose {
            CloseReason::UntilClose
        } else if version == Version::Http10 && !self.keep_alive {
            CloseReason::Http10
        } else {
            return Persistence::KeepAlive;
        })
    }
}

#[derive(Clone, Copy)]
enum Message {
    Request,
    #[cfg(feature = "client")]
    Response {
        kind: ResponseKind,
        proxy: bool,
    },
}

impl Message {
    fn response(self) -> Option<ResponseKind> {
        match self {
            Self::Request => None,
            #[cfg(feature = "client")]
            Self::Response { kind, .. } => Some(kind),
        }
    }
    fn proxy(self) -> bool {
        match self {
            Self::Request => false,
            #[cfg(feature = "client")]
            Self::Response { proxy, .. } => proxy,
        }
    }
}

fn scan_fields(head: &[u8], fields: &[Field], message: Message) -> Result<FieldFacts, PeerError> {
    let mut facts = FieldFacts::default();
    let mut empty_codings = match message {
        Message::Request => None,
        #[cfg(feature = "client")]
        Message::Response { .. } => Some(crate::tuning::EMPTY_CODINGS),
    };
    let tunnel = message.response() == Some(ResponseKind::HandOff(crate::HandOff::Tunnel));
    use crate::fields::Role;
    for field in fields {
        let name = field.name.get(head);
        let value = field.value.get(head);
        match Role::of(name) {
            Role::Length if !tunnel => {
                add_content_length(&mut facts.content_length, value)?;
            }
            Role::Transfer if !tunnel => {
                if facts.transfer == Transfer::Absent {
                    facts.transfer = Transfer::Empty;
                }
                let mut chunked_params = false;
                transfer_codings(value, &mut empty_codings, |coding, params| {
                    let chunked = coding.eq_ignore_ascii_case(b"chunked");
                    facts.transfer = facts.transfer.observe(chunked);
                    chunked_params |= chunked && params;
                })?;
                if chunked_params {
                    return Err(PeerError::InvalidTransferEncoding);
                }
            }
            role @ (Role::Connection | Role::ProxyConnection) => {
                let proxy = role == Role::ProxyConnection;
                if proxy && !message.proxy() {
                    continue;
                }
                for token in list_elements(value) {
                    if token.eq_ignore_ascii_case(b"close") {
                        facts.close |= !proxy;
                        facts.proxy_close |= proxy;
                    } else if token.eq_ignore_ascii_case(b"keep-alive") {
                        facts.keep_alive = true;
                    } else if !proxy && token.eq_ignore_ascii_case(b"upgrade") {
                        facts.upgrade_token = true;
                    }
                }
            }
            Role::Upgrade => {
                facts.upgrade_offer |= list_elements(value).any(is_upgrade_protocol);
            }
            Role::Host => {
                facts.host = match facts.host {
                    HostField::Absent => HostField::One(field.value),
                    _ => HostField::Duplicate,
                };
            }
            Role::Expect => {
                // RFC 9110 section 10.1.1: the expectation is case-insensitive.
                for e in list_elements(value) {
                    if crate::fields::is_continue(e) {
                        facts.expectations.continue_requested = true;
                    } else {
                        facts.expectations.other = true;
                    }
                }
            }
            Role::Other | Role::Length | Role::Transfer => {}
        }
    }
    Ok(facts)
}

/// RFC 9112 section 6.3. Check conflicting fields even when no body
/// follows. A successful CONNECT already skipped both fields in the scan.
fn body_framing(
    facts: &FieldFacts,
    version: Version,
    limits: &Limits,
    message: Message,
) -> Result<BodyFraming, PeerError> {
    let response = message.response();
    if facts.transfer != Transfer::Absent {
        if version == Version::Http10 {
            return Err(PeerError::TransferEncodingInHttp10);
        }
        if facts.content_length.is_some() {
            return Err(PeerError::ConflictingFraming);
        }
        // Even metadata on HEAD and 304 must describe a possible coding
        // sequence. RFC 9112 section 6.1 forbids applying chunked twice.
        if facts.transfer == Transfer::RepeatedChunked
            || response.is_some_and(|kind| !kind.allows_framing_fields())
        {
            return Err(PeerError::InvalidTransferEncoding);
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
        Transfer::OtherThenChunked => return Err(PeerError::UnsupportedTransferEncoding),
        _ => return Err(PeerError::InvalidTransferEncoding),
    }
    match facts.content_length {
        Some(n) if n > limits.max_body().0 => Err(limits.max_body().exceeded()),
        Some(0) => Ok(BodyFraming::None),
        Some(n) => Ok(BodyFraming::Length(n)),
        None if response.is_some() => Ok(BodyFraming::UntilClose),
        None => Ok(BodyFraming::None),
    }
}

/// Everything learned from a request head. Spans are offsets into the head
/// bytes, so the facts stay valid when the bytes are copied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RequestInfo {
    pub(crate) method: Kind,
    /// The length of the request line, which the head starts with, without its
    /// CRLF.
    pub(crate) start_line: u32,
    pub(crate) head_end: u32,
    pub(crate) method_span: Span,
    pub(crate) target: Span,
    pub(crate) target_form: TargetForm,
    pub(crate) version: Version,
    pub(crate) framing: BodyFraming,
    pub(super) content_length: Option<u64>,
    pub(crate) persistence: Persistence,
    pub(crate) upgrade: bool,
    pub(crate) expect_continue: bool,
    pub(super) unknown_expectation: bool,
    pub(crate) host: Option<Span>,
    /// The authority from an absolute-form or CONNECT target, when present.
    pub(crate) authority: Option<Span>,
    /// The path-and-query part of the target: the whole target except for
    /// the absolute form, where it is what follows the authority.
    pub(crate) origin: Span,
}

/// The form and, for absolute form, the authority offsets within the target.
/// Outgoing targets need validation before they have a location in a head.
pub(crate) enum CheckedTarget {
    Origin,
    Asterisk,
    Authority,
    Absolute(usize, usize),
}
impl CheckedTarget {
    pub(crate) fn form(&self) -> TargetForm {
        match self {
            Self::Origin => TargetForm::Origin,
            Self::Absolute(..) => TargetForm::Absolute,
            Self::Authority => TargetForm::Authority,
            Self::Asterisk => TargetForm::Asterisk,
        }
    }
    /// Locate the effective authority and path-and-query in the head.
    pub(crate) fn spans(&self, target: Span) -> (Option<Span>, Span) {
        if let Self::Absolute(a, b) = *self {
            let start = target.start as usize;
            (
                Some(Span::new(start + a, start + b)),
                Span::new(start + b, target.end as usize),
            )
        } else {
            (
                (self.form() == TargetForm::Authority).then_some(target),
                target,
            )
        }
    }
}

/// Validates a request target against the forms its method allows.
pub(crate) fn check_target(method: Kind, target: &[u8]) -> Result<CheckedTarget, PeerError> {
    let form = TargetForm::classify(method, target);
    let checked = match form {
        TargetForm::Origin if crate::grammar::PathAndQuery::valid(target) => CheckedTarget::Origin,
        TargetForm::Asterisk if TargetForm::allows_path(method, target) => CheckedTarget::Asterisk,
        TargetForm::Authority => {
            // CONNECT needs a non-empty port outside the brackets of an IP literal.
            if !crate::grammar::wire_authority(target)
                .is_some_and(|(_, port)| port.is_some_and(|p| !p.is_empty()))
            {
                return Err(PeerError::InvalidTarget);
            }
            CheckedTarget::Authority
        }
        TargetForm::Absolute => {
            let (a, b) = split_absolute_form(target).ok_or(PeerError::InvalidTarget)?;
            CheckedTarget::Absolute(a, b)
        }
        _ => return Err(PeerError::InvalidTarget),
    };
    Ok(checked)
}

/// `host [":" port]` with a non-empty host: RFC 9110 section 4.2.1 makes an
/// empty host in an `http` URI invalid.
fn is_authority(s: &[u8]) -> bool {
    !s.is_empty() && s[0] != b':' && is_host_value(s)
}

/// Splits an absolute-form target, `scheme "://" authority path-abempty
/// [ "?" query ]`, returning the authority's range within it.
///
/// Only the hierarchical form with an authority is accepted: it is the form
/// RFC 9112 section 3.2.2 describes (requests to proxies, and future
/// requests to origin servers), and it is the only one that names the host
/// the request is for. Userinfo is refused (RFC 9110 section 4.2.4 says to
/// treat it as an error), as is an empty host.
fn split_absolute_form(target: &[u8]) -> Option<(usize, usize)> {
    let colon = find_byte(b':', target)?;
    let scheme = &target[..colon];
    if !crate::grammar::is_scheme(scheme) || !target[colon..].starts_with(b"://") {
        return None;
    }
    let auth_start = colon + 3;
    let after = &target[auth_start..];
    let auth_len = after
        .iter()
        .position(|&b| b == b'/' || b == b'?')
        .unwrap_or(after.len());
    let authority = &after[..auth_len];
    let rest = &after[auth_len..];
    (is_authority(authority) && is_target_chars(rest))
        .then_some((auth_start, auth_start + auth_len))
}

/// Reads a scanned request head, which starts with its `start_line` bytes of
/// request line.
pub(crate) fn interpret_request(
    head: &[u8],
    start_line: usize,
    fields: &[Field],
    limits: &Limits,
) -> Result<RequestInfo, PeerError> {
    let whole = Span::new(0, start_line);
    let line = whole.get(head);
    let sp1 = find_byte(b' ', line).ok_or(PeerError::InvalidStartLine)?;
    let sp2 = line
        .iter()
        .rposition(|&b| b == b' ')
        .ok_or(PeerError::InvalidStartLine)?;
    if sp2 == sp1 {
        return Err(PeerError::InvalidStartLine);
    }
    let method_bytes = &line[..sp1];
    if !is_token(method_bytes) {
        return Err(PeerError::InvalidMethod);
    }
    let version = parse_version(&line[sp2 + 1..])?;
    let method = Kind::from_bytes(method_bytes);
    let target_span = Span::new(sp1 + 1, sp2);
    let target = check_target(method, target_span.get(line))?;
    let (authority, origin) = target.spans(target_span);

    let facts = scan_fields(head, fields, Message::Request)?;
    // RFC 9110 section 9.3.6. Decide at the head, before applying body
    // limits or asking the sender to continue. A zero length is harmless.
    if method == Kind::Connect
        && (facts.transfer != Transfer::Absent || facts.content_length.unwrap_or(0) != 0)
    {
        return Err(PeerError::ConnectBody);
    }
    let framing = body_framing(&facts, version, limits, Message::Request)?;
    let host = match facts.host {
        HostField::One(span) if is_host_value(span.get(head)) => Some(span),
        HostField::Duplicate | HostField::One(_) => return Err(PeerError::InvalidHost),
        HostField::Absent if version == Version::Http11 => return Err(PeerError::MissingHost),
        HostField::Absent => None,
    };
    Ok(RequestInfo {
        method,
        start_line: whole.end,
        head_end: head.len() as u32,
        method_span: Span::new(0, sp1),
        target: target_span,
        target_form: target.form(),
        version,
        framing,
        content_length: facts.content_length,
        persistence: facts.persistence(version, framing),
        // RFC 9110 section 7.8: Upgrade in an HTTP/1.0 request is ignored.
        // An offer of only `h2c` is no offer: the request is served as
        // HTTP/1.1 (RFC 9113 section 3.1).
        upgrade: version == Version::Http11 && facts.upgrade_token && facts.upgrade_offer,
        // Reported for any version, so the caller can answer 417 (RFC 9110
        // section 10.1.1 MAY); it never changes framing.
        unknown_expectation: facts.expectations.other,
        // RFC 9110 section 10.1.1: ignored in HTTP/1.0, and meaningless
        // without a body to wait for.
        expect_continue: version == Version::Http11
            && facts.expectations.continue_requested
            && framing != BodyFraming::None,
        host,
        authority,
        origin,
    })
}

#[cfg(feature = "client")]
/// Everything learned from a response head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ResponseInfo {
    pub(crate) status: crate::Status,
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

#[cfg(feature = "client")]
pub(crate) fn interpret_response(
    head: &[u8],
    start_line: usize,
    fields: &[Field],
    limits: &Limits,
    context: crate::ResponseContext,
) -> Result<ResponseInfo, PeerError> {
    let whole = Span::new(0, start_line);
    let line = whole.get(head);
    // status-line = HTTP-version SP status-code SP [ reason-phrase ]
    // The SP after the code is required of senders, but some servers omit
    // it when the reason is empty (`HTTP/1.1 200`); accepting that cannot
    // change framing, so the client does (RFC 9112 section 4).
    if line.len() < 12 || line[8] != b' ' || (line.len() > 12 && line[12] != b' ') {
        return Err(PeerError::InvalidStartLine);
    }
    let version = parse_version(&line[..8])?;
    let code = &line[9..12];
    if !code.iter().all(u8::is_ascii_digit) {
        return Err(PeerError::InvalidStatus);
    }
    let status = code
        .iter()
        .fold(0u16, |acc, &d| acc * 10 + u16::from(d - b'0'));
    let status = crate::Status::new(status).ok_or(PeerError::InvalidStatus)?;
    let reason_start = line.len().min(13);
    let reason = &line[reason_start..];
    if !is_reason(reason) {
        return Err(PeerError::InvalidStartLine);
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
        _ => facts.persistence(version, framing),
    };
    Ok(ResponseInfo {
        status,
        start_line: whole.end,
        head_end: head.len() as u32,
        reason: Span::new(reason_start, line.len()),
        version,
        framing,
        content_length: facts.content_length,
        persistence,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grammar::{Protocol, Selection, is_h2c};
    fn protocol_matches(chosen: &[u8], offer: &[u8]) -> bool {
        Protocol::parse(chosen).is_ok_and(|token| {
            Protocol::parse(offer).is_ok_and(|o| token.answers(o, Selection::Send))
        })
    }
    #[test]
    fn test_protocol_matching_rules() {
        assert!(protocol_matches(b"websocket", b"websocket"));
        assert!(protocol_matches(b"WebSocket", b"websocket"));
        assert!(protocol_matches(b"websocket", b"websocket/13"));
        assert!(protocol_matches(b"foo/2", b"FOO/2"));
        assert!(!protocol_matches(b"foo/2", b"foo/3"));
        assert!(!protocol_matches(b"foo/2", b"foo"));
        assert!(!protocol_matches(b"ws", b"websocket"));
        assert!(!protocol_matches(b"h2c", b"h2c"));
        assert!(!protocol_matches(b"H2C", b"h2c"));
        assert!(is_h2c(b"h2c/1") && is_h2c(b"H2c") && !is_h2c(b"h2"));
    }

    #[test]
    fn test_authority_targets_refuse_empty_host_and_bad_escapes() {
        assert!(check_target(Kind::Connect, b"a%41:443").is_ok());
        assert!(check_target(Kind::Connect, b"a%4:443").is_err());
        assert!(check_target(Kind::Get, b"http://a%zz/").is_err());
        assert!(check_target(Kind::Get, b"http://a%41b/").is_ok());
        assert!(check_target(Kind::Get, b"ftp://h/").is_ok());
    }

    #[test]
    fn test_versions() {
        assert_eq!(parse_version(b"HTTP/1.1"), Ok(Version::Http11));
        assert_eq!(parse_version(b"HTTP/1.0"), Ok(Version::Http10));
        assert_eq!(parse_version(b"HTTP/1.9"), Ok(Version::Http11));
        assert_eq!(
            parse_version(b"HTTP/2.0"),
            Err(PeerError::UnsupportedVersion)
        );
        assert_eq!(
            parse_version(b"HTTP/0.9"),
            Err(PeerError::UnsupportedVersion)
        );
        assert_eq!(parse_version(b"http/1.1"), Err(PeerError::InvalidVersion));
        assert_eq!(parse_version(b"HTTP/1.10"), Err(PeerError::InvalidVersion));
        assert_eq!(parse_version(b"HTTP/1"), Err(PeerError::InvalidVersion));
    }

    #[test]
    fn test_target_forms_follow_method() {
        assert!(check_target(Kind::Get, b"/").is_ok());
        assert!(check_target(Kind::Options, b"*").is_ok());
        assert!(check_target(Kind::Get, b"*").is_err());
        assert!(check_target(Kind::Connect, b"example.com:443").is_ok());
        assert!(check_target(Kind::Connect, b"[::1]:443").is_ok());
        assert!(check_target(Kind::Connect, b"example.com").is_err());
        assert!(check_target(Kind::Connect, b"/").is_err());
        assert!(check_target(Kind::Get, b"http://example.com/a?b").is_ok());
        assert!(check_target(Kind::Get, b"http://[::1]:80/").is_ok());
        assert!(check_target(Kind::Get, b"http://x").is_ok());
        assert!(check_target(Kind::Get, b"http://x?q").is_ok());
        assert!(check_target(Kind::Get, b"http://u@x/").is_err());
        assert!(check_target(Kind::Get, b"http:x").is_err());
        assert!(check_target(Kind::Get, b"http://:80/").is_err());
        assert!(check_target(Kind::Get, b"http://x/[a]").is_err());
        assert!(check_target(Kind::Connect, b":443").is_err());
        assert!(check_target(Kind::Get, b"1http://x").is_err());
        assert!(check_target(Kind::Get, b"example.com").is_err());
        assert!(check_target(Kind::Get, b"").is_err());
    }
}
