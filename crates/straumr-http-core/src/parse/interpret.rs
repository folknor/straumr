//! Request and response semantics over validated lines and field spans.

use super::scanner::Field;
use crate::{
    BodyFraming, CloseReason, HttpRule, Limits, Persistence, Span, TargetForm, Version,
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

pub(crate) fn parse_version(v: &[u8]) -> Result<Version, HttpRule> {
    match v {
        [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
            if major.is_ascii_digit() && minor.is_ascii_digit() =>
        {
            match (major, minor) {
                (b'1', b'0') => Ok(Version::Http10),
                (b'1', _) => Ok(Version::Http11),
                _ => Err(HttpRule::UnsupportedVersion),
            }
        }
        _ => Err(HttpRule::InvalidVersion),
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

use crate::fields::Expectations;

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

impl HostField {
    fn checked(&self, bytes: &[u8]) -> Result<Option<Span>, HttpRule> {
        match self {
            Self::One(span) if is_host_value(span.of(bytes)) => Ok(Some(*span)),
            Self::Duplicate | Self::One(_) => Err(HttpRule::InvalidHost),
            Self::Absent => Ok(None),
        }
    }
}

impl FieldFacts {
    fn check_content(&self, method: Kind, open: bool) -> Result<(), HttpRule> {
        if let Some(error) = method.content_refusal()
            && (open || self.transfer != Transfer::Absent || self.content_length.unwrap_or(0) != 0)
        {
            return Err(error);
        }
        Ok(())
    }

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

fn scan_fields(head: &[u8], fields: &[Field], message: Message) -> Result<FieldFacts, HttpRule> {
    let mut facts = FieldFacts::default();
    let mut empty_codings = match message {
        Message::Request => None,
        #[cfg(feature = "client")]
        Message::Response { .. } => Some(crate::tuning::EMPTY_CODINGS),
    };
    let tunnel = message.response() == Some(ResponseKind::HandOff(crate::HandOff::Tunnel));
    use crate::fields::Role;
    for field in fields {
        let name = field.name.of(head);
        let value = field.value.of(head);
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
                    return Err(HttpRule::InvalidTransferEncoding);
                }
            }
            role @ (Role::Connection | Role::ProxyConnection) => {
                let proxy = role == Role::ProxyConnection;
                if proxy && !message.proxy() {
                    continue;
                }
                for token in crate::grammar::connection_options(value) {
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
            Role::Expect => facts.expectations.observe(value),
            Role::Te | Role::Date | Role::Other | Role::Length | Role::Transfer => {}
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RequestWire {
    pub(crate) start_line: u32,
    pub(crate) head_end: u32,
    pub(crate) version: Version,
    pub(crate) framing: BodyFraming,
    pub(crate) persistence: Persistence,
    pub(crate) upgrade: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Destination {
    pub(crate) method: Kind,
    pub(crate) method_span: Span,
    pub(crate) target: Span,
    checked: CheckedTarget,
}
impl Destination {
    fn method(token: &[u8]) -> Result<Kind, HttpRule> {
        if !is_token(token) {
            return Err(HttpRule::InvalidMethod);
        }
        Ok(Kind::from_bytes(token))
    }

    fn check(
        bytes: &[u8],
        method_span: Span,
        method: Kind,
        target: Span,
        extended: bool,
    ) -> Result<Self, HttpRule> {
        let value = target.of(bytes);
        let checked = if extended {
            if method != Kind::Connect || !crate::grammar::PathAndQuery::valid(value) {
                return Err(HttpRule::InvalidTarget);
            }
            CheckedTarget::Origin
        } else {
            check_target(method, value)?
        };
        Ok(Self {
            method_span,
            method,
            target,
            checked,
        })
    }
    pub(crate) fn form(&self) -> TargetForm {
        self.checked.form()
    }
    pub(crate) fn origin(&self) -> Span {
        self.checked.spans(self.target).1
    }
    pub(crate) fn authority(&self) -> Option<Span> {
        self.checked.spans(self.target).0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RequestData {
    destination: Destination,
    pub(crate) body: crate::BodySize,
    pub(crate) content_length: Option<u64>,
    pub(crate) expect_continue: bool,
    pub(crate) unknown_expectation: bool,
    pub(crate) host: Option<Span>,
}
impl std::ops::Deref for RequestData {
    type Target = Destination;
    fn deref(&self) -> &Self::Target {
        &self.destination
    }
}
impl RequestData {
    pub(crate) fn structured(
        controls: &crate::raw::Controls,
        block: &crate::headers::IndexedHead,
        limits: &Limits,
    ) -> Result<Self, HttpRule> {
        use crate::BodySize;
        let bytes = &block.bytes;
        let destination = Destination::check(
            bytes,
            controls.method,
            Destination::method(controls.method.of(bytes))?,
            controls.target,
            controls.extended,
        )?;
        let facts = scan_fields(bytes, &block.fields, Message::Request)?;
        if facts.transfer != Transfer::Absent {
            return Err(HttpRule::InvalidTransferEncoding);
        }
        let host = controls.authority.ok_or(HttpRule::MissingHost)?;
        facts.host.checked(bytes)?;
        if !is_host_value(host.of(bytes)) {
            return Err(HttpRule::InvalidHost);
        }
        let body = match facts.content_length {
            Some(n) => BodySize::known(n),
            None if controls.unmeasured => BodySize::Unmeasured,
            None => BodySize::Empty,
        };
        facts.check_content(destination.method, body != BodySize::Empty)?;
        if facts
            .content_length
            .is_some_and(|n| n > limits.max_body().0)
        {
            return Err(limits.max_body().exceeded());
        }
        Ok(Self::new(
            destination,
            Some(host),
            body,
            facts.content_length,
            &facts.expectations,
        ))
    }

    fn new(
        destination: Destination,
        host: Option<Span>,
        body: crate::BodySize,
        content_length: Option<u64>,
        expectations: &Expectations,
    ) -> Self {
        Self {
            destination,
            host,
            body,
            content_length,
            expect_continue: expectations.continue_requested && body != crate::BodySize::Empty,
            unknown_expectation: expectations.other,
        }
    }
}

/// The form and, for absolute form, the authority offsets within the target.
/// Outgoing targets need validation before they have a location in a head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
pub(crate) fn check_target(method: Kind, target: &[u8]) -> Result<CheckedTarget, HttpRule> {
    let form = TargetForm::classify(method, target);
    let checked = match form {
        TargetForm::Origin if crate::grammar::PathAndQuery::valid(target) => CheckedTarget::Origin,
        TargetForm::Asterisk if TargetForm::allows_path(method, target) => CheckedTarget::Asterisk,
        TargetForm::Authority => {
            if !crate::grammar::is_tunnel_target(target) {
                return Err(HttpRule::InvalidTarget);
            }
            CheckedTarget::Authority
        }
        TargetForm::Absolute => {
            let (a, b) = split_absolute_form(target).ok_or(HttpRule::InvalidTarget)?;
            CheckedTarget::Absolute(a, b)
        }
        _ => return Err(HttpRule::InvalidTarget),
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
    scan: super::scanner::ScannedHead<'_>,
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
            start_line: whole.end,
            head_end: u32::try_from(head.len()).map_err(|_| limits.over_head())?,
            version,
            framing,
            persistence: facts.persistence(version, framing),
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

#[cfg(feature = "client")]
/// Everything learned from a response head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ResponseInfo {
    pub(crate) kind: ResponseKind,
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
    scan: super::scanner::ScannedHead<'_>,
    limits: &Limits,
    context: crate::ResponseContext,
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
    let status = crate::Status::new(status).ok_or(HttpRule::InvalidStatus)?;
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
        _ => facts.persistence(version, framing),
    };
    Ok(ResponseInfo {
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

#[cfg(test)]
mod tests {
    use super::*;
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
            Err(HttpRule::UnsupportedVersion)
        );
        assert_eq!(
            parse_version(b"HTTP/0.9"),
            Err(HttpRule::UnsupportedVersion)
        );
        assert_eq!(parse_version(b"http/1.1"), Err(HttpRule::InvalidVersion));
        assert_eq!(parse_version(b"HTTP/1.10"), Err(HttpRule::InvalidVersion));
        assert_eq!(parse_version(b"HTTP/1"), Err(HttpRule::InvalidVersion));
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
        for (target, ok) in [
            (&b"a:1"[..], true),
            (b"a:65535", true),
            (b"a:000000443", true),
            (b"a..:443", true),
            (b"[v1.a:b]:443", true),
            (b"a", false),
            (b"a:", false),
            (b"a:0", false),
            (b"a:000", false),
            (b"a:65536", false),
            (b"a:99999999999999999999999", false),
            (b"a:+443", false),
            (b"[::1]", false),
            (b":443", false),
        ] {
            let text = String::from_utf8_lossy(target);
            assert_eq!(check_target(Kind::Connect, target).is_ok(), ok, "{text}");
        }
        // Nobody opens a tunnel to these.
        assert!(check_target(Kind::Get, b"http://a:99999/").is_ok());
        assert!(check_target(Kind::Get, b"http://a:/").is_ok());
        assert!(check_target(Kind::Get, b"1http://x").is_err());
        assert!(check_target(Kind::Get, b"example.com").is_err());
        assert!(check_target(Kind::Get, b"").is_err());
    }
}
