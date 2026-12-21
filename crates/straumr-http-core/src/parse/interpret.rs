//! Request and response semantics over validated lines and field spans.

use super::scanner::Field;
use crate::{
    BodyFraming, CloseReason, HttpError, Limits, Method, Persistence, Span, TargetForm, Version,
    grammar::{
        is_h2c, is_host_value, is_target_chars, is_token, list_elements, parse_decimal,
        transfer_codings,
    },
    memchr::find_byte,
    status::ResponseKind,
};
#[cfg(feature = "client")]
use crate::{HandOff, grammar::is_reason, status::response_kind};

pub(crate) fn parse_version(v: &[u8]) -> Result<Version, HttpError> {
    match v {
        [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
            if major.is_ascii_digit() && minor.is_ascii_digit() =>
        {
            match (major, minor) {
                (b'1', b'0') => Ok(Version::Http10),
                (b'1', _) => Ok(Version::Http11),
                _ => Err(HttpError::UnsupportedVersion),
            }
        }
        _ => Err(HttpError::InvalidVersion),
    }
}

/// What the framing-relevant fields of a message say.
#[derive(Default)]
struct FieldFacts {
    content_length: Option<u64>,
    te_seen: bool,
    te_chunked: usize,
    te_last_chunked: bool,
    te_other: bool,
    close: bool,
    proxy_close: bool,
    keep_alive: bool,
    upgrade_token: bool,
    /// An `Upgrade` element other than `h2c`.
    upgrade_offer: bool,
    expect_continue: bool,
    /// An `Expect` element other than `100-continue`.
    expect_other: bool,
    hosts: usize,
    host: Option<Span>,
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
struct FieldScanPolicy {
    /// Total allowance across all Transfer-Encoding fields in this head.
    max_empty_transfer_codings: usize,
    ignore_framing: bool,
    /// Accept legacy connection options only on the proxy hop.
    proxy_connection: bool,
}

fn scan_fields(
    head: &[u8],
    fields: &[Field],
    policy: FieldScanPolicy,
) -> Result<FieldFacts, HttpError> {
    let mut facts = FieldFacts::default();
    let mut empty_codings = policy.max_empty_transfer_codings;
    // The lengths of the seven names below: most fields are ruled out before
    // any compare.
    const LENGTHS: u32 =
        (1 << 4) | (1 << 6) | (1 << 7) | (1 << 10) | (1 << 14) | (1 << 16) | (1 << 17);
    for field in fields {
        let name = field.name.get(head);
        if name.len() > 17 || LENGTHS & (1 << name.len()) == 0 {
            continue;
        }
        let value = field.value.get(head);
        if !policy.ignore_framing && name.eq_ignore_ascii_case(b"content-length") {
            if facts.content_length.is_some() {
                return Err(HttpError::DuplicateContentLength);
            }
            facts.content_length =
                Some(parse_decimal(value).ok_or(HttpError::InvalidContentLength)?);
        } else if !policy.ignore_framing && name.eq_ignore_ascii_case(b"transfer-encoding") {
            facts.te_seen = true;
            let mut chunked_params = false;
            let on_grammar = transfer_codings(value, &mut empty_codings, |coding, params| {
                facts.te_last_chunked = coding.eq_ignore_ascii_case(b"chunked");
                if facts.te_last_chunked {
                    facts.te_chunked += 1;
                    chunked_params |= params;
                } else {
                    facts.te_other = true;
                }
            });
            if !on_grammar || chunked_params {
                return Err(HttpError::InvalidTransferEncoding);
            }
        } else if name.eq_ignore_ascii_case(b"connection")
            || (policy.proxy_connection && name.eq_ignore_ascii_case(b"proxy-connection"))
        {
            let proxy = name.len() == b"proxy-connection".len();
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
        } else if name.eq_ignore_ascii_case(b"upgrade") {
            facts.upgrade_offer |= list_elements(value).any(|e| !is_h2c(e));
        } else if name.eq_ignore_ascii_case(b"host") {
            facts.hosts += 1;
            facts.host = Some(field.value);
        } else if name.eq_ignore_ascii_case(b"expect") {
            // RFC 9110 section 10.1.1: the expectation is case-insensitive.
            for e in list_elements(value) {
                if e.eq_ignore_ascii_case(b"100-continue") {
                    facts.expect_continue = true;
                } else {
                    facts.expect_other = true;
                }
            }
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
    response: Option<ResponseKind>,
) -> Result<BodyFraming, HttpError> {
    if facts.te_seen {
        if version == Version::Http10 {
            return Err(HttpError::TransferEncodingInHttp10);
        }
        if facts.content_length.is_some() {
            return Err(HttpError::ConflictingFraming);
        }
        if response.is_some_and(|kind| !kind.allows_framing_fields()) {
            return Err(HttpError::InvalidTransferEncoding);
        }
    }
    // A length on a 204 is tolerated on receipt. HEAD and 304 can
    // describe codings and sizes that we never need to decode or buffer.
    if response.is_some_and(|kind| kind != ResponseKind::Body) {
        return Ok(BodyFraming::None);
    }
    if facts.te_seen {
        if facts.te_chunked != 1 || !facts.te_last_chunked {
            return Err(HttpError::InvalidTransferEncoding);
        }
        if facts.te_other {
            return Err(HttpError::UnsupportedTransferEncoding);
        }
        return Ok(BodyFraming::Chunked);
    }
    match facts.content_length {
        Some(n) if n > limits.max_body() => Err(HttpError::BodyTooLarge),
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
    pub(crate) method: Method,
    pub(crate) start_line: Span,
    pub(crate) method_span: Span,
    pub(crate) target: Span,
    pub(super) target_form: TargetForm,
    pub(crate) version: Version,
    pub(crate) framing: BodyFraming,
    pub(super) content_length: Option<u64>,
    pub(crate) persistence: Persistence,
    pub(crate) upgrade: bool,
    pub(crate) expect_continue: bool,
    pub(super) unknown_expectation: bool,
    pub(crate) host: Option<Span>,
    /// The authority of an absolute-form target, which replaces `Host`.
    pub(crate) authority: Option<Span>,
    /// The path-and-query part of the target: the whole target except for
    /// the absolute form, where it is what follows the authority.
    pub(crate) origin: Span,
}

impl RequestInfo {
    pub(crate) const EMPTY: Self = Self {
        method: Method::Get,
        start_line: Span { start: 0, end: 0 },
        method_span: Span { start: 0, end: 0 },
        target: Span { start: 0, end: 0 },
        target_form: TargetForm::Origin,
        version: Version::Http11,
        framing: BodyFraming::None,
        content_length: None,
        persistence: Persistence::KeepAlive,
        upgrade: false,
        expect_continue: false,
        unknown_expectation: false,
        host: None,
        authority: None,
        origin: Span { start: 0, end: 0 },
    };
}

/// Validates a request target against the forms its method allows.
pub(crate) fn check_target(method: Method, target: &[u8]) -> Result<(), HttpError> {
    let ok = match target.first() {
        None => false,
        Some(b'/') => method != Method::Connect && is_target_chars(target),
        Some(b'*') if target.len() == 1 => method == Method::Options,
        Some(_) if method == Method::Connect => {
            // authority-form: host ":" port, with a non-empty host and port.
            is_authority(target)
                && target
                    .iter()
                    .rposition(|&b| b == b':')
                    .is_some_and(|c| c + 1 < target.len() && !target[c..].contains(&b']'))
        }
        Some(_) => split_absolute_form(target).is_some(),
    };
    if ok {
        Ok(())
    } else {
        Err(HttpError::InvalidTarget)
    }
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
    let scheme_ok = scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !scheme_ok || !target[colon..].starts_with(b"://") {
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

pub(crate) fn interpret_request(
    head: &[u8],
    start: Span,
    fields: &[Field],
    limits: &Limits,
) -> Result<RequestInfo, HttpError> {
    let line = start.get(head);
    let base = start.start as usize;
    let sp1 = find_byte(b' ', line).ok_or(HttpError::InvalidStartLine)?;
    let sp2 = line
        .iter()
        .rposition(|&b| b == b' ')
        .ok_or(HttpError::InvalidStartLine)?;
    if sp2 == sp1 {
        return Err(HttpError::InvalidStartLine);
    }
    let method_bytes = &line[..sp1];
    if !is_token(method_bytes) {
        return Err(HttpError::InvalidMethod);
    }
    let version = parse_version(&line[sp2 + 1..])?;
    let method = Method::from_bytes(method_bytes);
    let target = &line[sp1 + 1..sp2];
    check_target(method, target)?;
    let target_start = base + sp1 + 1;
    let target_span = Span::new(target_start, base + sp2);
    let target_form = TargetForm::validated(method, target);
    let (authority, origin) = if target_form == TargetForm::Absolute {
        let (a, b) = split_absolute_form(target).ok_or(HttpError::InvalidTarget)?;
        (
            Some(Span::new(target_start + a, target_start + b)),
            Span::new(target_start + b, base + sp2),
        )
    } else {
        (None, target_span)
    };

    let facts = scan_fields(
        head,
        fields,
        FieldScanPolicy {
            max_empty_transfer_codings: 0,
            ignore_framing: false,
            proxy_connection: false,
        },
    )?;
    let framing = body_framing(&facts, version, limits, None)?;
    if facts.hosts > 1 {
        return Err(HttpError::InvalidHost);
    }
    if let Some(host) = facts.host {
        if !is_host_value(host.get(head)) {
            return Err(HttpError::InvalidHost);
        }
    } else if version == Version::Http11 {
        return Err(HttpError::MissingHost);
    }
    Ok(RequestInfo {
        method,
        start_line: start,
        method_span: Span::new(base, base + sp1),
        target: target_span,
        target_form,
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
        unknown_expectation: facts.expect_other,
        // RFC 9110 section 10.1.1: ignored in HTTP/1.0, and meaningless
        // without a body to wait for.
        expect_continue: version == Version::Http11
            && facts.expect_continue
            && framing != BodyFraming::None,
        host: facts.host,
        authority,
        origin,
    })
}

#[cfg(feature = "client")]
/// Everything learned from a response head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ResponseInfo {
    pub(crate) status: u16,
    pub(crate) start_line: Span,
    pub(super) reason: Span,
    pub(crate) version: Version,
    pub(crate) framing: BodyFraming,
    pub(super) content_length: Option<u64>,
    pub(crate) persistence: Persistence,
}

#[cfg(feature = "client")]
impl ResponseInfo {
    pub(crate) const EMPTY: Self = Self {
        status: 0,
        start_line: Span { start: 0, end: 0 },
        reason: Span { start: 0, end: 0 },
        version: Version::Http11,
        framing: BodyFraming::None,
        content_length: None,
        persistence: Persistence::KeepAlive,
    };
}

#[cfg(feature = "client")]
pub(crate) fn interpret_response(
    head: &[u8],
    start: Span,
    fields: &[Field],
    limits: &Limits,
    method: Method,
    proxy_connection: bool,
) -> Result<ResponseInfo, HttpError> {
    let line = start.get(head);
    let base = start.start as usize;
    // status-line = HTTP-version SP status-code SP [ reason-phrase ]
    // The SP after the code is required of senders, but some servers omit
    // it when the reason is empty (`HTTP/1.1 200`); accepting that cannot
    // change framing, so the client does (RFC 9112 section 4).
    if line.len() < 12 || line[8] != b' ' || (line.len() > 12 && line[12] != b' ') {
        return Err(HttpError::InvalidStartLine);
    }
    let version = parse_version(&line[..8])?;
    let code = &line[9..12];
    if !code.iter().all(u8::is_ascii_digit) {
        return Err(HttpError::InvalidStatus);
    }
    let status = code
        .iter()
        .fold(0u16, |acc, &d| acc * 10 + u16::from(d - b'0'));
    if !(100..=599).contains(&status) {
        return Err(HttpError::InvalidStatus);
    }
    let reason_start = line.len().min(13);
    let reason = &line[reason_start..];
    if !is_reason(reason) {
        return Err(HttpError::InvalidStartLine);
    }

    let kind = response_kind(method, status);
    // RFC 9110 section 9.3.6 ignores both framing fields on a successful CONNECT.
    // RFC 9110 section 5.6.1.2 permits a bounded number of empty list elements.
    let facts = scan_fields(
        head,
        fields,
        FieldScanPolicy {
            max_empty_transfer_codings: 16,
            ignore_framing: kind == ResponseKind::HandOff(HandOff::Tunnel),
            proxy_connection,
        },
    )?;
    let framing = body_framing(&facts, version, limits, Some(kind))?;
    let persistence = match kind {
        ResponseKind::HandOff(kind) => Persistence::HandOff(kind),
        _ => facts.persistence(version, framing),
    };
    Ok(ResponseInfo {
        status,
        start_line: start,
        reason: Span::new(base + reason_start, base + line.len()),
        version,
        framing,
        content_length: facts.content_length,
        persistence,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grammar::protocol_matches;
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
        assert!(check_target(Method::Connect, b"a%41:443").is_ok());
        assert!(check_target(Method::Connect, b"a%4:443").is_err());
        assert!(check_target(Method::Get, b"http://a%zz/").is_err());
        assert!(check_target(Method::Get, b"http://a%41b/").is_ok());
        assert!(check_target(Method::Get, b"ftp://h/").is_ok());
    }

    #[test]
    fn test_versions() {
        assert_eq!(parse_version(b"HTTP/1.1"), Ok(Version::Http11));
        assert_eq!(parse_version(b"HTTP/1.0"), Ok(Version::Http10));
        assert_eq!(parse_version(b"HTTP/1.9"), Ok(Version::Http11));
        assert_eq!(
            parse_version(b"HTTP/2.0"),
            Err(HttpError::UnsupportedVersion)
        );
        assert_eq!(
            parse_version(b"HTTP/0.9"),
            Err(HttpError::UnsupportedVersion)
        );
        assert_eq!(parse_version(b"http/1.1"), Err(HttpError::InvalidVersion));
        assert_eq!(parse_version(b"HTTP/1.10"), Err(HttpError::InvalidVersion));
        assert_eq!(parse_version(b"HTTP/1"), Err(HttpError::InvalidVersion));
    }

    #[test]
    fn test_target_forms_follow_method() {
        assert!(check_target(Method::Get, b"/").is_ok());
        assert!(check_target(Method::Options, b"*").is_ok());
        assert!(check_target(Method::Get, b"*").is_err());
        assert!(check_target(Method::Connect, b"example.com:443").is_ok());
        assert!(check_target(Method::Connect, b"[::1]:443").is_ok());
        assert!(check_target(Method::Connect, b"example.com").is_err());
        assert!(check_target(Method::Connect, b"/").is_err());
        assert!(check_target(Method::Get, b"http://example.com/a?b").is_ok());
        assert!(check_target(Method::Get, b"http://[::1]:80/").is_ok());
        assert!(check_target(Method::Get, b"http://x").is_ok());
        assert!(check_target(Method::Get, b"http://x?q").is_ok());
        assert!(check_target(Method::Get, b"http://u@x/").is_err());
        assert!(check_target(Method::Get, b"http:x").is_err());
        assert!(check_target(Method::Get, b"http://:80/").is_err());
        assert!(check_target(Method::Get, b"http://x/[a]").is_err());
        assert!(check_target(Method::Connect, b":443").is_err());
        assert!(check_target(Method::Get, b"1http://x").is_err());
        assert!(check_target(Method::Get, b"example.com").is_err());
        assert!(check_target(Method::Get, b"").is_err());
    }
}
