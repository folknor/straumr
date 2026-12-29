//! Shared HTTP field classification and outgoing validation.

use crate::{
    PeerError, UsageError,
    grammar::{Protocol, check_field_value, is_token, list_members, trim_ows},
};

pub const PROXY_AUTHENTICATE: &str = "proxy-authenticate";
pub const PROXY_AUTHORIZATION: &str = "proxy-authorization";
/// Conventional HTTP/1 spelling when writing CONNECT by hand.
pub const CONNECT_AUTHORIZATION: &str = "Proxy-Authorization";

/// The HTTP expectation for an interim response before sending the body.
pub const CONTINUE_EXPECTATION: &[u8] = b"100-continue";

/// Whether one element of an `Expect` field requests continuation.
#[must_use]
pub fn is_continue(element: &[u8]) -> bool {
    element.eq_ignore_ascii_case(CONTINUE_EXPECTATION)
}

/// The reason a caller-supplied request header is reserved. Available as
/// the source of the HTTP client invalid request error during admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ReservedHeader {
    Framing,
    HopByHop,
    Routing,
    Expectation,
    ProxyCredential,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Length,
    Transfer,
    Connection,
    ProxyConnection,
    Upgrade,
    Host,
    Expect,
    Other,
}
impl Role {
    pub(crate) fn of(name: &[u8]) -> Self {
        match name {
            n if n.eq_ignore_ascii_case(b"content-length") => Self::Length,
            n if n.eq_ignore_ascii_case(b"transfer-encoding") => Self::Transfer,
            n if n.eq_ignore_ascii_case(b"connection") => Self::Connection,
            n if n.eq_ignore_ascii_case(b"proxy-connection") => Self::ProxyConnection,
            n if n.eq_ignore_ascii_case(b"upgrade") => Self::Upgrade,
            n if n.eq_ignore_ascii_case(b"host") => Self::Host,
            n if n.eq_ignore_ascii_case(b"expect") => Self::Expect,
            _ => Self::Other,
        }
    }
}

#[test]
fn field_roles_ignore_case() {
    for (name, role) in [
        ("Content-Length", Role::Length),
        ("Transfer-Encoding", Role::Transfer),
        ("Connection", Role::Connection),
        ("Proxy-Connection", Role::ProxyConnection),
        ("Upgrade", Role::Upgrade),
        ("Host", Role::Host),
        ("Expect", Role::Expect),
        ("ExpectS", Role::Other),
    ] {
        assert_eq!(Role::of(name.as_bytes()), role);
    }
}

impl ReservedHeader {
    pub fn classify(name: &http::HeaderName) -> Option<Self> {
        Self::for_name(name.as_str())
    }

    pub fn for_name(name: &str) -> Option<Self> {
        match Role::of(name.as_bytes()) {
            Role::Host => Some(Self::Routing),
            Role::Expect => Some(Self::Expectation),
            _ if name.eq_ignore_ascii_case(PROXY_AUTHORIZATION) => Some(Self::ProxyCredential),
            Role::Length | Role::Transfer => Some(Self::Framing),
            _ if is_standard_hop_by_hop(name.as_bytes()) => Some(Self::HopByHop),
            _ => None,
        }
    }
}

impl std::fmt::Display for ReservedHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let reason = match self {
            Self::Framing => "message framing",
            Self::HopByHop => "hop-by-hop",
            Self::Routing => "routing",
            Self::Expectation => "expectation",
            Self::ProxyCredential => "proxy credentials",
        };
        write!(f, "reserved HTTP request header ({reason})")
    }
}

impl std::error::Error for ReservedHeader where Self: Send + Sync + 'static {}

/// Whether a TRACE must not have this field, since the answer repeats it
/// (RFC 9110 section 9.3.8): one that is marked `sensitive`, or whose name says
/// that it carries credentials, as for [`is_credential`]. Refusing a harmless
/// field costs a diagnostic request, and letting a secret through gives it away.
/// A secret in any other field is for the caller to leave out.
#[must_use]
pub fn trace_credential(name: &[u8], sensitive: bool) -> bool {
    sensitive || credential_bytes(name)
}

/// Whether a field named `name` carries credentials.
pub fn is_credential(name: &http::HeaderName) -> bool {
    credential_bytes(name.as_str().as_bytes())
}

/// Whether any of these parts, in any case, is anywhere in `name`. They mark
/// the standard credential fields (`authorization`, `proxy-authorization`,
/// `cookie`, `set-cookie`, RFC 9110 sections 11.6.2 and 11.7.2, RFC 6265) and
/// the usual custom ones (`x-api-key`, `x-auth-token`, `x-csrf-token`,
/// `x-session-id`). Redacting a harmless field is cheaper than printing a
/// secret.
///
/// The HPACK encoder asks this of each regular field not already marked
/// sensitive. So there is one pass over the starting positions: the byte at
/// each picks the few parts that can start there, and most bytes start none.
pub(crate) fn credential_bytes(mut name: &[u8]) -> bool {
    while let [first, rest @ ..] = name {
        let found = match first.to_ascii_lowercase() {
            b'a' => starts_with(name, b"auth"),
            b'c' => {
                starts_with(name, b"cookie")
                    || starts_with(name, b"credential")
                    || starts_with(name, b"csrf")
            }
            b'k' => starts_with(name, b"key"),
            b'p' => starts_with(name, b"password") || starts_with(name, b"passwd"),
            b's' => {
                starts_with(name, b"secret")
                    || starts_with(name, b"session")
                    || starts_with(name, b"signature")
            }
            b't' => starts_with(name, b"token"),
            b'x' => starts_with(name, b"xsrf"),
            _ => false,
        };
        if found {
            return true;
        }
        name = rest;
    }
    false
}

fn starts_with(name: &[u8], part: &[u8]) -> bool {
    name.get(..part.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(part))
}

/// The fields that are hop-by-hop whatever `Connection` lists: they describe
/// this one connection (RFC 9110 section 7.6.1 names `Connection`,
/// `Proxy-Connection`, `Keep-Alive`, `TE`, `Transfer-Encoding`, `Upgrade`;
/// `Trailer` announces trailers of a body that is re-framed per hop).
pub(crate) const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "transfer-encoding",
    "upgrade",
    "trailer",
];

/// Whether a field applies to one hop, independent of any Connection options.
pub fn is_standard_hop_by_hop(name: &[u8]) -> bool {
    is_one_of(HOP_BY_HOP, name)
}

fn is_one_of(names: &[&str], name: &[u8]) -> bool {
    names
        .iter()
        .any(|field| field.as_bytes().eq_ignore_ascii_case(name))
}

/// HTTP/1.1 fields managed by connection framing and forwarding.
pub fn is_h1_managed_field(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"content-length") || is_standard_hop_by_hop(name)
}

/// Connection-specific fields forbidden by RFC 9113 section 8.2.2.
/// TE is checked separately because HTTP/2 permits the value "trailers".
pub fn is_h2_connection_specific(name: &[u8]) -> bool {
    HOP_BY_HOP.iter().any(|field| {
        *field != "te" && *field != "trailer" && field.as_bytes().eq_ignore_ascii_case(name)
    })
}

/// The standard fields in the categories RFC 9110 section 6.5.1 keeps out
/// of trailers: those that frame the message, route or authenticate it,
/// modify the request, control the response, or describe the content. A
/// recipient may process a trailer after the body, too late for any of them.
/// A field whose definition allows it in trailers, such as `accept-ranges`,
/// `etag` or `authentication-info`, does not belong here. Reviewed once per
/// version.
const TRAILER_FORBIDDEN: &[&str] = &[
    "host",
    "expect",
    "max-forwards",
    "range",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
    "if-range",
    "authorization",
    PROXY_AUTHORIZATION,
    "www-authenticate",
    PROXY_AUTHENTICATE,
    "cookie",
    "set-cookie",
    "content-type",
    "content-encoding",
    "content-range",
    "cache-control",
    "expires",
    "date",
    "location",
    "retry-after",
    "vary",
    "age",
];

/// Whether trailers may not hold a field named `name`, in either version of
/// HTTP. It is an error to send one, and the trailers that a connection
/// reports never have one. RFC 9110 section 6.5.1 forbids only the sender, so
/// a received one is dropped and the message stays good, unless it is one
/// that makes any HTTP/2 message malformed (RFC 9113 section 8.2.2).
///
/// Other fields are not safe to merge into a head for that: only the
/// definition of a field can allow it.
///
/// It goes through the whole list for a name that is allowed. That is cheap: the
/// comparison looks at the length first, which rules out nearly all of them, and trailers
/// are usually few. A faster lookup would buy less than it costs to read beside a list that
/// people have to check against the specifications.
pub fn is_trailer_forbidden(name: &[u8]) -> bool {
    is_h1_managed_field(name) || is_one_of(TRAILER_FORBIDDEN, name)
}

/// Checks the protocol of a `101`: a token or a `name/version` product
/// token, never `h2c` (RFC 9113 section 3.1).
pub(crate) fn check_upgrade_protocol(protocol: &[u8]) -> Result<(), UsageError> {
    Protocol::parse(protocol).map(|_| ())
}

/// Checks the protocols of a `426`: a comma-separated list, each member as for
/// a `101`. What passes is a valid field value.
pub(crate) fn check_advertised_protocols(protocols: &[u8]) -> Result<(), UsageError> {
    if trim_ows(protocols).len() != protocols.len() {
        return Err(UsageError::InvalidHeaderValue);
    }
    list_members(protocols).try_for_each(check_upgrade_protocol)
}

/// Checks one outgoing response field with the rules of
/// [`crate::Response::header`]; returns whether it is the `date` field.
pub(crate) fn check_response_field(name: &str, value: &[u8]) -> Result<bool, UsageError> {
    check_field(name, value, is_h1_managed_field(name.as_bytes()))?;
    Ok(name.eq_ignore_ascii_case("date"))
}

/// Validates outgoing trailer fields without writing them. Also used for a
/// body whose trailers are dropped (HTTP/1.0 close-delimited), so a
/// call fails the same way whatever framing the peer forced.
pub(crate) fn check_trailers(trailers: &[(&str, &[u8])]) -> Result<(), UsageError> {
    for (index, &(name, value)) in trailers.iter().enumerate() {
        validate_trailer(name, value).map_err(|e| e.at(crate::FieldSection::Trailers, index))?;
    }
    Ok(())
}

/// Checks one outgoing trailer before storing or writing it.
///
/// # Errors
/// A forbidden name takes precedence over a malformed value.
pub fn validate_trailer(name: &str, value: &[u8]) -> Result<(), UsageError> {
    if is_trailer_forbidden(name.as_bytes()) {
        return Err(UsageError::ForbiddenTrailer);
    }
    validate_field(name, value)
}

#[test]
fn trailer_exclusions_and_limits_match_the_independent_reference() {
    use straumr_test_http1::reference;
    let mut excluded = HOP_BY_HOP.to_vec();
    excluded.push("content-length");
    excluded.extend_from_slice(TRAILER_FORBIDDEN);
    let mut reference_names = reference::TRAILER_FORBIDDEN.to_vec();
    excluded.sort_unstable();
    reference_names.sort_unstable();
    assert_eq!(excluded, reference_names);
    let limits = crate::Limits::new();
    assert_eq!(limits.max_headers(), reference::MAX_FIELDS);
    assert_eq!(limits.max_trailer_fields(), reference::MAX_FIELDS);
    assert_eq!(limits.max_body().0, reference::MAX_BODY as u64);
}

#[test]
fn trailer_errors_follow_field_order_then_name_before_value() {
    let bad = ("host", b"\r".as_slice());
    let other = ("bad name", b"".as_slice());
    assert_eq!(
        check_trailers(&[bad, other]),
        Err(UsageError::ForbiddenTrailer.at(crate::FieldSection::Trailers, 0))
    );
    assert_eq!(
        check_trailers(&[other, bad]),
        validate_field(other.0, other.1).map_err(|e| e.at(crate::FieldSection::Trailers, 0))
    );
}

/// Check an individual HTTP field before adding it to a head.
/// Protocol-specific restrictions on reserved names belong to the caller.
///
/// # Errors
///
/// Rejects non-token names, control bytes and surrounding whitespace.
pub fn validate_field(name: &str, value: &[u8]) -> Result<(), UsageError> {
    check_field(name, value, false)
}

/// Checks one outgoing field: a token name that is not `reserved`, and a
/// value without control bytes or surrounding whitespace.
fn check_field(name: &str, value: &[u8], reserved: bool) -> Result<(), UsageError> {
    // All managed names are tokens, so this also preserves the error
    // precedence for a managed field with an invalid value.
    if reserved {
        return Err(UsageError::ReservedHeader);
    }
    check_field_parts(name, value).map_err(|error| match error {
        PeerError::InvalidHeaderName => UsageError::InvalidHeaderName,
        PeerError::BareCr => UsageError::BareCr,
        _ => UsageError::InvalidHeaderValue,
    })
}

/// Checks a field that is given as a name and a value and not as a line. The
/// whitespace around a value is part of the line, so there must be none.
pub(crate) fn check_field_parts(name: &str, value: &[u8]) -> Result<(), PeerError> {
    if !is_token(name.as_bytes()) {
        return Err(PeerError::InvalidHeaderName);
    }
    if trim_ows(value).len() != value.len() {
        return Err(PeerError::InvalidHeaderValue);
    }
    check_field_value(value)
}

#[cfg(feature = "client")]
pub(crate) fn check_request_field(
    name: &str,
    value: &[u8],
    has_host: bool,
) -> Result<bool, UsageError> {
    let host = name.eq_ignore_ascii_case("host");
    if host && has_host {
        return Err(UsageError::DuplicateHost);
    }
    if host && !crate::grammar::is_host_value(value) {
        return Err(UsageError::InvalidHost);
    }
    check_field(name, value, is_h1_managed_field(name.as_bytes()))?;
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The policy, written out apart from the scan that applies it.
    const CREDENTIAL_PARTS: [&[u8]; 12] = [
        b"auth",
        b"cookie",
        b"token",
        b"secret",
        b"key",
        b"session",
        b"password",
        b"passwd",
        b"csrf",
        b"xsrf",
        b"signature",
        b"credential",
    ];

    fn by_definition(name: &[u8]) -> bool {
        CREDENTIAL_PARTS.iter().any(|part| {
            name.windows(part.len())
                .any(|w| w.eq_ignore_ascii_case(part))
        })
    }

    #[test]
    fn each_credential_part_is_found_anywhere_and_whole_only() {
        for part in CREDENTIAL_PARTS {
            for (before, after) in [
                ("", ""),
                ("x-", ""),
                ("", "-x"),
                ("sskeauto", "z"),
                ("\u{e9}", "\u{e9}"),
            ] {
                let name = [before.as_bytes(), part, after.as_bytes()].concat();
                assert!(credential_bytes(&name), "{name:?}");
                assert!(credential_bytes(&name.to_ascii_uppercase()), "{name:?}");
            }
            // Every offset, in every mix of case by one letter, among bytes
            // that start the same part or are not text.
            for filler in [part[0], b'-', 0xff] {
                for before in 0..12 {
                    for flipped in 0..part.len() {
                        let mut name = vec![filler; before];
                        name.extend_from_slice(part);
                        name[before + flipped].make_ascii_uppercase();
                        name.push(filler);
                        assert!(credential_bytes(&name), "{name:?}");
                    }
                }
            }
            for cut in 0..part.len() {
                assert_eq!(credential_bytes(&part[..cut]), by_definition(&part[..cut]));
                let mut broken = part.to_vec();
                broken[cut] = b'-';
                assert_eq!(credential_bytes(&broken), by_definition(&broken));
            }
        }
        for name in [
            "ssession",
            "ccookie",
            "sSeSsIoN",
            "cookiecsrf",
            "passpasswd",
        ] {
            assert!(credential_bytes(name.as_bytes()), "{name}");
        }
        for name in ["", "accept", "content-type", "x-request-id", "traceparent"] {
            assert!(!credential_bytes(name.as_bytes()), "{name}");
        }
    }

    /// A stretch of a name: a part, a piece of one, or any bytes.
    fn stretch() -> impl Strategy<Value = Vec<u8>> {
        let part = || proptest::sample::select(CREDENTIAL_PARTS.to_vec());
        prop_oneof![
            part().prop_map(<[u8]>::to_vec),
            part().prop_map(<[u8]>::to_ascii_uppercase),
            (part(), 0..10usize).prop_map(|(p, n)| p[..n.min(p.len() - 1)].to_vec()),
            (part(), 0..10usize).prop_map(|(p, n)| p[n.min(p.len() - 1)..].to_vec()),
            proptest::collection::vec(any::<u8>(), 0..4),
        ]
    }

    proptest! {
        #[test]
        fn the_credential_scan_follows_its_definition(
            stretches in proptest::collection::vec(stretch(), 0..4),
        ) {
            let name = stretches.concat();
            prop_assert_eq!(credential_bytes(&name), by_definition(&name));
        }
    }
}
