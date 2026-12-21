//! Shared HTTP field classification and outgoing validation.

use crate::{
    PeerError, UsageError,
    grammar::{check_field_value, is_h2c, is_protocol, is_token, trim_ows},
};

/// The reason a caller-supplied request header is reserved. Available as
/// the source of the HTTP client invalid request error during admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReservedHeader {
    Framing,
    HopByHop,
    Routing,
    Expectation,
    ProxyCredential,
}

impl ReservedHeader {
    pub fn classify(name: &http::HeaderName) -> Option<Self> {
        Self::for_name(name.as_str())
    }

    pub fn for_name(name: &str) -> Option<Self> {
        match name {
            _ if name.eq_ignore_ascii_case("host") => Some(Self::Routing),
            _ if name.eq_ignore_ascii_case("expect") => Some(Self::Expectation),
            _ if name.eq_ignore_ascii_case("proxy-authorization") => Some(Self::ProxyCredential),
            _ if name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("transfer-encoding") =>
            {
                Some(Self::Framing)
            }
            _ if is_standard_hop_by_hop(name) => Some(Self::HopByHop),
            _ => None,
        }
    }
}

impl std::fmt::Display for ReservedHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "reserved HTTP request header ({self:?})")
    }
}

impl std::error::Error for ReservedHeader {}

/// Name parts that mark a field as carrying a credential: the standard
/// fields (`authorization`, `proxy-authorization`, `cookie`, `set-cookie`,
/// RFC 9110 sections 11.6.2 and 11.7.2, RFC 6265) and the usual custom
/// ones (`x-api-key`, `x-auth-token`, `x-csrf-token`, `x-session-id`).
/// Matched ASCII case-insensitively anywhere in the name; redacting a
/// harmless field is cheaper than printing a secret.
const CREDENTIAL_PARTS: &[&[u8]] = &[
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

/// Whether a field named `name` carries credentials.
pub fn is_credential(name: &http::HeaderName) -> bool {
    credential_bytes(name.as_str().as_bytes())
}

pub(crate) fn credential_bytes(name: &[u8]) -> bool {
    CREDENTIAL_PARTS.iter().any(|part| {
        name.windows(part.len())
            .any(|w| w.eq_ignore_ascii_case(part))
    })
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
pub fn is_standard_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP
        .iter()
        .any(|field| field.eq_ignore_ascii_case(name))
}

/// HTTP/1.1 fields managed by connection framing and forwarding.
pub fn is_h1_managed_field(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-length") || is_standard_hop_by_hop(name)
}

/// Connection-specific fields forbidden by RFC 9113 section 8.2.2.
/// TE is checked separately because HTTP/2 permits the value "trailers".
pub fn is_h2_connection_specific(name: &[u8]) -> bool {
    HOP_BY_HOP.iter().any(|field| {
        *field != "te" && *field != "trailer" && field.as_bytes().eq_ignore_ascii_case(name)
    })
}

/// Fields RFC 9110 section 6.5.1 keeps out of trailers: those that frame
/// the message, route or authenticate it, modify the request, control the
/// response, or describe the content. A recipient may process a trailer
/// after the body, too late for any of them. Reviewed once per version.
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
    "proxy-authorization",
    "www-authenticate",
    "proxy-authenticate",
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

/// HTTP/1.1 fields forbidden in trailers.
pub fn is_trailer_forbidden(name: &str) -> bool {
    is_h1_managed_field(name)
        || TRAILER_FORBIDDEN
            .iter()
            .any(|field| field.eq_ignore_ascii_case(name))
}

/// Checks the protocol of a `101`: a token or a `name/version` product
/// token, never `h2c` (RFC 9113 section 3.1).
pub(crate) fn check_upgrade_protocol(protocol: &[u8]) -> Result<(), UsageError> {
    if !is_protocol(protocol) {
        Err(UsageError::InvalidHeaderValue)
    } else if is_h2c(protocol) {
        Err(UsageError::UpgradeNotOffered)
    } else {
        Ok(())
    }
}

/// Checks one outgoing response field with the rules of
/// [`crate::Response::header`]; returns whether it is the `date` field.
pub(crate) fn check_response_field(name: &str, value: &[u8]) -> Result<bool, UsageError> {
    check_field(name, value, is_h1_managed_field(name))?;
    Ok(name.eq_ignore_ascii_case("date"))
}

/// Validates outgoing trailer fields without writing them. Also used for a
/// body whose trailers are dropped (HTTP/1.0 close-delimited), so a
/// call fails the same way whatever framing the peer forced.
pub(crate) fn check_trailers(trailers: &[(&str, &[u8])]) -> Result<(), UsageError> {
    for &(name, value) in trailers {
        if is_trailer_forbidden(name) {
            return Err(UsageError::TrailerNotAllowed);
        }
        validate_field(name, value)?;
    }
    Ok(())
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

/// The parts adapter receives fields after their surrounding OWS was removed.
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
    if host && (has_host || !crate::grammar::is_host_value(value)) {
        return Err(UsageError::InvalidHost);
    }
    check_field(name, value, is_h1_managed_field(name))?;
    Ok(host)
}
