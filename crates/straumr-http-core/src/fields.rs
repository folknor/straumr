//! Shared HTTP field classification and outgoing validation.

use crate::{
    UsageError,
    grammar::{FieldSyntax, Protocol, check_trimmed_value, is_token, list_members, trim_ows},
};

/// Digests describe the bytes before a content transformation.
/// A preference for a digest does not describe any bytes.
pub const DIGESTS: [&str; 4] = ["digest", "content-digest", "repr-digest", "content-md5"];

/// Metadata that prevents recoding, apart from the separate strength
/// check for entity tags and the check of the existing content coding.
pub fn fixed_representation_fields() -> impl Iterator<Item = &'static str> {
    ["last-modified", "content-range"]
        .into_iter()
        .chain(DIGESTS)
}

/// Fields to remove when replacing a representation. Framing is managed
/// by the writer. A layer changing the media type must update that too.
pub fn representation_fields() -> impl Iterator<Item = &'static str> {
    ["etag", "content-encoding"]
        .into_iter()
        .chain(fixed_representation_fields())
}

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
    Date,
    Te,
    Other,
}

// RFC 9110 §§6.5.1, 7.6.1 and RFC 9113 §8.2.2. TE has its own value
// restriction in HTTP/2. Trailer describes framing that changes per hop.
struct Policy {
    role: Role,
    hop: bool,
    #[cfg(feature = "h2")]
    forbidden_h2: bool,
    forbidden_trailer: bool,
    reserved: Option<ReservedHeader>,
}
macro_rules! policies {
    ($(($name:expr, $role:ident, $hop:literal, $h2:literal, $trailer:literal, $reserved:expr)),* $(,)?) => {
        const POLICIES: &[(&str, Policy)] = &[$(($name, Policy {
            role: Role::$role, hop: $hop,
            #[cfg(feature = "h2")]
            forbidden_h2: $h2, forbidden_trailer: $trailer, reserved: $reserved,
        })),*];
    };
}
policies! {
    // name, role, hop, forbidden in H2, forbidden in trailers, reservation
    ("content-length", Length, false, false, true, Some(ReservedHeader::Framing)),
    ("transfer-encoding", Transfer, true, true, true, Some(ReservedHeader::Framing)),
    ("host", Host, false, false, true, Some(ReservedHeader::Routing)),
    ("connection", Connection, true, true, true, Some(ReservedHeader::HopByHop)),
    ("keep-alive", Other, true, true, true, Some(ReservedHeader::HopByHop)),
    ("te", Te, true, false, true, Some(ReservedHeader::HopByHop)),
    ("trailer", Other, true, false, true, Some(ReservedHeader::HopByHop)),
    ("upgrade", Upgrade, true, true, true, Some(ReservedHeader::HopByHop)),
    ("proxy-connection", ProxyConnection, true, true, true, Some(ReservedHeader::HopByHop)),
    ("expect", Expect, false, false, true, Some(ReservedHeader::Expectation)),
    ("max-forwards", Other, false, false, true, None),
    ("range", Other, false, false, true, None),
    ("if-match", Other, false, false, true, None),
    ("if-none-match", Other, false, false, true, None),
    ("if-modified-since", Other, false, false, true, None),
    ("if-unmodified-since", Other, false, false, true, None),
    ("if-range", Other, false, false, true, None),
    ("authorization", Other, false, false, true, None),
    (PROXY_AUTHORIZATION, Other, false, false, true, Some(ReservedHeader::ProxyCredential)),
    ("www-authenticate", Other, false, false, true, None),
    (PROXY_AUTHENTICATE, Other, false, false, true, None),
    ("cookie", Other, false, false, true, None),
    ("set-cookie", Other, false, false, true, None),
    ("content-type", Other, false, false, true, None),
    ("content-encoding", Other, false, false, true, None),
    ("content-range", Other, false, false, true, None),
    ("cache-control", Other, false, false, true, None),
    ("expires", Other, false, false, true, None),
    ("date", Date, false, false, true, None),
    ("location", Other, false, false, true, None),
    ("retry-after", Other, false, false, true, None),
    ("vary", Other, false, false, true, None),
    ("age", Other, false, false, true, None),
}

fn policy(name: &[u8]) -> &'static Policy {
    POLICIES
        .iter()
        .find(|(n, _)| n.as_bytes().eq_ignore_ascii_case(name))
        .map_or(
            &Policy {
                role: Role::Other,
                hop: false,
                #[cfg(feature = "h2")]
                forbidden_h2: false,
                forbidden_trailer: false,
                reserved: None,
            },
            |(_, p)| p,
        )
}
impl Role {
    pub(crate) fn of(name: &[u8]) -> Self {
        policy(name).role
    }
}

/// Names excluded from trailers in both versions.
pub fn forbidden_trailer_names() -> impl Iterator<Item = &'static str> {
    POLICIES
        .iter()
        .filter_map(|&(name, ref p)| p.forbidden_trailer.then_some(name))
}

/// Each member of an Expect list is independent. A server can receive
/// both the continue request and an expectation it does not understand.
#[derive(Default)]
pub(crate) struct Expectations {
    pub(crate) continue_requested: bool,
    pub(crate) other: bool,
}
impl Expectations {
    pub(crate) fn observe(&mut self, value: &[u8]) {
        for member in crate::grammar::list_elements(value) {
            if is_continue(member) {
                self.continue_requested = true;
            } else {
                self.other = true;
            }
        }
    }
}

/// Whether this field asks for an interim 100 response.
#[must_use]
pub fn expects_continue(name: &[u8], value: &[u8]) -> bool {
    if Role::of(name) != Role::Expect {
        return false;
    }
    let mut expectations = Expectations::default();
    expectations.observe(value);
    expectations.continue_requested
}

impl ReservedHeader {
    pub fn classify(name: &http::HeaderName) -> Option<Self> {
        Self::for_name(name.as_str())
    }

    pub fn for_name(name: &str) -> Option<Self> {
        policy(name.as_bytes()).reserved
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

impl std::error::Error for ReservedHeader
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for ReservedHeader {}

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

/// Whether a field applies to one hop, independent of Connection options.
pub fn is_standard_hop_by_hop(name: &[u8]) -> bool {
    policy(name).hop
}

/// Whether a proxy passes on this field of a request, in either version of
/// HTTP and beside what `Connection` lists. The authority has a place of its
/// own on the next hop, and `proxy-authorization` is the credential for this
/// proxy (RFC 9110 section 11.7.2).
pub(crate) fn goes_onward(name: &[u8]) -> bool {
    let p = policy(name);
    !p.hop
        && !matches!(
            p.reserved,
            Some(ReservedHeader::Routing | ReservedHeader::ProxyCredential)
        )
}

/// Fields managed by HTTP/1 framing and forwarding.
pub fn is_h1_managed_field(name: &[u8]) -> bool {
    let p = policy(name);
    p.hop || p.role == Role::Length
}

/// Connection-specific fields forbidden by RFC 9113 section 8.2.2.
#[cfg(feature = "h2")]
pub fn is_h2_connection_specific(name: &[u8]) -> bool {
    policy(name).forbidden_h2
}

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
    policy(name).forbidden_trailer
}

/// Checks the protocol of a `101`: a token or a `name/version` product
/// token, never `h2c` (RFC 9113 section 3.1).
pub(crate) fn check_upgrade_protocol(protocol: &[u8]) -> Result<(), UsageError> {
    Protocol::parse(protocol).map(|_| ()).map_err(Into::into)
}

/// Checks the protocols of a `426`: a comma-separated list, each member as for
/// a `101`. What passes is a valid field value.
pub(crate) fn check_advertised_protocols(protocols: &[u8]) -> Result<(), UsageError> {
    if trim_ows(protocols).len() != protocols.len() {
        return Err(UsageError::InvalidProtocol);
    }
    list_members(protocols).try_for_each(check_upgrade_protocol)
}

/// Checks one outgoing response field with the rules of
/// [`crate::Response::header`]; returns whether it is the `date` field.
pub(crate) fn check_response_field(name: &str, value: &[u8]) -> Result<bool, crate::FieldRule> {
    check_field(name, value, is_h1_managed_field(name.as_bytes()))?;
    Ok(Role::of(name.as_bytes()) == Role::Date)
}

/// Validates outgoing trailer fields without writing them. Also used for a
/// body whose trailers are dropped (HTTP/1.0 close-delimited), so a
/// call fails the same way whatever framing the peer forced.
pub(crate) fn check_trailers(trailers: &[(&str, &[u8])]) -> Result<(), UsageError> {
    for (index, &(name, value)) in trailers.iter().enumerate() {
        validate_trailer(name, value)
            .map_err(|e| e.at(crate::FieldSection::Trailers.field(index)))?;
    }
    Ok(())
}

/// Checks one outgoing trailer before storing or writing it.
///
/// # Errors
/// A forbidden name takes precedence over a malformed value.
pub fn validate_trailer(name: &str, value: &[u8]) -> Result<(), crate::FieldRule> {
    if is_trailer_forbidden(name.as_bytes()) {
        return Err(crate::FieldRule::ForbiddenTrailer);
    }
    validate_field(name, value)
}

/// Check an individual HTTP field before adding it to a head.
/// Protocol-specific restrictions on reserved names belong to the caller.
///
/// # Errors
///
/// Rejects non-token names, control bytes and surrounding whitespace.
pub fn validate_field(name: &str, value: &[u8]) -> Result<(), crate::FieldRule> {
    check_field(name, value, false)
}

/// Checks one outgoing field: a token name that is not `reserved`, and a
/// value without control bytes or surrounding whitespace.
fn check_field(name: &str, value: &[u8], reserved: bool) -> Result<(), crate::FieldRule> {
    // All managed names are tokens, so this also preserves the error
    // precedence for a managed field with an invalid value.
    if reserved {
        return Err(crate::FieldRule::ReservedHeader);
    }
    check_field_parts(name, value).map_err(Into::into)
}

/// Checks a field that is given as a name and a value and not as a line. The
/// whitespace around a value is part of the line, so there must be none.
pub(crate) fn check_field_parts(name: &str, value: &[u8]) -> Result<(), FieldSyntax> {
    if !is_token(name.as_bytes()) {
        return Err(FieldSyntax::InvalidHeaderName);
    }
    check_trimmed_value(value)
}

pub(crate) fn check_request_field(
    name: &str,
    value: &[u8],
    has_host: bool,
) -> Result<bool, crate::FieldRule> {
    let host = Role::of(name.as_bytes()) == Role::Host;
    if host && has_host {
        return Err(crate::FieldRule::DuplicateHost);
    }
    if host && !crate::grammar::is_host_value(value) {
        return Err(crate::FieldRule::InvalidHost);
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

    #[test]
    fn policies_are_unique() {
        for (i, (name, _)) in POLICIES.iter().enumerate() {
            assert!(
                !POLICIES[..i]
                    .iter()
                    .any(|(other, _)| name.eq_ignore_ascii_case(other))
            );
        }
    }

    #[test]
    fn trailer_errors_follow_field_order_then_name_before_value() {
        let bad = ("host", b"\r".as_slice());
        let other = ("bad name", b"".as_slice());
        assert_eq!(
            check_trailers(&[bad, other]),
            Err(crate::FieldRule::ForbiddenTrailer.at(crate::FieldSection::Trailers.field(0)))
        );
        assert_eq!(
            check_trailers(&[other, bad]),
            validate_field(other.0, other.1)
                .map_err(|e| e.at(crate::FieldSection::Trailers.field(0)))
        );
    }
}
