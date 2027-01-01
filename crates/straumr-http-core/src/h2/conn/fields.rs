//! HTTP/2 field validation and construction of checked messages.
use crate::limits::section::{SectionBudget, request_cost};
use crate::{
    HeaderField, HttpRule, Limits, OverLimit, OwnedRequestHead, Scheme,
    method::Kind,
    status::{ResponseKind, response_kind},
};

use super::error::{Malformed, Rejection};
use crate::h2::{
    hpack::{CompleteSection, HeaderList},
    request_meta::Measured,
};

pub(crate) use crate::fields::is_h2_connection_specific as is_connection_specific;
use crate::fields::is_trailer_forbidden;

/// A request head, checked and mapped.
pub(crate) struct Mapped {
    pub(crate) head: OwnedRequestHead,
    pub(super) form: Controls,
    /// Request DATA length until a successful CONNECT opens a tunnel.
    pub(crate) request_length: Option<u64>,
    /// Wire method for stream accounting.
    pub(crate) method: Kind,
}
/// Validated pseudo-fields. The protocol borrows the same storage as
/// the other fields when the request is lent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Controls {
    Ordinary(Scheme),
    Connect,
    Extended(Scheme, crate::Span),
}
use crate::grammar::{HostPort, check_trimmed_value, is_tchar};

/// A regular field name: a token of lowercase characters.
pub(crate) fn check_name(name: &[u8]) -> Result<(), Malformed> {
    if !name.is_empty() && name.iter().all(|&b| is_tchar(b) && !b.is_ascii_uppercase()) {
        Ok(())
    } else {
        Err(Malformed::FieldName)
    }
}

/// A field value: field text (RFC 9110 section 5.5) with no whitespace at
/// either end. Section 8.2.1 requires NUL, CR and LF to be refused and says
/// that the rest of that grammar should be checked too. HTTP/1.1 does check
/// it, so a field accepted here can go on in either version. Most sections
/// checked here never meet the HTTP/1.1 parser.
pub(crate) fn check_value(value: &[u8]) -> Result<(), Malformed> {
    check_trimmed_value(value).map_err(|_| Malformed::FieldValue)
}

/// The checks every regular field gets, in a request, its trailers, and a
/// response.
pub(crate) fn check_regular(f: &HeaderField<'_>) -> Result<(), Malformed> {
    check_name(f.name)?;
    check_value(f.value)?;
    if is_connection_specific(f.name) {
        return Err(Malformed::ConnectionSpecific);
    }
    if crate::fields::Role::of(f.name) == crate::fields::Role::Te
        && !f.value.eq_ignore_ascii_case(b"trailers")
    {
        return Err(Malformed::Te);
    }
    Ok(())
}

/// Only requests can advertise support for receiving trailers.
pub(super) fn check_response_field(field: &HeaderField<'_>) -> Result<(), Malformed> {
    check_regular(field)?;
    if crate::fields::Role::of(field.name) == crate::fields::Role::Te {
        return Err(Malformed::Te);
    }
    Ok(())
}

/// Checks a trailer to send.
pub(super) fn check_trailer(field: &HeaderField<'_>) -> Result<(), Malformed> {
    check_regular(field)?;
    if is_trailer_forbidden(field.name) {
        return Err(Malformed::ForbiddenTrailer);
    }
    Ok(())
}

/// What HTTP/1.1 has against a section: too much of it is not malformed.
pub(super) const fn refusal(error: HttpRule) -> Rejection {
    match error {
        HttpRule::OverLimit(over) => Rejection::OverLimit(over),
        error => Rejection::Malformed(Malformed::Http(error)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Form {
    Ordinary,
    Connect,
    Extended,
}
impl Form {
    pub(super) fn of(method: &[u8], protocol: bool) -> Self {
        match (method, protocol) {
            (b"CONNECT", true) => Self::Extended,
            (b"CONNECT", false) => Self::Connect,
            _ => Self::Ordinary,
        }
    }
    fn target(self) -> Measured {
        match self {
            Self::Ordinary | Self::Extended => Measured::Path,
            Self::Connect => Measured::Authority,
        }
    }
}

pub(super) fn over_budget(
    list: &HeaderList,
    overflow: &crate::h2::request_meta::Summary,
    limits: &Limits,
    most: u32,
) -> Rejection {
    let method = overflow.method(list);
    let form = Form::of(
        method.and_then(|m| m.bytes).unwrap_or_default(),
        overflow.len_of(list, Measured::Protocol).is_some(),
    );
    let cost = method.map_or(1, |m| m.len);
    if let Some(target) = overflow.len_of(list, form.target())
        && let Err(over) = request_cost(limits, cost, target)
        && over.limit() == crate::LimitKind::StartLine
    {
        return Rejection::OverLimit(over);
    }
    Rejection::OverLimit(OverLimit::header_list(most))
}

fn check_trailer_limits(list: CompleteSection<'_>, limits: &Limits) -> Result<(), Rejection> {
    let mut budget = SectionBudget::EMPTY;
    for f in list.iter() {
        budget
            .field(limits, None, f.name.len(), f.value.len())
            .map_err(Rejection::OverLimit)?;
    }
    budget.end(limits, None).map_err(Rejection::OverLimit)
}

/// Checks received trailers, and drops the fields that only their sender had
/// to keep out (RFC 9110 section 6.5.1), once the whole section has passed.
/// `check` is what a regular field of the message has to pass: the fields
/// RFC 9113 section 8.2.2 forbids make a message malformed in its trailers
/// as well. Its exception for `te: trailers` in a request is applied to the
/// request's trailers too, where the field is then dropped.
pub(super) fn receive_trailers(
    list: &mut HeaderList,
    check: impl Fn(&HeaderField<'_>) -> Result<(), Malformed>,
) -> Result<(), Malformed> {
    for f in list.complete().expect("trailer budget checked").iter() {
        if f.name.first() == Some(&b':') {
            return Err(Malformed::PseudoInTrailers);
        }
        check(&f)?;
    }
    list.retain(|name| !is_trailer_forbidden(name));
    Ok(())
}

#[derive(Default)]
struct Pseudo {
    method: Option<crate::Span>,
    scheme: Option<crate::Span>,
    authority: Option<crate::Span>,
    path: Option<crate::Span>,
    protocol: Option<crate::Span>,
}

/// RFC 9113 section 8.3.1 compares the entities named by Host and
/// :authority. Keep the original :authority spelling for the mapped head.
fn same_authority(authority: &[u8], host: &[u8], scheme: Option<Scheme>) -> bool {
    // The shared head checks the common value. Its Host grammar also
    // allows names that are not concrete endpoints.
    if authority.eq_ignore_ascii_case(host) {
        return true;
    }
    let (Some(a), Some(h)) = (HostPort::parse(authority), HostPort::parse(host)) else {
        return false;
    };
    let default_port = scheme.map(|s| s.transport().default_port());
    a.host.eq_ignore_ascii_case(&h.host) && a.port().or(default_port) == h.port().or(default_port)
}

/// Check pseudo-fields and retain regular fields in arrival order.
pub(crate) fn map_request(
    list: CompleteSection<'_>,
    end_stream: bool,
    extended: bool,
    limits: &Limits,
) -> Result<Mapped, Rejection> {
    map(list, end_stream, extended, limits).map_err(|reason| match reason {
        Malformed::Http(error) => refusal(error),
        reason => Rejection::Malformed(reason),
    })
}

fn map(
    list: CompleteSection<'_>,
    end_stream: bool,
    extended: bool,
    limits: &Limits,
) -> Result<Mapped, Malformed> {
    let mut p = Pseudo::default();
    let (storage, index) = list.indexed();
    let mut prefix = 0;
    let mut host = None;
    let mut has_content_length = false;
    for (i, (f, span)) in list.iter().zip(index).enumerate() {
        if let Some(rest) = f.name.strip_prefix(b":") {
            if i != prefix {
                return Err(Malformed::PseudoOrder);
            }
            prefix += 1;
            let slot = match rest {
                b"method" => &mut p.method,
                b"scheme" => &mut p.scheme,
                b"authority" => &mut p.authority,
                b"path" => &mut p.path,
                b"protocol" if extended => &mut p.protocol,
                _ => return Err(Malformed::UnknownPseudo),
            };
            if slot.replace(span.value).is_some() {
                return Err(Malformed::PseudoOrder);
            }
            check_value(f.value)?;
            continue;
        }
        check_regular(&f)?;
        if crate::fields::Role::of(f.name) == crate::fields::Role::Host
            && host.replace(span.value).is_some()
        {
            return Err(Malformed::Authority);
        }
        if crate::fields::Role::of(f.name) == crate::fields::Role::Length {
            has_content_length = true;
        }
    }
    let method_span = p.method.ok_or(Malformed::MissingPseudo)?;
    let method = method_span.of(storage);
    if let Some(protocol) = p.protocol {
        let protocol = protocol.of(storage);
        // RFC 8441 section 4: only on CONNECT, a token, and with the
        // pseudo-headers of the request it replaces.
        if method != b"CONNECT" || protocol.is_empty() || !protocol.iter().all(|&b| is_tchar(b)) {
            return Err(Malformed::Protocol);
        }
        if p.scheme.is_none() || p.path.is_none() || p.authority.is_none() {
            return Err(Malformed::MissingPseudo);
        }
    }
    let form = Form::of(method, p.protocol.is_some());
    let connect = form == Form::Connect;
    let tunnel = form != Form::Ordinary;
    let (scheme, target) = if connect {
        let (None, None, Some(authority)) = (p.scheme, p.path, p.authority) else {
            return Err(Malformed::MissingPseudo);
        };
        (None, authority)
    } else {
        let name = p.scheme.ok_or(Malformed::MissingPseudo)?.of(storage);
        let name = core::str::from_utf8(name).map_err(|_| Malformed::Scheme)?;
        let scheme = Scheme::parse(name).ok_or(Malformed::Scheme)?;
        let path = p.path.ok_or(Malformed::MissingPseudo)?;
        let ok = crate::TargetForm::allows_path(Kind::from_bytes(method), path.of(storage));
        if !ok {
            return Err(Malformed::Path);
        }
        (Some(scheme), path)
    };
    let authority = match (p.authority, host) {
        (Some(a), Some(h)) if !same_authority(a.of(storage), h.of(storage), scheme) => {
            return Err(Malformed::Authority);
        }
        (Some(a), _) => Some(a),
        (None, h) => h,
    };
    // An http or https URI without a host is invalid (RFC 9110 section 4.2.1).
    // The shared Host grammar also serves targets without an authority.
    if authority.is_some_and(|a| a.is_empty() || a.of(storage).contains(&b'@')) {
        return Err(Malformed::Authority);
    }
    let unmeasured = !tunnel && !end_stream && !has_content_length;
    check_budget(
        list,
        limits,
        method.len(),
        target.len() as usize,
        authority.map(|a| a.of(storage)),
        unmeasured,
    )
    .map_err(|e| Malformed::Http(e.into()))?;
    let bytes = list.storage();
    let controls = crate::request::Controls {
        method: method_span,
        target,
        authority,
        unmeasured,
        extended: form == Form::Extended,
    };
    let fields = index[prefix..].to_vec();
    let block = crate::headers::IndexedHead { bytes, fields };
    let head =
        OwnedRequestHead::structured(&controls, block, limits).map_err(|rule| match rule {
            HttpRule::ConnectBody if form == Form::Extended => Malformed::ContentLength,
            other => Malformed::Http(other),
        })?;
    let content_length = head.view().content_length();
    if (end_stream || tunnel) && content_length.is_some_and(|n| n != 0) {
        return Err(Malformed::ContentLength);
    }
    Ok(Mapped {
        head,
        form: match (scheme, p.protocol) {
            (Some(scheme), Some(protocol)) => Controls::Extended(scheme, protocol),
            (Some(scheme), None) => Controls::Ordinary(scheme),
            (None, _) => Controls::Connect,
        },
        request_length: if tunnel { Some(0) } else { content_length },
        method: Kind::from_bytes(method),
    })
}

/// Charge one effective authority and one logical Cookie value (RFC 9113
/// section 8.2.3). Reserve one framing field for forwarding an open body.
/// These charges never change the application fields.
fn check_budget(
    list: CompleteSection<'_>,
    limits: &Limits,
    method: usize,
    target: usize,
    authority: Option<&[u8]>,
    open: bool,
) -> Result<(), OverLimit> {
    let start = Some(request_cost(limits, method, target)?);
    let mut budget = SectionBudget::EMPTY;
    if let Some(a) = authority {
        budget.field(limits, start, b"host".len(), a.len())?;
    }
    let mut cookies = None;
    for f in list.regular() {
        match f.name {
            b"host" => {}
            b"cookie" => {
                cookies = Some(
                    cookies.map_or(0, |size: usize| size + crate::tuning::COOKIE_JOIN)
                        + f.value.len(),
                );
            }
            name => budget.field(limits, start, name.len(), f.value.len())?,
        }
    }
    if let Some(size) = cookies {
        budget.field(limits, start, b"cookie".len(), size)?;
    }
    if open {
        budget.admit(limits, start, crate::tuning::STREAM_FIELD_COST)?;
    }
    budget.end(limits, start)
}

/// What DATA can carry after a final response head (RFC 9113 sections
/// 8.1.1 and 8.5). Both sides use the same length for stream accounting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ResponseFraming {
    Interim,
    Body(Option<u64>),
    Empty,
    Tunnel,
}

impl ResponseFraming {
    pub(super) fn status(kind: ResponseKind, end: bool) -> Result<(), Malformed> {
        if kind == ResponseKind::HandOff(crate::HandOff::Upgrade) || (kind.is_interim() && end) {
            Err(Malformed::Status)
        } else {
            Ok(())
        }
    }
    pub(super) fn check_end(self, end: bool) -> Result<(), Malformed> {
        if end && self.data_length().is_some_and(|n| n > 0) {
            Err(Malformed::ContentLength)
        } else {
            Ok(())
        }
    }

    pub(super) fn new(kind: ResponseKind, length: Option<u64>) -> Self {
        match kind {
            ResponseKind::Body => Self::Body(length),
            ResponseKind::HandOff(_) => Self::Tunnel,
            ResponseKind::Continue | ResponseKind::Interim => Self::Interim,
            ResponseKind::Head | ResponseKind::NotModified | ResponseKind::NoBody => Self::Empty,
        }
    }

    pub(super) fn data_length(self) -> Option<u64> {
        match self {
            Self::Body(length) => length,
            Self::Empty | Self::Interim => Some(0),
            Self::Tunnel => None,
        }
    }
}

/// A response's status as HTTP/2 sends it: the `:status` pseudo-field.
///
/// A [`Status`](crate::Status) converts into one without a mark, for a
/// response made here. The one a client connection reports goes on to
/// [`ServerConn::send_headers`](super::ServerConn::send_headers) as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusField {
    /// The status.
    pub status: crate::Status,
    /// Never indexed: see [`HeaderField::sensitive`].
    pub sensitive: bool,
}

impl From<crate::Status> for StatusField {
    fn from(status: crate::Status) -> Self {
        Self {
            status,
            sensitive: false,
        }
    }
}

pub(super) fn response_budget(list: CompleteSection<'_>, limits: &Limits) -> Result<(), OverLimit> {
    let mut budget = SectionBudget::EMPTY;
    let start = Some(crate::limits::section::response_cost(limits)?);
    for f in list.regular() {
        budget.field(limits, start, f.name.len(), f.value.len())?;
    }
    budget.end(limits, start)
}

/// Checks the leading `:status`, regular fields and response framing.
pub(super) fn check_response(
    list: CompleteSection<'_>,
    method: Kind,
) -> Result<(StatusField, ResponseKind, ResponseFraming, Option<u64>), Malformed> {
    let mut status = None;
    let mut regular = false;
    let mut content_length = None;
    for f in list.iter() {
        if f.name.first() == Some(&b':') {
            if regular {
                return Err(Malformed::PseudoOrder);
            }
            if f.name != b":status" {
                return Err(Malformed::UnknownPseudo);
            }
            if status.is_some() {
                return Err(Malformed::PseudoOrder);
            }
            let digits = f.value.len() == 3 && f.value.iter().all(u8::is_ascii_digit);
            let value = std::str::from_utf8(f.value)
                .ok()
                .and_then(|v| v.parse::<u16>().ok())
                .filter(|_| digits)
                .and_then(crate::Status::new);
            let code = value.ok_or(Malformed::Status)?;
            let kind = response_kind(method, code);
            ResponseFraming::status(kind, false)?;
            let field = StatusField {
                status: code,
                sensitive: f.sensitive,
            };
            status = Some((field, kind));
            continue;
        }
        regular = true;
        check_response_field(&f)?;
        // RFC 9110 section 9.3.6 ignores Content-Length on a tunnel.
        if crate::fields::Role::of(f.name) == crate::fields::Role::Length
            && !matches!(status, Some((_, ResponseKind::HandOff(_))))
        {
            crate::grammar::add_content_length(&mut content_length, f.value)
                .map_err(|_| Malformed::ContentLength)?;
        }
    }
    let (field, kind) = status.ok_or(Malformed::Status)?;
    // RFC 9110 section 8.6 forbids a server to send a length with a 1xx or a 204. RFC 9113
    // section 8.1.1 has a client refuse a malformed response, but says of one that is defined to
    // have no content, with the 204 as an example, that it may have a length other than zero. So
    // the length of a 204 is accepted and has no effect, as in HTTP/1.1. The same words can be
    // read to cover a 1xx, which has no content either. Refusing that one is our choice.
    if kind.is_interim() && content_length.is_some() {
        return Err(Malformed::ContentLength);
    }
    Ok((
        field,
        kind,
        ResponseFraming::new(kind, content_length),
        content_length,
    ))
}

// The missing stream end takes precedence, even if HPACK discarded fields.
#[derive(Clone, Copy)]
pub(super) enum Trailers<'a> {
    Request(&'a Limits),
    Response(&'a Limits),
}
pub(super) fn finish_trailers(
    list: &mut HeaderList,
    end: bool,
    most: u32,
    role: Trailers<'_>,
    remaining: Option<u64>,
) -> Result<(), Rejection> {
    if !end {
        return Err(Rejection::Malformed(Malformed::TrailersWithoutEnd));
    }
    let section = list
        .complete()
        .ok_or(Rejection::OverLimit(OverLimit::header_list(most)))?;
    let (Trailers::Request(limits) | Trailers::Response(limits)) = role;
    check_trailer_limits(section, limits)?;
    if remaining.is_some_and(|n| n != 0) {
        return Err(Rejection::Malformed(Malformed::ContentLength));
    }
    receive_trailers(
        list,
        if matches!(role, Trailers::Request(_)) {
            check_regular
        } else {
            check_response_field
        },
    )
    .map_err(Rejection::Malformed)
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::h2::hpack::Encoder;
    use crate::h2::tests::initial_decoder;

    #[test]
    fn a_length_is_refused_on_an_informational_response_and_not_on_a_204() {
        for length in [b"0", b"7"] {
            let checked = |status: &[u8]| {
                let section = list(&[(b":status", status), (b"content-length", length)]);
                check_response(section.complete().unwrap(), Kind::Get).err()
            };
            assert_eq!(checked(b"103"), Some(Malformed::ContentLength));
            assert_eq!(checked(b"204"), None);
        }
    }

    #[test]
    fn missing_end_precedes_size_and_length_on_both_sides() {
        let mut list = HeaderList::new(0);
        initial_decoder().decode(&[0x82], &mut list).unwrap();
        assert!(list.is_oversized());
        for request in [
            Trailers::Response(&Limits::default()),
            Trailers::Request(&Limits::default()),
        ] {
            assert_eq!(
                finish_trailers(&mut list, false, 0, request, Some(2)),
                Err(Rejection::Malformed(Malformed::TrailersWithoutEnd))
            );
        }
    }

    fn list(fields: &[(&[u8], &[u8])]) -> HeaderList {
        let mut block = vec![];
        Encoder::new(crate::h2::hpack::TableSize::ZERO)
            .encode(
                &fields
                    .iter()
                    .map(|(n, v)| HeaderField::new(n, v))
                    .collect::<Vec<_>>(),
                &mut block,
            )
            .unwrap();
        let mut l = HeaderList::new(64 * 1024);
        initial_decoder().decode(&block, &mut l).unwrap();
        l
    }

    fn map(fields: &[(&[u8], &[u8])], end: bool) -> Result<Mapped, Malformed> {
        super::map(list(fields).complete().unwrap(), end, false, &Limits::new())
    }

    const BASE: [(&[u8], &[u8]); 4] = [
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"example.com"),
        (b":path", b"/a?b=c"),
    ];

    fn with(extra: &[(&'static [u8], &'static [u8])]) -> Vec<(&'static [u8], &'static [u8])> {
        let mut v = BASE.to_vec();
        v.extend_from_slice(extra);
        v
    }

    #[test]
    fn test_http_schemes_round_trip_through_transport() {
        for scheme in [Scheme::Http, Scheme::Https] {
            assert_eq!(Scheme::from(scheme.transport()), scheme);
            assert_eq!(Scheme::parse(scheme.as_str()), Some(scheme));
        }
        for name in ["ws", "WSS", "ftp"] {
            assert_eq!(Scheme::parse(name), None);
        }
    }

    #[test]
    fn a_plain_request_preserves_its_fields() {
        let m = map(&with(&[(b"accept", b"*/*")]), true).unwrap();
        let h = m.head.view();
        assert_eq!(h.method_str(), "GET");
        assert_eq!(h.path(), "/a");
        assert_eq!(h.query(), Some("b=c"));
        assert_eq!(h.host(), Some("example.com"));
        assert_eq!(h.header_str("accept").unwrap(), Some("*/*"));
        assert_eq!(h.body_size(), crate::BodySize::Empty);
        assert_eq!(m.form, Controls::Ordinary(Scheme::Https));
        assert_eq!(m.method, Kind::Get);
    }

    #[test]
    fn both_decoders_give_the_same_checked_message() {
        let fields = with(&[
            (b"host", b"example.com"),
            (b"content-length", b"3"),
            (b"expect", b"100-continue"),
            (b"x", b"1"),
            (b"x", b"2"),
        ]);
        let mut decoded = list(&fields);
        let section = decoded.complete().unwrap();
        let mut mapped = super::map(section, false, false, &Limits::new())
            .unwrap()
            .head;
        assert!(mapped.http1().is_none());
        assert_eq!(
            mapped.view().target().as_ptr(),
            section.get(":path").unwrap().as_ptr()
        );
        decoded.clear();
        let mut conn = crate::h1::ServerConn::new();
        let wire = b"GET /a?b=c HTTP/1.1\r\nhost: example.com\r\ncontent-length: 3\r\nexpect: 100-continue\r\nx: 1\r\nx: 2\r\n\r\n";
        assert_eq!(conn.feed(wire), wire.len());
        let crate::h1::ServerEvent::Request(request) = conn.poll().unwrap() else {
            panic!()
        };
        let a: &crate::RequestMessage<'_> = &request;
        let b = mapped.view();
        assert_eq!(
            (a.method(), a.host(), a.target(), a.target_form()),
            (b.method(), b.host(), b.target(), b.target_form())
        );
        assert_eq!(
            (a.content_length(), a.body_size(), a.expects_continue()),
            (b.content_length(), b.body_size(), b.expects_continue())
        );
        assert!(a.headers().eq(b.headers()));
        let mut stream = super::map(
            list(&BASE).complete().unwrap(),
            false,
            false,
            &Limits::new(),
        )
        .unwrap()
        .head;
        let mut routed = request.to_owned();
        routed.copy_body_from(&stream.view()).unwrap();
        assert_eq!(routed.view().body_size(), crate::BodySize::Unmeasured);
        assert_eq!(routed.view().header("transfer-encoding"), None);
        stream.copy_body_from(a).unwrap();
        assert_eq!(stream.view().body_size(), crate::BodySize::known(3));
        let original = mapped.clone();
        assert!(
            mapped
                .set_headers(&[("content-length", Some(b"bad"))])
                .is_err()
        );
        assert_eq!(mapped, original);
        mapped.set_path("/changed").unwrap();
        mapped.set_headers(&[("x", Some(b"3"))]).unwrap();
        assert_eq!(mapped.view().target(), "/changed?b=c");
        assert_eq!(mapped.view().header("x"), Some(&b"3"[..]));
        assert!(mapped.http1().is_none());
        assert_eq!(original.view().target(), "/a?b=c");
    }

    /// The field and the authority never name two hosts.
    #[test]
    fn a_new_host_replaces_the_authority() {
        for fields in [with(&[]), with(&[(b"host", b"example.com")])] {
            let mut head = map(&fields, true).unwrap().head;
            head.set_headers(&[("Host", Some(b"other.example:8443"))])
                .unwrap();
            assert_eq!(head.view().host(), Some("other.example:8443"));
            assert_eq!(head.view().header_all("host").count(), 1);
            let before = head.clone();
            for bad in [
                &[("host", Some(&b"a b"[..]))][..],
                &[("host", Some(b"a")), ("host", Some(b"b"))],
            ] {
                assert_eq!(
                    head.set_headers(bad),
                    Err(crate::UsageError::InvalidRequest(HttpRule::InvalidHost))
                );
                assert_eq!(head, before);
            }
            head.set_headers(&[("host", None)]).unwrap();
            assert_eq!(head.view().header("host"), None);
            assert_eq!(head.view().host(), Some("other.example:8443"));
        }
    }

    #[test]
    fn scheme_names_are_case_insensitive() {
        for (name, expected) in [
            (b"HTTP".as_slice(), Scheme::Http),
            (b"HtTpS", Scheme::Https),
        ] {
            let mut fields = BASE;
            fields[1].1 = name;
            assert_eq!(
                map(&fields, true).unwrap().form,
                Controls::Ordinary(expected)
            );
        }
    }

    #[test]
    fn host_comparison_uses_the_request_scheme_and_preserves_authority() {
        for (scheme, authority, host) in [
            ("https", "example.com", "EXAMPLE.com:443"),
            ("http", "example.com:80", "example.com"),
            ("https", "example.com:", "example.com"),
            ("https", "[::1]:8443", "[0:0:0:0:0:0:0:1]:8443"),
        ] {
            let mut fields = BASE.to_vec();
            fields[1].1 = scheme.as_bytes();
            fields[2].1 = authority.as_bytes();
            fields.push((b"host", host.as_bytes()));
            let mapped = map(&fields, true).unwrap();
            assert_eq!(mapped.head.view().host(), Some(authority));
        }
        for host in ["example.com:80", "other.com:443", "example.com:65536"] {
            let fields = with(&[(b"host", host.as_bytes())]);
            assert_eq!(map(&fields, true).err(), Some(Malformed::Authority));
        }
        let connect = &[
            (b":method".as_slice(), b"CONNECT".as_slice()),
            (b":authority", b"example.com:443"),
            (b"host", b"example.com"),
        ];
        assert_eq!(map(connect, false).err(), Some(Malformed::Authority));
    }

    #[test]
    fn trace_requires_an_empty_request() {
        let trace: &[(&[u8], &[u8])] = &[
            (b":method", b"TRACE"),
            (b":scheme", b"https"),
            (b":authority", b"a"),
            (b":path", b"/"),
        ];
        assert!(map(trace, true).is_ok());
        assert_eq!(
            map(trace, false).err(),
            Some(Malformed::Http(HttpRule::TraceBody))
        );
        for length in [b"0", b"1"] {
            let mut fields = trace.to_vec();
            fields.push((b"content-length", length));
            assert_eq!(map(&fields, false).is_ok(), length == b"0");
        }
    }

    #[test]
    fn test_body_framing_is_truthful() {
        let m = map(&with(&[]), false).unwrap();
        assert_eq!(m.head.view().body_size(), crate::BodySize::Unmeasured);
        let m = map(&with(&[(b"content-length", b"5")]), false).unwrap();
        assert_eq!(m.head.view().body_size(), crate::BodySize::known(5));
        assert_eq!(m.request_length, Some(5));
        assert_eq!(
            map(&with(&[(b"content-length", b"5")]), true).err(),
            Some(Malformed::ContentLength)
        );
        assert!(map(&with(&[(b"content-length", b"00")]), true).is_ok());
    }

    #[test]
    fn cookie_fields_stay_separate() {
        let m = map(
            &with(&[(b"cookie", b"a=1"), (b"x", b"y"), (b"cookie", b"b=2")]),
            true,
        )
        .unwrap();
        assert_eq!(
            m.head.view().header_all("cookie").collect::<Vec<_>>(),
            [b"a=1", b"b=2"]
        );
    }

    #[test]
    fn test_malformed_requests() {
        type Fields = &'static [(&'static [u8], &'static [u8])];
        let cases: &[(Fields, Malformed)] = &[
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b"/"),
                    (b"Accept", b"x"),
                ],
                Malformed::FieldName,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b"/"),
                    (b"a", b" x"),
                ],
                Malformed::FieldValue,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b"/"),
                    (b"a", b"x\ny"),
                ],
                Malformed::FieldValue,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b"/"),
                    (b"connection", b"close"),
                ],
                Malformed::ConnectionSpecific,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b"/"),
                    (b"transfer-encoding", b"chunked"),
                ],
                Malformed::ConnectionSpecific,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b"/"),
                    (b"te", b"gzip"),
                ],
                Malformed::Te,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b"/"),
                    (b":protocol", b"websocket"),
                ],
                Malformed::UnknownPseudo,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b"a", b"b"),
                    (b":scheme", b"https"),
                    (b":path", b"/"),
                ],
                Malformed::PseudoOrder,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b"/"),
                ],
                Malformed::PseudoOrder,
            ),
            (
                &[(b":method", b"GET"), (b":scheme", b"https")],
                Malformed::MissingPseudo,
            ),
            (
                &[(b":scheme", b"https"), (b":path", b"/")],
                Malformed::MissingPseudo,
            ),
            (
                &[(b":method", b"GET"), (b":scheme", b"ftp"), (b":path", b"/")],
                Malformed::Scheme,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b""),
                ],
                Malformed::Path,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b"http://evil/"),
                ],
                Malformed::Path,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b"*"),
                ],
                Malformed::Path,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"u@a"),
                    (b":path", b"/"),
                ],
                Malformed::Authority,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b""),
                    (b":path", b"/"),
                ],
                Malformed::Authority,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":path", b"/"),
                    (b"host", b""),
                ],
                Malformed::Authority,
            ),
            (
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"a"),
                    (b":path", b"/"),
                    (b"host", b"b"),
                ],
                Malformed::Authority,
            ),
            (
                &[
                    (b":method", b"CONNECT"),
                    (b":scheme", b"https"),
                    (b":authority", b"a:443"),
                ],
                Malformed::MissingPseudo,
            ),
        ];
        for (fields, want) in cases {
            assert_eq!(map(fields, true).err(), Some(*want), "{fields:?}");
        }
    }

    #[test]
    fn test_accepted_shapes() {
        assert!(
            map(
                &[
                    (b":method", b"OPTIONS"),
                    (b":scheme", b"https"),
                    (b":authority", b"a"),
                    (b":path", b"*")
                ],
                true
            )
            .is_ok()
        );
        let m = map(
            &[(b":method", b"CONNECT"), (b":authority", b"a.example:443")],
            false,
        )
        .unwrap();
        assert_eq!(m.head.view().method_str(), "CONNECT");
        assert_eq!(m.head.view().body_size(), crate::BodySize::Empty);
        assert!(m.head.view().header("transfer-encoding").is_none());
        assert!(
            map(
                &[
                    (b":method", b"CONNECT"),
                    (b":authority", b"a.example:443"),
                    (b"content-length", b"5"),
                ],
                false
            )
            .is_err()
        );
        assert_eq!(m.form, Controls::Connect);
        // host alone, no :authority.
        let m = map(
            &[
                (b":method", b"HEAD"),
                (b":scheme", b"http"),
                (b":path", b"/"),
                (b"host", b"h"),
            ],
            true,
        )
        .unwrap();
        assert_eq!(m.head.view().host(), Some("h"));
        assert_eq!(m.method, Kind::Head);
        // te: trailers is allowed.
        assert!(map(&with(&[(b"te", b"trailers")]), true).is_ok());
        // A matching host is allowed, and appears once.
        let m = map(&with(&[(b"host", b"EXAMPLE.com")]), true).unwrap();
        assert_eq!(m.head.view().header_all("host").count(), 1);
    }

    /// What a value may hold is one rule, the HTTP/1.1 one, wherever a field
    /// comes from or goes to.
    #[test]
    fn test_a_value_holds_the_same_bytes_everywhere() {
        const OK: (&[u8], &[u8]) = (b":status", b"200");
        for b in 0..=u8::MAX {
            for value in [&[b'x', b, b'y'][..], &[b], b""] {
                let text = crate::grammar::is_field_value(value)
                    && crate::grammar::trim_ows(value).len() == value.len();
                let want = (!text).then_some(Malformed::FieldValue);
                let field = HeaderField::new(b"a", value);
                assert_eq!(check_value(value).err(), want, "{value:?}");
                assert_eq!(check_regular(&field).err(), want);
                assert_eq!(check_response_field(&field).err(), want);
                for check in [check_regular, check_response_field] {
                    let mut trailers = list(&[(b"a", value)]);
                    assert_eq!(receive_trailers(&mut trailers, check).err(), want);
                }
                let response = list(&[OK, (b"a", value)]);
                assert_eq!(
                    check_response(response.complete().unwrap(), Kind::Get).err(),
                    want
                );
                let mut request = BASE.to_vec();
                request.push((b"a", value));
                assert_eq!(map(&request, true).err(), want);
            }
        }
    }

    #[test]
    fn test_http1_strictness_applies() {
        // A bad content-length.
        assert!(matches!(
            map(&with(&[(b"content-length", b"x")]), false),
            Err(Malformed::Http(_))
        ));
        // Two content-lengths.
        assert!(matches!(
            map(
                &with(&[(b"content-length", b"1"), (b"content-length", b"1")]),
                false
            ),
            Err(Malformed::Http(_))
        ));
    }

    #[test]
    fn response_sections_obey_the_shared_count_and_byte_limits() {
        let fields = [
            (b":status".as_slice(), b"200".as_slice()),
            (b"a", b"1"),
            (b"b", b"2"),
        ];
        let decoded = list(&fields);
        let section = decoded.complete().unwrap();
        let exact = Limits::new()
            .try_with_max_header_bytes(crate::ByteCount(14))
            .unwrap()
            .try_with_max_headers(crate::FieldCount(2))
            .unwrap();
        assert_eq!(response_budget(section, &exact), Ok(()));
        let short = exact
            .try_with_max_header_bytes(crate::ByteCount(13))
            .unwrap();
        assert_eq!(
            response_budget(section, &short),
            Err(short.over_header_bytes())
        );
        let one = exact.try_with_max_headers(crate::FieldCount(1)).unwrap();
        assert_eq!(response_budget(section, &one), Err(one.over_headers()));
    }

    /// Each limit has its own error, and the first that HTTP/1.1 would find counts.
    #[test]
    fn trailers_over_a_limit_of_http1_are_refused_for_the_first_of_them() {
        let limits = Limits::new()
            .try_with_max_trailer_bytes(crate::ByteCount(40))
            .and_then(|l| l.try_with_max_trailer_fields(crate::FieldCount(2)))
            .and_then(|l| l.try_with_max_field_line(crate::ByteCount(20)))
            .unwrap();
        // As lines of 6 bytes, of 21 and of 41.
        let (short, long, huge) = ([b'v'; 1], [b'v'; 16], [b'v'; 36]);
        let field = |value: &'static [u8]| (&b"a"[..], value);
        let short = field(short.to_vec().leak());
        let long = field(long.to_vec().leak());
        let huge = field(huge.to_vec().leak());
        for (sent, over) in [
            (vec![], None),
            (vec![short; 2], None),
            (vec![short; 3], Some(limits.over_trailer_fields())),
            (vec![long], Some(limits.over_field_line())),
            (vec![huge], Some(limits.over_field_line())),
            (vec![short, short, long], Some(limits.over_field_line())),
        ] {
            let read = check_trailer_limits(list(&sent).complete().unwrap(), &limits);
            assert_eq!(read.err(), over.map(Rejection::OverLimit), "{sent:?}");
        }
        // Where the section has less room left than a line, that is what is too small.
        let limits = limits
            .try_with_max_trailer_bytes(crate::ByteCount(20))
            .unwrap();
        assert_eq!(
            check_trailer_limits(list(&[long]).complete().unwrap(), &limits),
            Err(Rejection::OverLimit(limits.over_trailer_bytes()))
        );
    }

    #[test]
    fn test_trailers() {
        type Check = fn(&HeaderField<'_>) -> Result<(), Malformed>;
        const REQUEST: Check = check_regular;
        const RESPONSE: Check = check_response_field;
        // Behind a field that would be dropped, a fault still counts.
        let faults: &[(&[u8], &[u8], Malformed)] = &[
            (b":path", b"/", Malformed::PseudoInTrailers),
            (b":status", b"200", Malformed::PseudoInTrailers),
            (b"X", b"1", Malformed::FieldName),
            (b"Date", b"1", Malformed::FieldName),
            (b"date", b" 1", Malformed::FieldValue),
            (b"cookie", b"a\r\nb: c", Malformed::FieldValue),
            (b"connection", b"close", Malformed::ConnectionSpecific),
            (b"keep-alive", b"1", Malformed::ConnectionSpecific),
            (b"proxy-connection", b"a", Malformed::ConnectionSpecific),
            (b"transfer-encoding", b"a", Malformed::ConnectionSpecific),
            (b"upgrade", b"a", Malformed::ConnectionSpecific),
            (b"te", b"gzip", Malformed::Te),
        ];
        for check in [REQUEST, RESPONSE] {
            for &(name, value, fault) in faults {
                let mut l = list(&[(b"date", b"now"), (b"x-sum", b"1"), (name, value)]);
                assert_eq!(receive_trailers(&mut l, check), Err(fault), "{name:?}");
            }
        }
        let te: &[(&[u8], &[u8])] = &[(b"te", b"trailers")];
        assert_eq!(receive_trailers(&mut list(te), REQUEST), Ok(()));
        assert_eq!(
            receive_trailers(&mut list(te), RESPONSE),
            Err(Malformed::Te)
        );
    }

    /// What is left keeps its order, its values and its marks, and the size
    /// is that of what came.
    #[test]
    fn trailers_lose_what_only_the_sender_had_to_keep_out() {
        let sent = [
            HeaderField::new(b"content-length", b"50"),
            HeaderField::new(b"x-sum", b"1"),
            HeaderField::new(b"host", b"evil"),
            HeaderField::sensitive(b"authorization", b"Basic eA=="),
            HeaderField::sensitive(b"x-sum", b"1"),
            HeaderField::new(b"trailer", b"x-sum"),
            HeaderField::new(b"accept-ranges", b"bytes"),
            HeaderField::new(b"set-cookie", b"a=1"),
        ];
        let mut block = vec![];
        Encoder::new(crate::h2::hpack::TableSize::ZERO)
            .encode(&sent, &mut block)
            .unwrap();
        let mut l = HeaderList::new(64 * 1024);
        initial_decoder().decode(&block, &mut l).unwrap();
        let size = l.size();
        assert_eq!(size, sent.iter().map(HeaderField::size).sum::<usize>());
        for check in [check_regular, check_response_field] {
            let mut l = l.clone();
            assert_eq!(receive_trailers(&mut l, check), Ok(()));
            assert_eq!(
                l.complete().unwrap().iter().collect::<Vec<_>>(),
                [
                    HeaderField::new(b"x-sum", b"1"),
                    HeaderField::sensitive(b"x-sum", b"1"),
                    HeaderField::new(b"accept-ranges", b"bytes"),
                ]
            );
            assert_eq!(l.complete().unwrap().get("authorization"), None);
            assert_eq!((l.size(), l.is_oversized()), (size, false));
            // Every one of them may be sent.
            assert!(
                l.complete()
                    .unwrap()
                    .iter()
                    .all(|f| check_trailer(&f).is_ok())
            );
        }
    }
}
