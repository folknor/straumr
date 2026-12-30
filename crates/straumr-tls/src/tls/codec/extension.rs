//! Typed construction and parsing of the handshake extensions we use.
//!
//! Extensions travel through the codec as raw `(ExtensionType, Vec<u8>)` pairs
//! ([`RawExtension`](super::RawExtension)); these helpers build and interpret
//! the bodies of the specific extensions a TLS 1.3 handshake needs.

use super::{
    Cursor, ExtensionType, GroupCode, RawExtension, SignatureScheme, put_u8, put_u16, with_len_u8,
    with_len_u16, with_len_u24,
};
use crate::tls::limits::{MAX_RECORD_SIZE_LIMIT, MIN_PSK_BINDER};
use crate::tls::{
    Error, ExtensionRule, FormRule, HandshakeField as Field, HandshakeMessage as Message, Place,
    ProtocolFault, ProtocolVersion,
};
use alloc::vec::Vec;

/// Validate the complete retry cookie before cloning it for the second hello.
pub(crate) fn retry_cookie(extensions: &[RawExtension]) -> Result<Option<RawExtension>, Error> {
    let Some(cookie) = extensions
        .iter()
        .find(|(ty, _)| *ty == ExtensionType::COOKIE)
    else {
        return Ok(None);
    };
    crate::tls::limits::MAX_HRR_COOKIE_LEN.check(cookie.1.len())?;
    let place = Message::HelloRetryRequest.extension(ExtensionType::COOKIE);
    let mut c = Cursor::new(&cookie.1);
    if c.vec_u16(place)?.is_empty() {
        return Err(place.breaks(FormRule::Empty));
    }
    c.end(place)?;
    Ok(Some(cookie.clone()))
}

/// `CertificateStatusType` for one OCSP response (RFC 6066 §8).
const OCSP: u8 = 1;

type Response<'a, T> = Result<(T, &'a ExtensionType, &'a Vec<u8>), Error>;

/// Local readers are narrower than the registry. An extension such as
/// early_data can legally appear in EncryptedExtensions, but we never offer it.
macro_rules! readers {
    ($kind:ident, $message:ident, $($ty:ident => $case:ident),+ $(,)?) => {
        pub(crate) enum $kind { $($case,)+ }

        impl $kind {
            /// Judge the whole block before interpreting any body.
            pub(crate) fn read<'a>(
                block: &'a [RawExtension],
                offered: &[RawExtension],
            ) -> Result<impl Iterator<Item = Response<'a, Self>> + use<'a>, Error> {
                check_responses(offered, block, Message::$message)?;
                Ok(block.iter().map(|(ty, body)| {
                    let kind = match *ty {
                        $(ExtensionType::$ty => Self::$case,)+
                        _ => return Err(ProtocolFault::Extension(
                            Message::$message, *ty, ExtensionRule::Unasked,
                        ).into()),
                    };
                    Ok((kind, ty, body))
                }))
            }
        }
    };
}

readers!(Encrypted, EncryptedExtensions,
    SERVER_NAME => ServerName,
    SUPPORTED_GROUPS => Groups,
    ALPN => Alpn,
    RECORD_SIZE_LIMIT => RecordLimit,
);
readers!(Staple, Certificate, STATUS_REQUEST => Ocsp, STAPLED_CRL => Crl);

pub(crate) use super::primitives::Response12;

fn require_offer(
    ty: ExtensionType,
    offered: &[RawExtension],
    message: Message,
) -> Result<(), Error> {
    if find(offered, ty).is_none() {
        return Err(ProtocolFault::Extension(message, ty, ExtensionRule::Unasked).into());
    }
    Ok(())
}

impl Response12 {
    /// A malformed record limit has its own diagnostic even if unsolicited.
    pub(crate) fn read(
        ty: ExtensionType,
        data: &[u8],
        offered: &[RawExtension],
    ) -> Result<Self, Error> {
        const SH: Message = Message::ServerHello;
        let response =
            ty.response12()
                .ok_or(ProtocolFault::Extension(SH, ty, ExtensionRule::NotOfTls12))?;
        if let Err(error) = require_offer(ty, offered, SH) {
            if matches!(response, Self::RecordLimit) {
                parse_record_size_limit(data, SH)?;
            }
            return Err(error);
        }
        Ok(response)
    }
}

/// Judges an extension with which a server answers our ClientHello, whose
/// extensions are `offered`. RFC 8446 §4.2: one we did not send is
/// `unsupported_extension` (the cookie of a HelloRetryRequest is the
/// exception), and one that has no place in `message` is `illegal_parameter`.
/// Where both hold, the first is reported.
pub(crate) fn check_responses(
    offered: &[RawExtension],
    block: &[RawExtension],
    message: Message,
) -> Result<(), Error> {
    block
        .iter()
        .try_for_each(|(ty, _)| check_response(*ty, offered, message))
}

fn check_response(
    ty: ExtensionType,
    offered: &[RawExtension],
    message: Message,
) -> Result<(), Error> {
    if !(ty == ExtensionType::COOKIE && message == Message::HelloRetryRequest) {
        require_offer(ty, offered, message)?;
    }
    if ty.places().is_some_and(|places| places.contains(&message)) {
        Ok(())
    } else {
        Err(ProtocolFault::Extension(message, ty, ExtensionRule::Misplaced).into())
    }
}

/// Judges an extension a server sends on its own account, in a
/// `CertificateRequest` or a `NewSessionTicket`. An unknown one is ignored
/// (RFC 8446 §4.3.2, §4.6.1), and so is our stapled CRL: there the private code
/// point can be another program's. One we know that has no place in `message`
/// is `illegal_parameter` (§4.2).
pub(crate) enum Request {
    Signatures,
    CertificateSignatures,
    EarlyData,
    Ignore,
}
pub(crate) fn check_request(ty: ExtensionType, message: Message) -> Result<Request, Error> {
    match ty.places() {
        Some(places) if ty != ExtensionType::STAPLED_CRL && !places.contains(&message) => {
            Err(ProtocolFault::Extension(message, ty, ExtensionRule::Misplaced).into())
        }
        _ => Ok(match ty {
            ExtensionType::SIGNATURE_ALGORITHMS => Request::Signatures,
            ExtensionType::SIGNATURE_ALGORITHMS_CERT => Request::CertificateSignatures,
            ExtensionType::EARLY_DATA => Request::EarlyData,
            _ => Request::Ignore,
        }),
    }
}

/// `supported_versions` for a ClientHello: a `u8`-length list holding only
/// TLS 1.3.
pub(crate) fn client_supported_versions() -> RawExtension {
    let mut body = Vec::new();
    with_len_u8(&mut body, |b| put_u16(b, ProtocolVersion::TLSv1_3.as_u16()));
    (ExtensionType::SUPPORTED_VERSIONS, body)
}

/// `supported_versions` for a version-spanning ClientHello: a `u8`-length list
/// offering TLS 1.3 first (preferred) then TLS 1.2, so a 1.2-only server can
/// still negotiate.
pub(crate) fn client_supported_versions_with_tls12() -> RawExtension {
    let mut body = Vec::new();
    with_len_u8(&mut body, |b| {
        put_u16(b, ProtocolVersion::TLSv1_3.as_u16());
        put_u16(b, ProtocolVersion::TLSv1_2.as_u16());
    });
    (ExtensionType::SUPPORTED_VERSIONS, body)
}

/// An extension that is one `u16` and nothing else.
fn parse_u16(body: &[u8], place: Place) -> Result<u16, Error> {
    let mut c = Cursor::new(body);
    let v = c.u16(place)?;
    c.end(place)?;
    Ok(v)
}

/// An extension that is a `u16`-length list of `u16`, with at least one entry.
fn parse_u16_list(body: &[u8], place: Place) -> Result<Vec<u16>, Error> {
    let mut outer = Cursor::new(body);
    let list = outer.vec_u16(place)?;
    if list.is_empty() {
        return Err(place.breaks(FormRule::Empty));
    }
    outer.end(place)?;
    let mut c = Cursor::entries(list);
    let mut out = Vec::new();
    while !c.is_empty() {
        out.push(c.u16(place)?);
    }
    Ok(out)
}

/// Parses the server's selected version from the `supported_versions` of a ServerHello or a
/// HelloRetryRequest (a bare `u16`).
pub(crate) fn parse_selected_version(body: &[u8], message: Message) -> Result<(), Error> {
    let place = message.extension(ExtensionType::SUPPORTED_VERSIONS);
    if ProtocolVersion::from_codepoint(parse_u16(body, place)?) == Some(ProtocolVersion::TLSv1_3) {
        Ok(())
    } else {
        Err(ProtocolFault::SelectedVersion(message).into())
    }
}

/// `supported_groups` listing the given groups.
pub(crate) fn local_groups(groups: &[crate::tls::NamedGroup]) -> RawExtension {
    encode_groups(groups.iter().map(|g| g.codepoint()))
}
#[cfg(test)]
pub(crate) fn supported_groups_list(groups: &[GroupCode]) -> RawExtension {
    encode_groups(groups.iter().map(|g| g.codepoint()))
}
fn encode_groups(groups: impl Iterator<Item = u16>) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |b| {
        for g in groups {
            put_u16(b, g);
        }
    });
    (ExtensionType::SUPPORTED_GROUPS, body)
}

/// Parses a `supported_groups` body into the advertised group list.
/// Unknown codepoints are preserved (the caller filters by membership).
pub(crate) fn parse_supported_groups(
    body: &[u8],
    message: Message,
) -> Result<Vec<GroupCode>, Error> {
    let groups = parse_u16_list(body, message.extension(ExtensionType::SUPPORTED_GROUPS))?;
    Ok(groups.into_iter().map(GroupCode::from_wire).collect())
}

/// `signature_algorithms_cert` listing `schemes`, in order. The list may not be empty
/// (RFC 8446 §4.2.3). If nothing in a chain is permitted, as with a pinned leaf, there
/// is no extension, and the peer goes by the list for handshakes.
pub(crate) fn certificate_schemes(advice: &crate::tls::plan::Advice) -> Option<RawExtension> {
    advice.list().map(|schemes| {
        (
            ExtensionType::SIGNATURE_ALGORITHMS_CERT,
            signature_algorithms_list(schemes).1,
        )
    })
}

/// The TLS 1.3 handshake schemes of the default policy.
#[cfg(test)]
pub(crate) fn signature_algorithms() -> RawExtension {
    let request = crate::tls::plan::Request13::new(
        &crate::signature_registry::SignaturePolicy::modern(),
        &crate::tls::IssuerPolicy::default(),
    );
    signature_algorithms_list(&request.schemes)
}

/// `signature_algorithms` listing `schemes`, in order.
pub(crate) fn signature_algorithms_list(schemes: &[SignatureScheme]) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |b| {
        for s in schemes {
            put_u16(b, s.codepoint());
        }
    });
    (ExtensionType::SIGNATURE_ALGORITHMS, body)
}

/// `application_layer_protocol_negotiation` (RFC 7301): a list of
/// `ProtocolName` byte strings (e.g. `b"h2"`, `b"http/1.1"`).
fn encode_alpn<'a>(names: impl IntoIterator<Item = &'a [u8]>) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |list| {
        for name in names {
            with_len_u8(list, |b| b.extend_from_slice(name));
        }
    });
    (ExtensionType::ALPN, body)
}
pub(crate) fn alpn_answer(name: &crate::tls::config::AlpnName) -> RawExtension {
    encode_alpn([name.bytes()])
}
#[cfg(test)]
pub(crate) fn alpn_protocols(names: &[&[u8]]) -> RawExtension {
    encode_alpn(names.iter().copied())
}

/// Whether each of `protocols` can be named in an ALPN extension (RFC 7301 section 3.1).
pub(crate) fn alpn_names(protocols: &[Vec<u8>]) -> Result<(), crate::tls::ConfigError> {
    for (index, protocol) in protocols.iter().enumerate() {
        let length = protocol.len();
        if !(1..=usize::from(u8::MAX)).contains(&length) {
            return Err(crate::tls::ConfigError::AlpnName { index, length });
        }
    }
    Ok(())
}

/// Whether every hello of a client can offer `protocols` whatever else it has to say, which is
/// 49151 bytes with one for the length of each. Its extensions
/// have 16 bits for their length (RFC 8446 section 4.1.2). A cookie of the server's can be
/// among them, and the rest, with the longest name and every key share, is far below
/// 8 KiB.
pub(crate) fn alpn_offer(
    protocols: &[Vec<u8>],
) -> Result<Option<RawExtension>, crate::tls::ConfigError> {
    alpn_with_budget(protocols, crate::tls::limits::MAX_ALPN_BYTES)
}
fn alpn_with_budget(
    protocols: &[Vec<u8>],
    maximum: usize,
) -> Result<Option<RawExtension>, crate::tls::ConfigError> {
    alpn_names(protocols)?;
    let size = protocols
        .iter()
        .map(|p| 1 + p.len())
        .fold(0, usize::saturating_add);
    let maximum = maximum.min(usize::from(u16::MAX) - 2);
    if size > maximum {
        return Err(crate::tls::ConfigError::AlpnOffer { size, maximum });
    }
    Ok((size > 0).then(|| encode_alpn(protocols.iter().map(Vec::as_slice))))
}

/// Parses an ALPN extension body. Returns the list of protocol names.
pub(crate) fn parse_alpn(
    body: &[u8],
    message: Message,
) -> Result<Vec<crate::tls::config::AlpnName>, Error> {
    let place = message.extension(ExtensionType::ALPN);
    let mut outer = Cursor::new(body);
    let list = outer.vec_u16(place)?;
    if list.is_empty() {
        return Err(place.breaks(FormRule::Empty));
    }
    outer.end(place)?;
    let mut c = Cursor::entries(list);
    let mut out = Vec::new();
    while !c.is_empty() {
        let p = c.vec_u8(place)?;
        out.push(
            crate::tls::config::AlpnName::checked(p)
                .ok_or_else(|| place.breaks(FormRule::EmptyEntry))?,
        );
    }
    Ok(out)
}

/// `ec_point_formats` (RFC 4492 §5.1.2). Offers/answers `[uncompressed (0)]`,
/// which is required by some TLS 1.2 peers when ECDHE is in use.
pub(crate) fn ec_point_formats() -> RawExtension {
    let mut body = Vec::new();
    with_len_u8(&mut body, |b| b.push(0)); // uncompressed
    (ExtensionType::EC_POINT_FORMATS, body)
}

/// Checks an `ec_point_formats` extension: the peer has to take points that are uncompressed
/// (RFC 8422 §5.1.2), the only ones that are sent.
pub(crate) fn check_ec_point_formats(body: &[u8], message: Message) -> Result<(), Error> {
    let place = message.extension(ExtensionType::EC_POINT_FORMATS);
    let mut c = Cursor::new(body);
    let list = c.vec_u8(place)?;
    c.end(place)?;
    if !list.contains(&0) {
        return Err(ProtocolFault::PointFormats(message).into());
    }
    Ok(())
}

/// `renegotiation_info` (RFC 5746 §3.2). In TLS 1.2 a fresh handshake carries
/// an empty `renegotiated_connection` field (one u8 zero), which advertises
/// support for secure renegotiation; the server's echo is empty too.
pub(crate) fn renegotiation_info_empty() -> RawExtension {
    (ExtensionType::RENEGOTIATION_INFO, alloc::vec![0])
}

/// Checks a `renegotiation_info`. Its `renegotiated_connection` has to be the empty one of an
/// initial handshake, or it is `handshake_failure` (RFC 5746 §§3.4 and 3.6).
pub(crate) fn check_renegotiation_info(body: &[u8], message: Message) -> Result<(), Error> {
    let place = message.extension(ExtensionType::RENEGOTIATION_INFO);
    let mut c = Cursor::new(body);
    let inner = c.vec_u8(place)?;
    c.end(place)?;
    if !inner.is_empty() {
        return Err(ProtocolFault::RenegotiatedConnection(message).into());
    }
    Ok(())
}

/// RFC 7627 §5.1 - `extended_master_secret` extension (codepoint `0x0017`)
/// with an empty body. The client always offers it; the server echoes it
/// only when it also offers EMS. When both peers send the extension, the
/// TLS 1.2 master-secret derivation switches to use the session transcript
/// hash through `ClientKeyExchange` instead of the bare client/server
/// randoms, binding the master secret to the full handshake context and
/// closing the Triple Handshake attack class.
pub(crate) fn extended_master_secret_empty() -> RawExtension {
    (ExtensionType::EXTENDED_MASTER_SECRET, Vec::new())
}

/// For an extension whose presence says it all, such as `extended_master_secret` (RFC 7627 §5.1):
/// anything in it is a `decode_error`.
pub(crate) fn check_empty(
    body: &[u8],
    message: Message,
    extension: ExtensionType,
) -> Result<(), Error> {
    if !body.is_empty() {
        return Err(message.extension(extension).breaks(FormRule::NotEmpty));
    }
    Ok(())
}

/// `record_size_limit` (RFC 8449): a single u16 in `64..=2^14+1` advertising
/// the maximum plaintext fragment the peer may send us.
pub(crate) fn record_size_limit(
    limit: crate::tls::RecordSizeLimit,
    version: ProtocolVersion,
) -> RawExtension {
    encode_record_limit(limit.announced(version))
}

#[cfg(test)]
pub(crate) fn test_record_limit(limit: u16) -> RawExtension {
    encode_record_limit(limit)
}

fn encode_record_limit(limit: u16) -> RawExtension {
    let mut body = Vec::new();
    put_u16(&mut body, limit);
    (ExtensionType::RECORD_SIZE_LIMIT, body)
}

/// Parses a `record_size_limit` extension body as received by a **client**.
///
/// RFC 8449 §4: a value below 64 is `illegal_parameter`. A value above the
/// protocol maximum is one the server is forbidden from sending, and a
/// client MAY abort on it - this parser does.
pub(crate) fn parse_record_size_limit(
    body: &[u8],
    message: Message,
) -> Result<crate::tls::limits::PeerLimit, Error> {
    let limit = parse_u16(body, message.extension(ExtensionType::RECORD_SIZE_LIMIT))?;
    crate::tls::limits::PeerLimit::decode(limit)
        .ok_or(ProtocolFault::RecordSizeLimit(message).into())
}

/// Parses a `record_size_limit` extension body as received by a **server**.
///
/// RFC 8449 §4: "A server MUST NOT enforce this restriction; a client might
/// advertise a higher limit that is enabled by an extension or version the
/// server does not understand." So a value above the protocol maximum is
/// clamped to it rather than rejected; a value below 64 is still
/// `illegal_parameter`.
pub(crate) fn parse_record_size_limit_server(
    body: &[u8],
) -> Result<crate::tls::limits::PeerLimit, Error> {
    const THIS: Message = Message::ClientHello;
    let limit = parse_u16(body, THIS.extension(ExtensionType::RECORD_SIZE_LIMIT))?;
    crate::tls::limits::PeerLimit::decode(limit.min(MAX_RECORD_SIZE_LIMIT))
        .ok_or(ProtocolFault::RecordSizeLimit(THIS).into())
}

/// `status_request` for a ClientHello opting into OCSP stapling
/// (RFC 6066 §8). Body: `CertificateStatusRequest = { status_type = 1 (ocsp),
/// responder_id_list<0..2^16-1> = [], request_extensions<0..2^16-1> = [] }`.
/// We never name specific responders or extensions - the empty form is the
/// universal "I'll accept whatever OCSP response you have for the leaf" opt-in.
pub(crate) fn status_request_ocsp() -> RawExtension {
    let mut body = Vec::new();
    put_u8(&mut body, OCSP);
    with_len_u16(&mut body, |_| {}); // responder_id_list = []
    with_len_u16(&mut body, |_| {}); // request_extensions = []
    (ExtensionType::STATUS_REQUEST, body)
}

/// Parses an incoming ClientHello `status_request` body. Returns `Ok(true)` if
/// the body advertises stapling support that we can honour (i.e.
/// `status_type = ocsp`; nested lists may be empty or non-empty - we ignore
/// their contents since we always staple the single leaf response we have).
/// Returns `Ok(false)` for an unknown status type and a decode error for
/// a missing discriminator or malformed OCSP request.
///
/// RFC 6066 §8 says the server MAY ignore the responder_id_list /
/// request_extensions; we always do.
pub(crate) fn parse_status_request(body: &[u8]) -> Result<bool, Error> {
    const THIS: Message = Message::ClientHello;
    let mut c = Cursor::new(body);
    // RFC 6066 §8 selects the request layout by type. Only OCSP has
    // a layout we can parse and a response we can staple.
    if c.u8(THIS.field(Field::StatusType))? != OCSP {
        return Ok(false);
    }
    let _responder_id_list = c.vec_u16(THIS.field(Field::ResponderIds))?;
    let _request_extensions = c.vec_u16(THIS.field(Field::RequestExtensions))?;
    c.end(THIS.extension(ExtensionType::STATUS_REQUEST))?;
    Ok(true)
}

/// The request for a stapled CRL in a ClientHello: empty.
pub(crate) fn stapled_crl_request() -> RawExtension {
    (ExtensionType::STAPLED_CRL, Vec::new())
}

/// Whether the leaf's extensions fit their `u16` length with these staples:
/// four bytes of header each, and four of `CertificateStatus` around the OCSP
/// response.
pub(crate) fn check_staples(
    ocsp: Option<&[u8]>,
    crl: Option<&[u8]>,
) -> Result<(), crate::tls::ConfigError> {
    let block = |staple: Option<&[u8]>, framing: usize| {
        staple.map_or(0, |der| der.len().saturating_add(framing))
    };
    let size = block(ocsp, 8).saturating_add(block(crl, 4));
    let maximum = usize::from(u16::MAX);
    if size > maximum {
        return Err(crate::tls::ConfigError::StaplesTooLarge { size, maximum });
    }
    Ok(())
}

/// The same for TLS 1.2, which has a message for an OCSP response, with a type before it, and
/// 24 bits for either length.
pub(crate) fn check_status(ocsp: &[u8]) -> Result<(), crate::tls::ConfigError> {
    let size = ocsp.len().saturating_add(4);
    let maximum = (1 << 24) - 1;
    if size > maximum {
        return Err(crate::tls::ConfigError::StatusTooLarge { size, maximum });
    }
    Ok(())
}

/// `status_request` for a TLS 1.2 ServerHello (RFC 6066 §8): an empty body
/// signals that the server will follow with a `CertificateStatus` handshake
/// message after `Certificate`.
pub(crate) fn status_request_sh_ack() -> RawExtension {
    (ExtensionType::STATUS_REQUEST, Vec::new())
}

/// Encodes a `CertificateStatus` body (RFC 6066 §8). Used in two places:
///
///   - As the body of the TLS 1.2 `CertificateStatus` handshake message
///     (`hs_type::CERTIFICATE_STATUS = 22`).
///   - As the body of the TLS 1.3 per-CertificateEntry `status_request`
///     extension (RFC 8446 §4.4.2.1).
///
/// Wire format: `status_type u8 (=1 for ocsp) ‖ OCSPResponse<u24>` where
/// the `OCSPResponse` length-prefix is a 24-bit big-endian field carrying the
/// length of the DER blob that follows.
pub(crate) fn certificate_status_ocsp(ocsp_der: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    put_u8(&mut body, OCSP);
    with_len_u24(&mut body, |b| b.extend_from_slice(ocsp_der));
    body
}

/// Parses a `CertificateStatus` body (RFC 6066 §8). Returns the inner OCSP
/// DER bytes on success, unread. Any `status_type` other than `1 (ocsp)` is
/// `illegal_parameter`: we ask for no other. `whole` is what the body is of: the message of
/// TLS 1.2, or the extension in the `Certificate` of TLS 1.3.
pub(crate) fn parse_certificate_status(body: &[u8], whole: Place) -> Result<Vec<u8>, Error> {
    let message = whole.message();
    let response = message.field(Field::StatusResponse);
    let mut c = Cursor::new(body);
    if c.u8(message.field(Field::StatusType))? != OCSP {
        return Err(ProtocolFault::StatusType(message).into());
    }
    let ocsp = c.vec_u24(response)?.to_vec();
    c.end(whole)?;
    // Per RFC 6066 §8 the OCSPResponse field is `<1..2^24-1>`; a zero-length
    // staple is a protocol violation we reject outright.
    if ocsp.is_empty() {
        return Err(response.breaks(FormRule::Empty));
    }
    Ok(ocsp)
}

/// `server_name` (SNI) carrying a single host name.
pub(crate) fn server_name(host: &str) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |list| {
        put_u8(list, 0); // name_type = host_name
        with_len_u16(list, |b| b.extend_from_slice(host.as_bytes()));
    });
    (ExtensionType::SERVER_NAME, body)
}

/// Encodes an SNI name that fits both the name list and extension body.
pub(crate) fn try_server_name(host: &str) -> Result<RawExtension, Error> {
    if host.len() > usize::from(u16::MAX) - 5 {
        return Err(Error::Internal(crate::tls::InternalFault::ServerNameLength));
    }
    Ok(server_name(host))
}

/// Parses an incoming `server_name` (SNI) extension and returns its `host_name`
/// as a UTF-8 string. RFC 6066 §3 defines the list as
/// `ServerName ServerNameList<1..2^16-1>` with name_type 0 = host_name (no
/// other types are currently defined). Non-UTF-8 host names are rejected
/// per the implicit ASCII restriction. Whether it is a valid DNS name is not
/// judged.
///
/// The whole list is read. An empty list, an empty host name or an entry that
/// is cut off is a decode error. "The ServerNameList MUST NOT contain more than
/// one name of the same name_type", so a type that comes again is
/// `illegal_parameter`, known or not. Unknown types are otherwise skipped, which
/// the 16-bit length that all types begin with allows.
/// Returns `Ok(None)` when the list contains only unknown types.
pub(crate) fn parse_server_name(body: &[u8]) -> Result<Option<alloc::string::String>, Error> {
    let place = Message::ClientHello.extension(ExtensionType::SERVER_NAME);
    let host_name = Message::ClientHello.field(Field::HostName);
    let mut outer = Cursor::new(body);
    let list = outer.vec_u16(place)?;
    outer.end(place)?;
    if list.is_empty() {
        // RFC 6066 forbids the empty list; reject explicitly rather than
        // silently returning None.
        return Err(place.breaks(FormRule::Empty));
    }
    let mut c = Cursor::entries(list);
    let mut seen = [false; 256];
    let mut host = None;
    while !c.is_empty() {
        let name_type = c.u8(place)?;
        let name = c.vec_u16(place)?;
        // The form of an entry comes before what it says beside the others.
        if name_type == 0 && name.is_empty() {
            return Err(host_name.breaks(FormRule::Empty));
        }
        if core::mem::replace(&mut seen[usize::from(name_type)], true) {
            return Err(ProtocolFault::DuplicateNameType.into());
        }
        if name_type == 0 {
            // host_name. RFC 6066 §3 says trailing-dot and IP literals are
            // invalid here - leave that policy to higher layers; we only
            // confirm the bytes form a valid UTF-8 string.
            let s = core::str::from_utf8(name).map_err(|_| host_name.breaks(FormRule::NotUtf8))?;
            host = Some(s.into());
        }
        // Unknown name_type - skip per RFC 6066 §3.
    }
    Ok(host)
}

/// `key_share` for a ClientHello: a list of offered group/public-key entries.
pub(crate) fn client_key_shares<G: Copy + Into<GroupCode>>(
    shares: &[(G, Vec<u8>)],
) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |list| {
        for (group, key) in shares {
            encode_key_share_entry(list, (*group).into(), key);
        }
    });
    (ExtensionType::KEY_SHARE, body)
}

/// `key_share` for a ServerHello: a single selected group/public-key entry.
pub(crate) fn server_key_share(group: crate::tls::NamedGroup, public_key: &[u8]) -> RawExtension {
    let mut body = Vec::new();
    encode_key_share_entry(&mut body, group.to_wire(), public_key);
    (ExtensionType::KEY_SHARE, body)
}

/// `key_share` for a HelloRetryRequest: just the `selected_group` u16
/// (RFC 8446 §4.2.8), no public key. The client is being asked to redo
/// CH with a share for this group.
pub(crate) fn hrr_key_share(group: crate::tls::NamedGroup) -> RawExtension {
    let mut body = Vec::new();
    put_u16(&mut body, group.codepoint());
    (ExtensionType::KEY_SHARE, body)
}

fn encode_key_share_entry(out: &mut Vec<u8>, group: GroupCode, public_key: &[u8]) {
    put_u16(out, group.codepoint());
    with_len_u16(out, |b| b.extend_from_slice(public_key));
}

/// Parses a ServerHello `key_share` (a single `KeyShareEntry`).
#[derive(Clone, Copy)]
pub(crate) struct ServerShare<'a> {
    pub(crate) group: crate::tls::NamedGroup,
    pub(crate) bytes: &'a [u8],
}
pub(crate) fn parse_server_key_share(body: &[u8]) -> Result<ServerShare<'_>, Error> {
    let place = Message::ServerHello.extension(ExtensionType::KEY_SHARE);
    let mut c = Cursor::new(body);
    let group = GroupCode::from_wire(c.u16(place)?);
    let key = c.vec_u16(place)?;
    if key.is_empty() {
        let share = Message::ServerHello.field(Field::KeyShare);
        return Err(share.breaks(FormRule::Empty));
    }
    c.end(place)?;
    let group =
        crate::tls::NamedGroup::from_wire(group).ok_or(crate::tls::ProtocolFault::UnsharedGroup)?;
    Ok(ServerShare { group, bytes: key })
}

/// Parses a HelloRetryRequest `key_share` (just a `selected_group` u16).
pub(crate) fn parse_hrr_key_share(body: &[u8]) -> Result<crate::tls::NamedGroup, Error> {
    let place = Message::HelloRetryRequest.extension(ExtensionType::KEY_SHARE);
    crate::tls::NamedGroup::from_codepoint(parse_u16(body, place)?)
        .ok_or(crate::tls::ProtocolFault::RetryUnoffered.into())
}

/// Parses a ClientHello `key_share` (a list of `KeyShareEntry`).
pub(crate) fn parse_client_key_shares(body: &[u8]) -> Result<Vec<(GroupCode, Vec<u8>)>, Error> {
    let place = Message::ClientHello.extension(ExtensionType::KEY_SHARE);
    let mut outer = Cursor::new(body);
    let list = outer.vec_u16(place)?;
    outer.end(place)?;
    let mut c = Cursor::entries(list);
    let mut shares = Vec::new();
    while !c.is_empty() {
        let group = GroupCode::from_wire(c.u16(place)?);
        let key = c.vec_u16(place)?.to_vec();
        if key.is_empty() {
            return Err(place.breaks(FormRule::EmptyEntry));
        }
        shares.push((group, key));
    }
    Ok(shares)
}

/// `supported_versions` for a ServerHello: the bare selected version.
pub(crate) fn server_supported_versions() -> RawExtension {
    let mut body = Vec::new();
    put_u16(&mut body, ProtocolVersion::TLSv1_3.as_u16());
    (ExtensionType::SUPPORTED_VERSIONS, body)
}

/// Finds the first extension of `ty` in a list.
pub(crate) fn find(exts: &[RawExtension], ty: ExtensionType) -> Option<&[u8]> {
    exts.iter()
        .find(|(t, _)| *t == ty)
        .map(|(_, v)| v.as_slice())
}

/// Parses the list of schemes in `list`, which is the `signature_algorithms` or the
/// `signature_algorithms_cert` of a message.
pub(crate) fn parse_signature_algorithms(
    body: &[u8],
    list: Place,
) -> Result<Vec<SignatureScheme>, Error> {
    let schemes = parse_u16_list(body, list)?;
    Ok(schemes
        .into_iter()
        .filter_map(SignatureScheme::from_codepoint)
        .collect())
}

/// Keep unknown versions and check the entire list even after a match.
pub(super) fn parse_client_versions(body: &[u8]) -> Result<Vec<super::VersionCode>, Error> {
    let place = Message::ClientHello.extension(ExtensionType::SUPPORTED_VERSIONS);
    let mut outer = Cursor::new(body);
    let list = outer.vec_u8(place)?;
    outer.end(place)?;
    if list.is_empty() {
        return Err(place.breaks(FormRule::Empty));
    }
    let mut c = Cursor::entries(list);
    let mut out = Vec::with_capacity(list.len() / 2);
    while !c.is_empty() {
        out.push(super::VersionCode::from_u16(c.u16(place)?));
    }
    Ok(out)
}

/// `psk_key_exchange_modes` (RFC 8446 §4.2.9), which no client here sends: a
/// `u8`-length list of mode bytes (`0 = psk_ke`, `1 = psk_dhe_ke`).
#[cfg(test)]
pub(crate) fn psk_key_exchange_modes(modes: &[u8]) -> RawExtension {
    let mut body = Vec::new();
    with_len_u8(&mut body, |b| b.extend_from_slice(modes));
    (ExtensionType::PSK_KEY_EXCHANGE_MODES, body)
}

/// Parses a `psk_key_exchange_modes` body into the list of advertised modes,
/// known or not.
pub(crate) fn parse_psk_key_exchange_modes(body: &[u8]) -> Result<Vec<u8>, Error> {
    let place = Message::ClientHello.extension(ExtensionType::PSK_KEY_EXCHANGE_MODES);
    let mut c = Cursor::new(body);
    let list = c.vec_u8(place)?;
    c.end(place)?;
    if list.is_empty() {
        return Err(place.breaks(FormRule::Empty));
    }
    Ok(list.to_vec())
}

/// Only length compatibility is known. No binder or PSK is authenticated.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PskIdentity {
    identity: Vec<u8>,
    binder_length: u8,
}

impl PskIdentity {
    pub(crate) fn compatible(&self, hash_length: usize) -> bool {
        usize::from(self.binder_length) == hash_length
    }
}

/// Checks the `pre_shared_key` of a ClientHello, which this server never
/// selects from, and gives back what a second ClientHello has to repeat: each
/// identity, with the length of its binder. Ages and binders change between the two hellos and are not
/// kept.
pub(crate) fn check_client_pre_shared_key(body: &[u8]) -> Result<Vec<PskIdentity>, Error> {
    const THIS: Message = Message::ClientHello;
    let identity_list = THIS.field(Field::PskIdentities);
    let binder_list = THIS.field(Field::PskBinders);
    let mut c = Cursor::new(body);
    let mut identities = Cursor::entries(c.vec_u16(identity_list)?);
    let mut binders = Cursor::entries(c.vec_u16(binder_list)?);
    c.end(THIS.extension(ExtensionType::PRE_SHARED_KEY))?;
    if identities.is_empty() {
        return Err(identity_list.breaks(FormRule::Empty));
    }
    if binders.is_empty() {
        return Err(binder_list.breaks(FormRule::Empty));
    }
    let mut offered = Vec::new();
    while !identities.is_empty() {
        let identity = identities.vec_u16(identity_list)?;
        let _obfuscated_ticket_age = identities.u32(identity_list)?;
        if identity.is_empty() {
            return Err(identity_list.breaks(FormRule::EmptyEntry));
        }
        offered.push(identity);
    }
    let mut count = 0;
    let mut checked = Vec::with_capacity(offered.len());
    while !binders.is_empty() {
        let len = binders.vec_u8(binder_list)?.len();
        if len < MIN_PSK_BINDER {
            return Err(THIS.field(Field::PskBinder).breaks(FormRule::TooShort));
        }
        if let Some(identity) = offered.get(count) {
            let binder_length =
                u8::try_from(len).map_err(|_| binder_list.breaks(FormRule::TooLong))?;
            checked.push(PskIdentity {
                identity: identity.to_vec(),
                binder_length,
            });
        }
        count += 1;
    }
    // Both lists are well-formed here, but they contradict each other.
    if count != offered.len() {
        return Err(ProtocolFault::PskBinderCount.into());
    }
    Ok(checked)
}

/// A `pre_shared_key` for a ClientHello, which no client here sends: each
/// identity with the length of its binder, whose bytes are zero.
#[cfg(test)]
pub(crate) fn client_pre_shared_key(offered: &[(&[u8], usize)]) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |list| {
        for (identity, _) in offered {
            with_len_u16(list, |b| b.extend_from_slice(identity));
            list.extend_from_slice(&[0; 4]);
        }
    });
    with_len_u16(&mut body, |list| {
        for (_, len) in offered {
            with_len_u8(list, |b| b.resize(b.len() + len, 0));
        }
    });
    (ExtensionType::PRE_SHARED_KEY, body)
}

/// The identities of one offer with the binders of another (RFC 8446 §4.2.11).
#[cfg(test)]
pub(crate) fn mixed_psk_lists(ids: &[u8], binders: &[u8]) -> Vec<u8> {
    let split = |body: &[u8]| 2 + usize::from(u16::from_be_bytes([body[0], body[1]]));
    [&ids[..split(ids)], &binders[split(binders)..]].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use FormRule as R;

    /// What is wrong with the form of an extension of the ClientHello.
    fn form(ty: ExtensionType, rule: FormRule) -> Error {
        Message::ClientHello.extension(ty).breaks(rule)
    }

    /// The same for a part of it that has a name.
    fn part(field: Field, rule: FormRule) -> Error {
        Message::ClientHello.field(field).breaks(rule)
    }

    #[test]
    fn own_names_fit_their_wire_lengths() {
        use crate::tls::InternalFault as I;
        for length in [0, 256] {
            assert_eq!(
                alpn_offer(&[alloc::vec![0;length]]),
                Err(crate::tls::ConfigError::AlpnName { index: 0, length })
            );
        }
        let mut names = alloc::vec![alloc::vec![0;255];255];
        names.push(alloc::vec![0;250]);
        names.push(alloc::vec![0]);
        assert_eq!(
            alpn_with_budget(&names, usize::MAX)
                .unwrap()
                .unwrap()
                .1
                .len(),
            65535
        );
        names.last_mut().unwrap().push(1);
        assert_eq!(
            alpn_with_budget(&names, usize::MAX),
            Err(crate::tls::ConfigError::AlpnOffer {
                size: 65534,
                maximum: 65533
            })
        );
        let mut host = "a".repeat(65530);
        assert!(try_server_name(&host).is_ok());
        host.push('a');
        assert_eq!(
            try_server_name(&host),
            Err(Error::Internal(I::ServerNameLength))
        );
    }

    #[test]
    fn client_status_request_selects_the_body_format() {
        for (body, expected) in [
            (&[][..], part(Field::StatusType, R::Short)),
            (&[OCSP, 0], part(Field::ResponderIds, R::Short)),
            (&[OCSP, 0, 1], part(Field::ResponderIds, R::Short)),
            (&[OCSP, 0, 0, 0], part(Field::RequestExtensions, R::Short)),
            (
                &[OCSP, 0, 0, 0, 0, 0],
                form(ExtensionType::STATUS_REQUEST, R::Trailing),
            ),
        ] {
            assert_eq!(parse_status_request(body), Err(expected));
        }
        assert_eq!(parse_status_request(&[OCSP, 0, 0, 0, 0]), Ok(true));
        assert_eq!(parse_status_request(&[99, 1, 2]), Ok(false));
    }

    #[test]
    fn empty_protocol_name_is_a_length_error() {
        assert_eq!(
            parse_alpn(&[0, 1, 0], Message::ClientHello),
            Err(form(ExtensionType::ALPN, R::EmptyEntry))
        );
    }

    /// Of two things that are wrong the first is told, and which that is does not change on its
    /// own. An empty list with something behind it is empty for some readers, and has something
    /// behind its end for the others.
    #[test]
    fn the_first_fault_of_an_extension_is_told() {
        use ExtensionType as Ty;
        let empty_and_more = [0, 0, 1];
        assert_eq!(
            parse_alpn(&empty_and_more, Message::ClientHello),
            Err(form(Ty::ALPN, R::Empty))
        );
        assert_eq!(
            parse_supported_groups(&empty_and_more, Message::ClientHello),
            Err(form(Ty::SUPPORTED_GROUPS, R::Empty))
        );
        assert_eq!(
            parse_server_name(&empty_and_more),
            Err(form(Ty::SERVER_NAME, R::Trailing))
        );
        assert_eq!(
            parse_client_versions(&[0, 1]),
            Err(form(Ty::SUPPORTED_VERSIONS, R::Trailing))
        );
        assert_eq!(
            parse_psk_key_exchange_modes(&[0, 1]),
            Err(form(Ty::PSK_KEY_EXCHANGE_MODES, R::Trailing))
        );

        // A second host name that is none, by its length or by its bytes.
        let host = [0, 0, 1, b'a'];
        for (second, expected) in [
            (&[0, 0, 0][..], part(Field::HostName, R::Empty)),
            (&[0, 0, 1, 0xff], ProtocolFault::DuplicateNameType.into()),
        ] {
            let mut body = Vec::new();
            with_len_u16(&mut body, |list| {
                list.extend_from_slice(&host);
                list.extend_from_slice(second);
            });
            assert_eq!(parse_server_name(&body), Err(expected));
        }

        let status = Message::CertificateStatus;
        let whole = status.field(Field::Body);
        for (body, expected) in [
            (&[OCSP, 0, 0, 0, 1][..], whole.breaks(R::Trailing)),
            (
                &[OCSP, 0, 0, 0],
                status.field(Field::StatusResponse).breaks(R::Empty),
            ),
            (&[2], ProtocolFault::StatusType(status).into()),
            (&[], status.field(Field::StatusType).breaks(R::Short)),
        ] {
            assert_eq!(parse_certificate_status(body, whole), Err(expected));
        }
    }

    /// An offer that is never looked up is still held to its form (RFC 8446
    /// §4.2.11). Binders fit hashes this crate has no suite for as well.
    #[test]
    fn offered_psks_are_checked_and_not_judged() {
        let good = client_pre_shared_key(&[(b"a", 32), (b"bc", 48), (b"d", 64), (b"e", 255)]).1;
        assert_eq!(
            check_client_pre_shared_key(&good)
                .unwrap()
                .into_iter()
                .map(|p| (p.identity, p.binder_length))
                .collect::<Vec<_>>(),
            [
                (b"a".to_vec(), 32),
                (b"bc".to_vec(), 48),
                (b"d".to_vec(), 64),
                (b"e".to_vec(), 255)
            ]
        );
        let one = client_pre_shared_key(&[(b"a", 32)]).1;
        let two = client_pre_shared_key(&[(b"a", 32), (b"b", 32)]).1;
        let trailing = [&one[..], &[0]].concat();
        let count = || Error::from(ProtocolFault::PskBinderCount);
        for (body, expected) in [
            (mixed_psk_lists(&one, &two), count()),
            (mixed_psk_lists(&two, &one), count()),
            (
                client_pre_shared_key(&[(b"a", 31)]).1,
                part(Field::PskBinder, R::TooShort),
            ),
            (
                client_pre_shared_key(&[(b"", 32)]).1,
                part(Field::PskIdentities, R::EmptyEntry),
            ),
            // An empty identity, and no age behind it.
            (
                mixed_psk_lists(&[0, 2, 0, 0], &one),
                part(Field::PskIdentities, R::CutEntry),
            ),
            (
                client_pre_shared_key(&[]).1,
                part(Field::PskIdentities, R::Empty),
            ),
            (
                mixed_psk_lists(&one, &[0, 0, 0, 0]),
                part(Field::PskBinders, R::Empty),
            ),
            (
                one[..one.len() - 1].to_vec(),
                part(Field::PskBinders, R::Short),
            ),
            (trailing, form(ExtensionType::PRE_SHARED_KEY, R::Trailing)),
            // Both lists are empty as well.
            (
                alloc::vec![0; 5],
                form(ExtensionType::PRE_SHARED_KEY, R::Trailing),
            ),
            (Vec::new(), part(Field::PskIdentities, R::Short)),
        ] {
            assert_eq!(
                check_client_pre_shared_key(&body),
                Err(expected),
                "{body:?}"
            );
        }
        assert_eq!(
            parse_psk_key_exchange_modes(&[2, 1, 99]),
            Ok(alloc::vec![1, 99])
        );
        for (body, rule) in [
            (&[0][..], R::Empty),
            (&[2, 1], R::Short),
            (&[1, 1, 1], R::Trailing),
            (&[], R::Short),
        ] {
            let expected = form(ExtensionType::PSK_KEY_EXCHANGE_MODES, rule);
            assert_eq!(parse_psk_key_exchange_modes(body), Err(expected));
        }
    }

    #[test]
    fn an_unknown_group_cannot_be_selected_or_retried() {
        for group in [0x0019_u16, 0xaaaa, 0xffff] {
            let bytes = group.to_be_bytes();
            assert_eq!(
                parse_hrr_key_share(&bytes),
                Err(ProtocolFault::RetryUnoffered.into())
            );
            let share = [bytes[0], bytes[1], 0, 1, 42];
            assert_eq!(
                parse_server_key_share(&share).err(),
                Some(ProtocolFault::UnsharedGroup.into())
            );
            // The complete structure is checked before judging the group.
            assert_eq!(
                parse_server_key_share(&share[..4]).err(),
                Some(
                    Message::ServerHello
                        .extension(ExtensionType::KEY_SHARE)
                        .breaks(FormRule::Short)
                )
            );
        }
    }

    #[test]
    fn client_versions_preserve_unknowns_and_check_the_entire_vector() {
        use ProtocolVersion::{TLSv1_2, TLSv1_3};
        assert_eq!(
            parse_client_versions(&[6, 3, 4, 0xaa, 0xaa, 3, 3]).unwrap(),
            [
                TLSv1_3.into(),
                crate::tls::codec::VersionCode::from_u16(0xaaaa),
                TLSv1_2.into()
            ]
        );
        // RFC 8446 §4.2.1. Repeats survive decoding in wire order.
        assert_eq!(
            parse_client_versions(&[4, 3, 4, 3, 4]).unwrap(),
            [crate::tls::codec::VersionCode::from(TLSv1_3); 2]
        );
        for (body, rule) in [
            (&[0][..], R::Empty),
            (&[2, 3, 4, 0], R::Trailing),
            (&[3, 3, 4, 0], R::CutEntry),
            (&[4, 3, 4], R::Short),
        ] {
            let expected = form(ExtensionType::SUPPORTED_VERSIONS, rule);
            assert_eq!(parse_client_versions(body), Err(expected));
        }
    }

    /// RFC 8449 §4: both parsers refuse a limit below 64; above the protocol
    /// maximum the client-side parser aborts (a MAY the client takes) while
    /// the server-side one clamps (a MUST NOT enforce for servers).
    #[test]
    fn record_size_limit_bounds_per_role() {
        const FROM: Message = Message::ServerHello;
        let body = |v: u16| v.to_be_bytes().to_vec();
        let by_client = |v: u16| parse_record_size_limit(&body(v), FROM);
        let refused = |by| Err(ProtocolFault::RecordSizeLimit(by).into());
        assert_eq!(by_client(63), refused(FROM));
        assert_eq!(
            parse_record_size_limit_server(&body(63)),
            refused(Message::ClientHello)
        );
        assert_eq!(by_client(64).unwrap().bytes(), 64);
        assert_eq!(
            by_client(MAX_RECORD_SIZE_LIMIT).unwrap().bytes(),
            MAX_RECORD_SIZE_LIMIT
        );
        assert_eq!(by_client(MAX_RECORD_SIZE_LIMIT + 1), refused(FROM));
        assert_eq!(
            parse_record_size_limit_server(&body(MAX_RECORD_SIZE_LIMIT + 1))
                .unwrap()
                .bytes(),
            MAX_RECORD_SIZE_LIMIT
        );
        assert_eq!(
            parse_record_size_limit_server(&body(0xFFFF))
                .unwrap()
                .bytes(),
            MAX_RECORD_SIZE_LIMIT
        );
        // Trailing bytes are a malformed extension either way.
        assert_eq!(
            parse_record_size_limit_server(&[0x40, 0x00, 0x00]),
            Err(form(ExtensionType::RECORD_SIZE_LIMIT, R::Trailing))
        );
    }

    /// Round-trip a single host_name through `server_name` ↔ `parse_server_name`.
    #[test]
    fn server_name_roundtrip() {
        let (_, body) = server_name("example.test");
        assert_eq!(
            parse_server_name(&body).unwrap().as_deref(),
            Some("example.test")
        );
    }

    /// Empty ServerNameList is forbidden by RFC 6066 §3.
    #[test]
    fn parse_server_name_rejects_empty_list() {
        // Outer list-length u16 = 0.
        let body = [0u8, 0];
        assert_eq!(
            parse_server_name(&body),
            Err(form(ExtensionType::SERVER_NAME, R::Empty))
        );
    }

    /// Unknown name_type entries are silently skipped per RFC 6066 §3; if
    /// no host_name follows, we surface `None` without erroring.
    #[test]
    fn parse_server_name_skips_unknown_name_type() {
        // ServerNameList { name_type=99 (unknown), data=2 bytes "hi" }
        // length: u16=5 (=1 + 2 + 2)
        let mut body = Vec::new();
        body.extend_from_slice(&5u16.to_be_bytes());
        body.push(99); // unknown name_type
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(b"hi");
        assert_eq!(parse_server_name(&body).unwrap(), None);
    }

    /// Non-UTF-8 host_name bytes are a malformed SNI extension.
    #[test]
    fn parse_server_name_rejects_non_utf8() {
        // host_name with a lone 0xFF byte (invalid UTF-8).
        let mut body = Vec::new();
        body.extend_from_slice(&4u16.to_be_bytes()); // list length
        body.push(0); // host_name
        body.extend_from_slice(&1u16.to_be_bytes());
        body.push(0xFF);
        assert_eq!(
            parse_server_name(&body),
            Err(part(Field::HostName, R::NotUtf8))
        );
    }
}
