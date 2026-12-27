//! Typed construction and parsing of the handshake extensions we use.
//!
//! Extensions travel through the codec as raw `(ExtensionType, Vec<u8>)` pairs
//! ([`RawExtension`](super::RawExtension)); these helpers build and interpret
//! the bodies of the specific extensions a TLS 1.3 handshake needs.

use super::{
    ExtensionType, NamedGroup, RawExtension, ReadCursor, SignatureScheme, put_u8, put_u16,
    with_len_u8, with_len_u16, with_len_u24,
};
use crate::tls::{Error, ProtocolVersion};
use alloc::vec::Vec;

/// `CertificateStatusType` for one OCSP response (RFC 6066 §8).
const OCSP: u8 = 1;

/// The TLS 1.3 messages in which a server sends extensions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ServerMessage {
    ServerHello,
    HelloRetryRequest,
    EncryptedExtensions,
    Certificate,
    CertificateRequest,
    NewSessionTicket,
}

/// Where a TLS 1.3 server may send an extension (the table of RFC 8446 §4.2,
/// and the RFCs that added to it), or `None` for one we do not know. The TLS
/// registry also lists `server_name` for `CertificateRequest`: that is for the
/// exported authenticators of RFC 9261, not for a handshake.
fn places(ty: ExtensionType) -> Option<&'static [ServerMessage]> {
    use ServerMessage::*;
    Some(match ty {
        ExtensionType::KEY_SHARE | ExtensionType::SUPPORTED_VERSIONS => {
            &[ServerHello, HelloRetryRequest]
        }
        ExtensionType::PRE_SHARED_KEY => &[ServerHello],
        ExtensionType::COOKIE => &[HelloRetryRequest],
        ExtensionType::ENCRYPTED_CLIENT_HELLO => &[HelloRetryRequest, EncryptedExtensions],
        ExtensionType::SERVER_NAME
        | ExtensionType::SUPPORTED_GROUPS
        | ExtensionType::ALPN
        | ExtensionType::RECORD_SIZE_LIMIT
        // Raw public keys (RFC 7250), which nothing here offers or answers.
        | ExtensionType::CLIENT_CERTIFICATE_TYPE
        | ExtensionType::SERVER_CERTIFICATE_TYPE => &[EncryptedExtensions],
        ExtensionType::EARLY_DATA => &[EncryptedExtensions, NewSessionTicket],
        ExtensionType::STATUS_REQUEST => &[Certificate, CertificateRequest],
        ExtensionType::STAPLED_CRL => &[Certificate],
        ExtensionType::SIGNATURE_ALGORITHMS
        | ExtensionType::SIGNATURE_ALGORITHMS_CERT
        | ExtensionType::COMPRESS_CERTIFICATE => &[CertificateRequest],
        ExtensionType::PSK_KEY_EXCHANGE_MODES
        | ExtensionType::PADDING
        | ExtensionType::EC_POINT_FORMATS
        | ExtensionType::EXTENDED_MASTER_SECRET
        | ExtensionType::SESSION_TICKET
        | ExtensionType::RENEGOTIATION_INFO
        | ExtensionType::ECH_OUTER_EXTENSIONS => &[],
        _ => return None,
    })
}

/// Judges an extension with which a server answers our ClientHello, whose
/// extensions are `offered`. RFC 8446 §4.2: one we did not send is
/// `unsupported_extension` (the cookie of a HelloRetryRequest is the
/// exception), and one that has no place in `message` is `illegal_parameter`.
/// Where both hold, the first is reported.
pub(crate) fn check_response(
    ty: ExtensionType,
    offered: &[ExtensionType],
    message: ServerMessage,
) -> Result<(), Error> {
    let unasked = ty == ExtensionType::COOKIE && message == ServerMessage::HelloRetryRequest;
    if !unasked && !offered.contains(&ty) {
        return Err(Error::UnsupportedExtension);
    }
    if places(ty).is_some_and(|places| places.contains(&message)) {
        Ok(())
    } else {
        Err(Error::IllegalParameter)
    }
}

/// Judges an extension a server sends on its own account, in a
/// `CertificateRequest` or a `NewSessionTicket`. An unknown one is ignored
/// (RFC 8446 §4.3.2, §4.6.1), and so is our stapled CRL: there the private code
/// point can be another program's. One we know that has no place in `message`
/// is `illegal_parameter` (§4.2).
pub(crate) fn check_request(ty: ExtensionType, message: ServerMessage) -> Result<(), Error> {
    match places(ty) {
        Some(places) if ty != ExtensionType::STAPLED_CRL && !places.contains(&message) => {
            Err(Error::IllegalParameter)
        }
        _ => Ok(()),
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

/// Parses the server's selected version from a ServerHello `supported_versions`
/// (a bare `u16`).
pub(crate) fn parse_selected_version(body: &[u8]) -> Result<ProtocolVersion, Error> {
    let mut c = ReadCursor::new(body);
    let v = c.u16()?;
    c.expect_empty()?;
    Ok(ProtocolVersion::from_u16(v))
}

/// `supported_groups` listing the given groups.
pub(crate) fn supported_groups_list(groups: &[NamedGroup]) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |b| {
        for g in groups {
            put_u16(b, g.0);
        }
    });
    (ExtensionType::SUPPORTED_GROUPS, body)
}

/// Parses a `supported_groups` body into the advertised group list.
/// Unknown codepoints are preserved (the caller filters by membership).
pub(crate) fn parse_supported_groups(body: &[u8]) -> Result<Vec<NamedGroup>, Error> {
    let mut outer = ReadCursor::new(body);
    let list = outer.vec_u16()?;
    if list.is_empty() {
        return Err(Error::Decode);
    }
    outer.expect_empty()?;
    let mut c = ReadCursor::new(list);
    let mut out = Vec::new();
    while !c.is_empty() {
        out.push(NamedGroup(c.u16()?));
    }
    Ok(out)
}

/// `signature_algorithms_cert` listing `schemes`, in order. The list may not be empty
/// (RFC 8446 §4.2.3). If nothing in a chain is permitted, as with a pinned leaf, there
/// is no extension, and the peer goes by the list for handshakes.
pub(crate) fn certificate_schemes(schemes: &[SignatureScheme]) -> Option<RawExtension> {
    (!schemes.is_empty()).then(|| {
        (
            ExtensionType::SIGNATURE_ALGORITHMS_CERT,
            signature_algorithms_list(schemes).1,
        )
    })
}

/// The TLS 1.3 handshake schemes of the default policy.
#[cfg(test)]
pub(crate) fn signature_algorithms() -> RawExtension {
    let request = crate::tls::plan::CertificateRequestPlan::new(
        crate::tls::ProtocolVersion::TLSv1_3,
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
            put_u16(b, s.0);
        }
    });
    (ExtensionType::SIGNATURE_ALGORITHMS, body)
}

/// `application_layer_protocol_negotiation` (RFC 7301): a list of
/// `ProtocolName` byte strings (e.g. `b"h2"`, `b"http/1.1"`).
pub(crate) fn alpn_protocols(protocols: &[&[u8]]) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |list| {
        for proto in protocols {
            with_len_u8(list, |b| b.extend_from_slice(proto));
        }
    });
    (ExtensionType::ALPN, body)
}

/// Encodes caller-configured ALPN names after checking the wire lengths.
pub(crate) fn try_alpn_protocols(protocols: &[&[u8]]) -> Result<RawExtension, Error> {
    let mut remaining = usize::from(u16::MAX) - 2;
    for proto in protocols {
        if proto.is_empty() || proto.len() > usize::from(u8::MAX) {
            return Err(Error::Internal(crate::tls::InternalFault::AlpnNameLength));
        }
        remaining = remaining
            .checked_sub(1 + proto.len())
            .ok_or(Error::Internal(crate::tls::InternalFault::AlpnListLength))?;
    }
    Ok(alpn_protocols(protocols))
}

/// Whether each of `protocols` can be named in an ALPN extension (RFC 7301 section 3.1).
pub(crate) fn alpn_names(protocols: &[Vec<u8>]) -> bool {
    let named = |p: &Vec<u8>| (1..=usize::from(u8::MAX)).contains(&p.len());
    protocols.iter().all(named)
}

/// Whether every hello of a client can offer `protocols` whatever else it has to say, which is
/// 49151 bytes with one for the length of each. Its extensions
/// have 16 bits for their length (RFC 8446 section 4.1.2). A cookie of the server's can be
/// among them, and the rest, with the longest name and every key share, is far below
/// 8 KiB.
pub(crate) fn alpn_fits(protocols: &[Vec<u8>]) -> bool {
    let size = protocols.iter().map(|p| 1 + p.len());
    size.fold(0, usize::saturating_add) <= crate::tls::limits::MAX_ALPN_BYTES
}

/// Parses an ALPN extension body. Returns the list of protocol names.
pub(crate) fn parse_alpn(body: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut outer = ReadCursor::new(body);
    let list = outer.vec_u16()?;
    if list.is_empty() {
        return Err(Error::Decode);
    }
    outer.expect_empty()?;
    let mut c = ReadCursor::new(list);
    let mut out = Vec::new();
    while !c.is_empty() {
        let p = c.vec_u8()?;
        if p.is_empty() {
            return Err(Error::Decode);
        }
        out.push(p.to_vec());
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

/// Parses an `ec_point_formats` extension body into the list of point-format
/// bytes the peer supports.
pub(crate) fn parse_ec_point_formats(body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut c = ReadCursor::new(body);
    let list = c.vec_u8()?;
    c.expect_empty()?;
    Ok(list.to_vec())
}

/// `renegotiation_info` (RFC 5746 §3.2). In TLS 1.2 a fresh handshake carries
/// an empty `renegotiated_connection` field (one u8 zero), which advertises
/// support for secure renegotiation; the server's echo is empty too.
pub(crate) fn renegotiation_info_empty() -> RawExtension {
    (ExtensionType::RENEGOTIATION_INFO, alloc::vec![0])
}

/// Parses a `renegotiation_info` body, returning the embedded
/// `renegotiated_connection` bytes. Only the empty value of an initial
/// handshake is acceptable to the engines.
pub(crate) fn parse_renegotiation_info(body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut c = ReadCursor::new(body);
    let inner = c.vec_u8()?;
    c.expect_empty()?;
    Ok(inner.to_vec())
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

/// RFC 7627 §5.1 - the body of `extended_master_secret` MUST be empty.
/// A non-empty body is a protocol violation; reject with `Decode` so the
/// caller maps it to a `decode_error` alert.
pub(crate) fn parse_extended_master_secret(body: &[u8]) -> Result<(), Error> {
    if !body.is_empty() {
        return Err(Error::Decode);
    }
    Ok(())
}

/// `record_size_limit` (RFC 8449): a single u16 in `64..=2^14+1` advertising
/// the maximum plaintext fragment the peer may send us.
pub(crate) fn record_size_limit(limit: u16) -> RawExtension {
    let mut body = Vec::new();
    put_u16(&mut body, limit);
    (ExtensionType::RECORD_SIZE_LIMIT, body)
}

/// The largest `record_size_limit` a TLS 1.3 endpoint may send: the 2^14
/// plaintext ceiling plus the inner content-type byte (RFC 8449 §4).
#[expect(
    clippy::cast_possible_truncation,
    reason = "the assertion checks it at compile time"
)]
pub(crate) const RECORD_SIZE_LIMIT_MAX: u16 = {
    let limit = crate::tls::limits::MAX_PLAINTEXT_FRAGMENT + 1;
    assert!(limit <= u16::MAX as usize);
    limit as u16
};

/// Parses a `record_size_limit` extension body as received by a **client**.
///
/// RFC 8449 §4: a value below 64 is `illegal_parameter`. A value above the
/// protocol maximum is one the server is forbidden from sending, and a
/// client MAY abort on it - this parser does.
pub(crate) fn parse_record_size_limit(body: &[u8]) -> Result<crate::tls::RecordSizeLimit, Error> {
    crate::tls::RecordSizeLimit::new(parse_record_size_limit_raw(body)?)
        .map_err(|_| Error::IllegalParameter)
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
) -> Result<crate::tls::RecordSizeLimit, Error> {
    crate::tls::RecordSizeLimit::new(parse_record_size_limit_raw(body)?.min(RECORD_SIZE_LIMIT_MAX))
        .map_err(|_| Error::IllegalParameter)
}

fn parse_record_size_limit_raw(body: &[u8]) -> Result<u16, Error> {
    let mut c = ReadCursor::new(body);
    let v = c.u16()?;
    c.expect_empty()?;
    Ok(v)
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
    let mut c = ReadCursor::new(body);
    // RFC 6066 §8 selects the request layout by type. Only OCSP has
    // a layout we can parse and a response we can staple.
    if c.u8()? != OCSP {
        return Ok(false);
    }
    let _responder_id_list = c.vec_u16()?;
    let _request_extensions = c.vec_u16()?;
    c.expect_empty()?;
    Ok(true)
}

/// The request for a stapled CRL in a ClientHello: empty.
pub(crate) fn stapled_crl_request() -> RawExtension {
    (ExtensionType::STAPLED_CRL, Vec::new())
}

/// Whether the leaf's extensions fit their `u16` length with these staples:
/// four bytes of header each, and four of `CertificateStatus` around the OCSP
/// response.
pub(crate) fn staples_fit(ocsp: Option<&[u8]>, crl: Option<&[u8]>) -> bool {
    let block = |staple: Option<&[u8]>, framing: usize| {
        staple.map_or(0, |der| der.len().saturating_add(framing))
    };
    block(ocsp, 8).saturating_add(block(crl, 4)) <= usize::from(u16::MAX)
}

/// The same for TLS 1.2, which has a message for an OCSP response, with a type before it, and
/// 24 bits for either length.
pub(crate) fn status_fits(ocsp: Option<&[u8]>) -> bool {
    ocsp.is_none_or(|der| der.len() < (1 << 24) - 4)
}

/// `status_request` for a TLS 1.2 ServerHello (RFC 6066 §8): an empty body
/// signals that the server will follow with a `CertificateStatus` handshake
/// message after `Certificate`.
pub(crate) fn status_request_sh_ack() -> RawExtension {
    (ExtensionType::STATUS_REQUEST, Vec::new())
}

/// Parses a TLS 1.2 ServerHello-side `status_request` extension. RFC 6066
/// §8: the body MUST be empty.
pub(crate) fn parse_status_request_sh_ack(body: &[u8]) -> Result<(), Error> {
    if body.is_empty() {
        Ok(())
    } else {
        Err(Error::Decode)
    }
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
/// `illegal_parameter`: we ask for no other.
pub(crate) fn parse_certificate_status(body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut c = ReadCursor::new(body);
    let status_type = c.u8()?;
    if status_type != OCSP {
        return Err(Error::IllegalParameter);
    }
    let ocsp = c.vec_u24()?.to_vec();
    c.expect_empty()?;
    // Per RFC 6066 §8 the OCSPResponse field is `<1..2^24-1>`; a zero-length
    // staple is a protocol violation we reject outright.
    if ocsp.is_empty() {
        return Err(Error::Decode);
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
    let mut outer = ReadCursor::new(body);
    let list = outer.vec_u16()?;
    outer.expect_empty()?;
    if list.is_empty() {
        // RFC 6066 forbids the empty list; reject explicitly rather than
        // silently returning None.
        return Err(Error::Decode);
    }
    let mut c = ReadCursor::new(list);
    let mut seen = [false; 256];
    let mut host = None;
    while !c.is_empty() {
        let name_type = c.u8()?;
        let name = c.vec_u16()?;
        // The form of an entry comes before what it says beside the others.
        if name_type == 0 && name.is_empty() {
            return Err(Error::Decode);
        }
        if core::mem::replace(&mut seen[usize::from(name_type)], true) {
            return Err(Error::IllegalParameter);
        }
        if name_type == 0 {
            // host_name. RFC 6066 §3 says trailing-dot and IP literals are
            // invalid here - leave that policy to higher layers; we only
            // confirm the bytes form a valid UTF-8 string.
            let s = core::str::from_utf8(name).map_err(|_| Error::Decode)?;
            host = Some(s.into());
        }
        // Unknown name_type - skip per RFC 6066 §3.
    }
    Ok(host)
}

/// `key_share` for a ClientHello: a list of offered group/public-key entries.
pub(crate) fn client_key_shares(shares: &[(NamedGroup, Vec<u8>)]) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |list| {
        for (group, key) in shares {
            encode_key_share_entry(list, *group, key);
        }
    });
    (ExtensionType::KEY_SHARE, body)
}

/// `key_share` for a ServerHello: a single selected group/public-key entry.
pub(crate) fn server_key_share(group: NamedGroup, public_key: &[u8]) -> RawExtension {
    let mut body = Vec::new();
    encode_key_share_entry(&mut body, group, public_key);
    (ExtensionType::KEY_SHARE, body)
}

/// `key_share` for a HelloRetryRequest: just the `selected_group` u16
/// (RFC 8446 §4.2.8), no public key. The client is being asked to redo
/// CH with a share for this group.
pub(crate) fn hrr_key_share(group: NamedGroup) -> RawExtension {
    let mut body = Vec::new();
    put_u16(&mut body, group.0);
    (ExtensionType::KEY_SHARE, body)
}

fn encode_key_share_entry(out: &mut Vec<u8>, group: NamedGroup, public_key: &[u8]) {
    put_u16(out, group.0);
    with_len_u16(out, |b| b.extend_from_slice(public_key));
}

/// Parses a ServerHello `key_share` (a single `KeyShareEntry`).
pub(crate) fn parse_server_key_share(body: &[u8]) -> Result<(NamedGroup, Vec<u8>), Error> {
    let mut c = ReadCursor::new(body);
    let group = NamedGroup(c.u16()?);
    let key = c.vec_u16()?.to_vec();
    if key.is_empty() {
        return Err(Error::Decode);
    }
    c.expect_empty()?;
    Ok((group, key))
}

/// Parses a HelloRetryRequest `key_share` (just a `selected_group` u16).
pub(crate) fn parse_hrr_key_share(body: &[u8]) -> Result<NamedGroup, Error> {
    let mut c = ReadCursor::new(body);
    let group = NamedGroup(c.u16()?);
    c.expect_empty()?;
    Ok(group)
}

/// Parses a ClientHello `key_share` (a list of `KeyShareEntry`).
pub(crate) fn parse_client_key_shares(body: &[u8]) -> Result<Vec<(NamedGroup, Vec<u8>)>, Error> {
    let mut outer = ReadCursor::new(body);
    let list = outer.vec_u16()?;
    outer.expect_empty()?;
    let mut c = ReadCursor::new(list);
    let mut shares = Vec::new();
    while !c.is_empty() {
        let group = NamedGroup(c.u16()?);
        let key = c.vec_u16()?.to_vec();
        if key.is_empty() {
            return Err(Error::Decode);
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

/// Parses a ClientHello `signature_algorithms` into a scheme list.
pub(crate) fn parse_signature_algorithms(body: &[u8]) -> Result<Vec<SignatureScheme>, Error> {
    let mut outer = ReadCursor::new(body);
    let list = outer.vec_u16()?;
    if list.is_empty() {
        return Err(Error::Decode);
    }
    outer.expect_empty()?;
    let mut c = ReadCursor::new(list);
    let mut out = Vec::new();
    while !c.is_empty() {
        out.push(SignatureScheme(c.u16()?));
    }
    Ok(out)
}

/// Keep unknown versions and check the entire list even after a match.
pub(super) fn parse_client_versions(body: &[u8]) -> Result<Vec<ProtocolVersion>, Error> {
    let mut outer = ReadCursor::new(body);
    let list = outer.vec_u8()?;
    outer.expect_empty()?;
    if list.is_empty() || !list.len().is_multiple_of(2) {
        return Err(Error::Decode);
    }
    Ok(list
        .as_chunks::<2>()
        .0
        .iter()
        .map(|v| ProtocolVersion::from_u16(u16::from_be_bytes(*v)))
        .collect())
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
    let mut c = ReadCursor::new(body);
    let list = c.vec_u8()?;
    c.expect_empty()?;
    if list.is_empty() {
        return Err(Error::Decode);
    }
    Ok(list.to_vec())
}

/// The bytes a PSK binder may have, `PskBinderEntry<32..255>` (RFC 8446
/// §4.2.11). Which of them fits the hash of a PSK is for a server that uses one.
const PSK_BINDER_MIN: usize = 32;

/// Checks the `pre_shared_key` of a ClientHello, which this server never
/// selects from, and gives back what a second ClientHello has to repeat: each
/// identity, with the length of its binder. That length tells which hash its
/// PSK goes with. Ages and binders change between the two hellos and are not
/// kept.
pub(crate) fn check_client_pre_shared_key(body: &[u8]) -> Result<Vec<(Vec<u8>, usize)>, Error> {
    let mut c = ReadCursor::new(body);
    let mut identities = ReadCursor::new(c.vec_u16()?);
    let mut binders = ReadCursor::new(c.vec_u16()?);
    c.expect_empty()?;
    if identities.is_empty() || binders.is_empty() {
        return Err(Error::Decode);
    }
    let mut offered = Vec::new();
    while !identities.is_empty() {
        let identity = identities.vec_u16()?;
        let _obfuscated_ticket_age = identities.u32()?;
        if identity.is_empty() {
            return Err(Error::Decode);
        }
        offered.push((identity.to_vec(), 0));
    }
    let mut count = 0;
    while !binders.is_empty() {
        let len = binders.vec_u8()?.len();
        if len < PSK_BINDER_MIN {
            return Err(Error::Decode);
        }
        if let Some(entry) = offered.get_mut(count) {
            entry.1 = len;
        }
        count += 1;
    }
    // Both lists are well-formed here, but they contradict each other.
    if count != offered.len() {
        return Err(Error::IllegalParameter);
    }
    Ok(offered)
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

    #[test]
    fn own_names_fit_their_wire_lengths() {
        use crate::tls::InternalFault as I;
        for name in [&[][..], &[0; 256]] {
            assert_eq!(
                try_alpn_protocols(&[name]),
                Err(Error::Internal(I::AlpnNameLength))
            );
        }
        let mut names = alloc::vec![&[0;255][..];255];
        names.push(&[0; 252]);
        assert!(try_alpn_protocols(&names).is_ok());
        names.push(b"x");
        names.push(b"");
        assert_eq!(
            try_alpn_protocols(&names),
            Err(Error::Internal(I::AlpnListLength))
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
        assert_eq!(parse_status_request(&[]), Err(Error::Decode));
        assert_eq!(parse_status_request(&[OCSP, 0]), Err(Error::Decode));
        assert_eq!(parse_status_request(&[OCSP, 0, 0, 0, 0]), Ok(true));
        assert_eq!(parse_status_request(&[99, 1, 2]), Ok(false));
    }

    #[test]
    fn empty_protocol_name_is_a_length_error() {
        assert_eq!(parse_alpn(&[0, 1, 0]), Err(Error::Decode));
    }

    /// An offer that is never looked up is still held to its form (RFC 8446
    /// §4.2.11). Binders fit hashes this crate has no suite for as well.
    #[test]
    fn offered_psks_are_checked_and_not_judged() {
        let good = client_pre_shared_key(&[(b"a", 32), (b"bc", 48), (b"d", 64), (b"e", 255)]).1;
        assert_eq!(
            check_client_pre_shared_key(&good).unwrap(),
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
        for (body, expected) in [
            (mixed_psk_lists(&one, &two), Error::IllegalParameter),
            (mixed_psk_lists(&two, &one), Error::IllegalParameter),
            (client_pre_shared_key(&[(b"a", 31)]).1, Error::Decode),
            (client_pre_shared_key(&[(b"", 32)]).1, Error::Decode),
            (client_pre_shared_key(&[]).1, Error::Decode),
            (one[..one.len() - 1].to_vec(), Error::Decode),
            (trailing, Error::Decode),
            (Vec::new(), Error::Decode),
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
        for body in [&[0][..], &[2, 1], &[1, 1, 1], &[]] {
            assert_eq!(parse_psk_key_exchange_modes(body), Err(Error::Decode));
        }
    }

    #[test]
    fn client_versions_preserve_unknowns_and_check_the_entire_vector() {
        use ProtocolVersion::{TLSv1_2, TLSv1_3, Unknown};
        assert_eq!(
            parse_client_versions(&[6, 3, 4, 0xaa, 0xaa, 3, 3]).unwrap(),
            [TLSv1_3, Unknown(0xaaaa), TLSv1_2]
        );
        // RFC 8446 §4.2.1. Repeats survive decoding in wire order.
        assert_eq!(
            parse_client_versions(&[4, 3, 4, 3, 4]).unwrap(),
            [TLSv1_3, TLSv1_3]
        );
        for body in [&[0][..], &[2, 3, 4, 0], &[3, 3, 4, 0], &[4, 3, 4]] {
            assert_eq!(parse_client_versions(body), Err(Error::Decode));
        }
    }

    /// RFC 8449 §4: both parsers refuse a limit below 64; above the protocol
    /// maximum the client-side parser aborts (a MAY the client takes) while
    /// the server-side one clamps (a MUST NOT enforce for servers).
    #[test]
    fn record_size_limit_bounds_per_role() {
        let body = |v: u16| v.to_be_bytes().to_vec();
        assert!(matches!(
            parse_record_size_limit(&body(63)),
            Err(Error::IllegalParameter)
        ));
        assert!(matches!(
            parse_record_size_limit_server(&body(63)),
            Err(Error::IllegalParameter)
        ));
        assert_eq!(parse_record_size_limit(&body(64)).unwrap().bytes(), 64);
        assert_eq!(
            parse_record_size_limit(&body(RECORD_SIZE_LIMIT_MAX))
                .unwrap()
                .bytes(),
            RECORD_SIZE_LIMIT_MAX
        );
        assert!(matches!(
            parse_record_size_limit(&body(RECORD_SIZE_LIMIT_MAX + 1)),
            Err(Error::IllegalParameter)
        ));
        assert_eq!(
            parse_record_size_limit_server(&body(RECORD_SIZE_LIMIT_MAX + 1))
                .unwrap()
                .bytes(),
            RECORD_SIZE_LIMIT_MAX
        );
        assert_eq!(
            parse_record_size_limit_server(&body(0xFFFF))
                .unwrap()
                .bytes(),
            RECORD_SIZE_LIMIT_MAX
        );
        // Trailing bytes are a malformed extension either way.
        assert!(parse_record_size_limit_server(&[0x40, 0x00, 0x00]).is_err());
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
        assert!(parse_server_name(&body).is_err());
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
        assert!(parse_server_name(&body).is_err());
    }
}
