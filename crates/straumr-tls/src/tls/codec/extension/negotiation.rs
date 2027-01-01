//! What the two sides settle beside the groups and the signatures: the version, the cookie of a
//! retry, and the extensions of TLS 1.2 that only say that a side has something.

use super::{ExtensionType, parse_u16};
use crate::tls::codec::{Cursor, RawExtension, VersionCode, put_u16, with_len_u8};
use crate::tls::error::Error;
use crate::tls::fault::{FormRule, HandshakeMessage as Message, ProtocolFault};
use crate::version::ProtocolVersion;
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

/// `supported_versions` for a ServerHello: the bare selected version.
pub(crate) fn server_supported_versions() -> RawExtension {
    let mut body = Vec::new();
    put_u16(&mut body, ProtocolVersion::TLSv1_3.as_u16());
    (ExtensionType::SUPPORTED_VERSIONS, body)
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

/// Keep unknown versions and check the entire list even after a match.
pub(in crate::tls::codec) fn parse_client_versions(body: &[u8]) -> Result<Vec<VersionCode>, Error> {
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
        out.push(VersionCode::from_u16(c.u16(place)?));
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

#[cfg(test)]
mod tests {
    use super::super::tests::form;
    use super::*;
    use FormRule as R;

    #[test]
    fn client_versions_preserve_unknowns_and_check_the_entire_vector() {
        use ProtocolVersion::{TLSv1_2, TLSv1_3};
        assert_eq!(
            parse_client_versions(&[6, 3, 4, 0xaa, 0xaa, 3, 3]).unwrap(),
            [
                TLSv1_3.into(),
                VersionCode::from_u16(0xaaaa),
                TLSv1_2.into()
            ]
        );
        // RFC 8446 §4.2.1. Repeats survive decoding in wire order.
        assert_eq!(
            parse_client_versions(&[4, 3, 4, 3, 4]).unwrap(),
            [VersionCode::from(TLSv1_3); 2]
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
}
