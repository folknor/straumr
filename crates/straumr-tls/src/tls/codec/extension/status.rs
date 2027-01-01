//! What is stapled to a certificate: `status_request` (RFC 6066 section 8) and the CRL of this
//! crate's own extension.

use super::ExtensionType;
use crate::tls::codec::{Cursor, RawExtension, put_u8, with_len_u16, with_len_u24};
use crate::tls::error::Error;
use crate::tls::fault::{
    FormRule, HandshakeField as Field, HandshakeMessage as Message, Place, ProtocolFault,
};
use alloc::vec::Vec;

/// `CertificateStatusType` for one OCSP response (RFC 6066 §8).
pub(super) const OCSP: u8 = 1;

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

/// How long [`certificate_status_ocsp`] is for `ocsp`, with the type and the 24 bits of a length
/// before the response.
pub(crate) fn certificate_status_len(ocsp: &[u8]) -> usize {
    ocsp.len().saturating_add(4)
}

/// How long the extensions of a leaf with these staples are in a `Certificate` of TLS 1.3, without
/// the two bytes that say so. Each of them has four bytes before its body.
pub(crate) fn leaf_staples_len(ocsp: Option<&[u8]>, crl: Option<&[u8]>) -> usize {
    let extension = |body: Option<usize>| body.map_or(0, |length| length.saturating_add(4));
    extension(ocsp.map(certificate_status_len)).saturating_add(extension(crl.map(<[u8]>::len)))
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

#[cfg(test)]
mod tests {
    use super::super::tests::{form, part};
    use super::*;
    use FormRule as R;

    #[test]
    fn the_length_of_staples_is_told_without_encoding_them() {
        let (ocsp, crl) = (&[1_u8; 300][..], &[2_u8; 70][..]);
        assert_eq!(
            certificate_status_len(ocsp),
            certificate_status_ocsp(ocsp).len()
        );
        for (ocsp, crl) in [
            (None, None),
            (Some(ocsp), None),
            (None, Some(crl)),
            (Some(ocsp), Some(crl)),
        ] {
            let status =
                ocsp.map(|der| (ExtensionType::STATUS_REQUEST, certificate_status_ocsp(der)));
            let stapled = crl.map(|der| (ExtensionType::STAPLED_CRL, der.to_vec()));
            let extensions: Vec<_> = status.into_iter().chain(stapled).collect();
            let mut block = Vec::new();
            crate::tls::codec::handshake::encode_extensions(&mut block, &extensions);
            assert_eq!(2 + leaf_staples_len(ocsp, crl), block.len());
        }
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
}
