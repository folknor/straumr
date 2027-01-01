//! Typed construction and parsing of the handshake extensions we use, by what they are about.
//!
//! Extensions travel through the codec as raw `(ExtensionType, Vec<u8>)` pairs
//! ([`RawExtension`](super::RawExtension)). These helpers build and interpret the bodies of those
//! that a handshake needs. Where one may be, and which of them each reader takes, is here.

use super::{Cursor, ExtensionType, RawExtension};
use crate::tls::error::Error;
use crate::tls::fault::{
    ExtensionRule, FormRule, HandshakeMessage as Message, Place, ProtocolFault,
};
use alloc::vec::Vec;

mod alpn;
mod groups;
mod names;
mod negotiation;
mod psk;
mod record_limit;
mod signatures;
mod status;

#[cfg(test)]
pub(crate) use alpn::alpn_protocols;
pub(crate) use alpn::{AlpnName, alpn_answer, alpn_list, alpn_list_len, parse_alpn};
#[cfg(test)]
pub(crate) use groups::supported_groups_list;
pub(crate) use groups::{
    client_key_shares, hrr_key_share, local_groups, parse_client_key_shares, parse_hrr_key_share,
    parse_server_key_share, parse_supported_groups, server_key_share,
};
pub use names::OfferedName;
#[cfg(test)]
pub(crate) use names::server_name;
pub(crate) use names::{parse_server_name, try_server_name};
pub(super) use negotiation::parse_client_versions;
pub(crate) use negotiation::{
    check_ec_point_formats, check_empty, check_renegotiation_info, client_supported_versions,
    client_supported_versions_with_tls12, ec_point_formats, extended_master_secret_empty,
    parse_selected_version, renegotiation_info_empty, retry_cookie, server_supported_versions,
};
pub(crate) use psk::{PskIdentity, check_client_pre_shared_key, parse_psk_key_exchange_modes};
#[cfg(test)]
pub(crate) use psk::{client_pre_shared_key, mixed_psk_lists, psk_key_exchange_modes};
#[cfg(test)]
pub(crate) use record_limit::test_record_limit;
pub(crate) use record_limit::{
    parse_record_size_limit, parse_record_size_limit_server, record_size_limit,
};
#[cfg(test)]
pub(crate) use signatures::signature_algorithms;
pub(crate) use signatures::{
    certificate_schemes, parse_signature_algorithms, signature_algorithms_list,
};
pub(crate) use status::{
    certificate_status_len, certificate_status_ocsp, leaf_staples_len, parse_certificate_status,
    parse_status_request, stapled_crl_request, status_request_ocsp, status_request_sh_ack,
};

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

/// Finds the first extension of `ty` in a list.
pub(crate) fn find(exts: &[RawExtension], ty: ExtensionType) -> Option<&[u8]> {
    exts.iter()
        .find(|(t, _)| *t == ty)
        .map(|(_, v)| v.as_slice())
}

#[cfg(test)]
mod tests {
    use super::status::OCSP;
    use super::*;
    use crate::tls::codec::with_len_u16;
    use crate::tls::fault::HandshakeField as Field;
    use FormRule as R;

    /// What is wrong with the form of an extension of the ClientHello.
    pub(super) fn form(ty: ExtensionType, rule: FormRule) -> Error {
        Message::ClientHello.extension(ty).breaks(rule)
    }

    /// The same for a part of it that has a name.
    pub(super) fn part(field: Field, rule: FormRule) -> Error {
        Message::ClientHello.field(field).breaks(rule)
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
}
