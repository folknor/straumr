//! `signature_algorithms` and `signature_algorithms_cert` (RFC 8446 section 4.2.3).

use super::{ExtensionType, parse_u16_list};
use crate::signature_registry::SignatureScheme;
use crate::tls::codec::{RawExtension, put_u16, with_len_u16};
use crate::tls::error::Error;
use crate::tls::fault::Place;
use alloc::vec::Vec;

/// `signature_algorithms_cert` listing `schemes`, in order. The list may not be empty
/// (RFC 8446 §4.2.3). If nothing in a chain is permitted, as with a pinned leaf, there
/// is no extension, and the peer goes by the list for handshakes.
pub(crate) fn certificate_schemes(advice: Option<&[SignatureScheme]>) -> Option<RawExtension> {
    advice.map(|schemes| {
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
        &straumr_pki::IssuerPolicy::default(),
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
