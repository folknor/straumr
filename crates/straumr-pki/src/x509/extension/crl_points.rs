//! `cRLDistributionPoints` (RFC 5280 §4.2.1.13). Nobody here fetches a list, so nobody reads them.
use super::{Extension, Kind};
use crate::x509::general_name::{GeneralNameForm, ia5_name};
use crate::x509::{Error, Fault};
use alloc::vec::Vec;
use straumr_crypto::der::{OidBuf, encode_context, encode_sequence, encode_tlv, tag};

/// `cRLDistributionPoints` (RFC 5280 §4.2.1.13). Non-critical.
///
/// Each URL becomes a `DistributionPoint` with the URI carried as a
/// `fullName [0]` `GeneralName::uniformResourceIdentifier`.
///
/// # Errors
///
/// Requires at least one URL. Each must be nonblank printable ASCII.
/// URL syntax is up to the caller.
pub fn crl_distribution_points(urls: &[&str]) -> Result<Extension, Error> {
    if urls.is_empty() {
        return Err(Error::Malformed(Fault::EmptyDistributionPoints));
    }
    let mut body = Vec::new();
    for url in urls {
        let text =
            ia5_name(url.as_bytes()).ok_or(Error::Malformed(Fault::DistributionPointText))?;
        if text.trim().is_empty() {
            return Err(Error::Malformed(Fault::DistributionPointBlank));
        }
        // GeneralName::uniformResourceIdentifier [6] IA5String → tag 0x86.
        let gn = encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<{ GeneralNameForm::Uri as u8 }>(),
            url.as_bytes(),
        );
        // DistributionPointName ::= CHOICE { fullName [0] GeneralNames, ... }
        // [0] IMPLICIT GeneralNames → constructed context tag 0xA0.
        let dpn = encode_tlv(tag::Tag::context::<0>(), &gn);
        // DistributionPoint ::= SEQUENCE {
        //   distributionPoint [0] DistributionPointName OPTIONAL,
        //   reasons [1] ReasonFlags OPTIONAL,
        //   cRLIssuer [2] GeneralNames OPTIONAL }
        // We emit only distributionPoint, wrapped in [0] EXPLICIT.
        let dp_inner = encode_context::<0>(&dpn);
        body.extend_from_slice(&encode_sequence(&dp_inner));
    }
    Ok(Extension {
        oid: OidBuf::from_static(Kind::DistributionPoints.oid()),
        critical: Kind::DistributionPoints.write_critical(),
        value: encode_sequence(&body),
    })
}
