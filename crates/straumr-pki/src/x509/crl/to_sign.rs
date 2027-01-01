//! The `TBSCertList` as it is written.
use super::{RevocationReason, RevokedCertificate, SortedSerial, sort_distinct};
use crate::x509::extension::encode_extensions;
use crate::x509::fault::TimeField;
use crate::x509::{Error, Extension, NameRef, Time, oid};
use alloc::vec::Vec;
use straumr_crypto::der::{OidBuf, encode_context, encode_integer, encode_sequence};

pub(super) fn crl_reason_extension(reason: RevocationReason) -> Extension {
    Extension {
        oid: OidBuf::from_static(oid::CRL_REASON_CODE),
        critical: false,
        value: reason.to_der(),
    }
}

/// Encodes one row of `revokedCertificates`.
fn encode_revoked(entry: &RevokedCertificate) -> Result<Vec<u8>, Error> {
    let serial = encode_integer(entry.serial.magnitude());
    let rdate = entry
        .revocation_date
        .to_der_choice(TimeField::RevocationDate)?;
    let mut body = Vec::new();
    body.extend_from_slice(&serial);
    body.extend_from_slice(&rdate);
    if let Some(reason) = entry.reason {
        // `crlEntryExtensions ::= Extensions ::= SEQUENCE OF Extension`.
        let ext = crl_reason_extension(reason);
        body.extend_from_slice(&encode_extensions(&[ext]));
    }
    Ok(encode_sequence(&body))
}

/// Encodes the non-critical `cRLNumber` top-level extension carrying the
/// unsigned big-endian `number` as a DER INTEGER.
pub(crate) fn crl_number_extension(number: &[u8]) -> Extension {
    Extension {
        oid: OidBuf::from_static(oid::CRL_NUMBER),
        critical: false,
        value: encode_integer(number),
    }
}

/// Encodes a `TBSCertList`, binding the inner and outer signature identifiers.
pub(crate) fn encode_tbs_cert_list(
    issuer_der: NameRef<'_>,
    this_update: &Time,
    next_update: Option<&Time>,
    entries: &[RevokedCertificate],
    extensions: &[Extension],
    algorithm: crate::x509::SignatureAlgorithm,
) -> Result<crate::x509::Tbs<super::CertificateRevocationList>, Error> {
    crate::x509::Tbs::encode(algorithm, |algid| {
        // A serial listed twice makes a CRL no parser here accepts: refused
        // before anything is signed.
        let serials = entries.iter().map(|e| e.serial.magnitude());
        sort_distinct(serials.map(|s| (SortedSerial::new(s), ())).collect())?;
        let mut body = Vec::new();
        // version = v2 (1) - required when extensions or v2 fields are present.
        body.extend_from_slice(&encode_integer(&[1]));
        body.extend_from_slice(algid);
        body.extend_from_slice(issuer_der.as_bytes());
        body.extend_from_slice(&this_update.to_der_choice(TimeField::ThisUpdate)?);
        if let Some(n) = next_update {
            body.extend_from_slice(&n.to_der_choice(TimeField::NextUpdate)?);
        }
        if !entries.is_empty() {
            let mut list = Vec::new();
            for e in entries {
                list.extend_from_slice(&encode_revoked(e)?);
            }
            body.extend_from_slice(&encode_sequence(&list));
        }
        // `crlExtensions [0] EXPLICIT Extensions OPTIONAL`.
        if !extensions.is_empty() {
            let exts = encode_extensions(extensions);
            body.extend_from_slice(&encode_context::<0>(&exts));
        }
        Ok(encode_sequence(&body))
    })
}
