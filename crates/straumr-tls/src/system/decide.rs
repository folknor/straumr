//! What to make of an answer from Windows. No system calls, so that all of it
//! is tested on any host.
use super::Extra;
use crate::tls::AlertDescription;
use alloc::vec::Vec;

/// Values from winerror.h. `windows.rs` compares them with the real ones.
pub(super) mod code {
    pub const EXPIRED: u32 = 0x800B_0101;
    pub const VALIDITY_NESTING: u32 = 0x800B_0102;
    pub const WRONG_PURPOSE: u32 = 0x800B_0106;
    pub const UNTRUSTED_ROOT: u32 = 0x800B_0109;
    pub const CHAINING: u32 = 0x800B_010A;
    pub const REVOKED_BY_ISSUER: u32 = 0x800B_010C;
    pub const UNTRUSTED_TEST_ROOT: u32 = 0x800B_010D;
    pub const NAME_MISMATCH: u32 = 0x800B_010F;
    pub const WRONG_USAGE: u32 = 0x800B_0110;
    pub const EXPLICIT_DISTRUST: u32 = 0x800B_0111;
    pub const UNTRUSTED_CA: u32 = 0x800B_0112;
    pub const INVALID_NAME: u32 = 0x800B_0114;
    pub const REVOKED: u32 = 0x8009_2010;
    pub const BAD_SIGNATURE: u32 = 0x8009_6004;
    pub const BASIC_CONSTRAINTS: u32 = 0x8009_6019;
    /// The ASN.1 decoder has the codes from here to 0x800933FF.
    pub const ASN1: u32 = 0x8009_3100;
    pub const ASN1_INTERNAL: u32 = 0x8009_3101;
    pub const ASN1_MEMORY: u32 = 0x8009_3106;
}

/// Bits of `CERT_TRUST_STATUS.dwErrorStatus`, compared in the same way.
pub(super) mod trust {
    pub const UNTRUSTED_ROOT: u32 = 0x20;
    pub const REVOCATION_UNKNOWN: u32 = 0x40;
    pub const REVOCATION_OFFLINE: u32 = 0x0100_0000;
}

/// The path Windows chose, and what it thinks of it.
pub(super) struct Report {
    /// `dwError` of the SSL policy.
    pub policy: u32,
    /// Everything found wrong with the path.
    pub status: u32,
    /// Simple chains in the context. More than one means a trust list.
    pub chains: usize,
    /// Certificates on the path, leaf and root included.
    pub length: usize,
    /// DER of the last certificate on the path.
    pub last: Vec<u8>,
}

/// Accept what Windows accepts. A path whose only fault is a root Windows does
/// not know is accepted if the caller supplied that root. `again` applies the
/// SSL policy to the same path once more, this time not minding the root, and
/// has the last word.
pub(super) fn verdict(
    report: &Report,
    extras: &[Extra],
    again: impl FnOnce() -> Result<u32, AlertDescription>,
) -> Result<(), AlertDescription> {
    let forgivable = trust::UNTRUSTED_ROOT | trust::REVOCATION_UNKNOWN | trust::REVOCATION_OFFLINE;
    let supplied = report.policy == code::UNTRUSTED_ROOT
        && report.status & trust::UNTRUSTED_ROOT != 0
        && report.status & !forgivable == 0
        && report.chains == 1
        && extras
            .iter()
            .any(|e| e.der == report.last && (e.issues || report.length == 1));
    match if supplied { again()? } else { report.policy } {
        0 => Ok(()),
        code => Err(alert(code)),
    }
}

/// The alert for a refusal by the SSL policy.
pub(super) fn alert(code: u32) -> AlertDescription {
    match code {
        code::EXPIRED | code::VALIDITY_NESTING => AlertDescription::CertificateExpired,
        code::REVOKED | code::REVOKED_BY_ISSUER => AlertDescription::CERTIFICATE_REVOKED,
        code::UNTRUSTED_ROOT | code::UNTRUSTED_TEST_ROOT | code::UNTRUSTED_CA | code::CHAINING => {
            AlertDescription::UNKNOWN_CA
        }
        code::WRONG_USAGE | code::WRONG_PURPOSE => AlertDescription::UnsupportedCertificate,
        code::NAME_MISMATCH
        | code::INVALID_NAME
        | code::EXPLICIT_DISTRUST
        | code::BAD_SIGNATURE
        | code::BASIC_CONSTRAINTS => AlertDescription::BadCertificate,
        _ => AlertDescription::CertificateUnknown,
    }
}

/// Whether a certificate was turned down for its encoding, as opposed to the
/// call having failed.
pub(super) fn malformed(code: u32) -> bool {
    (code::ASN1..=0x8009_33FF).contains(&code)
        && code != code::ASN1_INTERNAL
        && code != code::ASN1_MEMORY
}

/// The limits of the built-in verifier, before anything is copied.
pub(super) fn check_size(chain: &[Vec<u8>]) -> Result<(), AlertDescription> {
    if chain.is_empty()
        || chain.len() > 64
        || chain.iter().any(|c| c.len() > 128 * 1024)
        || chain.iter().map(Vec::len).sum::<usize>() > 512 * 1024
    {
        return Err(AlertDescription::BadCertificate);
    }
    Ok(())
}

/// The name as a NUL-terminated wide string. It arrives normalised, so a
/// final dot or a NUL in it is a mistake.
pub(super) fn wide(name: &str) -> Result<Vec<u16>, AlertDescription> {
    if name.is_empty() || name.ends_with('.') || name.contains('\0') {
        return Err(AlertDescription::BadCertificate);
    }
    Ok(name.encode_utf16().chain([0]).collect())
}
