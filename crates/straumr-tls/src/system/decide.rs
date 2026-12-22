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
    /// `dwError` of the SSL policy, asked with nothing allowed.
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

/// Faults the SSL policy is told not to mind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Allowed {
    pub root: bool,
    pub name: bool,
}

/// `SECURITY_FLAG_IGNORE_CERT_CN_INVALID` for `fdwChecks`: the comparison with
/// the server name. `CERT_CHAIN_POLICY_IGNORE_INVALID_NAME_FLAG` is about
/// name constraints and must never be used for this.
pub(super) const IGNORE_NAME: u32 = 0x1000;

impl Allowed {
    pub(super) fn checks(self) -> u32 {
        if self.name { IGNORE_NAME } else { 0 }
    }
}

/// Accept what Windows accepts. Two faults can be forgiven: a root Windows
/// does not know, if it is the path's only fault and the caller supplied that
/// root, and the name, if the configuration exempts it.
///
/// The policy names one fault at a time, so forgiving means asking again
/// about the same path with that fault allowed, never taking the answer as an
/// acceptance. Each is allowed at most once and any other answer is final.
pub(super) fn verdict(
    report: &Report,
    extras: &[Extra],
    name_exempt: bool,
    mut again: impl FnMut(Allowed) -> Result<u32, AlertDescription>,
) -> Result<(), AlertDescription> {
    let forgivable = trust::UNTRUSTED_ROOT | trust::REVOCATION_UNKNOWN | trust::REVOCATION_OFFLINE;
    // Relax unknown-root policy only for one simple chain. The last
    // certificate cannot authorize a second chain in the same report.
    let supplied = report.status & trust::UNTRUSTED_ROOT != 0
        && report.status & !forgivable == 0
        && report.chains == 1
        && extras.iter().any(|e| {
            e.der == report.last
                && crate::x509::cert::anchor_allows_path(e.issues, report.length == 1)
        });
    let mut allowed = Allowed::default();
    let mut code = report.policy;
    loop {
        match code {
            0 => return Ok(()),
            code::UNTRUSTED_ROOT if supplied && !allowed.root => allowed.root = true,
            code::NAME_MISMATCH if name_exempt && !allowed.name => allowed.name = true,
            code => return Err(alert(code)),
        }
        code = again(allowed)?;
    }
}

/// The alert for a refusal by the SSL policy.
pub(super) fn alert(code: u32) -> AlertDescription {
    match code {
        code::EXPIRED | code::VALIDITY_NESTING => AlertDescription::CertificateExpired,
        code::REVOKED | code::REVOKED_BY_ISSUER => AlertDescription::CertificateRevoked,
        code::UNTRUSTED_ROOT | code::UNTRUSTED_TEST_ROOT | code::UNTRUSTED_CA | code::CHAINING => {
            AlertDescription::UnknownCa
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
    crate::tls::pki::check_chain_size(chain).map_err(|_| AlertDescription::BadCertificate)
}

/// Keep the checked instant beside the Windows FILETIME words (low first,
/// 100 ns ticks since 1601-01-01 UTC). CryptoAPI and staple verification
/// must use the same instant from the configured clock.
pub(super) fn filetime(
    time: Option<&crate::x509::Time>,
) -> Result<(&crate::x509::Time, u32, u32), AlertDescription> {
    const FROM_1601: u64 = 11_644_473_600;
    const TICKS: u64 = 10_000_000;
    let failed = AlertDescription::InternalError;
    let time = time.ok_or(failed)?;
    let unix = time.to_unix_checked().ok_or(failed)?;
    let ticks = unix
        .checked_add(FROM_1601)
        .and_then(|secs| secs.checked_mul(TICKS))
        .filter(|ticks| i64::try_from(*ticks).is_ok())
        .ok_or(failed)?;
    let low = u32::try_from(ticks & 0xFFFF_FFFF).map_err(|_| failed)?;
    let high = u32::try_from(ticks >> 32).map_err(|_| failed)?;
    Ok((time, low, high))
}

/// The name as a NUL-terminated wide string. It arrives normalised, so a
/// final dot or a NUL in it is a mistake.
pub(super) fn wide(name: &str) -> Result<Vec<u16>, AlertDescription> {
    if name.is_empty() || name.ends_with('.') || name.contains('\0') {
        return Err(AlertDescription::BadCertificate);
    }
    Ok(name.encode_utf16().chain([0]).collect())
}
