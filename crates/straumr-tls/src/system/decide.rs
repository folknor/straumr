//! What to make of an answer from Windows. No system calls, so that all of it
//! is tested on any host.
use super::{Extra, PlatformError, PlatformOperation};
use crate::tls::{AlertDescription, CertificateError, CertificateReason, Error, VerifierError};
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

/// What the SSL policy says about a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Answer {
    /// `dwError`. Zero accepts.
    pub code: u32,
    /// The simple chain and the element in it that it is about, if it is about
    /// a single one. Within the path of Windows, not the chain the server sent.
    pub place: Option<(u32, u32)>,
}

impl Answer {
    /// `lChainIndex` and `lElementIndex`, where -1 stands for no single one.
    pub(super) fn new(code: u32, chain: i32, element: i32) -> Self {
        let place = u32::try_from(chain).ok().zip(u32::try_from(element).ok());
        Self { code, place }
    }
}

/// The path Windows chose, and what it thinks of it.
pub(super) struct Report {
    /// The SSL policy, asked with nothing allowed.
    pub policy: Answer,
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
/// acceptance. Each is allowed at most once and any other answer is final. It
/// is returned as Windows gave it: several codes share one meaning, and only the
/// code itself decides what may be forgiven.
///
/// An accept comes with the supplied root it took, and with none if Windows trusts the
/// path by itself.
pub(super) fn verdict<'a>(
    report: &Report,
    extras: &'a [Extra],
    name_exempt: bool,
    mut again: impl FnMut(Allowed) -> Result<Answer, VerifierError>,
) -> Result<Result<Option<&'a Extra>, Answer>, VerifierError> {
    let forgivable = trust::UNTRUSTED_ROOT | trust::REVOCATION_UNKNOWN | trust::REVOCATION_OFFLINE;
    // Relax unknown-root policy only for one simple chain. The last
    // certificate cannot authorize a second chain in the same report.
    let single = report.status & trust::UNTRUSTED_ROOT != 0
        && report.status & !forgivable == 0
        && report.chains == 1;
    let supplied = extras.iter().find(|e| {
        single
            && e.der == report.last
            && crate::x509::cert::anchor_allows_path(e.anchor.issues(), report.length == 1)
    });
    let mut allowed = Allowed::default();
    let mut answer = report.policy;
    loop {
        match answer.code {
            0 => return Ok(Ok(supplied.filter(|_| allowed.root))),
            code::UNTRUSTED_ROOT if supplied.is_some() && !allowed.root => allowed.root = true,
            code::NAME_MISMATCH if name_exempt && !allowed.name => allowed.name = true,
            _ => return Ok(Err(answer)),
        }
        answer = again(allowed)?;
    }
}

/// A refusal by the SSL policy. The reason is what the code says and no more
/// than that. Where it leaves open what is wrong, the code itself is the reason.
pub(super) fn refusal(code: u32) -> CertificateError {
    use AlertDescription as Alert;
    use CertificateReason as Reason;
    let other = Reason::Verifier {
        code: Some(code.into()),
    };
    let (reason, alert) = match code {
        code::EXPIRED => (Reason::Expired, Alert::CertificateExpired),
        // The periods of the path do not nest, which can be with all of them
        // current.
        code::VALIDITY_NESTING => (other, Alert::CertificateExpired),
        code::REVOKED | code::REVOKED_BY_ISSUER => (Reason::Revoked, Alert::CertificateRevoked),
        code::UNTRUSTED_ROOT | code::UNTRUSTED_TEST_ROOT | code::UNTRUSTED_CA | code::CHAINING => {
            (Reason::UnknownIssuer, Alert::UnknownCa)
        }
        code::WRONG_USAGE | code::WRONG_PURPOSE => (Reason::Purpose, Alert::UnsupportedCertificate),
        code::NAME_MISMATCH => (Reason::NameMismatch, Alert::BadCertificate),
        code::EXPLICIT_DISTRUST => (Reason::Distrusted, Alert::BadCertificate),
        code::BAD_SIGNATURE => (Reason::InvalidSignature, Alert::BadCertificate),
        code::INVALID_NAME | code::BASIC_CONSTRAINTS => (other, Alert::BadCertificate),
        _ => (other, Alert::CertificateUnknown),
    };
    CertificateError::new(reason).with_alert(alert)
}

/// Whether a certificate was turned down for its encoding, as opposed to the
/// call having failed.
pub(super) fn malformed(code: u32) -> bool {
    (code::ASN1..=0x8009_33FF).contains(&code)
        && code != code::ASN1_INTERNAL
        && code != code::ASN1_MEMORY
}

/// The limits of the built-in verifier, before anything is copied.
pub(super) fn check_size(chain: &[Vec<u8>]) -> Result<(), CertificateError> {
    Ok(crate::tls::pki::check_chain_size(chain)?)
}

/// The instant of the configured clock as the words of a Windows FILETIME, low
/// first: 100 ns ticks since 1601-01-01 UTC.
pub(super) fn filetime(time: Option<&crate::x509::Time>) -> Result<(u32, u32), VerifierError> {
    const FROM_1601: u64 = 11_644_473_600;
    const TICKS: u64 = 10_000_000;
    let failed = || PlatformError::failed(PlatformOperation::FileTime, None);
    let time = time.ok_or(Error::NoVerificationTime)?;
    let unix = time.to_unix_checked().ok_or_else(failed)?;
    let ticks = unix
        .checked_add(FROM_1601)
        .and_then(|secs| secs.checked_mul(TICKS))
        .filter(|ticks| i64::try_from(*ticks).is_ok())
        .ok_or_else(failed)?;
    let low = u32::try_from(ticks & 0xFFFF_FFFF).map_err(|_| failed())?;
    let high = u32::try_from(ticks >> 32).map_err(|_| failed())?;
    Ok((low, high))
}

/// The name as a NUL-terminated wide string. It arrives normalised, so a
/// final dot or a NUL in it is a mistake.
pub(super) fn wide(name: &str) -> Result<Vec<u16>, VerifierError> {
    if name.is_empty() || name.ends_with('.') || name.contains('\0') {
        return Err(PlatformError::failed(PlatformOperation::ServerName, None));
    }
    Ok(name.encode_utf16().chain([0]).collect())
}
