//! What to make of an answer from Windows. No system calls, so that all of it
//! is tested on any host.
use crate::system::machine::CheckedTime;
use crate::system::{Extra, PlatformError};
use crate::tls::{AlertDescription, CertificateError, CertificateReason, VerifierError};
use alloc::vec::Vec;

/// Values from winerror.h. the Windows binding compares them with the real ones.
pub(in crate::system) mod code {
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
    pub const ASN1_LAST: u32 = 0x8009_33FF;
    pub const ASN1_INTERNAL: u32 = 0x8009_3101;
    pub const ASN1_MEMORY: u32 = 0x8009_3106;
}

/// Bits of `CERT_TRUST_STATUS.dwErrorStatus`, compared in the same way.
pub(in crate::system) mod trust {
    pub const UNTRUSTED_ROOT: u32 = 0x20;
    pub const REVOCATION_UNKNOWN: u32 = 0x40;
    pub const REVOCATION_OFFLINE: u32 = 0x0100_0000;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::system) struct SimpleChain(pub u32);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::system) struct ElementIndex(pub u32);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::system) struct TrustBits(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::system) struct Refusal {
    pub code: core::num::NonZeroU32,
    pub place: Option<(SimpleChain, ElementIndex)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::system) enum Answer {
    Accepted,
    Refused(Refusal),
}

impl Answer {
    pub(in crate::system) fn new(code: u32, chain: i32, element: i32) -> Self {
        let Some(code) = core::num::NonZeroU32::new(code) else {
            return Self::Accepted;
        };
        let place = u32::try_from(chain)
            .ok()
            .map(SimpleChain)
            .zip(u32::try_from(element).ok().map(ElementIndex));
        Self::Refused(Refusal { code, place })
    }
}

pub(in crate::system) enum Verdict<'a> {
    Machine,
    Supplied(&'a Extra),
    Refused(Refusal),
}

/// The path Windows chose, and what it thinks of it.
pub(in crate::system) struct Report<'a> {
    /// The SSL policy, asked with nothing allowed.
    pub policy: Answer,
    /// Everything found wrong with the path.
    pub status: TrustBits,
    /// Whether the context has one simple chain. More than one means a trust list.
    pub single_chain: bool,
    /// Whether the last simple chain has one certificate, which is both leaf and root
    /// where it is the only chain.
    pub leaf_only: bool,
    /// DER of the last certificate on the path.
    pub last: &'a [u8],
}

/// Faults the SSL policy is told not to mind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::system) struct Allowed {
    pub root: bool,
    pub name: bool,
}

/// `SECURITY_FLAG_IGNORE_CERT_CN_INVALID` for `fdwChecks`: the comparison with
/// the server name. `CERT_CHAIN_POLICY_IGNORE_INVALID_NAME_FLAG` is about
/// name constraints and must never be used for this.
pub(in crate::system) const IGNORE_NAME: u32 = 0x1000;

impl Allowed {
    pub(in crate::system) fn checks(self) -> u32 {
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
pub(in crate::system) fn verdict<'a>(
    report: &Report<'_>,
    extras: &'a [Extra],
    name_exempt: bool,
    mut again: impl FnMut(Allowed) -> Result<Answer, VerifierError>,
) -> Result<Verdict<'a>, VerifierError> {
    let forgivable = trust::UNTRUSTED_ROOT | trust::REVOCATION_UNKNOWN | trust::REVOCATION_OFFLINE;
    // Relax unknown-root policy only for one simple chain. The last
    // certificate cannot authorize a second chain in the same report.
    let single = report.status.0 & trust::UNTRUSTED_ROOT != 0
        && report.status.0 & !forgivable == 0
        && report.single_chain;
    let supplied = extras
        .iter()
        .find(|e| single && e.der == report.last && e.anchor.grant(report.leaf_only).is_some());
    let mut allowed = Allowed::default();
    let mut answer = report.policy;
    loop {
        let Answer::Refused(failure) = answer else {
            return Ok(match supplied.filter(|_| allowed.root) {
                Some(extra) => Verdict::Supplied(extra),
                None => Verdict::Machine,
            });
        };
        match failure.code.get() {
            code::UNTRUSTED_ROOT if supplied.is_some() && !allowed.root => allowed.root = true,
            code::NAME_MISMATCH if name_exempt && !allowed.name => allowed.name = true,
            _ => return Ok(Verdict::Refused(failure)),
        }
        answer = again(allowed)?;
    }
}

/// A refusal by the SSL policy. The reason is what the code says and no more
/// than that. Where it leaves open what is wrong, the code itself is the reason.
pub(in crate::system) fn refusal(code: u32) -> CertificateError {
    classify(code).with_platform_code(crate::PlatformCode::Windows(code))
}
fn classify(code: u32) -> CertificateError {
    use AlertDescription as Alert;
    use CertificateReason as Reason;
    let other = Reason::Verifier {
        code: Some(crate::PlatformCode::Windows(code)),
    };
    let reason = match code {
        code::EXPIRED => Reason::OutsideValidity,
        // Valid periods need not nest even if all certificates are current.
        code::VALIDITY_NESTING => {
            return CertificateError::new(other).with_alert(Alert::CertificateExpired);
        }
        code::REVOKED | code::REVOKED_BY_ISSUER => Reason::Revoked,
        code::UNTRUSTED_ROOT | code::UNTRUSTED_TEST_ROOT | code::UNTRUSTED_CA | code::CHAINING => {
            Reason::UnknownIssuer
        }
        code::WRONG_USAGE | code::WRONG_PURPOSE => {
            return CertificateError::new(Reason::Purpose)
                .with_alert(Alert::UnsupportedCertificate);
        }
        code::NAME_MISMATCH => Reason::NameMismatch,
        code::EXPLICIT_DISTRUST => Reason::Distrusted,
        code::BAD_SIGNATURE => Reason::InvalidSignature(None),
        code::INVALID_NAME | code::BASIC_CONSTRAINTS => other,
        _ => return CertificateError::new(other).with_alert(Alert::CertificateUnknown),
    };
    CertificateError::new(reason)
}

/// Whether a certificate was turned down for its encoding, as opposed to the
/// call having failed.
pub(in crate::system) fn malformed(code: u32) -> bool {
    (code::ASN1..=code::ASN1_LAST).contains(&code)
        && code != code::ASN1_INTERNAL
        && code != code::ASN1_MEMORY
}

/// The instant of the configured clock as the words of a Windows FILETIME, low
/// first: 100 ns ticks since 1601-01-01 UTC. Those of the last second of 9999 fit the
/// signed number that Windows reads them as.
pub(in crate::system) fn filetime(time: CheckedTime<'_>) -> (u32, u32) {
    use core::time::Duration;
    use straumr_base::calendar::filetime as checked_ticks;
    const _: () = assert!(
        checked_ticks(Duration::from_secs(crate::x509::Time::LAST_UTC_SECOND)).unwrap()
            <= i64::MAX.cast_unsigned()
    );
    let ticks = checked_ticks(Duration::from_secs(time.unix())).expect("checked platform time");
    let [a, b, c, d, high @ ..] = ticks.to_le_bytes();
    (u32::from_le_bytes([a, b, c, d]), u32::from_le_bytes(high))
}

#[derive(Debug)]
pub(in crate::system) struct WideName(Vec<u16>);
impl WideName {
    #[cfg(windows)]
    pub(in crate::system) fn as_mut_ptr(&mut self) -> *mut u16 {
        self.0.as_mut_ptr()
    }
    #[cfg(test)]
    pub(in crate::system) fn units(&self) -> &[u16] {
        &self.0
    }
}

/// The name as a NUL-terminated wide string. It arrives normalised, so a
/// final dot or a NUL in it is a mistake.
pub(in crate::system) fn wide(name: &str) -> Result<WideName, VerifierError> {
    if name.is_empty() || name.ends_with('.') || name.contains('\0') {
        return Err(VerifierError::from(PlatformError::Input(
            crate::PlatformInput::ServerName,
        )));
    }
    Ok(WideName(name.encode_utf16().chain([0]).collect()))
}
