use crate::CertificateFault;

/// The side of a TLS connection that a configuration is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsRole {
    Client,
    Server,
}

/// A revocation list that a search had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsCrl {
    /// One of the application's, by its place in `CrlStore::iter` of the store that the search
    /// had. That is the store of the configuration, or of the `CertificatePolicy` that a
    /// verifier asked.
    Configured(crate::CrlIndex),
    /// The one that the server sent.
    Stapled,
}

/// What the system said about a server, after everything that the configuration allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsSystemVerdict {
    /// It trusts the server by itself.
    Trusted,
    /// It accepted a path to an extra root that the application had supplied.
    ExtraRoot,
    /// The error of the SSL policy and the status bits of the path.
    WindowsRefused { policy: u32, status: u32 },
    /// The Security.framework evaluation code.
    MacOsRefused { code: isize },
}

/// Which limit on the threads for verifiers that block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsVerifierLimit {
    /// On those at work for handshakes that were given up, as when a verifier hangs.
    Abandoned,
    /// On all that are at work, for whomever. A few threads are kept for waits for signers.
    AtOnce,
}

/// Why a peer certificate was refused, or could not be used as a path candidate.
///
/// This is all that a log line can show, so it leaves out what only the error has. An unsupported
/// critical extension has an identifier that the peer chose, which nothing here prints: ask
/// `UnsupportedExtension::oid` in the TLS crate. A certificate that has the name of an issuer and
/// is unusable is told by its own fault, at its own index in the chain. That the search only tried it as an
/// issuer is said by `CertificateReason::RejectedIssuerCandidate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateRejection {
    /// It cannot be read, for this rule.
    Malformed(CertificateFault),
    InvalidSerial,
    DisallowedKey,
    /// An issuer has a P-256 key, and the issuer policy does not accept that.
    P256Issuer,
    /// Without the identifier, which the peer chose.
    UnsupportedCritical,
    NotCa,
    /// The rejected keyUsage BIT STRING position (RFC 5280 section 4.2.1.3).
    MissingKeyUsage(u8),
    ForbiddenKeyUsage(u8),
    Purpose,
    CaExtensionOnLeaf,
    ExactAnchorRequired,
    PathLen,
    MissingHost,
    UnsupportedNameForm,
    DnsConstraint,
    IpConstraint,
    EmailConstraint,
    UriConstraint,
    DirectoryConstraint,
    Policy,
    PathDepthLimit,
    Distrusted,
    RevocationUndetermined,
    UnsupportedAlgorithm,
    DisallowedAlgorithm,
    InvalidSignature,
    /// The time that it was judged by is after its validity period.
    Expired,
    /// The time that it was judged by is before its validity period. A wrong clock on this side is a common cause.
    NotYetValid,
    /// Out of its validity period, and whoever judged it did not say on which side.
    OutsideValidity,
    /// An OCSP response stapled on the certificate does not vouch for it.
    OcspResponse,
    OcspCheck,
    OcspResponder,
    OcspUnknown,
    OcspNoIssuer,
    Revoked,
    UnknownIssuer,
    SelfSigned,
    CertificateCountLimit,
    CertificateSizeLimit,
    ChainSizeLimit,
    ExpansionLimit,
    SignatureLimit,
    ClosureLimit,
    ComparisonLimit,
    /// Issued for another name than the one asked for.
    NameMismatch,
    /// No certificate was sent.
    Missing,
    /// A stapled CRL that cannot be read.
    StapledCrl,
    /// A verifier outside the built-in one refused, and gave no closer reason.
    Verifier,
}

/// Why a candidate revocation list was skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrlRejection {
    InvalidAlgorithm,
    UnsupportedAlgorithm,
    DisallowedAlgorithm,
    DisallowedKey,
    MissingOrInvalidNumber,
    OutsideValidity,
    InvalidSignature,
    /// It does not revoke the certificate, and without a `nextUpdate` it does
    /// not vouch for it either.
    MissingNextUpdate,
}

/// Why a stapled OCSP response established no status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StapleRejection {
    /// What it takes of the certificate it came with, or of that one's issuer, cannot be read
    /// or used.
    Certificate,
    /// The response is malformed, or has something that is not supported.
    Unreadable,
    /// The responder gave an error in place of a status.
    Unsuccessful,
    /// Nobody known is the signer it names, or that one may not sign it.
    Signer,
    /// A signature is of an algorithm, or by a key, that is not supported or not permitted.
    Algorithm,
    /// The signature of the response does not verify.
    Signature,
    /// None of its entries is known to be about the certificate.
    NoMatchingEntry,
    /// It is out of date, or not valid yet.
    NotCurrent,
    /// It is authentic, and the responder does not know the certificate.
    StatusUnknown,
}

/// Installed root load totals, including occurrences later rolled back.
/// Source counts include duplicate usable certificates. No paths are recorded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TlsRootLoad {
    pub bundle: usize,
    pub directories: usize,
    pub unreadable: usize,
    pub malformed: usize,
    pub refused: usize,
    pub aborted: bool,
}

/// Bounded context for a platform decision, including successful evaluations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsSystemDetail {
    /// The response is absent, omitted with this entry, or supplied separately.
    IntermediateOmitted {
        index: crate::ChainIndex,
        response: Option<ResponseRoute>,
    },
    SettingsPresent {
        index: crate::ExtraRootIndex,
        domain: TrustDomain,
    },
    SettingsFailed {
        index: crate::ExtraRootIndex,
        domain: TrustDomain,
        status: i32,
    },
    ExceptionsMissing,
    ExceptionsUnreadable,
    AdditionalFault,
    ExceptionRejected,
    RefinementUnavailable,
}

/// Why a key log will accept no more lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLogEnd {
    /// Its allowance of bytes is spent.
    Exhausted,
    /// The writer, or whoever was told of its failure, panicked.
    Unwound,
}

/// A failed line, or the permanent end of logging for this writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLogFailure {
    Write(std::io::ErrorKind),
    Flush(std::io::ErrorKind),
    Both {
        write: std::io::ErrorKind,
        flush: std::io::ErrorKind,
    },
    Ended(KeyLogEnd),
}

/// Native code together with its source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformCode {
    Windows(u32),
    MacStatus(i32),
    MacEvaluation(isize),
    OtherDomain(isize),
}

/// How the platform receives OCSP responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseRoute {
    WithEntry,
    Separately,
}
/// Security.framework trust settings domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum TrustDomain {
    User = 0,
    Admin = 1,
    System = 2,
}
