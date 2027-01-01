/// A revocation list that a search had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkiCrl {
    /// One of the application's, by its place in `CrlStore::iter` of the store that the search
    /// had. That is the store of the configuration, or of the `CertificatePolicy` that a
    /// verifier asked.
    Configured(CrlIndex),
    /// The one that the server sent.
    Stapled,
}

/// What the system said about a server, after everything that the configuration allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PkiSystemVerdict {
    /// It trusts the server by itself.
    Trusted,
    /// It accepted a path to an extra root that the application had supplied.
    ExtraRoot,
    /// The error of the SSL policy and the status bits of the path.
    WindowsRefused { policy: u32, status: u32 },
    /// The Security.framework evaluation code.
    MacOsRefused { code: isize },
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

/// Installed root load totals, whether or not the load succeeded.
/// Source counts include duplicate usable certificates. No paths are recorded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PkiRootLoad {
    pub bundle: usize,
    pub directories: usize,
    pub unreadable: usize,
    pub malformed: usize,
    pub refused: usize,
}
impl PkiRootLoad {
    /// Occurrences of usable certificates.
    pub fn usable(&self) -> usize {
        self.bundle + self.directories
    }
    /// Files, directories and certificates that were left out.
    pub fn skipped_count(&self) -> usize {
        self.unreadable + self.malformed + self.refused
    }
}

/// Bounded context for a platform decision, including successful evaluations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PkiSystemDetail {
    /// The response is absent, omitted with this entry, or supplied separately.
    IntermediateOmitted {
        index: ChainIndex,
        response: Option<ResponseRoute>,
    },
    SettingsPresent {
        index: ExtraRootIndex,
        domain: TrustDomain,
    },
    SettingsFailed {
        index: ExtraRootIndex,
        domain: TrustDomain,
        status: i32,
    },
    ExceptionsMissing,
    ExceptionsUnreadable,
    AdditionalFault,
    ExceptionRejected,
    RefinementUnavailable,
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

/// Zero-based position of a certificate sent by the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainIndex(pub usize);
/// Zero-based position of the entry that carried a staple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OcspIndex(pub usize);
/// Zero-based position among configured revocation lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrlIndex(pub usize);

/// Zero-based issuer number within a single search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuerOrdinal(pub usize);
/// Zero-based position among additional platform anchors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtraRootIndex(pub usize);
/// Zero-based position in the configured local identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityIndex(pub usize);
impl core::fmt::Display for IdentityIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}
