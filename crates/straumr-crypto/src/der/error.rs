use super::PemError;

/// What failed at the start of a DER element. No contents are retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fault {
    /// Input ended within or before the required element.
    Truncated,
    /// A length was indefinite, non-minimal or too large.
    InvalidLength,
    /// A different tag was found.
    UnexpectedTag(u8),
    /// Expected the end of the enclosing value.
    TrailingData,
    /// A reserved universal tag.
    ReservedTag,
    /// A high tag number was malformed or unsupported here.
    HighTag,
    /// Missing sign octet.
    EmptyInteger,
    /// Negative value where an unsigned integer is required.
    NegativeInteger,
    /// Redundant leading zero.
    NonMinimalInteger,
    /// Expected a single zero or FF octet.
    Boolean,
    /// The element precedes its predecessor in DER order.
    SetOrder,
    /// Invalid contents for the expected tag.
    Contents,
    /// PrivateKeyInfo and OneAsymmetricKey support versions zero and one.
    Pkcs8Version,
    /// Expected a seed, an expanded ML-DSA key or the pair.
    MlDsaForm,
    /// Expected id-RSASSA-PSS.
    PssOid,
}

/// An error encountered while decoding DER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key framing error or a specific DER rule violation.
    At {
        /// Zero-based element start in the reader input, or zero for a bare body.
        position: usize,
        /// Required tag, absent for an open type or end of input.
        expected: Option<u8>,
        /// Rule that failed.
        fault: Fault,
    },
    /// Ran out of input before a structure was complete.
    Truncated,
    /// A tag did not match what was expected.
    UnexpectedTag {
        /// The tag the parser required.
        expected: u8,
        /// The tag actually found.
        found: u8,
    },
    /// A length was non-minimal, indefinite, or too large.
    InvalidLength,
    /// A value was structurally invalid (e.g. a malformed `NULL` or
    /// unsupported `BIT STRING` padding).
    Malformed,
    /// Unconsumed bytes remained after parsing.
    TrailingData,
    /// There is no DER to decode, for want of the PEM block or the Base64 around it.
    Pem(PemError),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::At {
                position,
                expected,
                fault,
            } => {
                write!(f, "DER byte {position}, {fault:?}")?;
                if let Some(tag) = expected {
                    write!(f, " (expected tag {tag:#04x})")?;
                }
                Ok(())
            }
            Error::Truncated => f.write_str("unexpected end of DER input"),
            Error::UnexpectedTag { expected, found } => {
                write!(
                    f,
                    "unexpected DER tag {found:#04x} (expected {expected:#04x})"
                )
            }
            Error::InvalidLength => f.write_str("invalid DER length encoding"),
            Error::Malformed => f.write_str("malformed DER value"),
            Error::TrailingData => f.write_str("trailing data after DER value"),
            Error::Pem(error) => error.fmt(f),
        }
    }
}

impl Error {
    pub(crate) const fn trailing(position: usize) -> Self {
        Self::At {
            position,
            expected: None,
            fault: Fault::TrailingData,
        }
    }
    pub(crate) const fn invalid(position: usize, tag: u8, fault: Fault) -> Self {
        Self::At {
            position,
            expected: Some(tag),
            fault,
        }
    }
}

/// Key and X.509 readers accept PEM and DER through the same interface. A PEM
/// failure has no DER offset or further cause to wrap.
/// [`Error::Pem`] passes on what the [`PemError`] says and is no layer of its own.
impl core::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Error {}

impl From<PemError> for Error {
    fn from(error: PemError) -> Self {
        Self::Pem(error)
    }
}
