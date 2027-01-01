//! X.509 v3 certificates (RFC 5280), built on the [`der`](straumr_crypto::der) and
//! [`rsa`](straumr_crypto::rsa) layers.
//!
//! Reads certificates, requests, CRLs and OCSP responses, verifies their signatures with RSA,
//! ECDSA and pure ML-DSA, and encodes what is to be signed. Whom to trust is decided in the layer
//! above, [`CertificatePolicy`](crate::CertificatePolicy) and its like, and who may issue what in
//! [`issue`](crate::issue).

// Keep DER byte assignments and their inverse together, including reserved gaps.
macro_rules! byte_enum {
    ($(#[$attr:meta])* pub enum $name:ident {
        $($(#[$doc:meta])* $variant:ident = $value:expr,)*
    }
    fn $decode:ident, fn $code:ident) => {
        byte_enum! { $(#[$attr])* pub enum $name {
            $($(#[$doc])* $variant = $value,)*
        } fn $decode }
        impl $name {
            fn $code(self) -> straumr_crypto::der::SmallCode {
                match self {
                    $(Self::$variant => const { straumr_crypto::der::SmallCode::new($value).expect("one-octet code") },)*
                }
            }
        }
    };
    ($(#[$attr:meta])* pub enum $name:ident {
        $($(#[$doc:meta])* $variant:ident = $value:expr,)*
    }
    $(#[$method:meta])* $vis:vis fn $decode:ident) => {
        $(#[$attr])*
        #[repr(u8)]
        pub enum $name {
            $($(#[$doc])* $variant = $value,)*
        }

        impl $name {
            $(#[$method])*
            $vis fn $decode(byte: u8) -> Option<Self> {
                $(if byte == Self::$variant as u8 {
                    return Some(Self::$variant);
                })*
                None
            }
        }
    };
}

#[doc(hidden)]
pub mod bundle;
#[doc(hidden)]
pub mod cert;
pub(crate) mod crl;
pub(crate) mod csr;
mod error;
pub mod extension;
pub mod fault;
pub(crate) mod general_name;
mod limits;
pub use limits::ParseBudget;
mod encoded;
pub(crate) mod name;
pub mod ocsp;
pub mod oid;
mod prepared;
pub mod sct;
pub(crate) mod serial;
mod sigalg;
pub(crate) mod signed;
pub use encoded::{EncodedName, EncodedSpki, NameRef, SpkiRef};
pub use signed::Unverified;
pub(crate) use signed::{AdmissionFailure, Admitted};
mod names;
pub(crate) mod presented;
pub(crate) mod signer;
pub use names::{DnsBase, DnsPattern, EmailBase, Mailbox, Uri, UriBase};
pub use prepared::Prepared;
pub(crate) use prepared::Tbs;
pub(crate) mod time;
pub(crate) use time::Window;

pub use cert::{CaStatus, Certificate, CertificateInspection, CertificateRef};
pub use crl::{
    CertificateRevocationList, CrlError, CrlInspection, RevocationReason, RevokedCertificate,
};
pub use csr::{AuthorizedRequest, CertificationRequest, RequestReview, VerifiedRequest};
pub use error::{
    DocumentError, DocumentLimit, Error, ParseLimit, Redacted, ReportedError, UnsupportedExtension,
};
pub use extension::{
    CertificateCount, ConstraintSet, DeclaredRole, DnsSubtree, EmailSubtree, ExtendedKeyUsage,
    Extension, HostSubtree, IpSubtree, KeyIdentifier, KeyPurpose, KeyUsage, KeyUsageBit,
    KeyUsageBits, NameConstraints, NameSubtrees, PolicyOid, Subtree,
};
pub use fault::Fault;
pub use general_name::{GeneralName, GeneralNameForm, GeneralNameForms};
pub use name::{DistinguishedName, Name, NameAttribute, NameValue, ToName};
pub(crate) use name::{EMPTY_NAME, check_directory_string};
pub use ocsp::{
    OcspCertId, OcspCertStatus, OcspError, OcspErrorStatus, OcspHash, OcspRequest,
    OcspRequestBuilder, OcspResponse, OcspResponseType, OcspSingleResponse,
};
pub use sct::{
    CheckedScts, CtLog, CtLogError, CtTimestamp, ListedSct, LogId, MAX_SCTS, Sct, SctList,
    SctVerification,
};
pub use serial::{CrlNumber, SerialNumber};
pub(crate) use sigalg::KeptAlgorithm;
pub use sigalg::SignatureAlgorithmIdentifier;
pub use signer::CertSigner;
pub use straumr_crypto::signature::SignatureAlgorithm;
pub use time::{Time, Validity, ValidityError};

#[cfg(test)]
mod mldsa_tests;
#[cfg(test)]
mod structure_tests;
