//! Check that every detail survives, including the cryptographic cause.
use super::CertificateReason;
use crate::CertificateRejection;
use crate::x509::{
    Error, Fault, ParseLimit,
    fault::{
        ConstraintList, ConstraintRule, ExtensionsField, ExtensionsRule, NameField, NameRule,
        PssField, TextName,
    },
};
use straumr_crypto::{der, ec, keys::PssRule, mldsa, rsa};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_verifiers_crypto_faults_keep_the_original_error() {
        use straumr_crypto::rng::RngError;
        for cause in [
            Error::RsaSigning(rsa::SignError::PssCapacity {
                available: 64,
                digest: 32,
                salt: 32,
            }),
            Error::Rsa(rsa::VerifyError::Verification),
            Error::RsaSigning(rsa::SignError::SelfCheck),
            Error::RsaSigning(rsa::SignError::Entropy(RngError::Entropy(
                straumr_base::entropy::EntropyError::Os(5),
            ))),
            Error::Ec(ec::VerificationFailed),
            Error::MlDsa(mldsa::VerifyError::MalformedSignature),
            Error::MlDsa(mldsa::VerifyError::Verification),
        ] {
            assert_eq!(
                CertificateReason::Malformed(Some(cause)).diagnostic(),
                CertificateRejection::Malformed(Some(cause))
            );
            assert_eq!(
                CertificateReason::InvalidSignature(Some(cause)).diagnostic(),
                CertificateRejection::InvalidSignature(Some(cause))
            );
        }
    }

    #[test]
    fn rules_preserve_the_family_field_and_values() {
        let fault = Error::Malformed;
        for error in [
            None,
            Some(fault(Fault::EmptySubject)),
            Some(fault(Fault::Name(NameField::Subject, NameRule::Empty))),
            Some(fault(Fault::Extensions(
                ExtensionsField::Certificate,
                ExtensionsRule::Empty,
            ))),
            Some(fault(Fault::Constraint(
                ConstraintList::Permitted,
                ConstraintRule::Text(TextName::Email),
            ))),
            Some(fault(Fault::PssParameters(
                PssField::PublicKey,
                PssRule::TrailerField,
            ))),
            Some(der::Error::InvalidLength.into()),
            Some(Error::EcSignature(ec::SignatureError::Der(
                der::Error::Truncated,
            ))),
            Some(Error::EcKey(ec::Error::InvalidPoint)),
            Some(Error::ExtensionLimit(ExtensionsField::Certificate, 64)),
            Some(Error::LimitExceeded(ParseLimit::CertificatePolicies)),
            Some(Error::DocumentLimit(crate::x509::DocumentLimit::Records(2))),
        ] {
            assert_eq!(
                CertificateReason::Malformed(error).diagnostic(),
                CertificateRejection::Malformed(error)
            );
        }
    }
}
