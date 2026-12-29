//! Convert verifier faults exhaustively. Unknown variants of open crypto
//! families retain their family, without exposing arbitrary error text.
use crate::x509::{
    Error, Fault, GeneralNameForm, ParseLimit,
    fault::{
        ConstraintList, ConstraintRule, ExtensionsField, ExtensionsRule, NameField, NameRule,
        PartyNameField, PartyNameRule, PssField, SctField, TextName, TimeField, TimeRule,
    },
};
use straumr_crypto::{der, ec, keys::PssRule, mldsa, rsa};
use straumr_diagnostics::{CertificateFault as C, certificate as model};

macro_rules! project {
    ($value:expr, $of:ident [$($variant:ident)*] $($rest:tt)*) => {
        match $value {
            $($of::$variant => model::$of::$variant,)*
            $($rest)*
        }
    };
}

pub(super) fn named(error: Option<&Error>) -> C {
    let Some(error) = error else {
        return C::Unspecified;
    };
    match error {
        Error::Malformed(fault) => of_fault(*fault),
        Error::Der(error) => C::Der(of_der(error)),
        Error::Rsa(error) => of_rsa(error),
        Error::Ec(error) => of_ec(error),
        Error::MlDsa(error) => of_mldsa(error),
        Error::DocumentLimit { .. } => C::Limit(model::ParseLimit::Document),
        Error::ExtensionLimit(..) => C::Limit(model::ParseLimit::Extensions),
        Error::LimitExceeded(limit) => C::Limit(
            project!(limit, ParseLimit [Extensions CertificatePolicies PolicyMappings Hosts Scts]),
        ),
        Error::Entropy(_) => C::Entropy,
        Error::UnsupportedAlgorithm => C::UnsupportedAlgorithm,
        Error::DisallowedAlgorithm => C::DisallowedAlgorithm,
        Error::DisallowedKey => C::DisallowedKey,
        Error::UnsupportedName => C::UnsupportedName,
    }
}

fn of_fault(fault: Fault) -> C {
    macro_rules! simple {
        ($($v:ident)* ) => {match fault {
            $(Fault::$v => C::$v,)*
            Fault::Name(field, rule) => C::Name(
                project!(field, NameField [Name Issuer Subject AltName PermittedSubtree ExcludedSubtree Responder]),
                project!(rule, NameRule [Empty EmptyRdn NotText BitString Encoding Control BlankPart Blank] )),
            Fault::Time(field, rule) => C::Time(
                project!(field, TimeField [Time NotBefore NotAfter ThisUpdate NextUpdate RevocationDate RevocationTime ProducedAt]),
                project!(rule, TimeRule [Missing Type Length UtcSuffix Digits Year Month Day TimeOfDay BeforeEpoch] )),
            Fault::Extensions(field, rule) => C::Extensions(
                project!(field, ExtensionsField [Certificate Request Crl CrlEntry OcspResponse OcspSingleResponse]),
                project!(rule, ExtensionsRule [Empty Duplicate Unexpected Critical CriticalFalse] )),
            Fault::Constraint(field, rule) => C::Constraint(
                project!(field, ConstraintList [Permitted Excluded]),
                project!(rule, ConstraintRule [Empty Form AddressLength Mask InvalidBase MappedAddress Trailing] ConstraintRule::Text(form) => match form {TextName::Email => model::ConstraintRule::TextEmail, TextName::Uri => model::ConstraintRule::TextUri, TextName::Dns => model::ConstraintRule::TextDns},)),
            Fault::PartyName(field, rule) => C::PartyName(
                project!(field, PartyNameField [NameAssigner PartyName]),
                project!(rule, PartyNameRule [Type Empty Encoding Control Supplementary] )),
            Fault::PssParameters(field, rule) => C::PssParameters(
                project!(field, PssField [PublicKey Signature]),
                project!(rule, PssRule [ExplicitDefaultSaltLength SaltLengthTooWide TrailerField] )),
            Fault::AltNameBlank(field) => C::AltNameBlank(project!(field, TextName [Dns Email Uri])),
            Fault::AltNameText(field) => C::AltNameText(project!(field, TextName [Dns Email Uri])),
            Fault::EmptyAltName(field) => C::EmptyAltName(project!(field, GeneralNameForm [Other Email Dns X400 Directory EdiParty Uri Ip RegisteredId])),
            Fault::SctShort(field) => C::SctShort(project!(field, SctField [List Entry Version LogId Timestamp Extensions HashAlgorithm SignatureAlgorithm Signature])),
        }};
    }
    simple! [
        CertificateVersion SerialTooLong SerialZero SerialTooWide IssuerUniqueIdVersion
        SubjectUniqueIdVersion IssuerUniqueIdBits SubjectUniqueIdBits ExtensionsVersion
        SignatureAlgorithms EmptySignature ValidityOrder EmptyPublicKey EmptySubject
        NamelessAuthority X25519KeyLength MlDsaKeyUsage

        CaFalse PathLengthWithoutCa KeyUsageBits KeyUsageLength KeyUsageEmpty KeyUsagePadding
        KeyUsageUndefined EmptyExtendedKeyUsage EmptyPolicies DuplicatePolicy EmptyQualifiers
        EmptyPolicyMappings MappedFromAnyPolicy MappedToAnyPolicy EmptyPolicyConstraints
        EmptyNameConstraints SubtreePrefix EmptyDistributionPoints DistributionPointText
        DistributionPointBlank

        EmptyAltNames AltNameForm DnsNameIsAddress DnsNameLabel AltAddressLength
        MappedAltAddress X400Attributes X400Extensions HostName WildcardAddress

        CrlVersion CrlExtensionsVersion CrlWindow CrlDuplicateSerial CrlNumberTooWide
        CriticalCrlNumber CriticalAuthorityKeyIdentifier CriticalReason CriticalInvalidityDate
        RevocationReason RemoveFromCrl

        RequestVersion EmptyAttribute DuplicateExtensionRequest

        OcspResponseStatus OcspNoResponse OcspVersion ResponderChoice OcspCertStatus
        OcspGoodContents OcspUnknownContents OcspWindow RequestNonceLength ResponseNonceLength

        EmptySctList SctListTrailing SctTrailing SctExtensionsLength SctSignatureLength
        SctEntryLength SctListLength SctCertificateLength SctPrecertificateLength
    ]
}

fn of_der(error: &der::Error) -> model::Der {
    use der::Error as Der;
    project!(error, Der [Truncated InvalidLength Malformed TrailingData]
        Der::UnexpectedTag { .. } => model::Der::UnexpectedTag,
        Der::Pem(_) => model::Der::Pem,
        _ => model::Der::Other,
    )
}

fn of_rsa(error: &rsa::Error) -> C {
    use rsa::Error as Rsa;
    C::Rsa(project!(error, Rsa [
        UnexpectedAlgorithm EvenModulus Exponent InvalidLength
        Verification InvalidKey SelfCheck
    ]
        Rsa::Der(error) => return C::Der(of_der(error)),
        Rsa::Pkcs1Capacity { .. } | Rsa::PssCapacity { .. } => model::Rsa::EncodingCapacity,
        Rsa::PrimeCount { .. } => model::Rsa::PrimeCount,
        Rsa::ModulusBits { .. } => model::Rsa::ModulusBits,
        Rsa::Entropy(_) => model::Rsa::Entropy,
        Rsa::Decryption(_) => model::Rsa::Decryption,
        _ => model::Rsa::Other,
    ))
}

fn of_ec(error: &ec::Error) -> C {
    use ec::Error as Ec;
    C::Ec(project!(error, Ec [
        InvalidPoint InvalidKey CurveMismatch Verification Malformed UnsupportedCurve
        UnexpectedAlgorithm
    ]
        Ec::Der(error) => return C::Der(of_der(error)),
        Ec::Decryption(_) => model::Ec::Decryption,
        _ => model::Ec::Other,
    ))
}

fn of_mldsa(error: &mldsa::Error) -> C {
    use mldsa::Error as MlDsa;
    C::MlDsa(
        project!(error, MlDsa [UnexpectedAlgorithm MalformedSignature Verification]
            MlDsa::InvalidKey{..}=>model::MlDsa::InvalidKey,
            MlDsa::Der(error) => return C::Der(of_der(error)),
            _ => model::MlDsa::Other,
        ),
    )
}

/// An application verifier can supply any X.509 cause, including ones that
/// the built-in verifier would classify separately from malformed certificates.
#[test]
fn a_verifiers_known_crypto_faults_keep_their_names() {
    use super::CertificateReason;
    use Error::{Ec, MlDsa, Rsa};
    use straumr_crypto::{keys::pbes2, rng::RngError};
    use straumr_diagnostics::CertificateRejection;

    let encrypted = pbes2::Error::Decryption;
    for (cause, rule) in [
        (
            Rsa(rsa::Error::PssCapacity {
                available: 64,
                digest: 32,
                salt: 32,
            }),
            "Rsa.EncodingCapacity",
        ),
        (Rsa(rsa::Error::Verification), "Rsa.Verification"),
        (Rsa(rsa::Error::SelfCheck), "Rsa.SelfCheck"),
        (Rsa(rsa::Error::Entropy(RngError::Os(5))), "Rsa.Entropy"),
        (Rsa(rsa::Error::Decryption(encrypted)), "Rsa.Decryption"),
        (Ec(ec::Error::CurveMismatch), "Ec.CurveMismatch"),
        (Ec(ec::Error::Verification), "Ec.Verification"),
        (Ec(ec::Error::Decryption(encrypted)), "Ec.Decryption"),
        (
            MlDsa(mldsa::Error::MalformedSignature),
            "MlDsa.MalformedSignature",
        ),
        (MlDsa(mldsa::Error::Verification), "MlDsa.Verification"),
    ] {
        let reason = CertificateReason::Malformed(Some(cause));
        let CertificateRejection::Malformed(kind) = reason.diagnostic() else {
            panic!()
        };
        assert_eq!(kind.names(), (None, rule));
    }
}

/// A rule of a family says which, since several have an `Empty` or a `Control`.
#[test]
fn a_rule_is_named_with_its_family_and_its_field() {
    let fault = Error::Malformed;
    for (error, field, rule) in [
        (None, None, "Unspecified"),
        (Some(fault(Fault::EmptySubject)), None, "EmptySubject"),
        (
            Some(fault(Fault::Name(NameField::Subject, NameRule::Empty))),
            Some("Subject"),
            "Name.Empty",
        ),
        (
            Some(fault(Fault::Extensions(
                ExtensionsField::Certificate,
                ExtensionsRule::Empty,
            ))),
            Some("Certificate"),
            "Extensions.Empty",
        ),
        (
            Some(fault(Fault::Constraint(
                ConstraintList::Permitted,
                ConstraintRule::Text(TextName::Email),
            ))),
            Some("Permitted"),
            "Constraint.Text.Email",
        ),
        (
            Some(fault(Fault::PssParameters(
                PssField::PublicKey,
                PssRule::TrailerField,
            ))),
            Some("PublicKey"),
            "PssParameters.TrailerField",
        ),
        (
            Some(der::Error::InvalidLength.into()),
            None,
            "Der.InvalidLength",
        ),
        (
            Some(Error::Ec(ec::Error::Der(der::Error::Truncated))),
            None,
            "Der.Truncated",
        ),
        (
            Some(Error::Ec(ec::Error::InvalidPoint)),
            None,
            "Ec.InvalidPoint",
        ),
        (
            Some(Error::ExtensionLimit(ExtensionsField::Certificate, 64)),
            None,
            "Limit.Extensions",
        ),
        (
            Some(Error::LimitExceeded(ParseLimit::CertificatePolicies)),
            None,
            "Limit.CertificatePolicies",
        ),
    ] {
        assert_eq!(named(error.as_ref()).names(), (field, rule));
    }
}
