//! The name that the diagnostics have for the rule which a certificate breaks. An event has no
//! room for a sentence that has to be put together, so a rule goes by what it is called here.
//!
//! Every kind of fault of this crate is matched in full, so that a new one gets its name. The
//! errors of straumr-crypto are open, and what they have added since is `Other`.
use crate::x509::{
    Error, Fault, GeneralNameForm, ParseLimit,
    fault::{
        ConstraintList, ConstraintRule, ExtensionsField, ExtensionsRule, NameField, NameRule,
        PartyNameField, PartyNameRule, PssField, SctField, TextName, TimeField, TimeRule,
    },
};
use straumr_crypto::{der, ec, keys::PssRule, mldsa, rsa};
use straumr_diagnostics::CertificateFault;

/// The names of the variants without fields behind a prefix, and then any other arms.
macro_rules! name {
    ($value:expr, $prefix:literal, $of:ident [$($variant:ident)*] $($rest:tt)*) => {
        match $value {
            $($of::$variant => concat!($prefix, stringify!($variant)),)*
            $($rest)*
        }
    };
}

pub(super) fn named(error: Option<&Error>) -> CertificateFault {
    let alone = |rule| CertificateFault { field: None, rule };
    let Some(error) = error else {
        return alone("Unspecified");
    };
    alone(match error {
        Error::Malformed(fault) => return of_fault(*fault),
        Error::Der(error) => of_der(error),
        Error::Rsa(error) => of_rsa(error),
        Error::Ec(error) => of_ec(error),
        Error::MlDsa(error) => of_mldsa(error),
        Error::LimitExceeded(limit) => name!(limit, "Limit.", ParseLimit [
            Extensions CertificatePolicies PolicyMappings Hosts Scts
        ]),
        Error::Entropy(_) => "Entropy",
        Error::UnsupportedAlgorithm => "UnsupportedAlgorithm",
        Error::DisallowedAlgorithm => "DisallowedAlgorithm",
        Error::DisallowedKey => "DisallowedKey",
        Error::UnsupportedName => "UnsupportedName",
    })
}

fn of_fault(fault: Fault) -> CertificateFault {
    let within = |field, rule| CertificateFault {
        field: Some(field),
        rule,
    };
    let rule = name!(fault, "", Fault [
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
        Fault::Name(field, rule) => return within(
            name!(field, "", NameField [
                Name Issuer Subject AltName PermittedSubtree ExcludedSubtree Responder
            ]),
            name!(rule, "Name.", NameRule [
                Empty EmptyRdn NotText BitString Encoding Control BlankPart Blank
            ]),
        ),
        Fault::Time(field, rule) => return within(
            name!(field, "", TimeField [
                Time NotBefore NotAfter ThisUpdate NextUpdate RevocationDate RevocationTime
                ProducedAt
            ]),
            name!(rule, "Time.", TimeRule [
                Missing Type Length UtcSuffix Digits Year Month Day TimeOfDay BeforeEpoch
            ]),
        ),
        Fault::PssParameters(field, rule) => return within(
            name!(field, "", PssField [PublicKey Signature]),
            name!(rule, "PssParameters.", PssRule [
                ExplicitDefaultSaltLength SaltLengthTooWide TrailerField
            ]),
        ),
        Fault::Extensions(field, rule) => return within(
            name!(field, "", ExtensionsField [
                Certificate Request Crl CrlEntry OcspResponse OcspSingleResponse
            ]),
            name!(rule, "Extensions.", ExtensionsRule [Empty Duplicate Unexpected CriticalFalse]),
        ),
        Fault::Constraint(list, rule) => return within(
            name!(list, "", ConstraintList [Permitted Excluded]),
            name!(rule, "Constraint.", ConstraintRule [
                Empty Form AddressLength Mask MappedAddress Trailing
            ]
                ConstraintRule::Text(form) => {
                    name!(form, "Constraint.Text.", TextName [Dns Email Uri])
                }
            ),
        ),
        Fault::PartyName(field, rule) => return within(
            name!(field, "", PartyNameField [NameAssigner PartyName]),
            name!(rule, "PartyName.", PartyNameRule [
                Type Empty Encoding Control Supplementary
            ]),
        ),
        Fault::AltNameBlank(form) => name!(form, "AltNameBlank.", TextName [Dns Email Uri]),
        Fault::AltNameText(form) => name!(form, "AltNameText.", TextName [Dns Email Uri]),
        Fault::EmptyAltName(form) => name!(form, "EmptyAltName.", GeneralNameForm [
            Other Email Dns X400 Directory EdiParty Uri Ip RegisteredId
        ]),
        Fault::SctShort(field) => name!(field, "SctShort.", SctField [
            List Entry Version LogId Timestamp Extensions HashAlgorithm SignatureAlgorithm
            Signature
        ]),
    );
    CertificateFault { field: None, rule }
}

fn of_der(error: &der::Error) -> &'static str {
    use der::Error as Der;
    name!(error, "Der.", Der [Truncated InvalidLength Malformed TrailingData]
        Der::UnexpectedTag { .. } => "Der.UnexpectedTag",
        Der::Pem(_) => "Der.Pem",
        _ => "Der.Other",
    )
}

fn of_rsa(error: &rsa::Error) -> &'static str {
    use rsa::Error as Rsa;
    name!(error, "Rsa.", Rsa [
        UnexpectedAlgorithm EvenModulus Exponent PrimeCount MessageTooLong InvalidLength
        Verification InvalidKey SelfCheck
    ]
        Rsa::Der(error) => of_der(error),
        Rsa::ModulusBits { .. } => "Rsa.ModulusBits",
        Rsa::Entropy(_) => "Rsa.Entropy",
        Rsa::Decryption(_) => "Rsa.Decryption",
        _ => "Rsa.Other",
    )
}

fn of_ec(error: &ec::Error) -> &'static str {
    use ec::Error as Ec;
    name!(error, "Ec.", Ec [
        InvalidPoint InvalidKey CurveMismatch Verification Malformed UnsupportedCurve
        UnexpectedAlgorithm
    ]
        Ec::Der(error) => of_der(error),
        Ec::Decryption(_) => "Ec.Decryption",
        _ => "Ec.Other",
    )
}

fn of_mldsa(error: &mldsa::Error) -> &'static str {
    use mldsa::Error as MlDsa;
    name!(error, "MlDsa.", MlDsa [UnexpectedAlgorithm InvalidKey MalformedSignature Verification]
        MlDsa::Der(error) => of_der(error),
        _ => "MlDsa.Other",
    )
}

/// An application verifier can supply any X.509 cause, including ones that
/// the built-in verifier would classify separately from malformed certificates.
#[test]
fn a_verifiers_known_crypto_faults_keep_their_names() {
    use super::CertificateReason;
    use Error::{Ec, MlDsa, Rsa};
    use straumr_crypto::{der::pkcs8::pbes2, rng::RngError};
    use straumr_diagnostics::CertificateRejection;

    let encrypted = pbes2::Error::Decryption;
    for (cause, rule) in [
        (Rsa(rsa::Error::MessageTooLong), "Rsa.MessageTooLong"),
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
        assert_eq!(
            reason.diagnostic(),
            CertificateRejection::Malformed(CertificateFault { field: None, rule })
        );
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
            Some(Error::LimitExceeded(ParseLimit::Extensions)),
            None,
            "Limit.Extensions",
        ),
    ] {
        assert_eq!(named(error.as_ref()), CertificateFault { field, rule });
    }
}
