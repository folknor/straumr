//! What is known about the pinned corpus. `limbo-policy.txt` has the divergences with their
//! explanations, and the rest is here, in the types that the refusals have.
use super::{
    corpus::PIN,
    judge::{Ledger, Refusal, input, read_policy},
    run::{Cause, Failure, Input},
};
use straumr_crypto::{der, mldsa, oid};
use straumr_pki::{
    x509::{
        CrlError, Error, Fault, KeyUsageBit, UnsupportedExtension,
        fault::{
            ConstraintList, ConstraintRule, ExtensionsField, ExtensionsRule, NameField, NameRule,
            TextName,
        },
        oid as known,
    },
    {CertificateReason, NameForm, PathLimit, StoreError},
};

/// The critical extension that nobody knows, of the corpus' own.
fn unknown() -> UnsupportedExtension {
    oid!(1, 3, 6, 1, 4, 1, 55738, 666, 1).into()
}

pub fn pinned() -> Ledger<'static> {
    Ledger {
        policy: read_policy(include_str!("../../testdata/limbo-policy.txt")),
        inputs: inputs(),
        depths: vec![
            ("pathlen::max-chain-depth-0", 0),
            ("pathlen::max-chain-depth-0-exhausted", 0),
            ("pathlen::max-chain-depth-1", 1),
            ("pathlen::max-chain-depth-1-exhausted", 1),
            ("pathlen::max-chain-depth-1-self-issued", 1),
            (
                "pathological::intermediate-cycle-distinct-cas-max-depth",
                255,
            ),
        ],
        answers: answers(),
        census: census(),
        excepted: PIN.excepted,
    }
}

fn negative_integer() -> der::Error {
    der::Error::At {
        position: 0,
        expected: Some(der::tag::INTEGER),
        fault: der::Fault::NegativeInteger,
    }
}

/// Every input that a store or the reader of names refuses. A case whose input was refused says
/// little about the checks behind it, so a loader that began refusing more would pass for a
/// verifier that rejects well.
fn inputs() -> Vec<(&'static str, Failure)> {
    let root = |id, index, error| input(id, Input::Root(index), Cause::Store(error));
    let malformed = |fault| StoreError::Certificate(Error::Malformed(fault));
    let mask = || {
        malformed(Fault::Constraint(
            ConstraintList::Permitted,
            ConstraintRule::Mask,
        ))
    };
    let crl = |id, error| input(id, Input::Crl(0), Cause::Crl(error));
    let invalid = |fault| CrlError::Invalid(Error::Malformed(fault));
    let critical = StoreError::UnsupportedCritical;
    let certificate = StoreError::Certificate;
    vec![
        root(
            "rfc5280::aki::critical-aki",
            0,
            critical(known::AUTHORITY_KEY_IDENTIFIER.into()),
        ),
        crl(
            "rfc5280::crl::crlnumber-critical",
            invalid(Fault::CriticalCrlNumber),
        ),
        crl(
            "rfc5280::crl::crl-unknown-critical-extension",
            CrlError::UnsupportedExtension(unknown()),
        ),
        crl("rfc5280::crl::crlnumber-missing", CrlError::MissingNumber),
        crl(
            "rfc5280::crl::entry-unknown-critical-extension",
            CrlError::UnsupportedEntryExtension(0, unknown()),
        ),
        root("rfc5280::nc::invalid-ipv4-address", 0, mask()),
        root("rfc5280::nc::invalid-ipv6-address", 0, mask()),
        root(
            "rfc5280::serial::negative",
            0,
            StoreError::Certificate(Error::Der(negative_integer())),
        ),
        root(
            "rfc5280::ski::critical-ski",
            0,
            critical(known::SUBJECT_KEY_IDENTIFIER.into()),
        ),
        root(
            "rfc5280::ca-empty-subject",
            0,
            malformed(Fault::EmptySubject),
        ),
        root(
            "rfc5280::unknown-critical-extension-root",
            0,
            critical(unknown()),
        ),
        root(
            "rfc5280::unknown-critical-extension-unrelated-root",
            1,
            critical(unknown()),
        ),
        root(
            "rfc5280::root-inconsistent-ca-extensions",
            0,
            malformed(Fault::KeyUsageEmpty),
        ),
        // The A-label asked for stands for no name.
        input(
            "webpki::cn::utf8-vs-punycode-mismatch",
            Input::Name,
            Cause::Name,
        ),
        crl(
            "webpki::crl::crl-duplicate-revoked-serial",
            invalid(Fault::CrlDuplicateSerial),
        ),
        root(
            "webpki::explicit-curve",
            0,
            certificate(Error::UnsupportedAlgorithm),
        ),
        root(
            "webpki::forbidden-p192-root",
            0,
            certificate(Error::UnknownKeyCurve(
                oid!(1, 2, 840, 10045, 3, 1, 1).into(),
            )),
        ),
        root(
            "webpki::forbidden-dsa-root",
            0,
            certificate(Error::UnknownKeyAlgorithm(
                oid!(1, 2, 840, 10040, 4, 1).into(),
            )),
        ),
    ]
}

/// The cases for which a refusal alone would show too little: those of ML-DSA, those that we
/// refuse and the corpus does not, and those that the verifier gives up on.
fn answers() -> Vec<(&'static str, Option<Refusal>)> {
    use CertificateReason::{ForbiddenKeyUsage, InvalidSignature, Limit, MissingKeyUsage};
    let leaf = |reason| Some((reason, Some(0)));
    let limit = |limit| Some((Limit(limit), None));
    let wrong = Error::MlDsa(mldsa::VerifyError::Verification);
    vec![
        ("rfc9881::ml-dsa-44", None),
        ("rfc9881::ml-dsa-65", None),
        ("rfc9881::ml-dsa-87", None),
        (
            "rfc9881::ml-dsa-44-bad-signature",
            leaf(InvalidSignature(Some(wrong))),
        ),
        (
            "rfc9881::ml-dsa-44-key-encipherment",
            leaf(ForbiddenKeyUsage(KeyUsageBit::KeyEncipherment)),
        ),
        (
            "rfc9881::ml-dsa-44-key-agreement",
            leaf(ForbiddenKeyUsage(KeyUsageBit::KeyAgreement)),
        ),
        (
            "pathlen::validation-ignores-pathlen-in-leaf",
            leaf(MissingKeyUsage(KeyUsageBit::DigitalSignature)),
        ),
        (
            "rfc5280::ca-as-leaf",
            leaf(MissingKeyUsage(KeyUsageBit::DigitalSignature)),
        ),
        (
            "pathological::pathological-chain-distinct-subject-distinct-key",
            limit(PathLimit::CertificateCount),
        ),
        (
            "pathological::pathological-chain-same-subject-distinct-key",
            limit(PathLimit::CertificateCount),
        ),
        (
            "pathological::pathological-chain-distinct-subject-same-key",
            limit(PathLimit::CertificateCount),
        ),
        (
            "pathological::pathological-chain-same-subject-same-key",
            limit(PathLimit::CertificateCount),
        ),
        ("pathological::nc-dos-1", limit(PathLimit::Comparisons)),
        ("pathological::nc-dos-2", limit(PathLimit::Comparisons)),
        ("pathological::nc-dos-3", limit(PathLimit::Comparisons)),
    ]
}

/// Most cases expect a refusal and do not say which. If a change turns one reason into another
/// for many of them, no verdict shows it, and these numbers do. They are what was found, not what
/// the corpus asks for.
fn census() -> Vec<(usize, Refusal)> {
    use CertificateReason::*;
    let malformed = |fault| Malformed(Some(Error::Malformed(fault)));
    let candidate = |reason| RejectedIssuerCandidate(Box::new(reason));
    let constraint = |list, rule| candidate(malformed(Fault::Constraint(list, rule)));
    let signature = InvalidSignature(Some(Error::MlDsa(mldsa::VerifyError::Verification)));
    let sequence = der::Error::UnexpectedTag {
        expected: 0x30,
        found: 0x65,
    };
    // By position: laid to no certificate, to the leaf, and to those above it.
    let nowhere = vec![
        (1, DisallowedKey),
        (1, ExactAnchorRequired),
        (4, Limit(PathLimit::CertificateCount)),
        (3, Limit(PathLimit::Comparisons)),
        (1, MissingKeyUsage(KeyUsageBit::CrlSign)),
        (4, UnknownIssuer),
    ];
    let leaf = vec![
        (2, CaExtensionOnLeaf),
        (4, DisallowedKey),
        (1, ExactAnchorRequired),
        (9, Expired),
        (1, ForbiddenKeyUsage(KeyUsageBit::KeyAgreement)),
        (1, ForbiddenKeyUsage(KeyUsageBit::KeyCertSign)),
        (1, ForbiddenKeyUsage(KeyUsageBit::KeyEncipherment)),
        (1, InvalidSerial),
        (1, signature),
        (1, Malformed(Some(Error::Der(negative_integer())))),
        (1, Malformed(Some(Error::Der(sequence)))),
        (45, malformed(Fault::AltAddressLength)),
        (506, malformed(Fault::AltNameForm)),
        (3, malformed(Fault::AltNameText(TextName::Dns))),
        (2, malformed(Fault::AltNameText(TextName::Email))),
        (2, malformed(Fault::AltNameText(TextName::Uri))),
        (37, malformed(Fault::DnsNameIsAddress)),
        (1, malformed(Fault::DnsNameLabel)),
        (1, malformed(Fault::EmptyExtendedKeyUsage)),
        (1, malformed(Fault::EmptySubject)),
        (
            1,
            malformed(Fault::Extensions(
                ExtensionsField::Certificate,
                ExtensionsRule::Duplicate,
            )),
        ),
        (
            2,
            malformed(Fault::Name(NameField::Issuer, NameRule::Empty)),
        ),
        (1, malformed(Fault::SerialTooLong)),
        (1, malformed(Fault::SignatureAlgorithms)),
        (4, MissingKeyUsage(KeyUsageBit::DigitalSignature)),
        (4, NameConstraint(NameForm::Directory)),
        (3154, NameConstraint(NameForm::Dns)),
        (7, NameConstraint(NameForm::Email)),
        (2333, NameConstraint(NameForm::Ip)),
        (576, NameConstraint(NameForm::MissingHost)),
        (1, NameConstraint(NameForm::Unsupported)),
        (2, NameConstraint(NameForm::Uri)),
        (2047, NameMismatch),
        (3, NotYetValid),
        (1, Purpose),
        (5, RevocationUndetermined),
        (4, Revoked),
        (11, UnknownIssuer),
        (1, UnsupportedCritical(unknown())),
        // authorityInfoAccess, which is not read here and must not be critical.
        (
            1,
            UnsupportedCritical(oid!(1, 3, 6, 1, 5, 5, 7, 1, 1).into()),
        ),
    ];
    let first = vec![
        (2, NameConstraint(NameForm::Dns)),
        (3, Purpose),
        (1, candidate(Expired)),
        (
            1,
            constraint(ConstraintList::Excluded, ConstraintRule::Empty),
        ),
        (
            2,
            constraint(ConstraintList::Permitted, ConstraintRule::Empty),
        ),
        (1, candidate(malformed(Fault::EmptyNameConstraints))),
        (1, candidate(malformed(Fault::EmptyPublicKey))),
        (7, candidate(NotCa)),
        (1, candidate(UnsupportedCritical(unknown()))),
        (3, UnsupportedAlgorithm),
    ];
    let second = vec![
        (4, NameConstraint(NameForm::Dns)),
        (1, PathLen),
        (1, Purpose),
        (2, candidate(NotCa)),
        (1, UnsupportedAlgorithm),
    ];
    let third = vec![(1, PathLen)];
    // BetterTLS puts many certificates before the one at fault.
    let far = || {
        vec![
            (1, Purpose),
            (2, candidate(NotCa)),
            (1, UnsupportedAlgorithm),
        ]
    };
    let positions = [
        (None, nowhere),
        (Some(0), leaf),
        (Some(1), first),
        (Some(2), second),
        (Some(3), third),
        (Some(31), far()),
        (Some(34), far()),
    ];
    let mut census = Vec::new();
    for (position, rows) in positions {
        let rows = rows.into_iter();
        census.extend(rows.map(|(count, reason)| (count, (reason, position))));
    }
    census
}
