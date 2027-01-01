//! Pure decisions for Security.framework. OSStatus values from Apple's SecBase.h.
use crate::model::{PkiSystemDetail as Detail, PkiSystemVerdict};
use crate::pki::Judgement;
use crate::system::VerifierError;
use crate::system::machine::PlatformPath;
use crate::system::{Extra, PlatformCall, PlatformError};
use crate::x509::Time;
use crate::{CertificateError, CertificateReason, Classification};
use alloc::vec::Vec;

const ITEM_NOT_FOUND: i32 = -25300;
const NO_TRUST_SETTINGS: i32 = -25263;

use crate::model::TrustDomain::{self, Admin as ADMIN, System as SYSTEM, User as USER};

// Application anchors take precedence over keychain policy. Leave the
// decision to macOS on any trust setting or query failure in any domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Settings {
    Absent,
    Present(TrustDomain),
    Failed(TrustDomain, i32),
}

fn settings_for(mut settings: impl FnMut(u32) -> i32) -> Settings {
    for domain in [USER, ADMIN, SYSTEM] {
        match settings(domain as u32) {
            ITEM_NOT_FOUND | NO_TRUST_SETTINGS => (),
            0 => return Settings::Present(domain),
            code => return Settings::Failed(domain, code),
        }
    }
    Settings::Absent
}

/// The extra roots that macOS is to take as anchors, each with what it is given for it.
///
/// Query only eligible anchors. An exact pin still needs a valid leaf,
/// but a CA used solely to issue other certificates is outside the path.
/// Do this before offering a pin. A check of the chosen path runs only after
/// acceptance and cannot preserve the refusal for an expired pin here.
pub(in crate::system) fn anchors<'a, T>(
    extras: &'a [Extra],
    leaf: &[u8],
    time: &Time,
    mut certificate: impl FnMut(&[u8]) -> Result<T, VerifierError>,
    mut settings: impl FnMut(&T, u32) -> i32,
    judgement: Judgement,
) -> Result<Vec<(&'a Extra, T)>, VerifierError> {
    let mut anchors = Vec::new();
    let mut present = false;
    let mut failed = false;
    for extra in extras {
        let index = extra.index;
        let exact = extra.matches(leaf);
        if extra.anchor.grant(exact).is_none() {
            continue;
        }
        let anchor = certificate(&extra.der)?;
        let detail = match settings_for(|domain| settings(&anchor, domain)) {
            Settings::Absent => None,
            Settings::Present(domain) => Some(Detail::SettingsPresent { domain, index }),
            Settings::Failed(domain, status) => Some(Detail::SettingsFailed {
                domain,
                index,
                status,
            }),
        };
        if let Some(detail) = detail {
            let reported = if matches!(detail, Detail::SettingsPresent { .. }) {
                &mut present
            } else {
                &mut failed
            };
            if !*reported {
                judgement.detail(detail);
                *reported = true;
            }
            continue;
        }
        if exact {
            extra.validity.check(time).map_err(|e| {
                CertificateError::new(CertificateReason::from(e)).at(crate::ChainIndex(0))
            })?;
        }
        anchors.push((extra, anchor));
    }
    Ok(anchors)
}

/// By whose trust macOS accepted `path`. It asks the anchors it was `given` before its own
/// settings and roots, so a path that ends at one of them counts because of it. An extra
/// root that was left to macOS is not among them.
pub(in crate::system) fn accepted<'a>(
    path: crate::pki::bounded::Chain,
    given: &[&'a Extra],
) -> PlatformPath<'a> {
    let supplied = path
        .entries()
        .last()
        .and_then(|last| crate::system::Extras::ending(given.iter().copied(), last));
    match supplied {
        Some(extra) => PlatformPath::Supplied {
            path,
            anchor: &extra.anchor,
        },
        None => PlatformPath::Machine(path.alone()),
    }
}

/// A code from the Security.framework evaluation domain, after checking the domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EvaluationCode(isize);

const INTERNAL_ERROR: EvaluationCode = EvaluationCode(-67671);
const CERTIFICATE_EXPIRED: EvaluationCode = EvaluationCode(-67818);
const CERTIFICATE_NOT_VALID_YET: EvaluationCode = EvaluationCode(-67819);
const CERTIFICATE_REVOKED: EvaluationCode = EvaluationCode(-67820);
const NOT_TRUSTED: EvaluationCode = EvaluationCode(-67843);
const CREATE_CHAIN_FAILED: EvaluationCode = EvaluationCode(-25318);
const HOST_NAME_MISMATCH: EvaluationCode = EvaluationCode(-67602);

// Security.framework's messages are localized. Check the symbols directly
// against the installed SDK using the declarations shipped with the platform.

/// Whether a refusal reads as a name mismatch. macOS names the most serious
/// fault only, so this is a reason to look closer and never one to accept.
pub(in crate::system) fn names_another_host(code: Option<isize>) -> bool {
    code == Some(HOST_NAME_MISMATCH.0)
}

/// What `SecTrustCopyExceptions` recorded: every fault of the path macOS
/// chose, one dictionary per certificate from the leaf up, without trailing
/// empty ones.
#[derive(Clone)]
pub(in crate::system) struct Faults {
    /// Dictionaries in the array.
    pub certificates: usize,
    /// Entries in the first one.
    pub entries: usize,
    /// Its `SHA1Digest`, the certificate the exceptions belong to.
    pub digest: Option<Vec<u8>>,
    /// Its `SSLHostname`, `Some(false)` for a failed name comparison.
    pub hostname: Option<bool>,
    /// It has a numeric `ExceptionResetCount`, which macOS adds once the
    /// user has ever reset the exceptions.
    pub reset_count: bool,
    /// Some certificate of the path has `AnchorTrusted` as `false`: the path ends
    /// at none that macOS trusts.
    pub anchor_untrusted: bool,
}

/// An exception can be installed only from the original bytes for the evaluated leaf.
pub(in crate::system) struct NameOnly<'a, T> {
    blob: &'a T,
    _leaf: &'a [u8],
}
impl<'a, T> NameOnly<'a, T> {
    pub(in crate::system) fn blob(&self) -> &'a T {
        self.blob
    }
}

pub(in crate::system) fn name_only<'a, T>(
    blob: &'a T,
    leaf: &'a [u8],
    decode: impl FnOnce(&T) -> Option<Faults>,
) -> Result<NameOnly<'a, T>, Detail> {
    let faults = decode(blob).ok_or(Detail::ExceptionsUnreadable)?;
    if faults.certificates > 1 || faults.anchor_untrusted {
        return Err(Detail::AdditionalFault);
    }
    // Count only keys with their required types. Any remaining entry
    // (including a wrongly typed optional reset counter) vetoes the retry.
    let known = usize::from(faults.digest.is_some())
        + usize::from(faults.hostname.is_some())
        + usize::from(faults.reset_count);
    if faults.certificates != 1
        || faults.entries != known
        || faults.digest.as_deref() != Some(straumr_crypto::hash::sha1(leaf).as_slice())
        || faults.hostname != Some(false)
    {
        return Err(Detail::ExceptionsUnreadable);
    }
    Ok(NameOnly { blob, _leaf: leaf })
}

/// Codes with which the evaluation itself failed. None is a finding on a
/// certificate: they stand for a call macOS does not take or has no memory for,
/// a disk it cannot read, or a service that does not answer. For the last,
/// Security.framework gives a result without details and then errSecInternal.
/// Not here is errSecInternalError (-67671), with which it starts to look for the
/// fault of a path it has judged, and which can be left over.
const OPERATIONAL: &[(&str, isize)] = &[
    ("errSecUnimplemented", -4),
    ("errSecDiskFull", -34),
    ("errSecIO", -36),
    ("errSecParam", -50),
    ("errSecAllocate", -108),
    ("errSecInternalComponent", -2_070),
    ("errSecCoreFoundationUnknown", -4_960),
    ("errSecNotAvailable", -25_291),
    ("errSecInteractionNotAllowed", -25_308),
    ("errSecInternal", -26_276),
    ("errSecMissingEntitlement", -34_018),
];

/// What `SecTrustEvaluateWithError` said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::system) enum Evaluation {
    Trusted,
    /// Not, with the code of the error if it gave one.
    Not(Option<isize>),
    OtherDomain(isize),
}

/// The verdict on a server whose path macOS evaluated as `first`.
///
/// `without_the_name` evaluates the path again with the comparison of the name
/// excepted, or gives `None` if that is not the one thing wrong with it. Its
/// answer is then the one that counts. `recorded` is what macOS noted about the
/// path of `first`. It is not asked for after a second evaluation: reading the
/// record then makes macOS evaluate a third time without the exception, and that
/// one may be about another path.
///
/// The code behind a refusal is told as part of `judgement`, since most have a reason of ours
/// in place of it.
pub(in crate::system) fn verdict(
    judgement: Judgement,
    first: Evaluation,
    name_exempt: bool,
    without_the_name: impl FnOnce() -> Result<Option<Evaluation>, VerifierError>,
    recorded: impl FnOnce() -> Option<Faults>,
) -> Result<(), VerifierError> {
    let mut last = first;
    if let Evaluation::Not(code) = first
        && name_exempt
        && names_another_host(code)
        && let Some(second) = without_the_name()?
    {
        last = second;
    }
    let unavailable = |code| PlatformError::failed(PlatformCall::SecTrustEvaluateWithError, code);
    let code = match last {
        Evaluation::Trusted => return Ok(()),
        Evaluation::OtherDomain(code) => {
            return Err(unavailable(Some(crate::PlatformCode::OtherDomain(code))));
        }
        Evaluation::Not(None) => return Err(unavailable(None)),
        Evaluation::Not(Some(code)) => {
            if OPERATIONAL.iter().any(|(_, value)| *value == code)
                || !matches!(
                    EvaluationCode(code),
                    CERTIFICATE_EXPIRED
                        | CERTIFICATE_NOT_VALID_YET
                        | CERTIFICATE_REVOKED
                        | NOT_TRUSTED
                        | CREATE_CHAIN_FAILED
                        | HOST_NAME_MISMATCH
                        | INTERNAL_ERROR
                )
            {
                return Err(unavailable(Some(crate::PlatformCode::MacEvaluation(code))));
            }
            code
        }
    };
    judgement.system(PkiSystemVerdict::MacOsRefused { code });
    let refusal = refusal(code);
    // Several faults share this code, a denylisted key among them. Only one of
    // them is that the path ends nowhere.
    if last == first
        && EvaluationCode(code) == NOT_TRUSTED
        && recorded().is_some_and(|faults| faults.anchor_untrusted)
    {
        return Err(refusal.with_reason(CertificateReason::UnknownIssuer).into());
    }
    Err(refusal.into())
}

fn refusal(code: isize) -> CertificateError {
    use CertificateReason as Reason;
    let make = |reason| {
        CertificateError::new(reason).with_platform_code(crate::PlatformCode::MacEvaluation(code))
    };
    let raw = Reason::Verifier {
        code: Some(crate::PlatformCode::MacEvaluation(code)),
    };
    let reason = match EvaluationCode(code) {
        CERTIFICATE_EXPIRED => Reason::Expired,
        CERTIFICATE_NOT_VALID_YET => Reason::NotYetValid,
        CERTIFICATE_REVOKED => Reason::Revoked,
        NOT_TRUSTED => {
            return make(raw).with_classification(Classification::Untrusted);
        }
        CREATE_CHAIN_FAILED => Reason::UnknownIssuer,
        HOST_NAME_MISMATCH => {
            return make(Reason::NameMismatch).at(crate::ChainIndex(0));
        }
        _ => raw,
    };
    make(reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::tests::stand_in;
    use alloc::vec;
    use straumr_base::time::UnixSecond;

    #[test]
    fn all_domains_must_report_absence() {
        assert_eq!(
            settings_for(|d| if d == 1 { -25300 } else { -25263 }),
            Settings::Absent
        );
        for domain in [USER, ADMIN, SYSTEM] {
            for status in [0, -1] {
                assert_eq!(
                    settings_for(|d| if d == domain as u32 { status } else { -25300 }),
                    if status == 0 {
                        Settings::Present(domain)
                    } else {
                        Settings::Failed(domain, status)
                    }
                );
            }
        }
    }

    #[test]
    fn skipped_settings_distinguish_denial_from_query_failure() {
        let extras = [
            stand_in(1, true),
            Extra {
                index: crate::ExtraRootIndex(2),
                ..stand_in(2, true)
            },
            Extra {
                index: crate::ExtraRootIndex(3),
                ..stand_in(3, true)
            },
        ];
        let (_, events) = straumr_test_support::observed_as::<crate::telemetry::Event, _>(|| {
            let given = anchors(
                &extras,
                &[4],
                &Time::from_unix(UnixSecond::new(10)),
                |der| Ok(der[0]),
                |cert, _| if *cert == 1 { 0 } else { -1 },
                Judgement::begin(),
            )
            .unwrap();
            assert!(given.is_empty());
        });
        use crate::telemetry::Event::PkiSystemDetail;
        assert!(matches!(
            events.as_slice(),
            [
                PkiSystemDetail {
                    detail: Detail::SettingsPresent {
                        index: crate::ExtraRootIndex(0),
                        domain: USER
                    },
                    ..
                },
                PkiSystemDetail {
                    detail: Detail::SettingsFailed {
                        index: crate::ExtraRootIndex(2),
                        domain: USER,
                        status: -1
                    },
                    ..
                }
            ]
        ));
    }

    #[test]
    fn conversion_failure_precedes_settings() {
        let extras = [stand_in(1, true)];
        let result = anchors(
            &extras,
            &[2],
            &Time::from_unix(UnixSecond::new(10)),
            |_| {
                Err::<(), _>(VerifierError::from(PlatformError::Input(
                    crate::PlatformInput::Length,
                )))
            },
            |_, _| panic!("query without a certificate"),
            Judgement::begin(),
        );
        assert!(matches!(result, Err(VerifierError::Unavailable(_))));
    }

    #[test]
    fn pins_apply_only_to_the_exact_leaf_within_its_validity() {
        use crate::x509::Validity;
        let extras = [true, false].map(|issues| Extra {
            validity: Validity::new(
                Time::from_unix(UnixSecond::new(10)),
                Time::from_unix(UnixSecond::new(20)),
            )
            .unwrap(),
            ..stand_in(u8::from(issues), issues)
        });
        let select = |leaf, now, status| {
            let given = anchors(
                &extras,
                &[leaf],
                &Time::from_unix(UnixSecond::new(now)),
                |der| Ok(der[0]),
                |_, _| status,
                Judgement::begin(),
            )?;
            // Each beside what it was made into.
            Ok::<Vec<u8>, VerifierError>(
                given
                    .into_iter()
                    .map(|(extra, cert)| {
                        assert_eq!(extra.der, [cert]);
                        cert
                    })
                    .collect(),
            )
        };
        assert_eq!(select(2, 21, ITEM_NOT_FOUND).unwrap(), [1]);
        for now in [10, 20] {
            assert_eq!(select(0, now, NO_TRUST_SETTINGS).unwrap(), [1, 0]);
        }
        for (now, reason) in [
            (9, CertificateReason::NotYetValid),
            (21, CertificateReason::Expired),
        ] {
            for leaf in [0, 1] {
                let expired = CertificateError::new(reason.clone()).at(crate::ChainIndex(0));
                assert_eq!(select(leaf, now, ITEM_NOT_FOUND), Err(expired.into()));
                assert!(select(leaf, now, 0).unwrap().is_empty());
            }
        }
    }

    /// Only what macOS was given in this evaluation can have been trusted because of us, and
    /// only as the end of the path.
    #[test]
    fn a_path_rests_on_a_given_root_only_where_it_ends_there() {
        let extras = [stand_in(1, true), stand_in(2, true)];
        let supplier = |path: &[u8], given: &[&Extra]| {
            let path: Vec<Vec<u8>> = path.iter().map(|&cert| vec![cert]).collect();
            let peer = [vec![9]];
            let sent = crate::pki::Presentation::fixture(&peer, &[]).unwrap();
            let bounded = crate::pki::bounded::Chain::check(path.clone(), &sent).unwrap();
            match accepted(bounded, given) {
                PlatformPath::Machine(chains) => {
                    assert_eq!(chains.chains(), [path]);
                    None
                }
                PlatformPath::Supplied {
                    path: same,
                    anchor: by,
                } => {
                    assert_eq!(same.entries(), path);
                    let by = extras
                        .iter()
                        .find(|e| core::ptr::eq(&raw const e.anchor, by));
                    Some(by.unwrap().der[0])
                }
            }
        };
        let [first, second] = &extras;
        assert_eq!(supplier(&[9, 8, 1], &[first, second]), Some(1));
        assert_eq!(supplier(&[9, 8, 2], &[first, second]), Some(2));
        assert_eq!(supplier(&[1], &[first]), Some(1));
        // One that was left to macOS, one of its own, and one further down.
        assert_eq!(supplier(&[9, 8, 2], &[first]), None);
        assert_eq!(supplier(&[9, 8, 7], &[first, second]), None);
        assert_eq!(supplier(&[9, 1, 7], &[first, second]), None);
        assert_eq!(supplier(&[], &[first]), None);
    }

    #[test]
    fn only_a_lone_name_mismatch_of_this_leaf_is_excused() {
        let leaf = b"leaf";
        let only_the_name = |faults: &Faults, leaf: &[u8]| {
            name_only(faults, leaf, |f| Some(f.clone()))
                .is_ok_and(|proof| core::ptr::eq(proof.blob(), faults))
        };
        let good = || Faults {
            certificates: 1,
            entries: 2,
            digest: Some(straumr_crypto::hash::sha1(leaf).to_vec()),
            hostname: Some(false),
            reset_count: false,
            anchor_untrusted: false,
        };
        assert!(only_the_name(&good(), leaf));
        assert!(!only_the_name(
            &Faults {
                anchor_untrusted: true,
                ..good()
            },
            leaf
        ));
        let counted = Faults {
            entries: 3,
            reset_count: true,
            ..good()
        };
        assert!(only_the_name(&counted, leaf));
        assert!(!only_the_name(&good(), b"another leaf"));
        for (what, faults) in [
            (
                "no path",
                Faults {
                    certificates: 0,
                    ..good()
                },
            ),
            (
                "a fault above the leaf",
                Faults {
                    certificates: 2,
                    ..good()
                },
            ),
            (
                "another fault of the leaf",
                Faults {
                    entries: 3,
                    ..good()
                },
            ),
            (
                "both",
                Faults {
                    entries: 4,
                    ..counted
                },
            ),
            (
                "a missing entry",
                Faults {
                    entries: 2,
                    reset_count: true,
                    ..good()
                },
            ),
            (
                "no digest",
                Faults {
                    digest: None,
                    ..good()
                },
            ),
            (
                "a short digest",
                Faults {
                    digest: Some(vec![0; 4]),
                    ..good()
                },
            ),
            (
                "no name fault",
                Faults {
                    hostname: None,
                    ..good()
                },
            ),
            (
                "an odd value",
                Faults {
                    hostname: Some(true),
                    ..good()
                },
            ),
        ] {
            assert!(!only_the_name(&faults, leaf), "{what}");
        }
        assert!(names_another_host(Some(-67602)));
        for code in [None, Some(0), Some(-67818), Some(-67820), Some(-67843)] {
            assert!(!names_another_host(code));
        }
    }

    #[test]
    fn primary_failure_and_missing_error() {
        use CertificateReason as Reason;
        let other = |code: Option<isize>| Reason::Verifier {
            code: code.map(crate::PlatformCode::MacEvaluation),
        };
        for (code, reason, classification) in [
            (
                Some(-67818),
                Reason::Expired,
                crate::Classification::Validity,
            ),
            (
                Some(-67819),
                Reason::NotYetValid,
                crate::Classification::Validity,
            ),
            (
                Some(-67820),
                Reason::Revoked,
                crate::Classification::Revoked,
            ),
            (
                Some(-67843),
                other(Some(-67843)),
                crate::Classification::Untrusted,
            ),
            (
                Some(-25318),
                Reason::UnknownIssuer,
                crate::Classification::Untrusted,
            ),
            (
                Some(-67602),
                Reason::NameMismatch,
                crate::Classification::Invalid,
            ),
        ] {
            let refusal = refusal(code.unwrap());
            assert_eq!(
                refusal.platform_code(),
                code.map(crate::PlatformCode::MacEvaluation)
            );
            assert_eq!(refusal.reason(), &reason);
            assert_eq!(refusal.classification(), classification, "{code:?}");
            assert_eq!(last_word(Evaluation::Not(code), false), Err(refusal.into()));
        }
        for unknown in [
            Evaluation::Not(None),
            Evaluation::Not(Some(0)),
            Evaluation::Not(Some(-67821)),
            Evaluation::OtherDomain(CERTIFICATE_EXPIRED.0),
            Evaluation::OtherDomain(HOST_NAME_MISMATCH.0),
        ] {
            assert!(matches!(
                last_word(unknown, false),
                Err(VerifierError::Unavailable(_))
            ));
        }
        // Not taken from the list above, which could lack one.
        for code in [
            -4, -34, -36, -50, -108, -2070, -4960, -25291, -25308, -26276, -34018,
        ] {
            let said = last_word(Evaluation::Not(Some(code)), true);
            assert!(matches!(said, Err(VerifierError::Unavailable(_))), "{code}");
        }
        // This one can stand for any fault of a path.
        let said = last_word(Evaluation::Not(Some(-67671)), true);
        assert!(matches!(said, Err(VerifierError::Refused(_))));
    }

    fn last_word(said: Evaluation, anchor_untrusted: bool) -> Result<(), VerifierError> {
        let recorded = Faults {
            certificates: 1,
            entries: 2,
            digest: None,
            hostname: None,
            reset_count: false,
            anchor_untrusted,
        };
        verdict(
            Judgement::begin(),
            said,
            false,
            || panic!("not exempt"),
            || Some(recorded),
        )
    }

    /// The answer that decided is told with its code, also if it has a reason of ours. A second
    /// one takes the place of the first, and a call that failed is no answer.
    #[test]
    fn the_code_of_a_refusal_is_told() {
        use crate::telemetry::Event;
        use Evaluation::{Not, Trusted};
        let name = Not(Some(-67602));
        for (first, second, told) in [
            (Not(Some(-67818)), None, Some(Some(-67818))),
            (Not(None), None, None),
            (name, None, Some(Some(-67602))),
            (name, Some(Not(Some(-67820))), Some(Some(-67820))),
            (name, Some(Trusted), None),
            (name, Some(Not(Some(-108))), None),
            (Not(Some(-108)), None, None),
            (Trusted, None, None),
        ] {
            let (number, events) =
                straumr_test_support::observed_as::<crate::telemetry::Event, _>(|| {
                    let judgement = Judgement::begin();
                    let said = verdict(judgement, first, true, || Ok(second), || None);
                    let Err(VerifierError::Refused(refusal)) = said else {
                        return None;
                    };
                    refusal.of_judgement(judgement.id()).judgement()
                });
            let codes: Vec<_> = events
                .iter()
                .map(|event| match event {
                    Event::PkiSystemVerdict {
                        verdict: PkiSystemVerdict::MacOsRefused { code },
                        judgement,
                    } => {
                        assert_eq!(Some(*judgement), number);
                        *code
                    }
                    other => panic!("{other:?}"),
                })
                .collect();
            assert_eq!(
                codes,
                Vec::from_iter(told.flatten()),
                "{first:?} {second:?}"
            );
        }
    }

    /// That the issuer is unknown takes more than the code that says "not
    /// trusted", and the evidence counts for no other code.
    #[test]
    fn an_unknown_issuer_needs_evidence() {
        let reason = |code| match last_word(Evaluation::Not(Some(code)), true) {
            Err(VerifierError::Refused(refusal)) => {
                (refusal.reason().clone(), refusal.classification())
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(
            reason(-67843),
            (
                CertificateReason::UnknownIssuer,
                crate::Classification::Untrusted
            )
        );
        assert_eq!(
            reason(-67820),
            (CertificateReason::Revoked, crate::Classification::Revoked)
        );
        assert_eq!(last_word(Evaluation::Trusted, true), Ok(()));
    }

    /// With the name exempt, the second evaluation has the last word, whatever it
    /// is. It is asked for only over a name.
    #[test]
    fn the_second_evaluation_decides() {
        use Evaluation::{Not, Trusted};
        let name = Not(Some(-67602));
        let ask = |first, exempt, second: Result<Option<Evaluation>, VerifierError>| {
            verdict(Judgement::begin(), first, exempt, || second, || None)
        };
        let refused = |code| Err(VerifierError::Refused(refusal(code)));
        assert_eq!(ask(name, true, Ok(Some(Trusted))), Ok(()));
        assert_eq!(ask(name, false, Ok(Some(Trusted))), refused(-67602));
        assert_eq!(ask(name, true, Ok(None)), refused(-67602));
        assert_eq!(
            ask(name, true, Ok(Some(Not(Some(-67820))))),
            refused(-67820)
        );
        assert!(matches!(
            ask(name, true, Ok(Some(Not(Some(-108))))),
            Err(VerifierError::Unavailable(_))
        ));
        let untrusted = Not(Some(-67843));
        let said = verdict(
            Judgement::begin(),
            name,
            true,
            || Ok(Some(untrusted)),
            || panic!("third evaluation"),
        );
        assert_eq!(said, refused(-67843));
        let failed = PlatformError::failed(PlatformCall::CFStringCreateWithBytes, None);
        assert_eq!(ask(name, true, Err(failed.clone())), Err(failed));
        for code in [None, Some(-67818), Some(-67843)] {
            let first = Not(code);
            let said = verdict(
                Judgement::begin(),
                first,
                true,
                || panic!("asked again"),
                || None,
            );
            if let Some(code) = code {
                assert_eq!(said, Err(refusal(code).into()));
            } else {
                assert!(matches!(said, Err(VerifierError::Unavailable(_))));
            }
        }
    }

    #[cfg(all(test, target_os = "macos"))]
    #[test]
    fn status_codes_match_security_headers() {
        let sdk = straumr_test_support::HostTool::Xcrun
            .command()
            .args(["--sdk", "macosx", "--show-sdk-path"])
            .output()
            .unwrap();
        assert!(sdk.status.success());
        let root = core::str::from_utf8(&sdk.stdout).unwrap().trim();
        let framework =
            std::path::Path::new(root).join("System/Library/Frameworks/Security.framework");
        let headers = [
            framework.join("Headers"),
            framework.join("Versions/A/Headers"),
        ]
        .into_iter()
        .find(|dir| dir.join("SecBase.h").is_file())
        .unwrap();
        let read = |name: &str| {
            let text = std::fs::read_to_string(headers.join(name)).unwrap();
            text.lines()
                .map(|line| line.split("//").next().unwrap())
                .flat_map(str::split_whitespace)
                .collect::<alloc::string::String>()
        };
        let declarations = read("SecBase.h");
        let decisions = [
            ("errSecItemNotFound", ITEM_NOT_FOUND as isize),
            ("errSecNoTrustSettings", NO_TRUST_SETTINGS as isize),
            ("errSecInternalError", INTERNAL_ERROR.0),
            ("errSecCertificateExpired", CERTIFICATE_EXPIRED.0),
            ("errSecCertificateNotValidYet", CERTIFICATE_NOT_VALID_YET.0),
            ("errSecCertificateRevoked", CERTIFICATE_REVOKED.0),
            ("errSecNotTrusted", NOT_TRUSTED.0),
            ("errSecCreateChainFailed", CREATE_CHAIN_FAILED.0),
            ("errSecHostNameMismatch", HOST_NAME_MISMATCH.0),
        ];
        for (symbol, value) in decisions.into_iter().chain(OPERATIONAL.iter().copied()) {
            // Apple declares this one in base/SecBasePriv.h, outside the public SDK.
            // The portable operational-failure test pins its numeric classification.
            if symbol == "errSecInternal" {
                assert_eq!(value, -26276);
                continue;
            }
            let expected = alloc::format!("{symbol}={value}");
            assert!(
                declarations
                    .split_once(&expected)
                    .is_some_and(|(_, rest)| rest.starts_with([',', '}'])),
                "{expected} missing from SecBase.h"
            );
        }
        // The SDK may spell the subsequent enum values implicitly.
        let domains = read("SecTrustSettings.h");
        let (_, members) = domains
            .split_once("kSecTrustSettingsDomainUser=0,")
            .unwrap();
        assert_eq!(USER as u32, 0);
        let mut members = members.split([',', '}']);
        for (name, value) in [("Admin", ADMIN), ("System", SYSTEM)] {
            let member = members.next().unwrap();
            let symbol = alloc::format!("kSecTrustSettingsDomain{name}");
            let declared = member.strip_prefix(&symbol).unwrap();
            let implicit = if name == "Admin" {
                USER as u32 + 1
            } else {
                ADMIN as u32 + 1
            };
            assert_eq!(
                declared
                    .strip_prefix('=')
                    .map_or(implicit, |s| s.parse().unwrap()),
                value as u32
            );
        }
    }
}
