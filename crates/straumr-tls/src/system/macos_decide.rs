//! Pure decisions for Security.framework. OSStatus values from Apple's SecBase.h.
use super::Extra;
use crate::tls::AlertDescription;
use crate::x509::Time;
use alloc::vec::Vec;

const ITEM_NOT_FOUND: i32 = -25300;
const NO_TRUST_SETTINGS: i32 = -25263;

// Application anchors take precedence over keychain policy. Leave the
// decision to macOS on any trust setting or query failure in any domain.
fn may_supply_anchor(mut settings: impl FnMut(u32) -> i32) -> bool {
    [0, 1, 2]
        .into_iter()
        .all(|domain| matches!(settings(domain), ITEM_NOT_FOUND | NO_TRUST_SETTINGS))
}

/// Query only eligible anchors. An exact pin still needs a valid leaf,
/// but a CA used solely to issue other certificates is outside the path.
pub(super) fn anchors<T>(
    extras: &[Extra],
    leaf: &[u8],
    time: &Time,
    mut certificate: impl FnMut(&[u8]) -> Result<T, AlertDescription>,
    mut settings: impl FnMut(&T, u32) -> i32,
) -> Result<Vec<T>, AlertDescription> {
    let mut anchors = Vec::new();
    for extra in extras {
        let exact = extra.der == leaf;
        if !crate::x509::cert::anchor_allows_path(extra.issues, exact) {
            continue;
        }
        let anchor = certificate(&extra.der)?;
        if !may_supply_anchor(|domain| settings(&anchor, domain)) {
            continue;
        }
        if exact && !extra.validity.accepts(time) {
            return Err(AlertDescription::CertificateExpired);
        }
        anchors.push(anchor);
    }
    Ok(anchors)
}

const CERTIFICATE_EXPIRED: isize = -67818;
const CERTIFICATE_NOT_VALID_YET: isize = -67819;
const CERTIFICATE_REVOKED: isize = -67820;
const NOT_TRUSTED: isize = -67843;
const CREATE_CHAIN_FAILED: isize = -25318;
const HOST_NAME_MISMATCH: isize = -67602;

/// Whether a refusal reads as a name mismatch. macOS names the most serious
/// fault only, so this is a reason to look closer and never one to accept.
pub(super) fn names_another_host(code: Option<isize>) -> bool {
    code == Some(HOST_NAME_MISMATCH)
}

/// What `SecTrustCopyExceptions` recorded: every fault of the path macOS
/// chose, one dictionary per certificate from the leaf up, without trailing
/// empty ones.
pub(super) struct Faults {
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
}

/// The name comparison is the one thing wrong with the path. The layout is
/// Apple's own and not documented, so anything unexpected is a no.
pub(super) fn only_the_name(faults: &Faults, leaf: &[u8]) -> bool {
    faults.certificates == 1
        && faults.digest.as_deref() == Some(crate::hash::sha1(leaf).as_slice())
        && faults.hostname == Some(false)
        && faults.entries == 2 + usize::from(faults.reset_count)
}

/// Called only after SecTrustEvaluateWithError has refused the path.
pub(super) fn alert(code: Option<isize>) -> AlertDescription {
    match code {
        Some(CERTIFICATE_EXPIRED | CERTIFICATE_NOT_VALID_YET) => {
            AlertDescription::CertificateExpired
        }
        Some(CERTIFICATE_REVOKED) => AlertDescription::CertificateRevoked,
        Some(NOT_TRUSTED | CREATE_CHAIN_FAILED) => AlertDescription::UnknownCa,
        _ => AlertDescription::BadCertificate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn all_domains_must_report_absence() {
        assert!(may_supply_anchor(|d| if d == 1 { -25300 } else { -25263 }));
        for domain in 0..3 {
            for status in [0, -1] {
                assert!(!may_supply_anchor(|d| if d == domain {
                    status
                } else {
                    -25300
                }));
            }
        }
    }

    #[test]
    fn pins_apply_only_to_the_exact_leaf_within_its_validity() {
        use crate::x509::Validity;
        let extras = [true, false].map(|issues| Extra {
            der: alloc::vec![u8::from(issues)],
            issues,
            validity: Validity::new(Time::from_unix(10), Time::from_unix(20)),
        });
        let select = |leaf, now, status| {
            anchors(
                &extras,
                &[leaf],
                &Time::from_unix(now),
                |der| Ok(der[0]),
                |_, _| status,
            )
        };
        assert_eq!(select(2, 21, ITEM_NOT_FOUND).unwrap(), [1]);
        for now in [10, 20] {
            assert_eq!(select(0, now, NO_TRUST_SETTINGS).unwrap(), [1, 0]);
        }
        for now in [9, 21] {
            for leaf in [0, 1] {
                assert_eq!(
                    select(leaf, now, ITEM_NOT_FOUND),
                    Err(AlertDescription::CertificateExpired)
                );
                assert!(select(leaf, now, 0).unwrap().is_empty());
            }
        }
    }

    #[test]
    fn only_a_lone_name_mismatch_of_this_leaf_is_excused() {
        let leaf = b"leaf";
        let good = || Faults {
            certificates: 1,
            entries: 2,
            digest: Some(crate::hash::sha1(leaf).to_vec()),
            hostname: Some(false),
            reset_count: false,
        };
        assert!(only_the_name(&good(), leaf));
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
        for (code, expected) in [
            (-67818, AlertDescription::CertificateExpired),
            (-67819, AlertDescription::CertificateExpired),
            (-67820, AlertDescription::CertificateRevoked),
            (-67843, AlertDescription::UnknownCa),
            (-25318, AlertDescription::UnknownCa),
            (0, AlertDescription::BadCertificate),
            (-67821, AlertDescription::BadCertificate),
        ] {
            assert_eq!(alert(Some(code)), expected);
        }
        assert_eq!(alert(None), AlertDescription::BadCertificate);
    }
}
