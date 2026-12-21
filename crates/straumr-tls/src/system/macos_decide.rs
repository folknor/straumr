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
