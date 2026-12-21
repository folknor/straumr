//! Security.framework trust failures. Values from Apple's SecBase.h.
use crate::tls::AlertDescription;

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
        Some(CERTIFICATE_REVOKED) => AlertDescription::CERTIFICATE_REVOKED,
        Some(NOT_TRUSTED | CREATE_CHAIN_FAILED) => AlertDescription::UNKNOWN_CA,
        _ => AlertDescription::BadCertificate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primary_failure_and_missing_error() {
        for (code, expected) in [
            (-67818, AlertDescription::CertificateExpired),
            (-67819, AlertDescription::CertificateExpired),
            (-67820, AlertDescription::CERTIFICATE_REVOKED),
            (-67843, AlertDescription::UNKNOWN_CA),
            (-25318, AlertDescription::UNKNOWN_CA),
            (0, AlertDescription::BadCertificate),
            (-67821, AlertDescription::BadCertificate),
        ] {
            assert_eq!(alert(Some(code)), expected);
        }
        assert_eq!(alert(None), AlertDescription::BadCertificate);
    }
}
