use super::select_offered_suites;
use crate::tls::codec::CipherSuite;

const A: CipherSuite = CipherSuite(0x1301);
const B: CipherSuite = CipherSuite(0x1302);
const C: CipherSuite = CipherSuite(0x1303);

#[test]
fn none_returns_full_set() {
    assert_eq!(
        select_offered_suites(&None, &[A, B, C]),
        Ok(alloc::vec![A, B, C])
    );
}

#[test]
fn restriction_filters_and_reorders() {
    // Caller order wins, other versions dropped, supported-but-unlisted dropped.
    let r = Some(alloc::vec![
        crate::tls::SupportedCipherSuite::ChaCha20Poly1305Sha256,
        crate::tls::SupportedCipherSuite::EcdheRsaAes256GcmSha384,
        crate::tls::SupportedCipherSuite::Aes128GcmSha256
    ]);
    assert_eq!(select_offered_suites(&r, &[A, B, C]), Ok(alloc::vec![C, A]));
}

#[test]
fn empty_intersection_fails_closed() {
    // A TLS-1.3-only restriction handed to a 1.2-only set excludes every
    // suite the engine could offer. Widening back to the full set here
    // would let a typo'd suite ID silently re-enable everything the
    // caller meant to disable, so this must error instead.
    let r = Some(alloc::vec![
        crate::tls::SupportedCipherSuite::Aes128GcmSha256,
        crate::tls::SupportedCipherSuite::Aes256GcmSha384
    ]);
    let tls12 = [CipherSuite(0xC02F), CipherSuite(0xC030)];
    assert_eq!(
        select_offered_suites(&r, &tls12),
        Err(crate::tls::Error::Config(
            crate::tls::ConfigError::NoUsableCipherSuites,
        ))
    );
}

#[test]
fn explicitly_empty_restriction_fails_closed() {
    // `Some(vec![])` is a deliberate-but-vacuous restriction, not "use
    // defaults" (that is spelled `None`) - it matches nothing, so error.
    let r = Some(alloc::vec![]);
    assert_eq!(
        select_offered_suites(&r, &[A, B, C]),
        Err(crate::tls::Error::Config(
            crate::tls::ConfigError::NoUsableCipherSuites,
        ))
    );
}
