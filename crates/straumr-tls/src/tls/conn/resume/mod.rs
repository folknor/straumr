//! Resumption policy shared by both engines of each role.
pub(super) mod client;
pub(super) mod server;
pub(super) mod ticket12;
pub(super) mod ticket13;

#[cfg(test)]
pub(crate) struct FixedClock(pub Option<u64>);

#[cfg(test)]
impl crate::tls::Clock for FixedClock {
    fn unix_seconds(&self) -> Option<u64> {
        self.0
    }
    fn monotonic(&self) -> std::time::Instant {
        std::time::Instant::now()
    }
}

/// The issuing suite determines the binder hash. Tickets without a suite
/// can still resume by PSK width, but cannot establish early traffic keys.
pub(super) fn resumption_hash(
    suite: Option<crate::tls::SupportedCipherSuite>,
    len: usize,
) -> Option<crate::tls::HashAlg> {
    use crate::tls::ProtocolVersion;
    match suite {
        Some(id)
            if id.version() == ProtocolVersion::TLSv1_3 && id.params().hash.output_len() == len =>
        {
            Some(id.params().hash)
        }
        Some(_) => None,
        None => crate::tls::crypto::supported_suites_for(ProtocolVersion::TLSv1_3)
            .iter()
            .map(|suite| suite.hash)
            .find(|h| h.output_len() == len),
    }
}

#[test]
fn resumption_hash_checks_issuing_suite_and_psk_width() {
    use crate::tls::{HashAlg, SupportedCipherSuite as Suite};
    assert_eq!(
        resumption_hash(Some(Suite::Aes256GcmSha384), 48),
        Some(HashAlg::Sha384)
    );
    assert_eq!(resumption_hash(Some(Suite::Aes256GcmSha384), 32), None);
    assert_eq!(
        resumption_hash(Some(Suite::EcdheRsaAes128GcmSha256), 32),
        None
    );
    assert_eq!(resumption_hash(None, 32), Some(HashAlg::Sha256));
    assert_eq!(resumption_hash(None, 48), Some(HashAlg::Sha384));
    assert_eq!(resumption_hash(None, 64), None);
}
