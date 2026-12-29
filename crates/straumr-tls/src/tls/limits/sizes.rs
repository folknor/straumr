use crate::tls::ConfigError;
/// RFC 8449 protected plaintext limit from 64 through 16,385 bytes.
/// TLS 1.3 includes the inner content type. A connection that is for TLS 1.2 alone
/// announces 16,384 at most.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordSizeLimit(u16);
impl RecordSizeLimit {
    pub fn new(bytes: u16) -> Result<Self, ConfigError> {
        if (super::MIN_RECORD_SIZE_LIMIT..=super::MAX_RECORD_SIZE_LIMIT).contains(&bytes) {
            Ok(Self(bytes))
        } else {
            Err(ConfigError::RecordSizeLimit)
        }
    }
    pub fn bytes(self) -> u16 {
        self.0
    }

    /// What to tell the peer in a message of `version` alone. TLS 1.2 has no inner
    /// content type to count, and more than its records hold may not be named
    /// (RFC 8449 §4). A hello for both versions names what TLS 1.3 allows.
    pub(crate) fn announced(self, version: crate::tls::version::Version) -> u16 {
        self.0
            .min(super::MAX_RECORD_SIZE_LIMIT - 1 + version.inner_type())
    }

    pub(crate) fn send_cap(self, version: crate::tls::version::Version) -> usize {
        usize::from(self.announced(version) - version.inner_type())
    }

    /// TLS 1.3 counts the entire inner plaintext, including any padding.
    pub(crate) fn accepts_inbound(self, version: crate::tls::version::Version, len: usize) -> bool {
        len <= usize::from(self.announced(version))
    }
}

/// How many bytes the Certificate message of a peer may have, its header of four included: from 1 KiB to 512 KiB.
///
/// A connection can have to keep that much for a peer that is not authenticated yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertificateMessageLimit(usize);
impl CertificateMessageLimit {
    /// 128 KiB unless it is set.
    pub const DEFAULT: Self = Self(super::DEFAULT_CERTIFICATE_MESSAGE);

    /// Fails with [`ConfigError::CertificateMessageLimit`] outside of the range.
    pub fn new(bytes: usize) -> Result<Self, ConfigError> {
        if (super::MIN_CERTIFICATE_MESSAGE..=super::MAX_CERTIFICATE_MESSAGE).contains(&bytes) {
            Ok(Self(bytes))
        } else {
            Err(ConfigError::CertificateMessageLimit)
        }
    }
    pub fn bytes(self) -> usize {
        self.0
    }
    pub(crate) fn bound(self) -> super::Bound<usize> {
        super::certificate_message(self.0)
    }
}

#[test]
fn configured_limits() {
    for n in [0, 1023, 512 * 1024 + 1, usize::MAX] {
        let refused = Err(ConfigError::CertificateMessageLimit);
        assert_eq!(CertificateMessageLimit::new(n), refused);
    }
    for n in [1024, 512 * 1024] {
        assert_eq!(CertificateMessageLimit::new(n).unwrap().bytes(), n);
    }
    for n in [0, 63, 16386, u16::MAX] {
        assert_eq!(RecordSizeLimit::new(n), Err(ConfigError::RecordSizeLimit));
    }
    for (version, min_cap, max_len) in [
        (crate::tls::version::Version::Tls12, 64, 16384),
        (crate::tls::version::Version::Tls13, 63, 16385),
    ] {
        let min = RecordSizeLimit::new(64).unwrap();
        assert_eq!(min.send_cap(version), min_cap);
        assert!(min.accepts_inbound(version, 64));
        assert!(!min.accepts_inbound(version, 65));
        let max = RecordSizeLimit::new(16385).unwrap();
        assert_eq!(usize::from(max.announced(version)), max_len);
        assert_eq!(min.announced(version), 64);
        assert_eq!(max.send_cap(version), 16384);
        assert!(max.accepts_inbound(version, max_len));
        assert!(!max.accepts_inbound(version, max_len + 1));
    }
}
