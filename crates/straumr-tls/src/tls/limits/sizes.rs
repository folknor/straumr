use crate::version::ProtocolVersion;

/// RFC 8449 protected plaintext limit from 64 through 16,385 bytes.
/// TLS 1.3 includes the inner content type. A connection that is for TLS 1.2 alone
/// announces 16,384 at most.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordSizeLimit(u16);
impl RecordSizeLimit {
    pub fn new(bytes: u16) -> Result<Self, InvalidRecordSizeLimit> {
        Self::checked(bytes).ok_or(InvalidRecordSizeLimit)
    }
    pub(crate) fn checked(bytes: u16) -> Option<Self> {
        (super::MIN_RECORD_SIZE_LIMIT..=super::MAX_RECORD_SIZE_LIMIT)
            .contains(&bytes)
            .then_some(Self(bytes))
    }
    pub fn bytes(self) -> u16 {
        self.0
    }

    /// What to tell the peer in a message of `version` alone. TLS 1.2 has no inner
    /// content type to count, and more than its records hold may not be named
    /// (RFC 8449 §4). A hello for both versions names what TLS 1.3 allows.
    pub(crate) fn announced(self, version: ProtocolVersion) -> u16 {
        self.0
            .min(super::MAX_RECORD_SIZE_LIMIT - 1 + version.inner_type())
    }

    /// TLS 1.3 counts the entire inner plaintext, including any padding.
    pub(crate) fn accepts_inbound(self, version: ProtocolVersion, len: usize) -> bool {
        len <= usize::from(self.announced(version))
    }
}

/// The peer's advertisement bounds our writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PeerLimit(RecordSizeLimit);
impl PeerLimit {
    pub(crate) fn decode(bytes: u16) -> Option<Self> {
        RecordSizeLimit::checked(bytes).map(Self)
    }
    pub(crate) fn send_cap(self, version: ProtocolVersion) -> usize {
        usize::from(self.0.announced(version) - version.inner_type())
    }
}

#[cfg(test)]
impl PeerLimit {
    pub(crate) fn bytes(self) -> u16 {
        self.0.bytes()
    }
}

#[derive(Default, Clone, Copy)]
pub(crate) struct RecordLimits {
    pub(crate) send: Option<PeerLimit>,
    pub(crate) receive: Option<RecordSizeLimit>,
}

/// How many bytes the Certificate message of a peer may have, its header of four included: from 1 KiB to 512 KiB.
///
/// A connection can have to keep that much for a peer that is not authenticated yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertificateMessageLimit(usize);
impl CertificateMessageLimit {
    /// 128 KiB unless it is set.
    pub const DEFAULT: Self = Self(super::DEFAULT_CERTIFICATE_MESSAGE);

    /// Fails with [`InvalidCertificateMessageLimit`] outside of the range.
    pub fn new(bytes: usize) -> Result<Self, InvalidCertificateMessageLimit> {
        if (super::MIN_CERTIFICATE_MESSAGE..=super::MAX_CERTIFICATE_MESSAGE).contains(&bytes) {
            Ok(Self(bytes))
        } else {
            Err(InvalidCertificateMessageLimit)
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
        let refused = Err(InvalidCertificateMessageLimit);
        assert_eq!(CertificateMessageLimit::new(n), refused);
    }
    for n in [1024, 512 * 1024] {
        assert_eq!(CertificateMessageLimit::new(n).unwrap().bytes(), n);
    }
    for n in [0, 63, 16386, u16::MAX] {
        assert_eq!(RecordSizeLimit::new(n), Err(InvalidRecordSizeLimit));
    }
    for (version, min_cap, max_len) in [
        (ProtocolVersion::TLSv1_2, 64, 16384),
        (ProtocolVersion::TLSv1_3, 63, 16385),
    ] {
        let min = RecordSizeLimit::new(64).unwrap();
        assert_eq!(PeerLimit::decode(64).unwrap().send_cap(version), min_cap);
        assert!(min.accepts_inbound(version, 64));
        assert!(!min.accepts_inbound(version, 65));
        let max = RecordSizeLimit::new(16385).unwrap();
        assert_eq!(usize::from(max.announced(version)), max_len);
        assert_eq!(min.announced(version), 64);
        assert_eq!(PeerLimit::decode(16385).unwrap().send_cap(version), 16384);
        assert!(max.accepts_inbound(version, max_len));
        assert!(!max.accepts_inbound(version, max_len + 1));
    }
}

/// The requested record_size_limit lies outside the supported range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidRecordSizeLimit;
impl core::fmt::Display for InvalidRecordSizeLimit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "record_size_limit must be {} to {} bytes",
            super::MIN_RECORD_SIZE_LIMIT,
            super::MAX_RECORD_SIZE_LIMIT
        )
    }
}
impl core::error::Error for InvalidRecordSizeLimit
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidRecordSizeLimit {}

/// The requested max_certificate_message lies outside the supported range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidCertificateMessageLimit;
impl core::fmt::Display for InvalidCertificateMessageLimit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "max_certificate_message must be {} to {} bytes",
            super::MIN_CERTIFICATE_MESSAGE,
            super::MAX_CERTIFICATE_MESSAGE
        )
    }
}
impl core::error::Error for InvalidCertificateMessageLimit
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidCertificateMessageLimit {}
