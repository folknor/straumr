use super::*;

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
