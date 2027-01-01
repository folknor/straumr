//! TLS record-layer framing (the 5-byte header).
//!
//! A record is `ContentType(1) || legacy_version(2) || length(2) || fragment`.
//! This is version-stable: TLS 1.3 wraps all post-handshake records as
//! `application_data` and protects the fragment with AEAD (handled in the
//! record-protection layer); here we only frame the opaque payload.

use crate::tls::error::{Error, InternalFault};
use crate::tls::fault::RecordRule;
use crate::tls::limits::{MAX_FRAGMENT, MAX_PLAINTEXT_FRAGMENT, RECORD_HEADER_LEN};
use crate::version::{ContentType, ProtocolVersion};
use alloc::vec::Vec;

/// Preserve the received legacy version for authentication.
pub(crate) type RecordHeader = [u8; RECORD_HEADER_LEN];

pub(crate) fn encode_header(ct: ContentType, version: ProtocolVersion, len: u16) -> RecordHeader {
    let [major, minor] = version.as_u16().to_be_bytes();
    let [high, low] = len.to_be_bytes();
    [ct.as_u8(), major, minor, high, low]
}

/// One parsed record: its content type, fragment, and total wire length.
pub(crate) struct ParsedRecord<'a> {
    pub(crate) header: RecordHeader,
    pub(crate) content_type: ContentType,
    /// Received record version. Only TLS 1.2 uses it for version checks.
    pub(crate) version: RecordVersion,
    pub(crate) fragment: &'a [u8],
    /// Total bytes consumed (header + fragment).
    pub(crate) len: usize,
}

/// Attempts to parse one record from the front of `buf`. Returns `Ok(None)` if
/// more bytes are needed, and [`RecordRule::FragmentLength`] for a length field past
/// [`MAX_FRAGMENT`] (RFC 8446 §5.2 / RFC 5246 §6.2.3: `record_overflow`).
///
/// The record `legacy_version` field is returned but not validated here so
/// that this helper stays useful for both TLS 1.2 and TLS 1.3 record paths.
pub(crate) fn read_record(buf: &[u8]) -> Result<Option<ParsedRecord<'_>>, Error> {
    read_record_with(buf, Framing::Any)
}

/// What the length of a fragment is held to.
#[derive(Clone, Copy)]
pub(crate) enum Framing {
    /// Nothing is protected yet, so no record has room for what a cipher adds.
    Plaintext,
    /// The bound for every record, protected or not.
    Any,
}

/// [`read_record`] with the bound for the protection that is in force. The TLS 1.2
/// engines read [`Framing::Plaintext`] until the peer changes cipher spec.
pub(crate) fn read_record_with(
    buf: &[u8],
    framing: Framing,
) -> Result<Option<ParsedRecord<'_>>, Error> {
    let (max_fragment, rule) = match framing {
        Framing::Plaintext => (MAX_PLAINTEXT_FRAGMENT, RecordRule::PlaintextLength),
        Framing::Any => (MAX_FRAGMENT, RecordRule::FragmentLength),
    };
    let Some((header, _)) = buf.split_first_chunk::<RECORD_HEADER_LEN>() else {
        return Ok(None);
    };
    let [kind, major, minor, high, low] = *header;
    let content_type = ContentType::from_u8(kind);
    let version = RecordVersion(u16::from_be_bytes([major, minor]));
    let len = usize::from(u16::from_be_bytes([high, low]));
    if len > max_fragment {
        return Err(rule.into());
    }
    let total = RECORD_HEADER_LEN + len;
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some(ParsedRecord {
        content_type,
        version,
        header: *header,
        fragment: &buf[RECORD_HEADER_LEN..total],
        len: total,
    }))
}

/// The legacy version in a record header, independent of the negotiated version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecordVersion(u16);
impl RecordVersion {
    pub(crate) fn opening(self) -> bool {
        self.0 >> 8 == 3
    }
    pub(crate) fn before_server_hello(self) -> bool {
        (0x0301..=0x0303).contains(&self.0)
    }
    pub(crate) fn tls12(self) -> bool {
        self.0 == ProtocolVersion::TLSv1_2.as_u16()
    }
}

/// Writes a record (header + `fragment`) to `out`.
///
/// Refuses (`InternalFault::RecordLength`, nothing written) a fragment longer than
/// [`MAX_FRAGMENT`], the ciphertext ceiling for supported suites: the length
/// field is 16 bits, so a longer fragment used to be framed with a
/// silently truncated length and the peer would have read the tail as the
/// start of the next record. Fragmenting to the plaintext cap is the
/// caller's job (see [`fragments`]); this is the backstop.
pub(crate) fn write_record(
    out: &mut Vec<u8>,
    ct: ContentType,
    version: ProtocolVersion,
    fragment: &[u8],
) -> Result<(), Error> {
    const TOO_LONG: Error = Error::Internal(InternalFault::RecordLength);
    if fragment.len() > MAX_FRAGMENT {
        return Err(TOO_LONG);
    }
    let len = u16::try_from(fragment.len()).map_err(|_| TOO_LONG)?;
    out.extend_from_slice(&encode_header(ct, version, len));
    out.extend_from_slice(fragment);
    Ok(())
}

/// Splits `payload` into the fragments the record layer sends it as: each
/// at most `cap` bytes, in order. Unlike `<[u8]>::chunks`, an empty payload
/// yields one empty fragment - an empty `application_data` record is
/// legitimate (RFC 8446 §5.4, traffic-analysis padding) and must still go
/// out. A message longer than `cap` (a certificate chain past 2¹⁴ bytes)
/// spans several records; the receiver reassembles them (RFC 5246 §6.2.1 /
/// RFC 8446 §5.1).
pub(crate) fn fragments(payload: &[u8], cap: usize) -> impl ExactSizeIterator<Item = &[u8]> {
    let cap = cap.max(1);
    let count = payload.len().div_ceil(cap).max(1);
    (0..count).map(move |i| &payload[i * cap..payload.len().min((i + 1) * cap)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_roundtrip_and_partial() {
        let mut out = Vec::new();
        write_record(
            &mut out,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            b"hello",
        )
        .unwrap();
        assert_eq!(out[0], 22); // handshake
        assert_eq!(&out[1..3], &[0x03, 0x03]); // TLS 1.2 legacy version
        assert_eq!(&out[3..5], &[0x00, 0x05]);

        let rec = read_record(&out).unwrap().unwrap();
        assert_eq!(rec.header, [22, 3, 3, 0, 5]);
        assert_eq!(rec.content_type, ContentType::Handshake);
        assert_eq!(rec.version, RecordVersion(0x0303));
        assert_eq!(rec.fragment, b"hello");
        assert_eq!(rec.len, out.len());

        // A truncated buffer needs more data.
        assert!(read_record(&out[..4]).unwrap().is_none());
        assert!(read_record(&out[..7]).unwrap().is_none());
    }

    /// RFC 8446 §5.2: a record whose length field exceeds `2^14 + 256` is a
    /// `record_overflow`, not a `decode_error`.
    #[test]
    fn oversized_length_field_is_record_overflow() {
        let len = u16::try_from(MAX_FRAGMENT + 1).unwrap();
        let mut hdr = alloc::vec![23u8, 0x03, 0x03];
        hdr.extend_from_slice(&len.to_be_bytes());
        let refused = read_record(&hdr).err();
        assert_eq!(refused, Some(RecordRule::FragmentLength.into()));
        let ok = u16::try_from(MAX_FRAGMENT).unwrap().to_be_bytes();
        assert!(
            read_record(&[23u8, 0x03, 0x03, ok[0], ok[1]])
                .unwrap()
                .is_none()
        );
    }

    /// `write_record` cast the fragment length to `u16`, so a
    /// fragment past 65535 bytes was framed with a truncated length and the
    /// tail leaked into the record stream as garbage. A fragment past the
    /// largest legal record is refused outright and nothing is written.
    #[test]
    fn write_record_refuses_oversized_fragment() {
        let mut out = Vec::new();
        let too_big = alloc::vec![0u8; MAX_FRAGMENT + 1];
        assert!(matches!(
            write_record(
                &mut out,
                ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                &too_big
            ),
            Err(Error::Internal(InternalFault::RecordLength))
        ));
        assert!(
            out.is_empty(),
            "a refused record must not be partially framed"
        );
        // Past the 16-bit length field: the case that used to truncate.
        let huge = alloc::vec![0u8; usize::from(u16::MAX) + 1];
        assert!(matches!(
            write_record(
                &mut out,
                ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                &huge
            ),
            Err(Error::Internal(InternalFault::RecordLength))
        ));
        assert!(out.is_empty());
        // Exactly the ceiling still frames.
        let max = alloc::vec![0u8; MAX_FRAGMENT];
        write_record(
            &mut out,
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            &max,
        )
        .unwrap();
        assert_eq!(out.len(), RECORD_HEADER_LEN + MAX_FRAGMENT);
    }

    /// `fragments` splits at the cap, keeps order, and still yields one
    /// (empty) fragment for an empty payload.
    #[test]
    fn fragments_split_at_cap_and_keep_empty_payloads() {
        let payload: Vec<u8> = (0..10u8).collect();
        let parts: Vec<&[u8]> = fragments(&payload, 4).collect();
        assert_eq!(parts, [&[0, 1, 2, 3][..], &[4, 5, 6, 7][..], &[8, 9][..]]);
        // Exactly one cap's worth is a single record, as is anything shorter.
        assert_eq!(fragments(&payload, 10).count(), 1);
        assert_eq!(fragments(&payload, 100).count(), 1);
        // An empty payload is one empty record, not zero records.
        let empty: Vec<&[u8]> = fragments(&[], 4).collect();
        assert_eq!(empty, [b""]);
        // A degenerate cap of 0 is treated as 1 rather than looping forever.
        assert_eq!(fragments(&payload, 0).count(), 10);
    }

    #[test]
    fn record_version_filter() {
        // TLS 1.0 / 1.1 / 1.2 record versions: accept.
        assert!(RecordVersion(0x0301).before_server_hello());
        assert!(RecordVersion(0x0302).before_server_hello());
        assert!(RecordVersion(0x0303).before_server_hello());
        // SSL 3.0 is always rejected.
        assert!(!RecordVersion(0x0300).before_server_hello());
        // SSL 2.0 and earlier: always rejected.
        assert!(!RecordVersion(0x0200).before_server_hello());
        // TLS 1.3 wire version is 0x0303 in the record header (the real version
        // lives in `supported_versions`), so 0x0304 should never appear here.
        assert!(!RecordVersion(0x0304).before_server_hello());
        // Garbage.
        assert!(!RecordVersion(0xFFFF).before_server_hello());
    }
}
