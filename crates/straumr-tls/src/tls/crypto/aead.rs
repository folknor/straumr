//! TLS 1.3 record protection (RFC 8446 §5.2).
//!
//! Each protected record is a `TLSCiphertext`:
//!
//! ```text
//! opaque_type = application_data (23)
//! legacy_record_version = 0x0303
//! length
//! encrypted_record = AEAD-Encrypt(key, nonce, additional_data, plaintext)
//! ```
//!
//! where `plaintext` is the `TLSInnerPlaintext` - the real content, followed by
//! a one-byte true content type, followed by zero or more zero padding bytes -
//! and `additional_data` is the 5-byte `TLSCiphertext` header. The per-record
//! nonce is the static IV XORed with the big-endian record sequence number
//! (RFC 8446 §5.3).

use super::record_key::{Frame, NonceScheme, Reads, RecordKey, Writes};
use super::schedule::TrafficSecret;
use crate::tls::codec::{RecordHeader, encode_header};
use crate::tls::error::{Error, InternalFault};
use crate::tls::fault::RecordRule;
#[cfg(test)]
use crate::tls::{codec::RECORD_HEADER_LEN, limits::MAX_READ_KEY_RECORDS};
use crate::version::ContentType;
use alloc::vec::Vec;
use straumr_crypto::cipher::{Aead, AeadLengthError, AeadTag, SealNonce};

/// Authentication-tag length of every TLS 1.3 AEAD this crate negotiates
/// (AES-GCM and ChaCha20-Poly1305 both use 16-byte tags).
pub(crate) const AEAD_TAG_LEN: usize = AeadTag::LEN;

/// One direction's record protection: an AEAD keyed from a traffic secret,
/// plus the static IV and a record sequence counter.
pub(crate) struct RecordCrypter<D> {
    key: RecordKey,
    direction: core::marker::PhantomData<D>,
}

impl<D> RecordCrypter<D> {
    pub(crate) fn new(secret: &TrafficSecret) -> Self {
        let (key, iv) = secret.key_iv();
        Self {
            key: RecordKey::new(key, NonceScheme::Xor { iv: *iv }),
            direction: core::marker::PhantomData,
        }
    }

    /// The number of records already protected/accepted under this key. Used
    /// by the state machines to initiate a `KeyUpdate` once the rekey cadence
    /// ([`KEY_UPDATE_SOFT_LIMIT`](crate::tls::limits::KEY_UPDATE_SOFT_LIMIT)) is reached, well before the suite's hard
    /// per-key ceiling refuses every further
    /// `encrypt`.
    pub(crate) fn seq(&self) -> super::RecordNumber {
        self.key.seq()
    }

    /// Encrypts one record and appends the complete wire `TLSCiphertext`
    /// (5-byte header included) to `out`, where it is encrypted in place.
    /// `content_type` is the true inner content type; no padding is added. On error
    /// nothing is appended.
    ///
    /// Fails with `TlsLimit::WriteKeyRecords` once the per-key record cap is hit and
    /// with `InternalFault::RecordLength` if `content` would exceed the `2^14` plaintext
    /// fragment limit (RFC 8446 §5.1).
    ///
    /// `seal` is [`Aead::seal_with_nonce`]. That fails for no length that TLS allows, so what follows a
    /// failure is tested with another.
    pub(crate) fn encrypt_with(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        out: &mut Vec<u8>,
        seal: impl FnOnce(&Aead, SealNonce, &[u8], &mut [u8]) -> Result<AeadTag, AeadLengthError>,
    ) -> Result<(), Error>
    where
        D: Writes,
    {
        RecordKey::plaintext_len(content)?;
        const TOO_LONG: Error = Error::Internal(InternalFault::RecordLength);
        let fragment_len = crate::tls::limits::protected_fragment(content.len());
        let header = encode_header(
            ContentType::ApplicationData,
            crate::version::ProtocolVersion::TLSv1_2,
            u16::try_from(fragment_len).map_err(|_| TOO_LONG)?,
        );
        self.key.seal(
            &Frame {
                header,
                aad: &header,
                payload: content,
                inner_type: Some(content_type.as_u8()),
            },
            out,
            seal,
        )
    }

    /// Decrypts one record. `header` is the 5-byte `TLSCiphertext` header, the AEAD
    /// additional data. `fragment` (ciphertext ‖ tag) is decrypted where it lies, and the content is `fragment[..len]` for the
    /// returned `(content type, len)`. On an authentication failure the
    /// bytes are left as they were.
    pub(crate) fn decrypt_in_place(
        &mut self,
        header: &RecordHeader,
        fragment: &mut [u8],
    ) -> Result<(ContentType, usize), Error>
    where
        D: Reads,
    {
        let (buf, tag) = fragment
            .split_last_chunk_mut::<AEAD_TAG_LEN>()
            .ok_or(RecordRule::ShortProtected)?;
        let tag = AeadTag(*tag);

        self.key.open(&[], header, buf, &tag)?;

        // RFC 8446 §5.4 counts the type and all padding in the bound.
        if buf.len() > usize::from(crate::tls::limits::MAX_RECORD_SIZE_LIMIT) {
            return Err(RecordRule::InnerPlaintextLength.into());
        }

        // TLSInnerPlaintext: content || true_type || zeros*. The true
        // content type is the last non-zero byte. A naive backward
        // search leaks the padding length via timing - a CDN co-tenant
        // or on-path attacker can build a decryption oracle from that.
        // Walk the buffer ONCE front-to-back,
        // tracking the most recent non-zero position and value in
        // constant time.
        // RFC 8446 §5.4 names the alert for a record without a type.
        let marker = straumr_crypto::ct::last_nonzero(buf).ok_or(RecordRule::NoContentType)?;
        let content_type = ContentType::from_u8(marker.byte);
        let end = marker.offset;
        Ok((content_type, end))
    }
}

/// A record by itself, and any number for the next one without that many records before it.
#[cfg(test)]
impl<D> RecordCrypter<D> {
    pub(crate) fn encrypt_into(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error>
    where
        D: Writes,
    {
        self.encrypt_with(content_type, content, out, Aead::seal_with_nonce)
    }

    pub(crate) fn set_seq_for_test(&mut self, seq: u64) {
        self.key.set_seq(seq);
    }

    pub(crate) fn encrypt(
        &mut self,
        content_type: ContentType,
        content: &[u8],
    ) -> Result<Vec<u8>, Error>
    where
        D: Writes,
    {
        let mut out = Vec::new();
        self.encrypt_into(content_type, content, &mut out)?;
        Ok(out)
    }

    pub(crate) fn decrypt(
        &mut self,
        header: &RecordHeader,
        fragment: &[u8],
    ) -> Result<(ContentType, Vec<u8>), Error>
    where
        D: Reads,
    {
        let mut buf = fragment.to_vec();
        let (content_type, len) = self.decrypt_in_place(header, &mut buf)?;
        buf.truncate(len);
        Ok((content_type, buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::error::TlsLimit;
    use straumr_base::wipe::Zeroizing;
    use straumr_crypto::cipher::AeadAlgorithm;
    use straumr_test_support::from_hex;
    use straumr_test_support::from_hex_vec;

    const WRITE_FULL: Error = Error::Limit(TlsLimit::WriteKeyRecords(23_726_566));
    const READ_FULL: Error = Error::Limit(TlsLimit::ReadKeyRecords);

    /// A record that is too long costs no sequence number, and one that the cipher does not
    /// seal costs its own. Neither leaves anything behind, the plaintext least of all.
    #[test]
    fn a_record_that_is_not_built_leaves_no_trace() {
        let secret = TrafficSecret::aes128([0x77; 32]);
        let mut writer = RecordCrypter::<crate::tls::crypto::Sealer>::new(&secret);
        let mut out = alloc::vec![1, 2, 3];
        let long = alloc::vec![0; crate::tls::codec::MAX_PLAINTEXT_FRAGMENT + 1];
        let ct = ContentType::ApplicationData;
        // The length comes before the room under the key.
        writer.set_seq_for_test(u64::MAX);
        assert_eq!(
            writer.encrypt_into(ct, &long, &mut out),
            Err(Error::Internal(InternalFault::RecordLength))
        );
        writer.set_seq_for_test(7);
        assert_eq!(
            writer.encrypt_into(ct, &long, &mut out),
            Err(Error::Internal(InternalFault::RecordLength))
        );
        assert_eq!((writer.seq().0, &out[..]), (7, &[1, 2, 3][..]));
        let fails = |_: &Aead, _, _: &[u8], _: &mut [u8]| Err(AeadLengthError::Payload(0));
        assert_eq!(
            writer.encrypt_with(ct, b"secret", &mut out, fails),
            Err(Error::Internal(InternalFault::RecordSeal(
                AeadLengthError::Payload(0)
            )))
        );
        assert_eq!((writer.seq().0, &out[..]), (8, &[1, 2, 3][..]));
    }

    // RFC 8448 §3: the server's first encrypted handshake record (the flight
    // carrying EncryptedExtensions, Certificate, CertificateVerify, Finished),
    // protected under server_handshake_traffic_secret with AES-128-GCM-SHA256.
    fn server_hs_secret() -> TrafficSecret {
        TrafficSecret::aes128(from_hex(
            "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
        ))
    }

    #[test]
    fn rfc8448_server_flight_encrypt() {
        let payload = from_hex_vec(include_str!(
            "../../../testdata/rfc8448_server_flight_payload.hex"
        ));
        let record = from_hex_vec(include_str!(
            "../../../testdata/rfc8448_server_flight_record.hex"
        ));

        let mut c = RecordCrypter::<crate::tls::crypto::Sealer>::new(&server_hs_secret());
        let out = c.encrypt(ContentType::Handshake, &payload).unwrap();
        assert_eq!(out, record);
    }

    #[test]
    fn rfc8448_server_flight_decrypt() {
        let payload = from_hex_vec(include_str!(
            "../../../testdata/rfc8448_server_flight_payload.hex"
        ));
        let record = from_hex_vec(include_str!(
            "../../../testdata/rfc8448_server_flight_record.hex"
        ));

        let mut c = RecordCrypter::<crate::tls::crypto::Opener>::new(&server_hs_secret());
        let header: RecordHeader = record[..RECORD_HEADER_LEN].try_into().unwrap();
        let (ct, content) = c.decrypt(&header, &record[RECORD_HEADER_LEN..]).unwrap();
        assert_eq!(ct, ContentType::Handshake);
        assert_eq!(content, payload);
    }

    #[test]
    fn tampered_tag_is_rejected() {
        let record = from_hex_vec(include_str!(
            "../../../testdata/rfc8448_server_flight_record.hex"
        ));
        let mut bad = record.clone();
        *bad.last_mut().unwrap() ^= 0x01;

        let mut c = RecordCrypter::<crate::tls::crypto::Opener>::new(&server_hs_secret());
        let header: RecordHeader = bad[..RECORD_HEADER_LEN].try_into().unwrap();
        assert!(matches!(
            c.decrypt(&header, &bad[RECORD_HEADER_LEN..]),
            Err(Error::BadRecordMac)
        ));
    }

    #[test]
    fn inner_plaintext_limit_includes_padding() {
        let secret = TrafficSecret::aes128([0x77; 32]);
        let (key, iv) = secret.key_iv();
        let aead = Aead::new(&key);
        for size in [16385, 16386] {
            let mut inner = alloc::vec![0;size];
            inner[0] = 42;
            inner[1] = ContentType::ApplicationData.as_u8();
            let [hi, lo] = u16::try_from(size + AEAD_TAG_LEN).unwrap().to_be_bytes();
            // Authenticate the received legacy version even when it differs from 0303.
            let header = [23, 3, 1, hi, lo];
            let tag = aead
                .seal_with_nonce(SealNonce(*iv), &header, &mut inner)
                .unwrap();
            inner.extend_from_slice(&tag.0);
            let mut reader = RecordCrypter::<crate::tls::crypto::Opener>::new(&secret);
            let result = reader.decrypt(&header, &inner);
            if size == 16385 {
                assert_eq!(result, Ok((ContentType::ApplicationData, alloc::vec![42])));
            } else {
                assert_eq!(result, Err(RecordRule::InnerPlaintextLength.into()));
            }
            assert_eq!(reader.seq().0, 1, "both are authentic and use their number");
        }
    }

    /// Opened in place, a record with a bad tag is left as it came and uses no
    /// sequence number, so that the right one still opens.
    #[test]
    fn a_refused_record_keeps_its_bytes_and_its_number() {
        for alg in [
            AeadAlgorithm::Aes128Gcm,
            AeadAlgorithm::Aes256Gcm,
            AeadAlgorithm::ChaCha20Poly1305,
        ] {
            for len in [0, 40, 5000, crate::tls::codec::MAX_PLAINTEXT_FRAGMENT] {
                let content = alloc::vec![0x5a; len];
                let mut writer = RecordCrypter::<crate::tls::crypto::Sealer>::new(
                    &TrafficSecret::of(alg, Zeroizing::new([0x77; 32])),
                );
                let mut reader = RecordCrypter::<crate::tls::crypto::Opener>::new(
                    &TrafficSecret::of(alg, Zeroizing::new([0x77; 32])),
                );
                let mut wire = writer
                    .encrypt(ContentType::ApplicationData, &content)
                    .unwrap();
                let header: RecordHeader = wire[..RECORD_HEADER_LEN].try_into().unwrap();
                let fragment = &mut wire[RECORD_HEADER_LEN..];
                *fragment.last_mut().unwrap() ^= 1;
                let sent = fragment.to_vec();
                assert_eq!(
                    reader.decrypt_in_place(&header, fragment),
                    Err(Error::BadRecordMac)
                );
                assert!(fragment == sent, "{len}");
                assert_eq!(reader.seq().0, 0);

                *fragment.last_mut().unwrap() ^= 1;
                assert_eq!(
                    reader.decrypt_in_place(&header, fragment),
                    Ok((ContentType::ApplicationData, len))
                );
                assert!(fragment[..len] == content, "{len}");
                assert_eq!(reader.seq().0, 1);
            }
        }
    }

    /// Where a record is wrong in two ways, the first check decides.
    #[test]
    fn the_first_fault_of_a_record_decides() {
        let secret = TrafficSecret::aes128([0x77; 32]);
        let mut reader = RecordCrypter::<crate::tls::crypto::Opener>::new(&secret);
        let header = [23, 3, 3, 0, 0];

        reader.set_seq_for_test(MAX_READ_KEY_RECORDS.max());
        let mut short = [0; AEAD_TAG_LEN - 1];
        assert_eq!(
            reader.decrypt_in_place(&header, &mut short),
            Err(RecordRule::ShortProtected.into())
        );

        reader.set_seq_for_test(7);
        let inner_max = usize::from(crate::tls::limits::MAX_RECORD_SIZE_LIMIT);
        let mut long = alloc::vec![0; inner_max + 1 + AEAD_TAG_LEN];
        assert_eq!(
            reader.decrypt_in_place(&header, &mut long),
            Err(Error::BadRecordMac)
        );
        assert_eq!(reader.seq().0, 7);
    }

    /// RFC 8446 §5.5 caps what a *sender* protects under one key; a receiver
    /// that enforced the same cap failed the connection after 2²³ inbound
    /// records against peers that never rekey on their own. The read side
    /// must keep decrypting past the write-side cap (up to the §5.3 wrap
    /// guard), while the write side still refuses to go past it.
    #[test]
    fn read_side_accepts_records_past_the_write_side_cap() {
        let secret = TrafficSecret::aes128([0x77u8; 32]);
        let (key, iv) = secret.key_iv();
        let aead = Aead::new(&key);

        // A peer that never rekeyed: its record five past our write cap.
        let cap = crate::tls::limits::write_records_per_key(secret.aead()).max();
        let seq: u64 = cap + 5;
        let mut nonce = *iv;
        for (i, b) in seq.to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        let mut inner = b"still readable".to_vec();
        inner.push(ContentType::ApplicationData.as_u8());
        let header = [23u8, 3, 3, 0, u8::try_from(inner.len() + 16).unwrap()];
        let tag = aead
            .seal_with_nonce(SealNonce(nonce), &header, &mut inner)
            .unwrap();
        let mut fragment = inner;
        fragment.extend_from_slice(&tag.0);

        let mut reader = RecordCrypter::<crate::tls::crypto::Opener>::new(&secret);
        reader.set_seq_for_test(seq);
        let (ct, content) = reader
            .decrypt(&header, &fragment)
            .expect("past the write cap");
        assert_eq!(ct, ContentType::ApplicationData);
        assert_eq!(content, b"still readable");
        assert_eq!(reader.seq().0, seq + 1);

        // The write side still stops at the per-key cap.
        let mut writer = RecordCrypter::<crate::tls::crypto::Sealer>::new(&secret);
        writer.set_seq_for_test(cap - 1);
        assert!(writer.encrypt(ContentType::ApplicationData, b"x").is_ok());
        assert!(matches!(
            writer.encrypt(ContentType::ApplicationData, b"x"),
            Err(WRITE_FULL)
        ));
        // And the read side refuses to let the sequence number wrap.
        reader.set_seq_for_test(u64::MAX);
        assert!(matches!(reader.decrypt(&header, &fragment), Err(READ_FULL)));
    }

    /// The published per-key ceilings, pinned as literals so a change to the
    /// shared policy cannot pass through the derived boundary tests.
    #[test]
    fn per_key_ceilings_are_the_rfc_values() {
        assert_eq!(
            crate::tls::limits::write_records_per_key(AeadAlgorithm::Aes128Gcm).max(),
            23_726_566
        );
        assert_eq!(
            crate::tls::limits::write_records_per_key(AeadAlgorithm::Aes256Gcm).max(),
            23_726_566
        );
        assert_eq!(
            crate::tls::limits::write_records_per_key(AeadAlgorithm::ChaCha20Poly1305).max(),
            u64::MAX
        );
    }

    /// TLS 1.3 ChaCha20-Poly1305 carries no GCM ceiling: a write at
    /// `u64::MAX - 1` goes out, the next stops at the wrap guard.
    #[test]
    fn chacha_write_runs_to_the_sequence_wrap() {
        let secret = TrafficSecret::of(AeadAlgorithm::ChaCha20Poly1305, Zeroizing::new([0x42; 32]));
        let mut w = RecordCrypter::<crate::tls::crypto::Sealer>::new(&secret);
        w.set_seq_for_test(
            crate::tls::limits::write_records_per_key(AeadAlgorithm::Aes128Gcm).max(),
        );
        assert!(w.encrypt(ContentType::ApplicationData, b"x").is_ok());
        w.set_seq_for_test(u64::MAX - 1);
        assert!(w.encrypt(ContentType::ApplicationData, b"x").is_ok());
        assert!(matches!(
            w.encrypt(ContentType::ApplicationData, b"x"),
            Err(Error::Limit(TlsLimit::WriteKeyRecords(u64::MAX)))
        ));
    }

    #[test]
    fn ct_padding_strip_all_zero_signals_error() {
        // All-zero plaintext (no type byte): RFC 8446 §5.4 names the alert.
        let secret = TrafficSecret::aes128([0x77; 32]);
        let (key, iv) = secret.key_iv();
        let aead = Aead::new(&key);
        for len in [0usize, 1, 32, 64, 200] {
            let mut inner = alloc::vec![0u8; len];
            let [hi, lo] = u16::try_from(len + AEAD_TAG_LEN).unwrap().to_be_bytes();
            let header = [23, 3, 3, hi, lo];
            let tag = aead
                .seal_with_nonce(SealNonce(*iv), &header, &mut inner)
                .unwrap();
            inner.extend_from_slice(&tag.0);
            let mut reader = RecordCrypter::<crate::tls::crypto::Opener>::new(&secret);
            let refused = reader.decrypt(&header, &inner).unwrap_err();
            assert_eq!(refused, RecordRule::NoContentType.into(), "{len}");
            assert_eq!(
                refused.alert(),
                crate::version::AlertDescription::UnexpectedMessage
            );
            assert_eq!(reader.seq().0, 1, "it is authentic and uses its number");
        }
    }
}
