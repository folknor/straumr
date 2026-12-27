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

use super::schedule::{HashAlg, Secret, traffic_key_iv};
use super::suite::AeadAlg;
use crate::tls::codec::{RECORD_HEADER_LEN, RecordHeader, encode_header};
use crate::tls::limits::{Bound, MAX_READ_KEY_RECORDS, write_key_records};
use crate::tls::{ContentType, Error, InternalFault};
use alloc::vec::Vec;
use straumr_crypto::cipher::{Aead, AeadTag, Nonce96};

/// Write-side record count at which the engines initiate a `KeyUpdate`.
///
/// This is a rekey *cadence*, the same for every suite, not a safety bound:
/// the hard per-key ceiling is the AEAD's own
/// [`AeadAlg::max_tls_write_records_per_key`] (2^24.5 for AES-GCM, the
/// sequence wrap for ChaCha20-Poly1305), and a `KeyUpdate` is cheap, so
/// rotating well before it costs nothing. It is not derived from the
/// ceiling, which would move ChaCha20-Poly1305's rotation out to sequence
/// exhaustion.
pub(crate) const KEY_UPDATE_SOFT_LIMIT: u64 = (1 << 23) - (1 << 16);

/// Authentication-tag length of every TLS 1.3 AEAD this crate negotiates
/// (AES-GCM and ChaCha20-Poly1305 both use 16-byte tags).
pub(crate) const AEAD_TAG_LEN: usize = AeadTag::LEN;

/// One direction's record protection: an AEAD keyed from a traffic secret,
/// plus the static IV and a record sequence counter.
pub(crate) struct RecordCrypter {
    aead: Aead,
    iv: [u8; 12],
    seq: u64,
    /// The write-side per-key ceiling for this AEAD
    /// ([`AeadAlg::max_tls_write_records_per_key`]).
    max_write: Bound<u64>,
    #[cfg(test)]
    fail_seals: bool,
}

impl RecordCrypter {
    /// Derives the write/read key and IV from a traffic secret (RFC 8446 §7.3)
    /// and starts the sequence counter at zero. The raw key is wiped after
    /// cipher construction and the static IV is wiped on teardown.
    pub(crate) fn new(hash: HashAlg, alg: AeadAlg, secret: &Secret) -> Self {
        let (key, iv) = traffic_key_iv(hash, secret, alg);
        let aead = Aead::new(&key);
        RecordCrypter {
            aead,
            iv,
            seq: 0,
            max_write: write_key_records(alg.max_tls_write_records_per_key()),
            #[cfg(test)]
            fail_seals: false,
        }
    }

    /// The per-record nonce for the *current* sequence number - static IV XOR
    /// the 64-bit big-endian sequence number (right-aligned) - WITHOUT
    /// advancing the counter. Fails once the sequence
    /// number reaches `cap`: the write side passes the RFC 8446 §5.5 per-key
    /// limit (the AEAD's [`AeadAlg::max_tls_write_records_per_key`],
    /// "`KeyUpdate` first"), the read side the
    /// wrap-around guard ([`MAX_READ_KEY_RECORDS`]).
    ///
    /// The read path deliberately peeks rather than consumes: a record that
    /// fails the AEAD check was never accepted, and the RFC 8446 §4.2.10
    /// "skip rejected early data" path must be able to discard it and try the
    /// *same* sequence number against the next record.
    fn peek_nonce(&self, cap: Bound<u64>) -> Result<[u8; 12], Error> {
        cap.check_next(self.seq)?;
        let mut nonce = self.iv;
        let seq = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq[i];
        }
        Ok(nonce)
    }

    /// [`Self::peek_nonce`] followed by the counter increment (the write-side
    /// behaviour: a record we emit always consumes its sequence number).
    fn next_nonce(&mut self) -> Result<[u8; 12], Error> {
        let nonce = self.peek_nonce(self.max_write)?;
        self.seq += 1;
        Ok(nonce)
    }

    /// The number of records already protected/accepted under this key. Used
    /// by the state machines to initiate a `KeyUpdate` once the rekey cadence
    /// ([`KEY_UPDATE_SOFT_LIMIT`]) is reached, well before the suite's hard
    /// per-key ceiling refuses every further
    /// `encrypt`.
    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }

    /// Test hook: fast-forward the sequence counter so the per-key cap and
    /// the automatic-`KeyUpdate` threshold can be exercised without actually
    /// protecting millions of records.
    #[cfg(test)]
    pub(crate) fn set_seq_for_test(&mut self, seq: u64) {
        self.seq = seq;
    }

    /// Test hook: from now on every seal is taken for a failed one, which no length that TLS
    /// allows brings about.
    #[cfg(test)]
    pub(crate) fn fail_seals_for_test(&mut self) {
        self.fail_seals = true;
    }

    /// Encrypts one record, returning the complete wire `TLSCiphertext`
    /// (5-byte header included). `content_type` is the true inner content type;
    /// no padding is added.
    ///
    /// Fails with `TlsLimit::WriteKeyRecords` once the per-key record cap is hit and
    /// with `InternalFault::RecordLength` if `content` would exceed the `2^14` plaintext
    /// fragment limit (RFC 8446 §5.1). The engines use
    /// [`Self::encrypt_into`]; this wrapper serves the tests.
    #[cfg(test)]
    pub(crate) fn encrypt(
        &mut self,
        content_type: ContentType,
        content: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.encrypt_into(content_type, content, &mut out)?;
        Ok(out)
    }

    /// [`Self::encrypt`], appending the record to `out` and encrypting it
    /// there in place (no intermediate buffers). On error nothing is
    /// appended.
    pub(crate) fn encrypt_into(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        const TOO_LONG: Error = Error::Internal(InternalFault::RecordLength);
        if content.len() > crate::tls::codec::MAX_PLAINTEXT_FRAGMENT {
            return Err(TOO_LONG);
        }
        let fragment_len = content.len() + 1 + AEAD_TAG_LEN; // inner + type byte + tag
        let header = encode_header(
            ContentType::ApplicationData,
            crate::tls::ProtocolVersion::TLSv1_2,
            u16::try_from(fragment_len).map_err(|_| TOO_LONG)?,
        );
        let nonce = self.next_nonce()?;

        out.reserve(RECORD_HEADER_LEN + fragment_len);
        out.extend_from_slice(&header);
        let inner_start = out.len();
        out.extend_from_slice(content);
        out.push(content_type.as_u8());
        let sealed = self
            .aead
            .seal(Nonce96(nonce), &header, &mut out[inner_start..]);
        #[cfg(test)]
        let sealed = if self.fail_seals {
            Err(straumr_crypto::cipher::AeadError::InputTooLong)
        } else {
            sealed
        };
        let sealed = sealed.map_err(|cause| Error::Internal(InternalFault::RecordSeal(cause)));
        // Never leave the plaintext in what goes to the peer.
        let tag = sealed.inspect_err(|_| out.truncate(inner_start - RECORD_HEADER_LEN))?;
        out.extend_from_slice(&tag.0);
        Ok(())
    }

    /// Decrypts one record. `header` is the 5-byte `TLSCiphertext` header
    /// (used as AEAD additional data) and `fragment` is the encrypted record
    /// (ciphertext followed by the 16-byte tag). Returns the true content type
    /// and the recovered content (padding stripped). The engines use
    /// [`Self::decrypt_in_place`]; this wrapper serves the tests.
    #[cfg(test)]
    pub(crate) fn decrypt(
        &mut self,
        header: &RecordHeader,
        fragment: &[u8],
    ) -> Result<(ContentType, Vec<u8>), Error> {
        let mut buf = fragment.to_vec();
        let (content_type, len) = self.decrypt_in_place(header, &mut buf)?;
        buf.truncate(len);
        Ok((content_type, buf))
    }

    /// [`Self::decrypt`] in place: `fragment` (ciphertext ‖ tag) is
    /// decrypted where it lies, and the content is `fragment[..len]` for the
    /// returned `(content type, len)`. On an authentication failure the
    /// bytes are left as they were.
    pub(crate) fn decrypt_in_place(
        &mut self,
        header: &RecordHeader,
        fragment: &mut [u8],
    ) -> Result<(ContentType, usize), Error> {
        if fragment.len() < AEAD_TAG_LEN {
            return Err(Error::Decode);
        }
        let tag_at = fragment.len() - AEAD_TAG_LEN;
        let (buf, tag_bytes) = fragment.split_at_mut(tag_at);
        let tag = AeadTag(tag_bytes.try_into().map_err(|_| Error::Decode)?);

        // Peek, don't consume: the sequence number advances only once the
        // AEAD has actually accepted the record (see `peek_nonce`).
        let nonce = self.peek_nonce(MAX_READ_KEY_RECORDS)?;
        if self.aead.open(Nonce96(nonce), header, buf, &tag).is_err() {
            return Err(Error::BadRecordMac);
        }
        self.seq += 1;

        // RFC 8446 §5.4 counts the type and all padding in the bound.
        if buf.len() > usize::from(crate::tls::codec::extension::RECORD_SIZE_LIMIT_MAX) {
            return Err(Error::RecordOverflow);
        }

        // TLSInnerPlaintext: content || true_type || zeros*. The true
        // content type is the last non-zero byte. A naive backward
        // search leaks the padding length via timing - a CDN co-tenant
        // or on-path attacker can build a decryption oracle from that.
        // Walk the buffer ONCE front-to-back,
        // tracking the most recent non-zero position and value in
        // constant time.
        // RFC 8446 §5.4 names the alert for a record without a type.
        let (content_type_byte, end) =
            straumr_crypto::ct::last_nonzero(buf).ok_or(Error::UnexpectedMessage)?;
        let content_type = ContentType::from_u8(content_type_byte);
        Ok((content_type, end))
    }
}

impl Drop for RecordCrypter {
    /// Wipes the static per-direction IV on teardown (and on every
    /// `KeyUpdate`, which drops the superseded crypter). The AEAD's own
    /// expanded key schedule is owned by `straumr_crypto::cipher` and wiped there.
    fn drop(&mut self) {
        straumr_crypto::Zeroize::zeroize(&mut self.iv);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::TlsLimit;
    use straumr_test_support::from_hex_vec;

    const WRITE_FULL: Error = Error::Limit(TlsLimit::WriteKeyRecords);
    const READ_FULL: Error = Error::Limit(TlsLimit::ReadKeyRecords);

    /// A record that is too long costs no sequence number, and one that the cipher does not
    /// seal costs its own. Neither leaves anything behind, the plaintext least of all.
    #[test]
    fn a_record_that_is_not_built_leaves_no_trace() {
        use straumr_crypto::cipher::AeadError;
        let secret = Secret::new(&[0x77; 32]);
        let mut writer = RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &secret);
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
        assert_eq!((writer.seq(), &out[..]), (7, &[1, 2, 3][..]));
        writer.fail_seals_for_test();
        assert_eq!(
            writer.encrypt_into(ct, b"secret", &mut out),
            Err(Error::Internal(InternalFault::RecordSeal(
                AeadError::InputTooLong
            )))
        );
        assert_eq!((writer.seq(), &out[..]), (8, &[1, 2, 3][..]));
    }

    // RFC 8448 §3: the server's first encrypted handshake record (the flight
    // carrying EncryptedExtensions, Certificate, CertificateVerify, Finished),
    // protected under server_handshake_traffic_secret with AES-128-GCM-SHA256.
    fn server_hs_secret() -> Secret {
        Secret::new(&from_hex_vec(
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

        let mut c = RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &server_hs_secret());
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

        let mut c = RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &server_hs_secret());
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

        let mut c = RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &server_hs_secret());
        let header: RecordHeader = bad[..RECORD_HEADER_LEN].try_into().unwrap();
        assert!(matches!(
            c.decrypt(&header, &bad[RECORD_HEADER_LEN..]),
            Err(Error::BadRecordMac)
        ));
    }

    #[test]
    fn inner_plaintext_limit_includes_padding() {
        let secret = Secret::new(&[0x77; 32]);
        let (key, iv) = traffic_key_iv(HashAlg::Sha256, &secret, AeadAlg::Aes128Gcm);
        let aead = Aead::new(&key);
        for size in [16385, 16386] {
            let mut inner = alloc::vec![0;size];
            inner[0] = 42;
            inner[1] = ContentType::ApplicationData.as_u8();
            let [hi, lo] = u16::try_from(size + AEAD_TAG_LEN).unwrap().to_be_bytes();
            // Authenticate the received legacy version even when it differs from 0303.
            let header = [23, 3, 1, hi, lo];
            let tag = aead.seal(Nonce96(iv), &header, &mut inner).unwrap();
            inner.extend_from_slice(&tag.0);
            let mut reader = RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &secret);
            let result = reader.decrypt(&header, &inner);
            if size == 16385 {
                assert_eq!(result, Ok((ContentType::ApplicationData, alloc::vec![42])));
            } else {
                assert_eq!(result, Err(Error::RecordOverflow));
            }
            assert_eq!(reader.seq(), 1, "both are authentic and use their number");
        }
    }

    /// Opened in place, a record with a bad tag is left as it came and uses no
    /// sequence number, so that the right one still opens.
    #[test]
    fn a_refused_record_keeps_its_bytes_and_its_number() {
        let secret = Secret::new(&[0x77; 32]);
        for alg in [
            AeadAlg::Aes128Gcm,
            AeadAlg::Aes256Gcm,
            AeadAlg::ChaCha20Poly1305,
        ] {
            for len in [0, 40, 5000, crate::tls::codec::MAX_PLAINTEXT_FRAGMENT] {
                let content = alloc::vec![0x5a; len];
                let mut writer = RecordCrypter::new(HashAlg::Sha256, alg, &secret);
                let mut reader = RecordCrypter::new(HashAlg::Sha256, alg, &secret);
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
                assert_eq!(reader.seq(), 0);

                *fragment.last_mut().unwrap() ^= 1;
                assert_eq!(
                    reader.decrypt_in_place(&header, fragment),
                    Ok((ContentType::ApplicationData, len))
                );
                assert!(fragment[..len] == content, "{len}");
                assert_eq!(reader.seq(), 1);
            }
        }
    }

    /// Where a record is wrong in two ways, the first check decides.
    #[test]
    fn the_first_fault_of_a_record_decides() {
        let secret = Secret::new(&[0x77; 32]);
        let mut reader = RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &secret);
        let header = [23, 3, 3, 0, 0];

        reader.set_seq_for_test(MAX_READ_KEY_RECORDS.max());
        let mut short = [0; AEAD_TAG_LEN - 1];
        assert_eq!(
            reader.decrypt_in_place(&header, &mut short),
            Err(Error::Decode)
        );

        reader.set_seq_for_test(7);
        let inner_max = usize::from(crate::tls::codec::extension::RECORD_SIZE_LIMIT_MAX);
        let mut long = alloc::vec![0; inner_max + 1 + AEAD_TAG_LEN];
        assert_eq!(
            reader.decrypt_in_place(&header, &mut long),
            Err(Error::BadRecordMac)
        );
        assert_eq!(reader.seq(), 7);
    }

    /// RFC 8446 §5.5 caps what a *sender* protects under one key; a receiver
    /// that enforced the same cap failed the connection after 2²³ inbound
    /// records against peers that never rekey on their own. The read side
    /// must keep decrypting past the write-side cap (up to the §5.3 wrap
    /// guard), while the write side still refuses to go past it.
    #[test]
    fn read_side_accepts_records_past_the_write_side_cap() {
        let secret = Secret::new(&[0x77u8; 32]);
        let (key, iv) = traffic_key_iv(HashAlg::Sha256, &secret, AeadAlg::Aes128Gcm);
        let aead = Aead::new(&key);

        // A peer that never rekeyed: its record five past our write cap.
        let cap = AeadAlg::Aes128Gcm.max_tls_write_records_per_key();
        let seq: u64 = cap + 5;
        let mut nonce = iv;
        for (i, b) in seq.to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        let mut inner = b"still readable".to_vec();
        inner.push(ContentType::ApplicationData.as_u8());
        let header = [23u8, 3, 3, 0, u8::try_from(inner.len() + 16).unwrap()];
        let tag = aead.seal(Nonce96(nonce), &header, &mut inner).unwrap();
        let mut fragment = inner;
        fragment.extend_from_slice(&tag.0);

        let mut reader = RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &secret);
        reader.set_seq_for_test(seq);
        let (ct, content) = reader
            .decrypt(&header, &fragment)
            .expect("past the write cap");
        assert_eq!(ct, ContentType::ApplicationData);
        assert_eq!(content, b"still readable");
        assert_eq!(reader.seq(), seq + 1);

        // The write side still stops at the per-key cap.
        let mut writer = RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &secret);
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
            AeadAlg::Aes128Gcm.max_tls_write_records_per_key(),
            23_726_566
        );
        assert_eq!(
            AeadAlg::Aes256Gcm.max_tls_write_records_per_key(),
            23_726_566
        );
        assert_eq!(
            AeadAlg::ChaCha20Poly1305.max_tls_write_records_per_key(),
            u64::MAX
        );
    }

    // The rekey cadence sits below every suite's hard ceiling.
    const _: () = assert!(KEY_UPDATE_SOFT_LIMIT < 23_726_566);

    /// TLS 1.3 ChaCha20-Poly1305 carries no GCM ceiling: a write at
    /// `u64::MAX - 1` goes out, the next stops at the wrap guard.
    #[test]
    fn chacha_write_runs_to_the_sequence_wrap() {
        let secret = Secret::new(&[0x42u8; 32]);
        let mut w = RecordCrypter::new(HashAlg::Sha256, AeadAlg::ChaCha20Poly1305, &secret);
        w.set_seq_for_test(23_726_566);
        assert!(w.encrypt(ContentType::ApplicationData, b"x").is_ok());
        w.set_seq_for_test(u64::MAX - 1);
        assert!(w.encrypt(ContentType::ApplicationData, b"x").is_ok());
        assert!(matches!(
            w.encrypt(ContentType::ApplicationData, b"x"),
            Err(WRITE_FULL)
        ));
    }

    #[test]
    fn ct_padding_strip_all_zero_signals_error() {
        // All-zero plaintext (no type byte): RFC 8446 §5.4 names the alert.
        let secret = Secret::new(&[0x77; 32]);
        let (key, iv) = traffic_key_iv(HashAlg::Sha256, &secret, AeadAlg::Aes128Gcm);
        let aead = Aead::new(&key);
        for len in [0usize, 1, 32, 64, 200] {
            let mut inner = alloc::vec![0u8; len];
            let [hi, lo] = u16::try_from(len + AEAD_TAG_LEN).unwrap().to_be_bytes();
            let header = [23, 3, 3, hi, lo];
            let tag = aead.seal(Nonce96(iv), &header, &mut inner).unwrap();
            inner.extend_from_slice(&tag.0);
            let mut reader = RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &secret);
            let refused = reader.decrypt(&header, &inner).unwrap_err();
            assert_eq!(refused, Error::UnexpectedMessage, "{len}");
            assert_eq!(
                refused.alert(),
                crate::tls::AlertDescription::UnexpectedMessage
            );
            assert_eq!(reader.seq(), 1, "it is authentic and uses its number");
        }
    }
}
