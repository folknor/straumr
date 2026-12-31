//! TLS 1.2 record protection with AEAD cipher suites (RFC 5246 §6.2.3.3,
//! RFC 5288, RFC 7905).
//!
//! TLS 1.2 leaves the AEAD nonce construction to each cipher-suite RFC, and
//! the two families we support disagree:
//!
//! - **AES-GCM (RFC 5288 §3)**: the `key_block` yields a 4-byte implicit
//!   `salt` per direction (`fixed_iv_length = 4`) and every record carries an
//!   8-byte explicit nonce chosen by the writer (`record_iv_length = 8`). The
//!   AEAD nonce is `salt(4) || explicit_nonce(8)`; we use the record sequence
//!   number as the explicit nonce. Wire fragment:
//!
//!   ```text
//!   explicit_nonce (8) || ciphertext || tag (16)
//!   ```
//!
//! - **ChaCha20-Poly1305 (RFC 7905 §2)**: the `key_block` yields a 12-byte
//!   write IV per direction (`fixed_iv_length = 12`) and nothing is sent on
//!   the wire (`record_iv_length = 0`). The AEAD nonce is the write IV XORed
//!   with the 64-bit record sequence number, big-endian and left-padded with
//!   four zero bytes - the same construction TLS 1.3 later adopted for every
//!   suite. Wire fragment:
//!
//!   ```text
//!   ciphertext || tag (16)
//!   ```
//!
//! Both families use the same 13-byte additional data (RFC 5246 §6.2.3.3):
//!
//! ```text
//! seq_num(8) || content_type(1) || version(2) || plaintext_length(2)
//! ```
//!
//! [`RecordCrypter12::derive_pair`] expands the `key_block` (RFC 5246 §6.3)
//! with the right layout for the suite - `client_write_key ||
//! server_write_key || client_write_IV || server_write_IV`, the IVs 4 bytes
//! each for GCM and 12 for ChaCha - so the engines never spell the layout out.
//!
//! TLS 1.2 does not have a `TLSInnerPlaintext`: the record header's
//! `content_type` is the real content type, so `decrypt` simply hands it
//! back to the caller alongside the recovered plaintext.

use super::prf;
use super::schedule::HashAlg;
use crate::tls::codec::{RECORD_HEADER_LEN, RecordHeader, encode_header};
use crate::tls::limits::{MAX_READ_KEY_RECORDS, write_key_records};
use crate::tls::{ContentType, Error, InternalFault, ProtocolVersion, RecordRule};
use alloc::vec::Vec;
use straumr_crypto::cipher::AeadAlgorithm;
use straumr_crypto::cipher::{Aead, AeadKey, AeadTag, Nonce96};

#[derive(Clone, Copy)]
enum NonceLayout {
    Explicit,
    Xor,
}

impl NonceLayout {
    fn of(alg: AeadAlgorithm) -> Self {
        match alg {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => Self::Explicit,
            AeadAlgorithm::ChaCha20Poly1305 => Self::Xor,
        }
    }

    fn fixed_iv_len(self) -> usize {
        match self {
            Self::Explicit => 4,
            Self::Xor => Nonce96::LEN,
        }
    }

    fn bind(self, iv: &[u8]) -> NonceScheme {
        assert_eq!(
            iv.len(),
            self.fixed_iv_len(),
            "TLS 1.2 write IV length does not match the suite's fixed_iv_length"
        );
        match self {
            Self::Explicit => {
                let mut salt = [0; 4];
                salt.copy_from_slice(iv);
                NonceScheme::Explicit { salt }
            }
            Self::Xor => {
                let mut nonce = [0; Nonce96::LEN];
                nonce.copy_from_slice(iv);
                NonceScheme::Xor { iv: nonce }
            }
        }
    }
}

/// How a suite turns the record sequence number into the 12-byte AEAD nonce.
enum NonceScheme {
    /// RFC 5288: `salt(4) || explicit_nonce(8)`, the explicit nonce on the
    /// wire ahead of the ciphertext.
    Explicit { salt: [u8; 4] },
    /// RFC 7905: `write_iv(12) XOR (0x00^4 || seq(8))`, nothing on the wire.
    Xor { iv: [u8; Nonce96::LEN] },
}

/// One direction's TLS 1.2 record protection: an AEAD keyed from the
/// `key_block` slice for this direction, that direction's write IV, and a
/// monotonic 64-bit record sequence counter.
///
/// The same struct serves both the client→server and server→client directions;
/// [`RecordCrypter12::derive_pair`] builds the two instances from the
/// handshake's master secret and randoms.
pub(crate) struct RecordCrypter12 {
    aead: Aead,
    /// Per-key record cap for the negotiated AEAD
    /// ([`crate::tls::limits::write_records_per_key`], shared with TLS 1.3).
    /// TLS 1.2 has no `KeyUpdate`, so a connection that reaches it must be
    /// torn down rather than rekeyed.
    max_records: u64,
    /// The suite's nonce construction and the write IV it draws on.
    nonce: NonceScheme,
    /// Record sequence number, monotonically incremented per record. In TLS
    /// 1.2 the seq_num is implicit (not on the wire) but appears in the AAD
    /// and - as the explicit nonce for GCM, XORed into the write IV for
    /// ChaCha20 - in the nonce.
    seq: super::RecordNumber,
    #[cfg(test)]
    fail_seals: bool,
}

pub(crate) struct Pair12 {
    pub(crate) client: alloc::boxed::Box<RecordCrypter12>,
    pub(crate) server: alloc::boxed::Box<RecordCrypter12>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slot {
    Ordinary,
    Closing,
}

impl RecordCrypter12 {
    /// Builds one direction's crypter. The write IV must match the key's
    /// algorithm (4 bytes for GCM or 12 for ChaCha20-Poly1305).
    #[cfg(test)]
    pub(crate) fn new(key: AeadKey, write_iv: &[u8]) -> Self {
        let nonce = NonceLayout::of(key.algorithm()).bind(write_iv);
        Self::bound(key, nonce)
    }

    fn bound(key: AeadKey, nonce: NonceScheme) -> Self {
        let alg = key.algorithm();
        let aead = Aead::new(&key);
        // The cipher holds its own schedule; wipe the raw key now.
        drop(key);
        RecordCrypter12 {
            aead,
            max_records: crate::tls::limits::write_records_per_key(alg).max(),
            nonce,
            seq: super::RecordNumber(0),
            #[cfg(test)]
            fail_seals: false,
        }
    }

    /// Expands the RFC 5246 §6.3 `key_block` for a suite and returns the
    /// `(client_write, server_write)` crypters. The block is laid out as
    /// `client_write_key || server_write_key || client_write_IV ||
    /// server_write_IV` with `key_len`-byte keys and [`NonceLayout::fixed_iv_len`]-byte
    /// IVs (RFC 5288 §3 for GCM, RFC 7905 §2 for ChaCha20-Poly1305); the
    /// expansion buffer is wiped before returning.
    ///
    /// Note the PRF seed order is `server_random || client_random`, the
    /// opposite of the master secret's - `prf::key_block` takes the randoms
    /// in that order.
    pub(crate) fn derive_pair(
        hash: HashAlg,
        alg: AeadAlgorithm,
        master: &crate::tls::secret::MasterSecret,
        randoms: prf::Randoms<'_>,
    ) -> Pair12 {
        let key_len = alg.key_len();
        let layout = NonceLayout::of(alg);
        let iv_len = layout.fixed_iv_len();
        let mut kb = straumr_base::wipe::Zeroizing::new(alloc::vec![0u8; 2 * key_len + 2 * iv_len]);
        prf::key_block(hash, master, randoms, &mut kb);
        let (c_key, rest) = kb.split_at(key_len);
        let (s_key, rest) = rest.split_at(key_len);
        let (c_iv, s_iv) = rest.split_at(iv_len);
        // Both slices above and the destination are sized by the same algorithm.
        let import = |bytes: &[u8]| {
            let Ok(key) = alg.derive_key(|out| {
                out.copy_from_slice(bytes);
                Ok::<_, core::convert::Infallible>(())
            });
            key
        };
        let client_key = import(c_key);
        let server_key = import(s_key);
        let client = Self::bound(client_key, layout.bind(c_iv));
        let server = Self::bound(server_key, layout.bind(s_iv));
        Pair12 {
            client: client.into(),
            server: server.into(),
        }
    }

    /// The current sequence counter (next record's `seq_num`).
    #[cfg(test)]
    pub(crate) fn seq(&self) -> super::RecordNumber {
        self.seq
    }

    /// Positions the sequence counter at `seq`, the next record's `seq_num`.
    /// Only for tests of the per-key limits: a counter that went back would
    /// repeat a nonce.
    #[cfg(test)]
    pub(crate) fn set_seq_for_test(&mut self, seq: u64) {
        self.seq = super::RecordNumber(seq);
    }

    /// Test hook: from now on every seal is taken for a failed one, which no length that TLS
    /// allows brings about.
    #[cfg(test)]
    pub(crate) fn fail_seals_for_test(&mut self) {
        self.fail_seals = true;
    }

    /// The bytes of explicit nonce at the front of each record fragment for
    /// this suite (8 for GCM, 0 for ChaCha20-Poly1305).
    fn explicit_len(&self) -> usize {
        match self.nonce {
            NonceScheme::Explicit { .. } => 8,
            NonceScheme::Xor { .. } => 0,
        }
    }

    /// Bytes added to the plaintext inside each TLSCiphertext fragment.
    pub(crate) fn expansion(&self) -> usize {
        self.explicit_len() + AeadTag::LEN
    }

    /// Builds the 12-byte AEAD nonce for the record numbered `seq` (the
    /// 64-bit TLS sequence number).
    ///
    /// For GCM `explicit` is the 8-byte explicit nonce - the record's own on
    /// the read side, `seq` on the write side - and the nonce is `salt ||
    /// explicit`. For ChaCha20-Poly1305 `explicit` is ignored and the nonce
    /// is `write_iv XOR (0^4 || seq)` (RFC 7905 §2).
    fn aead_nonce(&self, seq: super::RecordNumber, explicit: &[u8]) -> Nonce96 {
        let mut nonce = [0u8; Nonce96::LEN];
        match &self.nonce {
            NonceScheme::Explicit { salt } => {
                nonce[..4].copy_from_slice(salt);
                nonce[4..].copy_from_slice(explicit);
            }
            NonceScheme::Xor { iv } => {
                nonce.copy_from_slice(iv);
                for (n, s) in nonce[4..].iter_mut().zip(seq.0.to_be_bytes()) {
                    *n ^= s;
                }
            }
        }
        Nonce96(nonce)
    }

    /// Reserve space for an entire application write before the first
    /// fragment is emitted. A failed write cannot queue a partial prefix.
    pub(crate) fn check_application_capacity(&self, count: usize) -> Result<(), Error> {
        write_key_records(self.ordinary_limit()).check_add(self.seq.0, count as u64)
    }

    /// The sequence numbers ordinary records may use: everything below the
    /// cap except, for a finite AEAD limit (AES-GCM), the last slot, which
    /// is held back for a terminal alert so the connection can be shut down
    /// cleanly without ever protecting more than the cap. With no AEAD limit
    /// (ChaCha20-Poly1305) the cap is the sequence wrap guard and nothing is
    /// held back.
    fn ordinary_limit(&self) -> u64 {
        if self.max_records == u64::MAX {
            u64::MAX
        } else {
            self.max_records - 1
        }
    }

    fn check_write(&self, slot: Slot) -> Result<(), Error> {
        // The reserved last slot below the GCM cap takes a terminal alert
        // (close_notify or a fatal alert) and nothing else.
        if self.seq.0 < self.max_records && slot == Slot::Closing {
            return Ok(());
        }
        self.check_application_capacity(1)
    }

    fn check_read(&self, header: &RecordHeader) -> Result<(), Error> {
        // The local write policy does not specify the peer's send limit.
        MAX_READ_KEY_RECORDS.check_next(self.seq.0)?;
        if header[1..3] != ProtocolVersion::TLSv1_2.as_u16().to_be_bytes() {
            return Err(RecordRule::Version.into());
        }
        Ok(())
    }

    /// Builds the 13-byte AAD: `seq_num(8) || content_type(1) || version(2)
    /// || plaintext_length(2)` per RFC 5246 §6.2.3.3.
    fn aad(seq: super::RecordNumber, content_type: ContentType, plaintext_len: u16) -> [u8; 13] {
        let mut aad = [0u8; 13];
        aad[..8].copy_from_slice(&seq.0.to_be_bytes());
        let header = encode_header(content_type, ProtocolVersion::TLSv1_2, plaintext_len);
        aad[8..].copy_from_slice(&header);
        aad
    }

    /// Appends a sealed fragment to `out`: the explicit nonce (GCM only),
    /// then the payload, encrypted where it lands, then the tag. One copy
    /// of the payload, into its final place.
    fn seal_into(
        &self,
        seq: super::RecordNumber,
        aad: &[u8],
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let explicit = seq.0.to_be_bytes();
        let explicit = &explicit[..self.explicit_len()];
        let nonce = self.aead_nonce(seq, explicit);
        out.reserve(explicit.len() + payload.len() + AeadTag::LEN);
        out.extend_from_slice(explicit);
        let start = out.len();
        out.extend_from_slice(payload);
        let sealed = self.aead.seal(nonce, aad, &mut out[start..]);
        #[cfg(test)]
        let sealed = if self.fail_seals {
            Err(straumr_crypto::cipher::AeadLengthError::Payload(0))
        } else {
            sealed
        };
        let tag = sealed.map_err(|cause| Error::Internal(InternalFault::RecordSeal(cause)))?;
        out.extend_from_slice(&tag.0);
        Ok(())
    }

    /// Opens in place: on success the plaintext occupies
    /// `fragment[r]` for the returned range `r` (the explicit nonce and the
    /// tag stay around it), so a record is decrypted where it was read
    /// rather than copied out first.
    fn open_in_place<A: AsRef<[u8]>>(
        &self,
        seq: super::RecordNumber,
        fragment: &mut [u8],
        aad_for: impl FnOnce(u16) -> A,
    ) -> Result<core::ops::Range<usize>, Error> {
        let explicit_len = self.explicit_len();
        let (explicit, body) = fragment
            .split_at_mut_checked(explicit_len)
            .ok_or(RecordRule::ShortProtected)?;
        let (body, tag) = body
            .split_last_chunk_mut::<{ AeadTag::LEN }>()
            .ok_or(RecordRule::ShortProtected)?;
        let plaintext_len = body.len();
        let aad = match u16::try_from(plaintext_len) {
            Ok(len) if plaintext_len <= crate::tls::codec::MAX_PLAINTEXT_FRAGMENT => aad_for(len),
            _ => return Err(RecordRule::PlaintextLength.into()),
        };
        let nonce = self.aead_nonce(seq, explicit);
        if self
            .aead
            .open(nonce, aad.as_ref(), body, &AeadTag(*tag))
            .is_err()
        {
            return Err(Error::BadRecordMac);
        }
        Ok(explicit_len..explicit_len + plaintext_len)
    }

    #[cfg(test)]
    /// Encrypts one record's payload, returning the on-wire fragment:
    ///
    /// ```text
    /// explicit_nonce(8) || ciphertext || tag(16)    (AES-GCM)
    /// ciphertext || tag(16)                         (ChaCha20-Poly1305)
    /// ```
    ///
    /// The caller is responsible for the surrounding 5-byte record header.
    /// `content_type` is the true content type - TLS 1.2 records carry it
    /// in the cleartext header (there is no `TLSInnerPlaintext` byte).
    ///
    /// Fails with `TlsLimit::WriteKeyRecords` once the AEAD's per-key record cap is
    /// hit (AES-GCM keeps the last record below it for a closing alert) and
    /// with `InternalFault::RecordLength` if the payload is larger than the 2^14 TLS
    /// plaintext fragment limit (RFC 5246 §6.2.1).
    pub(crate) fn encrypt(
        &mut self,
        content_type: ContentType,
        payload: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let mut record = Vec::new();
        self.encrypt_into(content_type, payload, Slot::Ordinary, &mut record)?;
        Ok(record.split_off(RECORD_HEADER_LEN))
    }

    #[cfg(test)]
    fn encrypt_closing(&mut self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let mut record = Vec::new();
        self.encrypt_into(ContentType::Alert, payload, Slot::Closing, &mut record)?;
        Ok(record.split_off(RECORD_HEADER_LEN))
    }

    /// The payload framed as a complete TLS record appended to `out`:
    /// the 5-byte header (`content_type`, `version`, fragment length), the
    /// explicit nonce, the payload encrypted in place and the tag. The
    /// payload is copied once, into the output buffer, instead of into a
    /// fragment and then into the record.
    pub(crate) fn encrypt_into(
        &mut self,
        content_type: ContentType,
        payload: &[u8],
        slot: Slot,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        const TOO_LONG: Error = Error::Internal(InternalFault::RecordLength);
        if payload.len() > crate::tls::codec::MAX_PLAINTEXT_FRAGMENT {
            return Err(TOO_LONG);
        }
        self.check_write(slot)?;
        let aad = Self::aad(
            self.seq,
            content_type,
            u16::try_from(payload.len()).map_err(|_| TOO_LONG)?,
        );
        let fragment_len = self.expansion() + payload.len();
        let wire_len = u16::try_from(fragment_len).map_err(|_| TOO_LONG)?;
        out.reserve(RECORD_HEADER_LEN + fragment_len);
        let header = encode_header(content_type, ProtocolVersion::TLSv1_2, wire_len);
        let start = out.len();
        out.extend_from_slice(&header);
        // Never leave the plaintext in what goes to the peer.
        self.seal_into(self.seq, &aad, payload, out)
            .inspect_err(|_| out.truncate(start))?;
        self.seq.0 += 1;
        Ok(())
    }

    #[cfg(test)]
    /// Decrypts one TLS 1.2 record's fragment.
    ///
    /// `record_header` is the 5-byte `TLSCiphertext` header (used to recover
    /// the content type and version for the AAD). `fragment` is the bytes
    /// after the header - `explicit_nonce(8) || ciphertext || tag(16)` for
    /// GCM, `ciphertext || tag(16)` for ChaCha20-Poly1305.
    ///
    /// Returns the content type recorded in the header (TLS 1.2 has no
    /// inner content type) and the decrypted plaintext.
    pub(crate) fn decrypt(
        &mut self,
        record_header: &RecordHeader,
        fragment: &[u8],
    ) -> Result<(ContentType, Vec<u8>), Error> {
        let mut buf = fragment.to_vec();
        let (ct, range) = self.decrypt_in_place(record_header, &mut buf)?;
        Ok((ct, buf[range].to_vec()))
    }

    /// Decrypts in place: the plaintext is left in `fragment[r]`
    /// for the returned range `r`, with no copy of the record.
    pub(crate) fn decrypt_in_place(
        &mut self,
        record_header: &RecordHeader,
        fragment: &mut [u8],
    ) -> Result<(ContentType, core::ops::Range<usize>), Error> {
        let content_type = ContentType::from_u8(record_header[0]);
        self.check_read(record_header)?;
        let seq = self.seq;
        let r = self.open_in_place(seq, fragment, |len| Self::aad(seq, content_type, len))?;
        self.seq.0 += 1;
        Ok((content_type, r))
    }
}

impl Drop for RecordCrypter12 {
    /// Wipes the write IV on teardown: the ChaCha20 IV is 12 bytes of key
    /// material, and even the GCM salt is a `key_block` secret. The AEAD's
    /// expanded key schedule is owned by `straumr_crypto::cipher` and wiped there.
    fn drop(&mut self) {
        match &mut self.nonce {
            NonceScheme::Explicit { salt } => straumr_base::wipe::Zeroize::zeroize(salt),
            NonceScheme::Xor { iv } => straumr_base::wipe::Zeroize::zeroize(iv),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a pair of `RecordCrypter12` instances for one direction's worth
    /// of round-trip testing (encrypter writes, decrypter reads, using the
    /// same key/IV). Sequence counters move in lockstep.
    fn test_key(alg: AeadAlgorithm, bytes: &[u8]) -> AeadKey {
        alg.import_key(bytes).unwrap()
    }

    fn pair(alg: AeadAlgorithm, key: &[u8], iv: &[u8]) -> (RecordCrypter12, RecordCrypter12) {
        (
            RecordCrypter12::new(test_key(alg, key), iv),
            RecordCrypter12::new(test_key(alg, key), iv),
        )
    }

    /// Independent expected wire bytes for the production encoder.
    fn header(content_type: ContentType, fragment: &[u8]) -> RecordHeader {
        let len = u16::try_from(fragment.len()).unwrap().to_be_bytes();
        [content_type.as_u8(), 0x03, 0x03, len[0], len[1]]
    }

    /// The per-direction IV the key block yields for `alg`, as test filler.
    fn iv_for(alg: AeadAlgorithm) -> Vec<u8> {
        (0xa1..).take(NonceLayout::of(alg).fixed_iv_len()).collect()
    }

    /// Round-trip a 100-byte payload under each supported AEAD; the wire
    /// fragment carries an 8-byte explicit nonce for GCM and none for
    /// ChaCha20-Poly1305.
    #[test]
    fn round_trip_application_data() {
        let payload = (0..100u8).collect::<Vec<u8>>();

        for (alg, key_len) in [
            (AeadAlgorithm::Aes128Gcm, 16usize),
            (AeadAlgorithm::Aes256Gcm, 32),
            (AeadAlgorithm::ChaCha20Poly1305, 32),
        ] {
            let key: Vec<u8> = (0..u8::try_from(key_len).unwrap()).collect();
            let (mut enc, mut dec) = pair(alg, &key, &iv_for(alg));

            let wire = enc.encrypt(ContentType::ApplicationData, &payload).unwrap();
            assert_eq!(wire.len(), enc.explicit_len() + payload.len() + 16);

            let (ct, plain) = dec
                .decrypt(&header(ContentType::ApplicationData, &wire), &wire)
                .unwrap();
            assert_eq!(ct, ContentType::ApplicationData);
            assert_eq!(plain, payload);
        }
    }

    /// Tampering with the explicit nonce, ciphertext, or tag must cause
    /// decryption to fail with `BadRecordMac`, under both nonce schemes.
    #[test]
    fn tampering_is_rejected() {
        let payload = alloc::vec![0x42u8; 100];

        for alg in [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::ChaCha20Poly1305] {
            let key = alloc::vec![0x33u8; if alg == AeadAlgorithm::Aes128Gcm { 16 } else { 32 }];
            let iv = iv_for(alg);
            // The first fragment byte: the explicit nonce for GCM, the
            // ciphertext for ChaCha20. Then a body byte, then the tag.
            for flip in [0usize, 20, 8 + 100 + 15] {
                let (mut enc, mut dec) = pair(alg, &key, &iv);
                let mut wire = enc.encrypt(ContentType::ApplicationData, &payload).unwrap();
                let flip = flip.min(wire.len() - 1);
                wire[flip] ^= 0x01;
                assert!(matches!(
                    dec.decrypt(&header(ContentType::ApplicationData, &wire), &wire),
                    Err(Error::BadRecordMac)
                ));
            }
        }
    }

    /// Opened in place, a record with a bad tag is left as it came and uses no
    /// sequence number, so that the right one still opens.
    #[test]
    fn a_refused_record_keeps_its_bytes_and_its_number() {
        let ct = ContentType::ApplicationData;
        for (alg, key_len) in [
            (AeadAlgorithm::Aes128Gcm, 16),
            (AeadAlgorithm::Aes256Gcm, 32),
            (AeadAlgorithm::ChaCha20Poly1305, 32),
        ] {
            for len in [0, 40, 5000, crate::tls::codec::MAX_PLAINTEXT_FRAGMENT] {
                let payload = alloc::vec![0x5a; len];
                let (mut writer, mut reader) = pair(alg, &alloc::vec![0x33; key_len], &iv_for(alg));
                let mut fragment = writer.encrypt(ct, &payload).unwrap();
                let header = header(ct, &fragment);
                *fragment.last_mut().unwrap() ^= 1;
                let sent = fragment.clone();
                assert_eq!(
                    reader.decrypt_in_place(&header, &mut fragment),
                    Err(Error::BadRecordMac)
                );
                assert!(fragment == sent, "{len}");
                assert_eq!(reader.seq().0, 0);

                *fragment.last_mut().unwrap() ^= 1;
                let (_, range) = reader.decrypt_in_place(&header, &mut fragment).unwrap();
                assert!(fragment[range] == payload, "{len}");
                assert_eq!(reader.seq().0, 1);
            }
        }
    }

    /// The 8-byte explicit nonce written into each GCM record equals the
    /// big-endian sequence counter the writer just held.
    #[test]
    fn explicit_nonce_matches_seq_counter() {
        let payload = alloc::vec![0u8; 4];
        let key = [0u8; 16];
        let mut enc = RecordCrypter12::new(test_key(AeadAlgorithm::Aes128Gcm, &key), &[0; 4]);

        // Emit a few records and check each explicit nonce.
        for expected_seq in 0u64..5 {
            assert_eq!(enc.seq().0, expected_seq);
            let wire = enc.encrypt(ContentType::ApplicationData, &payload).unwrap();
            let mut got = [0u8; 8];
            got.copy_from_slice(&wire[..8]);
            assert_eq!(got, expected_seq.to_be_bytes());
        }
        assert_eq!(enc.seq().0, 5);
    }

    /// RFC 7905 §2: the ChaCha20-Poly1305 nonce is the 12-byte write IV
    /// XORed with the sequence number left-padded to 12 bytes, and the
    /// fragment carries no explicit nonce. Pinned against the raw AEAD with
    /// the nonce built by hand from the TLS counter.
    #[test]
    fn chacha_nonce_is_write_iv_xor_padded_seq() {
        let key: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let iv = [
            0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4,
        ];
        let payload = b"RFC 7905 nonce construction";
        let aead = Aead::new(&test_key(AeadAlgorithm::ChaCha20Poly1305, &key));

        // TLS: records 0, 1, 2 under one crypter.
        let mut enc = RecordCrypter12::new(test_key(AeadAlgorithm::ChaCha20Poly1305, &key), &iv);
        for seq in 0u64..3 {
            let wire = enc.encrypt(ContentType::ApplicationData, payload).unwrap();
            assert_eq!(wire.len(), payload.len() + 16, "no explicit nonce");

            let mut nonce = iv;
            for (n, s) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
                *n ^= s;
            }
            let aad = RecordCrypter12::aad(
                crate::tls::crypto::RecordNumber(seq),
                ContentType::ApplicationData,
                u16::try_from(payload.len()).unwrap(),
            );
            let mut expect = payload.to_vec();
            let tag = aead.seal(Nonce96(nonce), &aad, &mut expect).unwrap();
            expect.extend_from_slice(&tag.0);
            assert_eq!(wire, expect, "record {seq}");
        }
    }

    /// Records captured from an OpenSSL 3.6.4 `s_client` ↔ `s_server`
    /// TLS 1.2 handshake under `ECDHE-RSA-CHACHA20-POLY1305` (0xCCA8), with
    /// the master secret from `-keylogfile`: the encrypted Finished (record
    /// 0) and `close_notify` (record 1) of each direction, opened with keys
    /// derived from the master secret. A key-block layout or nonce
    /// construction that differs from RFC 7905 fails the tag check.
    #[test]
    fn openssl_chacha20_poly1305_capture() {
        use straumr_test_support::{from_hex, from_hex_vec};

        let client_random =
            from_hex("05685d32ae4656d9bc57b316381384366ddc5ba7ff9d569bff061df32727a108");
        let server_random =
            from_hex("b8df4e027cebe47b226cb0208d56a1764d879befe31815ac8d0bdb3771f475d5");
        let master = from_hex(
            "e8e28391119fef9c3476f3d04aaa22f0dba4b71040a9349161b4e8da0c6595b2\
             2d532f486fafcc8e8628b6db7b77fc1b",
        );
        let Pair12 {
            mut client,
            mut server,
        } = RecordCrypter12::derive_pair(
            HashAlg::Sha256,
            AeadAlgorithm::ChaCha20Poly1305,
            &crate::tls::secret::MasterSecret::from(master),
            prf::Randoms {
                server: &crate::tls::codec::ServerRandom(server_random),
                client: &crate::tls::codec::ClientRandom(client_random),
            },
        );
        // Client → server: Finished, then close_notify - under the client
        // write keys, which are the server's read side.
        let records = [
            (
                "1603030020",
                "c4c795d95c7a73b608fe701473382d656f1c201ea771c6c9fe67bbdd8b799cd9",
                "1400000c45ee8e8639b1877661c2d3f7",
            ),
            ("1503030012", "a7ebff71130d181113f922d47b0990c8b8fc", "0100"),
        ];
        for (hdr, frag, plain) in records {
            let hdr: RecordHeader = from_hex(hdr);
            let (ct, got) = client
                .decrypt(&hdr, &from_hex_vec(frag))
                .expect("authentic");
            assert_eq!(ct, ContentType::from_u8(hdr[0]));
            assert_eq!(got, from_hex_vec(plain));
        }
        // Server → client: Finished, then close_notify.
        let records = [
            (
                "1603030020",
                "5cb0cc145e86ea758ad680665c5ffc44d4dbc21cd59d41b80f4c936e99a22aec",
                "1400000c5c39bdf06ed0f7846ba5366c",
            ),
            ("1503030012", "a29863441bc4748db492dd2a48d13f1c22df", "0100"),
        ];
        for (hdr, frag, plain) in records {
            let hdr: RecordHeader = from_hex(hdr);
            let (ct, got) = server
                .decrypt(&hdr, &from_hex_vec(frag))
                .expect("authentic");
            assert_eq!(ct, ContentType::from_u8(hdr[0]));
            assert_eq!(got, from_hex_vec(plain));
        }

        // And the same keys seal what OpenSSL sent, byte for byte: the
        // construction is deterministic in the sequence number.
        let Pair12 {
            mut client,
            mut server,
        } = RecordCrypter12::derive_pair(
            HashAlg::Sha256,
            AeadAlgorithm::ChaCha20Poly1305,
            &crate::tls::secret::MasterSecret::from(master),
            prf::Randoms {
                server: &crate::tls::codec::ServerRandom(server_random),
                client: &crate::tls::codec::ClientRandom(client_random),
            },
        );
        assert_eq!(
            client
                .encrypt(
                    ContentType::Handshake,
                    &from_hex_vec("1400000c45ee8e8639b1877661c2d3f7")
                )
                .unwrap(),
            from_hex_vec("c4c795d95c7a73b608fe701473382d656f1c201ea771c6c9fe67bbdd8b799cd9")
        );
        assert_eq!(
            client
                .encrypt(ContentType::Alert, &from_hex_vec("0100"))
                .unwrap(),
            from_hex_vec("a7ebff71130d181113f922d47b0990c8b8fc")
        );
        assert_eq!(
            server
                .encrypt(
                    ContentType::Handshake,
                    &from_hex_vec("1400000c5c39bdf06ed0f7846ba5366c")
                )
                .unwrap(),
            from_hex_vec("5cb0cc145e86ea758ad680665c5ffc44d4dbc21cd59d41b80f4c936e99a22aec")
        );
        assert_eq!(
            server
                .encrypt(ContentType::Alert, &from_hex_vec("0100"))
                .unwrap(),
            from_hex_vec("a29863441bc4748db492dd2a48d13f1c22df")
        );
    }

    /// `derive_pair` lays the key block out per suite: keys first, then the
    /// IVs - 4 bytes each for GCM, 12 for ChaCha20 - and the two directions
    /// interoperate.
    #[test]
    fn derive_pair_layout_per_suite() {
        let master = [0x5au8; 48];
        let sr = [0x01u8; 32];
        let cr = [0x02u8; 32];
        for (hash, alg, key_len) in [
            (HashAlg::Sha256, AeadAlgorithm::Aes128Gcm, 16usize),
            (HashAlg::Sha384, AeadAlgorithm::Aes256Gcm, 32),
            (HashAlg::Sha256, AeadAlgorithm::ChaCha20Poly1305, 32),
        ] {
            let iv_len = NonceLayout::of(alg).fixed_iv_len();
            let mut kb =
                straumr_base::wipe::Zeroizing::new(alloc::vec![0u8; 2 * key_len + 2 * iv_len]);
            prf::key_block(
                hash,
                &crate::tls::secret::MasterSecret::from(master),
                prf::Randoms {
                    server: &crate::tls::codec::ServerRandom(sr),
                    client: &crate::tls::codec::ClientRandom(cr),
                },
                &mut kb,
            );
            let (c_key, s_key) = (&kb[..key_len], &kb[key_len..2 * key_len]);
            let (c_iv, s_iv) = kb[2 * key_len..].split_at(iv_len);
            // One by-hand instance per direction to write, one to read.
            let mut by_hand_client = RecordCrypter12::new(test_key(alg, c_key), c_iv);
            let mut by_hand_server = RecordCrypter12::new(test_key(alg, s_key), s_iv);
            let mut reads_client = RecordCrypter12::new(test_key(alg, c_key), c_iv);
            let mut reads_server = RecordCrypter12::new(test_key(alg, s_key), s_iv);

            let Pair12 {
                mut client,
                mut server,
            } = RecordCrypter12::derive_pair(
                hash,
                alg,
                &crate::tls::secret::MasterSecret::from(master),
                prf::Randoms {
                    server: &crate::tls::codec::ServerRandom(sr),
                    client: &crate::tls::codec::ClientRandom(cr),
                },
            );
            let payload = b"layout";
            let a = client
                .encrypt(ContentType::ApplicationData, payload)
                .unwrap();
            let b = by_hand_client
                .encrypt(ContentType::ApplicationData, payload)
                .unwrap();
            assert_eq!(a, b);
            let (_, plain) = reads_client
                .decrypt(&header(ContentType::ApplicationData, &a), &a)
                .unwrap();
            assert_eq!(plain, payload);
            let s = server
                .encrypt(ContentType::ApplicationData, payload)
                .unwrap();
            let t = by_hand_server
                .encrypt(ContentType::ApplicationData, payload)
                .unwrap();
            assert_eq!(s, t);
            let (_, plain) = reads_server
                .decrypt(&header(ContentType::ApplicationData, &s), &s)
                .unwrap();
            assert_eq!(plain, payload);
        }
    }

    /// AES-GCM's per-key cap, shared with TLS 1.3.
    const MAX_RECORDS_GCM: u64 =
        crate::tls::limits::write_records_per_key(AeadAlgorithm::Aes128Gcm).max();

    const WRITE_FULL: Error =
        Error::Limit(crate::tls::TlsLimit::WriteKeyRecords(MAX_RECORDS_GCM - 1));
    const READ_FULL: Error = Error::Limit(crate::tls::TlsLimit::ReadKeyRecords);

    /// The per-key record cap is the AEAD's own bound: 2^24.5 for AES-GCM,
    /// effectively unbounded for ChaCha20-Poly1305 (RFC 8446 §5.5). The last
    /// slot below the GCM cap is reserved for a closing alert so the
    /// connection can be shut down cleanly - TLS 1.2 cannot rekey - without
    /// ever protecting more than the cap.
    #[test]
    fn per_aead_record_caps_and_the_closing_alert_exception() {
        assert_eq!(
            crate::tls::limits::write_records_per_key(AeadAlgorithm::Aes256Gcm).max(),
            MAX_RECORDS_GCM
        );
        let key = [0x11u8; 32];

        let mut gcm = RecordCrypter12::new(test_key(AeadAlgorithm::Aes256Gcm, &key), &[0; 4]);
        gcm.set_seq_for_test(MAX_RECORDS_GCM - 2);
        assert!(gcm.encrypt(ContentType::ApplicationData, &[0u8; 8]).is_ok());
        assert!(matches!(
            gcm.encrypt(ContentType::ApplicationData, &[0u8; 8]),
            Err(WRITE_FULL)
        ));
        // close_notify (level warning, description 0) still goes out.
        let alert = gcm.encrypt_closing(&[1u8, 0u8]).unwrap();
        assert_eq!(alert.len(), 8 + 2 + 16);
        assert_eq!(gcm.seq().0, MAX_RECORDS_GCM);
        // ... and nothing at all goes out at the cap itself.
        assert!(matches!(gcm.encrypt_closing(&[1u8, 0u8]), Err(WRITE_FULL)));
        // The alert is read in its slot.
        let mut gcm_reader =
            RecordCrypter12::new(test_key(AeadAlgorithm::Aes256Gcm, &key), &[0; 4]);
        gcm_reader.set_seq_for_test(MAX_RECORDS_GCM - 1);
        assert!(
            gcm_reader
                .decrypt(&header(ContentType::Alert, &alert), &alert)
                .is_ok()
        );

        // ChaCha20-Poly1305 has no such limit: the old shared 2^23 cap does
        // not apply to it.
        let mut chacha =
            RecordCrypter12::new(test_key(AeadAlgorithm::ChaCha20Poly1305, &key), &[0; 12]);
        chacha.set_seq_for_test((1 << 23) + 1);
        assert!(
            chacha
                .encrypt(ContentType::ApplicationData, &[0u8; 8])
                .is_ok()
        );
        chacha.set_seq_for_test(MAX_RECORDS_GCM + 1);
        assert!(
            chacha
                .encrypt(ContentType::ApplicationData, &[0u8; 8])
                .is_ok()
        );
    }

    #[test]
    fn capacity_and_terminal_alert_slot() {
        let ct = ContentType::ApplicationData;
        let alert = ContentType::Alert;
        let (mut writer, mut reader) = pair(AeadAlgorithm::Aes128Gcm, &[1; 16], &[0; 4]);
        writer.set_seq_for_test(MAX_RECORDS_GCM - 2);
        assert_eq!(writer.check_application_capacity(2), Err(WRITE_FULL));
        writer.check_application_capacity(1).unwrap();
        writer.encrypt(ct, b"last").unwrap();
        assert_eq!(writer.encrypt(alert, &[1, 100]), Err(WRITE_FULL));
        writer
            .encrypt_into(alert, &[2, 40], Slot::Closing, &mut Vec::new())
            .unwrap();
        assert_eq!(
            writer.encrypt_into(alert, &[1, 0], Slot::Closing, &mut Vec::new()),
            Err(WRITE_FULL)
        );

        // A peer can use a different send policy. Its record still has to
        // authenticate at exactly the expected sequence and record version.
        let seq = MAX_RECORDS_GCM + 1;
        let mut data = Vec::new();
        writer
            .seal_into(
                crate::tls::crypto::RecordNumber(seq),
                &RecordCrypter12::aad(crate::tls::crypto::RecordNumber(seq), ct, 1),
                b"x",
                &mut data,
            )
            .unwrap();
        reader.set_seq_for_test(seq);
        let mut wrong = header(ct, &data);
        wrong[2] = 1;
        let refused = Err(RecordRule::Version.into());
        assert_eq!(reader.decrypt(&wrong, &data), refused);
        assert_eq!(reader.decrypt(&header(ct, &data), &data).unwrap().1, b"x");

        for ty in [
            alert,
            ct,
            ContentType::Handshake,
            ContentType::ChangeCipherSpec,
        ] {
            let (mut w, mut r) = pair(AeadAlgorithm::ChaCha20Poly1305, &[7; 32], &[0; 12]);
            w.set_seq_for_test(u64::MAX - 1);
            r.set_seq_for_test(u64::MAX - 1);
            let mut wire = Vec::new();
            w.encrypt_into(ty, &[1, 0], Slot::Ordinary, &mut wire)
                .unwrap();
            let h = header(ty, &wire[RECORD_HEADER_LEN..]);
            assert_eq!(&wire[..RECORD_HEADER_LEN], &h);
            r.decrypt_in_place(&h, &mut wire[RECORD_HEADER_LEN..])
                .unwrap();
            let n = wire.len();
            assert_eq!(
                w.encrypt_into(ty, &[1, 0], Slot::Ordinary, &mut wire),
                Err(Error::Limit(crate::tls::TlsLimit::WriteKeyRecords(
                    u64::MAX
                )))
            );
            assert_eq!(wire.len(), n);
            assert_eq!(
                r.decrypt_in_place(&h, &mut wire[RECORD_HEADER_LEN..]),
                Err(READ_FULL)
            );
        }
    }

    #[test]
    fn overflow_does_not_advance_either_direction() {
        let (mut writer, mut reader) = pair(AeadAlgorithm::Aes128Gcm, &[7; 16], &[0; 4]);
        let ct = ContentType::ApplicationData;
        let mut bytes = alloc::vec![0; crate::tls::codec::MAX_PLAINTEXT_FRAGMENT + 1];
        let ours = Err(Error::Internal(InternalFault::RecordLength));
        assert_eq!(writer.encrypt(ct, &bytes), ours);
        bytes.resize(bytes.len() + reader.expansion(), 0);
        assert_eq!(
            reader.decrypt(&header(ct, &bytes), &bytes),
            Err(RecordRule::PlaintextLength.into())
        );
        assert_eq!((writer.seq().0, reader.seq().0), (0, 0));

        // A record that is also too short to hold a tag: the number comes first.
        reader.set_seq_for_test(u64::MAX);
        assert_eq!(reader.decrypt(&header(ct, &[]), &[]), Err(READ_FULL));
    }

    /// Unlike in TLS 1.3 the sequence number is not used then. What was queued before stays,
    /// and nothing of the plaintext does.
    #[test]
    fn a_failed_seal_leaves_no_trace() {
        use straumr_crypto::cipher::AeadLengthError;
        for (alg, key, iv) in [
            (AeadAlgorithm::Aes128Gcm, &[7; 16][..], &[0; 4][..]),
            (AeadAlgorithm::ChaCha20Poly1305, &[7; 32], &[0; 12]),
        ] {
            let (mut writer, _) = pair(alg, key, iv);
            writer.set_seq_for_test(7);
            writer.fail_seals_for_test();
            let mut out = alloc::vec![1, 2, 3];
            assert_eq!(
                writer.encrypt_into(
                    ContentType::ApplicationData,
                    b"secret",
                    Slot::Ordinary,
                    &mut out
                ),
                Err(Error::Internal(InternalFault::RecordSeal(
                    AeadLengthError::Payload(0)
                )))
            );
            assert_eq!((writer.seq().0, &out[..]), (7, &[1, 2, 3][..]));
        }
    }

    /// A fragment shorter than `explicit_nonce + tag` is
    /// refused, not a panic: 24 bytes for GCM, 16 for ChaCha20-Poly1305.
    #[test]
    fn short_fragment_rejected() {
        let key = [0u8; 32];
        let mut gcm = RecordCrypter12::new(test_key(AeadAlgorithm::Aes256Gcm, &key), &[0; 4]);
        let short = [0u8; 23];
        assert_eq!(
            gcm.decrypt(&header(ContentType::ApplicationData, &short), &short),
            Err(RecordRule::ShortProtected.into())
        );
        let mut chacha =
            RecordCrypter12::new(test_key(AeadAlgorithm::ChaCha20Poly1305, &key), &[0; 12]);
        let short = [0u8; 15];
        assert_eq!(
            chacha.decrypt(&header(ContentType::ApplicationData, &short), &short),
            Err(RecordRule::ShortProtected.into())
        );
        // A bare tag is the minimum ChaCha20 fragment: rejected by the MAC,
        // not by the length check.
        let tag_only = [0u8; 16];
        assert!(matches!(
            chacha.decrypt(&header(ContentType::ApplicationData, &tag_only), &tag_only),
            Err(Error::BadRecordMac)
        ));
    }

    /// A write IV of the wrong length for the suite is a programming error.
    #[test]
    #[should_panic(expected = "fixed_iv_length")]
    fn wrong_iv_length_panics() {
        let key = [0u8; 32];
        let _ = RecordCrypter12::new(test_key(AeadAlgorithm::ChaCha20Poly1305, &key), &[0; 4]);
    }
}
