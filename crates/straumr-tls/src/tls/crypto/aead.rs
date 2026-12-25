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
use crate::cipher::{AeadError, AeadTag, Aes128, Aes256, ChaCha20Poly1305, Gcm, Nonce96};
use crate::ct::barrier::{mask_from_bit, opaque};
use crate::tls::codec::{RECORD_HEADER_LEN, RecordHeader, encode_header};
use crate::tls::{ContentType, Error};
use alloc::vec::Vec;

/// An unexpanded record key, wiped after the cipher absorbs it.
pub(crate) enum AeadKey {
    Aes128(crate::Zeroizing<[u8; 16]>),
    Aes256(crate::Zeroizing<[u8; 32]>),
    ChaCha20Poly1305(crate::Zeroizing<[u8; 32]>),
}

impl AeadKey {
    pub(crate) fn new(alg: AeadAlg) -> Self {
        match alg {
            AeadAlg::Aes128Gcm => Self::Aes128(crate::Zeroizing::new([0; 16])),
            AeadAlg::Aes256Gcm => Self::Aes256(crate::Zeroizing::new([0; 32])),
            AeadAlg::ChaCha20Poly1305 => Self::ChaCha20Poly1305(crate::Zeroizing::new([0; 32])),
        }
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Aes128(key) => &mut key[..],
            Self::Aes256(key) | Self::ChaCha20Poly1305(key) => &mut key[..],
        }
    }

    pub(crate) fn algorithm(&self) -> AeadAlg {
        match self {
            Self::Aes128(_) => AeadAlg::Aes128Gcm,
            Self::Aes256(_) => AeadAlg::Aes256Gcm,
            Self::ChaCha20Poly1305(_) => AeadAlg::ChaCha20Poly1305,
        }
    }
}

/// The record-protection AEAD, keyed for the negotiated suite.
#[allow(
    clippy::large_enum_variant,
    reason = "keep the expanded schedule inline and avoid another allocation per record key"
)]
pub(crate) enum Aead {
    AesGcm(Gcm),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

impl Aead {
    pub(crate) fn encrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<AeadTag, Error> {
        match self {
            Aead::AesGcm(g) => g.try_encrypt(Nonce96(*nonce), aad, buf),
            Aead::ChaCha20Poly1305(c) => c.try_encrypt(Nonce96(*nonce), aad, buf),
        }
        .map_err(|_| Error::RecordOverflow)
    }

    pub(crate) fn decrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &AeadTag,
    ) -> Result<(), AeadError> {
        match self {
            Aead::AesGcm(g) => g.try_decrypt(Nonce96(*nonce), aad, buf, tag),
            Aead::ChaCha20Poly1305(c) => c.try_decrypt(Nonce96(*nonce), aad, buf, tag),
        }
    }

    pub(crate) fn from_key(key: &AeadKey) -> Self {
        match key {
            AeadKey::Aes128(key) => Self::AesGcm(Gcm::new(Aes128::new(key))),
            AeadKey::Aes256(key) => Self::AesGcm(Gcm::new(Aes256::new(key))),
            AeadKey::ChaCha20Poly1305(key) => Self::ChaCha20Poly1305(ChaCha20Poly1305::new(key)),
        }
    }
}

/// Read-side ceiling on the record sequence number. RFC 8446 §5.5 bounds
/// what a *sender* may protect under one key (it is the sender's plaintext
/// the AES-GCM confidentiality bound protects, and the sender's job to
/// rekey); the receiver's only hard requirement is §5.3's "the sequence
/// number MUST NOT wrap". Enforcing the sender's cap on the read side used
/// to fail the connection after 2²³ inbound records against peers that never
/// initiate `KeyUpdate` on their own (OpenSSL, Go), which a long-lived bulk
/// transfer reaches in a few GiB of small records.
const MAX_READ_SEQ: u64 = u64::MAX;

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
    max_write: u64,
}

impl RecordCrypter {
    /// Derives the write/read key and IV from a traffic secret (RFC 8446 §7.3)
    /// and starts the sequence counter at zero. The raw key is wiped after
    /// cipher construction and the static IV is wiped on teardown.
    pub(crate) fn new(hash: HashAlg, alg: AeadAlg, secret: &Secret) -> Self {
        let (key, iv) = traffic_key_iv(hash, secret, alg);
        let aead = Aead::from_key(&key);
        RecordCrypter {
            aead,
            iv,
            seq: 0,
            max_write: alg.max_tls_write_records_per_key(),
        }
    }

    /// The per-record nonce for the *current* sequence number - static IV XOR
    /// the 64-bit big-endian sequence number (right-aligned) - WITHOUT
    /// advancing the counter. Returns `Err(TooManyRecords)` once the sequence
    /// number reaches `cap`: the write side passes the RFC 8446 §5.5 per-key
    /// limit (the AEAD's [`AeadAlg::max_tls_write_records_per_key`],
    /// "`KeyUpdate` first"), the read side the
    /// wrap-around guard ([`MAX_READ_SEQ`]).
    ///
    /// The read path deliberately peeks rather than consumes: a record that
    /// fails the AEAD check was never accepted, and the RFC 8446 §4.2.10
    /// "skip rejected early data" path must be able to discard it and try the
    /// *same* sequence number against the next record.
    fn peek_nonce(&self, cap: u64) -> Result<[u8; 12], Error> {
        if self.seq >= cap {
            return Err(Error::TooManyRecords);
        }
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
    /// per-key ceiling turns every further `encrypt` into
    /// `Err(TooManyRecords)`.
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

    /// Encrypts one record, returning the complete wire `TLSCiphertext`
    /// (5-byte header included). `content_type` is the true inner content type;
    /// no padding is added.
    ///
    /// Returns `Err(TooManyRecords)` once the per-key record cap is hit and
    /// `Err(RecordOverflow)` if `content` would exceed the `2^14` plaintext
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
        if content.len() > crate::tls::codec::MAX_PLAINTEXT_FRAGMENT {
            return Err(Error::RecordOverflow);
        }
        let fragment_len = content.len() + 1 + AEAD_TAG_LEN; // inner + type byte + tag
        let header = encode_header(
            ContentType::ApplicationData,
            crate::tls::ProtocolVersion::TLSv1_2,
            u16::try_from(fragment_len).map_err(|_| Error::RecordOverflow)?,
        );
        let nonce = self.next_nonce()?;

        out.reserve(RECORD_HEADER_LEN + fragment_len);
        out.extend_from_slice(&header);
        let inner_start = out.len();
        out.extend_from_slice(content);
        out.push(content_type.as_u8());
        let sealed = self.aead.encrypt(&nonce, &header, &mut out[inner_start..]);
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
        let nonce = self.peek_nonce(MAX_READ_SEQ)?;
        if self.aead.decrypt(&nonce, header, buf, &tag).is_err() {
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
        let (content_type_byte, end) = ct_find_last_nonzero(buf)?;
        let content_type = ContentType::from_u8(content_type_byte);
        Ok((content_type, end))
    }
}

impl Drop for RecordCrypter {
    /// Wipes the static per-direction IV on teardown (and on every
    /// `KeyUpdate`, which drops the superseded crypter). The AEAD's own
    /// expanded key schedule is owned by `crate::cipher` and wiped there.
    fn drop(&mut self) {
        crate::Zeroize::zeroize(&mut self.iv);
    }
}

/// Finds the last non-zero byte of `buf` and returns it with its position:
/// the true content type of a TLS 1.3 `TLSInnerPlaintext`, and the length of
/// the content before it once the type and the zero padding are stripped.
///
/// Until the verdict that there is such a byte, the work and the addresses
/// read depend on `buf.len()` alone, so the time does not tell how much of
/// the record is padding. The result itself is released to the caller, but
/// that does not make a search from the end acceptable, nor one that reads
/// where a part of the answer points: both would show the padding here, also
/// for a record the caller goes on to refuse unread.
///
/// One rule applies to blocks of [`SCAN_BLOCK`] bytes, then to the words of
/// the last block that is not zero, then to the halves of the last word that
/// is not. In order, each unit replaces what is kept if it is not zero:
///
/// ```text
/// mask = all ones if unit != 0, else zero
/// kept = (kept & !mask) | unit
/// ```
///
/// `unit` needs no mask of its own, because where the mask is zero so is the
/// unit. What is kept is thus the last non-zero unit, or zero if all were
/// zero, and at the end it is the byte itself.
///
/// # Errors
/// [`Error::UnexpectedMessage`] if every byte is zero or there is none, the
/// alert RFC 8446 §5.4 asks for. That there was no type is public.
pub(crate) fn ct_find_last_nonzero(buf: &[u8]) -> Result<(u8, usize), Error> {
    /// The last non-zero word so far, and the position of its first byte.
    struct Last {
        word: u64,
        at: u64,
    }
    impl Last {
        #[inline(always)]
        fn see(&mut self, word: u64, at: u64) {
            let mask = nonzero_mask(word);
            self.word = (self.word & !mask) | word;
            self.at = (self.at & !mask) | (at & mask);
        }
    }

    let (blocks, rest) = buf.as_chunks::<SCAN_BLOCK>();
    let (words, tail) = rest.as_chunks::<8>();

    let mut last = Last { word: 0, at: 0 };
    if !blocks.is_empty() {
        let (mut block, block_at) = ct_last_nonzero_block(blocks);
        for (i, word) in (0u64..).zip(block.as_chunks::<8>().0) {
            // `block_at` is a multiple of the block, a power of two.
            last.see(u64::from_le_bytes(*word), block_at | (i * 8));
        }
        // It can hold all of a short message.
        crate::Zeroize::zeroize(&mut block);
    }
    let mut at = blocks.as_flattened().len() as u64;
    for word in words {
        last.see(u64::from_le_bytes(*word), at);
        at += 8;
    }
    let mut end = [0u8; 8];
    end[..tail.len()].copy_from_slice(tail);
    last.see(u64::from_le_bytes(end), at);

    let Last { mut word, mut at } = last;
    for bytes in [4u64, 2, 1] {
        let upper = word >> (8 * bytes);
        let mask = nonzero_mask(upper);
        word = (word & !mask) | upper;
        at |= bytes & mask;
    }

    // Public from here: whether there was a type is answered with an alert,
    // and the type and the length are what the caller asked for.
    let byte = crate::ct::declassify_value(word.to_le_bytes()[0]);
    if byte == 0 {
        return Err(Error::UnexpectedMessage);
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a position in a slice fits a usize"
    )]
    let at = crate::ct::declassify_value(at) as usize;
    Ok((byte, at))
}

/// Bytes in a block of [`ct_find_last_nonzero`], a power of two: what eight
/// SSE2 registers keep. Twice as much was slower, for full records and short.
const SCAN_BLOCK: usize = 128;
const _: () = assert!(SCAN_BLOCK >= 8 && SCAN_BLOCK.is_power_of_two());

/// All ones if `x` is not zero, else zero.
///
/// The barrier stands on both sides of the test. Before it, to keep the
/// compiler from stopping at the first part of `x` that settles the answer,
/// and after it, to keep it from applying the mask with a branch.
#[inline(always)]
fn nonzero_mask(x: u64) -> u64 {
    let x = opaque(x);
    mask_from_bit((x | x.wrapping_neg()) >> 63)
}

/// The block step of [`ct_find_last_nonzero`]: the last block that is not
/// zero, or a zero one, and the position of its first byte.
///
/// This reads nearly all of every full TLS 1.3 record received, so it counts
/// beside a fast cipher: as a loop over words in general registers it took
/// about 30% of the cycles of the AES-GCM record path on Zen 5, and more when
/// it was inlined into a large caller and spilled what it keeps. Written over
/// bytes, both loops were compiled to vector operations, where the same code
/// over eight words stayed scalar. Look at the machine code before changing
/// their shape. The function is not inlined, to keep its register allocation
/// apart from its caller's.
#[inline(never)]
fn ct_last_nonzero_block(blocks: &[[u8; SCAN_BLOCK]]) -> ([u8; SCAN_BLOCK], u64) {
    let mut kept = [0u8; SCAN_BLOCK];
    let (mut at, mut kept_at) = (0u64, 0u64);
    for block in blocks {
        let any = block.iter().fold(0, |any, byte| any | byte);
        let mask = nonzero_mask(u64::from(any));
        let keep = (!mask).to_le_bytes()[0];
        for (kept, byte) in kept.iter_mut().zip(block) {
            *kept = (*kept & keep) | byte;
        }
        kept_at = (kept_at & !mask) | (at & mask);
        at += SCAN_BLOCK as u64;
    }
    (kept, kept_at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ct::{Choice, ConditionallySelectable, ConstantTimeEq};

    /// The scan a byte at a time, the oracle for the block-at-a-time
    /// [`ct_find_last_nonzero`].
    fn ct_find_last_nonzero_bytewise(buf: &[u8]) -> Result<(u8, usize), Error> {
        if buf.is_empty() {
            return Err(Error::UnexpectedMessage);
        }
        let mut found_any = Choice::from(0);
        let mut cur_byte: u8 = 0;
        let mut cur_end: usize = 0;
        for (i, &b) in buf.iter().enumerate() {
            let nonzero = !b.ct_eq(&0u8);
            cur_byte = u8::conditional_select(&b, &cur_byte, nonzero);
            cur_end = usize::conditional_select(&(i + 1), &cur_end, nonzero);
            found_any |= nonzero;
        }
        if !found_any.declassify() {
            return Err(Error::UnexpectedMessage);
        }
        Ok((cur_byte, cur_end - 1))
    }

    fn same_result(buf: &[u8]) {
        let got = ct_find_last_nonzero(buf);
        let want = ct_find_last_nonzero_bytewise(buf);
        match (got, want) {
            (Ok(g), Ok(w)) => assert_eq!(g, w, "buf = {buf:02x?}"),
            (Err(g), Err(w)) => assert_eq!(g, w),
            (g, w) => panic!("{g:?} vs {w:?} for {buf:02x?}"),
        }
    }

    /// Every length up to 72, the last nonzero byte at every position, and an
    /// earlier one at every position before it.
    #[test]
    fn last_nonzero_matches_bytewise_on_all_pairs() {
        for len in 1..=72usize {
            for pos in 0..len {
                for v in [0x01u8, 0x7f, 0x80, 0xff, 0x17] {
                    let mut b = alloc::vec![0u8; len];
                    b[pos] = v;
                    same_result(&b);
                    for q in 0..pos {
                        b[q] = 0x80;
                        same_result(&b);
                        b[q] = 0;
                    }
                }
            }
        }
    }

    /// Edge values: the lengths around none, one and two blocks, the last
    /// nonzero byte at every position, and byte values with only the lowest
    /// or the highest bit, with zero and nonzero bytes before them.
    #[test]
    fn last_nonzero_matches_bytewise_on_edges() {
        const B: usize = SCAN_BLOCK;
        for len in (0..=25).chain(B - 9..=B + 17).chain(2 * B - 1..=2 * B + 9) {
            same_result(&alloc::vec![0u8; len]);
            for pos in 0..len {
                for v in [0x01u8, 0x80, 0x17] {
                    let mut b = alloc::vec![0u8; len];
                    b[pos] = v;
                    same_result(&b);
                    // An earlier nonzero byte in the same word, the word
                    // before, the block before, and at the start.
                    for back in [1, 8, B, pos] {
                        if let Some(q) = pos.checked_sub(back)
                            && back > 0
                        {
                            let mut c = b.clone();
                            c[q] = 0xff;
                            same_result(&c);
                        }
                    }
                    // Every earlier byte.
                    b[..pos].fill(0xff);
                    same_result(&b);
                }
            }
        }
    }

    /// Whole records: the type byte at the ends of the largest inner
    /// plaintext, and around the edges of blocks and words inside it.
    #[test]
    fn last_nonzero_in_the_largest_records() {
        const B: usize = SCAN_BLOCK;
        for len in [16384usize, 16385] {
            let mut buf = alloc::vec![0u8; len];
            same_result(&buf);
            for pos in [
                0,
                1,
                B - 1,
                B,
                8191,
                8192,
                16383 - B,
                16384 - B,
                16376,
                16383,
                16384,
            ] {
                if pos < len {
                    buf.fill(0);
                    buf[..pos].fill(0xa5);
                    buf[pos] = 23;
                    same_result(&buf);
                }
            }
        }
    }

    /// Deterministic random sweep over lengths and sparsities.
    #[test]
    fn last_nonzero_matches_bytewise_random() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..20_000 {
            let len = (next() % 300) as usize;
            let density = next() % 5;
            let buf: Vec<u8> = (0..len)
                .map(|_| {
                    let r = next();
                    if r % 8 < density {
                        r.to_le_bytes()[1]
                    } else {
                        0
                    }
                })
                .collect();
            same_result(&buf);
        }
    }
    use crate::test_util::from_hex_vec;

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
        let aead = Aead::from_key(&key);
        for size in [16385, 16386] {
            let mut inner = alloc::vec![0;size];
            inner[0] = 42;
            inner[1] = ContentType::ApplicationData.as_u8();
            let [hi, lo] = u16::try_from(size + AEAD_TAG_LEN).unwrap().to_be_bytes();
            // Authenticate the received legacy version even when it differs from 0303.
            let header = [23, 3, 1, hi, lo];
            let tag = aead.encrypt(&iv, &header, &mut inner).unwrap();
            inner.extend_from_slice(&tag.0);
            let mut reader = RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &secret);
            let result = reader.decrypt(&header, &inner);
            if size == 16385 {
                assert_eq!(result, Ok((ContentType::ApplicationData, alloc::vec![42])));
            } else {
                assert_eq!(result, Err(Error::RecordOverflow));
            }
        }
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
        let aead = Aead::from_key(&key);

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
        let tag = aead.encrypt(&nonce, &header, &mut inner).unwrap();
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
            Err(Error::TooManyRecords)
        ));
        // And the read side refuses to let the sequence number wrap.
        reader.set_seq_for_test(u64::MAX);
        assert!(matches!(
            reader.decrypt(&header, &fragment),
            Err(Error::TooManyRecords)
        ));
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
            Err(Error::TooManyRecords)
        ));
    }

    // ----- Constant-time padding strip regression tests -----
    //
    // We can't measure timing here; what we can pin is functional
    // correctness across the corner cases the constant-time helper
    // must handle: a zero inside the content (last non-zero, not first)
    // and the all-zero malformed record.

    #[test]
    fn ct_padding_strip_no_padding() {
        // content (3 bytes) || type=Handshake(22) || no padding.
        let buf = alloc::vec![0xAA, 0xBB, 0xCC, 22u8];
        let (ty, end) = super::ct_find_last_nonzero(&buf).expect("nonzero present");
        assert_eq!(ty, 22);
        assert_eq!(end, 3);
    }

    #[test]
    fn ct_padding_strip_with_padding() {
        // content (2 bytes) || type=ApplicationData(23) || 10 zero pad.
        let mut buf = alloc::vec![0x11, 0x22, 23u8];
        buf.extend(core::iter::repeat_n(0u8, 10));
        let (ty, end) = super::ct_find_last_nonzero(&buf).expect("nonzero present");
        assert_eq!(ty, 23);
        assert_eq!(end, 2);
    }

    #[test]
    fn ct_padding_strip_all_zero_signals_error() {
        // All-zero plaintext (no type byte): RFC 8446 §5.4 names the alert.
        let secret = Secret::new(&[0x77; 32]);
        let (key, iv) = traffic_key_iv(HashAlg::Sha256, &secret, AeadAlg::Aes128Gcm);
        let aead = Aead::from_key(&key);
        for len in [0usize, 1, 32, 64, 200] {
            let mut inner = alloc::vec![0u8; len];
            let [hi, lo] = u16::try_from(len + AEAD_TAG_LEN).unwrap().to_be_bytes();
            let header = [23, 3, 3, hi, lo];
            let tag = aead.encrypt(&iv, &header, &mut inner).unwrap();
            inner.extend_from_slice(&tag.0);
            let mut reader = RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &secret);
            let refused = reader.decrypt(&header, &inner).unwrap_err();
            assert_eq!(refused, Error::UnexpectedMessage, "{len}");
            assert_eq!(
                refused.alert(),
                crate::tls::AlertDescription::UnexpectedMessage
            );
        }
    }

    #[test]
    fn ct_padding_strip_empty_signals_error() {
        // Empty buffer: same protocol violation, same verdict.
        let buf: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        assert!(matches!(
            super::ct_find_last_nonzero(&buf),
            Err(Error::UnexpectedMessage)
        ));
    }

    #[test]
    fn ct_padding_strip_zero_byte_in_content_still_finds_last_nonzero() {
        // Content has an internal zero - the helper MUST identify
        // the LAST non-zero byte (the type), not the first. This is
        // the regression a forward-scan with early-exit could break.
        let buf = alloc::vec![0xAA, 0u8, 0xBB, 0u8, 23u8, 0u8, 0u8];
        let (ty, end) = super::ct_find_last_nonzero(&buf).expect("nonzero present");
        assert_eq!(ty, 23);
        assert_eq!(end, 4);
    }
}
