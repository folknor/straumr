//! One key for a single direction of a TLS epoch. The ceiling depends on
//! TLS record sizes and key update policy. A general AEAD has neither.
//! Framing and the choice of AAD stay with the protocol version.
use super::RecordNumber;
use crate::tls::codec::{MAX_PLAINTEXT_FRAGMENT, RecordHeader};
use crate::tls::error::{Error, InternalFault};
use crate::tls::limits::{Bound, MAX_READ_KEY_RECORDS, write_records_per_key};
use alloc::vec::Vec;
use straumr_base::wipe::Zeroize;
use straumr_crypto::cipher::{Aead, AeadKey, AeadLengthError, AeadTag, Nonce96, SealNonce};

pub(crate) enum Sealer {}
pub(crate) enum Opener {}
pub(crate) enum Unbound {}
pub(crate) trait Writes {}
pub(crate) trait Reads {}
impl Writes for Sealer {}
impl Reads for Opener {}

pub(super) enum NonceScheme {
    Explicit { salt: [u8; 4] },
    Xor { iv: [u8; Nonce96::LEN] },
}

impl Drop for NonceScheme {
    fn drop(&mut self) {
        match self {
            Self::Explicit { salt } => salt.zeroize(),
            Self::Xor { iv } => iv.zeroize(),
        }
    }
}

pub(super) struct RecordKey {
    aead: Aead,
    nonce: NonceScheme,
    seq: RecordNumber,
    limit: Bound<u64>,
}

pub(super) struct Frame<'a> {
    pub(super) header: RecordHeader,
    pub(super) aad: &'a [u8],
    pub(super) payload: &'a [u8],
    pub(super) inner_type: Option<u8>,
}

impl RecordKey {
    pub(super) fn new(key: AeadKey, nonce: NonceScheme) -> Self {
        let limit = write_records_per_key(key.algorithm());
        let aead = Aead::new(&key);
        drop(key);
        Self {
            aead,
            nonce,
            seq: RecordNumber(0),
            limit,
        }
    }
    pub(super) fn seq(&self) -> RecordNumber {
        self.seq
    }
    pub(super) fn limit(&self) -> u64 {
        self.limit.max()
    }
    pub(super) fn explicit_len(&self) -> usize {
        match self.nonce {
            NonceScheme::Explicit { .. } => 8,
            NonceScheme::Xor { .. } => 0,
        }
    }

    // TLS 1.2 GCM authenticates our counter but opens with the explicit
    // bytes supplied by the peer. Only the writer chooses those bytes.
    fn nonce(&self, explicit: &[u8]) -> Nonce96 {
        let mut bytes = [0; Nonce96::LEN];
        match &self.nonce {
            NonceScheme::Explicit { salt } => {
                bytes[..4].copy_from_slice(salt);
                bytes[4..].copy_from_slice(explicit);
            }
            NonceScheme::Xor { iv } => {
                bytes = *iv;
                for (b, s) in bytes[4..].iter_mut().zip(self.seq.0.to_be_bytes()) {
                    *b ^= s;
                }
            }
        }
        Nonce96(bytes)
    }

    pub(super) fn plaintext_len(payload: &[u8]) -> Result<u16, Error> {
        if payload.len() > MAX_PLAINTEXT_FRAGMENT {
            return Err(Error::Internal(InternalFault::RecordLength));
        }
        u16::try_from(payload.len()).map_err(|_| Error::Internal(InternalFault::RecordLength))
    }

    pub(super) fn seal(
        &mut self,
        frame: &Frame<'_>,
        out: &mut Vec<u8>,
        seal: impl FnOnce(&Aead, SealNonce, &[u8], &mut [u8]) -> Result<AeadTag, AeadLengthError>,
    ) -> Result<(), Error> {
        self.limit.check_next(self.seq.0)?;
        let explicit = self.seq.0.to_be_bytes();
        let explicit = &explicit[..self.explicit_len()];
        let nonce = SealNonce(self.nonce(explicit).0);
        out.reserve(
            frame.header.len()
                + explicit.len()
                + frame.payload.len()
                + usize::from(frame.inner_type.is_some())
                + AeadTag::LEN,
        );
        let start = out.len();
        let mut pending = Pending { out, start };
        pending.out.extend_from_slice(&frame.header);
        pending.out.extend_from_slice(explicit);
        let body = pending.out.len();
        pending.out.extend_from_slice(frame.payload);
        if let Some(ty) = frame.inner_type {
            pending.out.push(ty);
        }
        // Once the cipher sees a nonce, never issue it again. Output
        // latches any seal error so the peer never sees a gap.
        self.seq.0 += 1;
        let tag = seal(&self.aead, nonce, frame.aad, &mut pending.out[body..])
            .map_err(|cause| Error::Internal(InternalFault::RecordSeal(cause)))?;
        pending.out.extend_from_slice(&tag.0);
        pending.start = pending.out.len();
        Ok(())
    }

    pub(super) fn check_read(&self) -> Result<(), Error> {
        MAX_READ_KEY_RECORDS.check_next(self.seq.0)
    }

    pub(super) fn open(
        &mut self,
        explicit: &[u8],
        aad: &[u8],
        body: &mut [u8],
        tag: &AeadTag,
    ) -> Result<(), Error> {
        self.check_read()?;
        if self
            .aead
            .open(self.nonce(explicit), aad, body, tag)
            .is_err()
        {
            return Err(Error::BadRecordMac);
        }
        // A rejected early record must leave the number available for
        // the next candidate (RFC 8446 section 4.2.10).
        self.seq.0 += 1;
        Ok(())
    }
}

/// Remove the whole unfinished record, including on unwind.
struct Pending<'a> {
    out: &'a mut Vec<u8>,
    start: usize,
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.out[self.start..].zeroize();
        self.out.truncate(self.start);
    }
}

#[cfg(test)]
impl RecordKey {
    pub(super) fn set_seq(&mut self, seq: u64) {
        self.seq = RecordNumber(seq);
    }
}
