//! TLS 1.2 AEAD record protection for the connection state machines.
use super::aead12::RecordCrypter12;
use crate::tls::{ContentType, Error, ProtocolVersion};
use alloc::boxed::Box;
use alloc::vec::Vec;

/// Post-handshake record protection for a single direction.
pub(crate) enum RecordProtection {
    /// TLS 1.2 AEAD (AES-GCM / ChaCha20-Poly1305).
    Aead(Box<RecordCrypter12>),
}

impl RecordProtection {
    /// Record header and the extra bytes of the negotiated protection.
    pub(crate) fn overhead(&self) -> usize {
        match self {
            Self::Aead(c) => 5 + c.expansion(),
        }
    }

    pub(crate) fn check_application_capacity(&self, count: usize) -> Result<(), Error> {
        match self {
            Self::Aead(c) => c.check_application_capacity(count),
        }
    }

    /// Encrypts `payload` (already at most one plaintext fragment) as a
    /// complete record appended to `out`. `version` is the negotiated
    /// protocol version for the record header.
    pub(crate) fn encrypt_into(
        &mut self,
        ct: ContentType,
        version: ProtocolVersion,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        match self {
            RecordProtection::Aead(c) => c.encrypt_into(ct, version, payload, out),
        }
    }

    /// Authenticates the fragment and returns the plaintext range within it.
    pub(crate) fn decrypt_in_place(
        &mut self,
        record_header: &[u8; 5],
        fragment: &mut [u8],
    ) -> Result<(ContentType, core::ops::Range<usize>), Error> {
        match self {
            RecordProtection::Aead(c) => c.decrypt_in_place(record_header, fragment),
        }
    }

    /// Largest ciphertext fragment a record protected under this scheme may
    /// legally carry: RFC 5246 §6.2.3 allows `2^14 + 2048` for block ciphers
    /// (IV + MAC + up to 256 bytes of padding on a full 2^14 fragment), while
    /// AEAD records stay under the `2^14 + 256` TLS 1.3 / AEAD bound.
    pub(crate) fn max_fragment_len(&self) -> usize {
        match self {
            RecordProtection::Aead(_) => crate::tls::codec::MAX_FRAGMENT,
        }
    }
}

impl From<RecordCrypter12> for RecordProtection {
    fn from(c: RecordCrypter12) -> Self {
        RecordProtection::Aead(Box::new(c))
    }
}
