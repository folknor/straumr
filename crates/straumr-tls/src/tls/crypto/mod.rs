//! TLS 1.3 cryptographic core: transcript hash and key schedule.
//!
//! These pieces sit between the wire codec and the handshake state machine, and know nothing of
//! the latter, nor of configurations, identities or whoever judges a certificate.
//! Both are generic over the negotiated hash (SHA-256 / SHA-384) and dispatch
//! at the runtime cipher-suite boundary.

mod aead;
mod record_key;
pub(crate) use record_key::{Opener, Sealer};
pub(crate) mod aead12;
mod hash;
pub(crate) mod kex;
pub(crate) mod prf;
mod schedule;
mod secret;
mod suite;

pub(crate) use aead::{AEAD_TAG_LEN, RecordCrypter};
pub(crate) use hash::Transcript;
pub(crate) use schedule::{
    ApplicationSecrets, ExporterSecret, HandshakeSecrets, KeySchedule, TrafficSecret,
    TranscriptHash, tls_exporter,
};
pub(crate) use secret::MasterSecret;
pub use suite::SupportedCipherSuite;
pub(crate) use suite::{Suite12, Suite13, SuiteParams, default_suites};

#[cfg(test)]
pub(crate) use suite::lookup as lookup_suite;

/// Zero-based position of a record under the current traffic key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordNumber(pub(crate) u64);
