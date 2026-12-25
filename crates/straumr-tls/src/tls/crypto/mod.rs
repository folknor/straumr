//! TLS 1.3 cryptographic core: transcript hash and key schedule.
//!
//! These pieces sit between the wire codec and the handshake state machine.
//! Both are generic over the negotiated hash (SHA-256 / SHA-384) and dispatch
//! at the runtime cipher-suite boundary.

mod aead;
pub(crate) mod aead12;
mod hash;
pub(crate) mod kex;
pub(crate) mod prf;
mod schedule;
pub(crate) mod sign;
mod suite;

pub(crate) use aead::{AEAD_TAG_LEN, KEY_UPDATE_SOFT_LIMIT, RecordCrypter};
pub(crate) use hash::Transcript;
#[cfg(test)]
pub(crate) use schedule::HashAlg;
pub(crate) use schedule::{
    KeySchedule, Secret, finished_verify_data, next_traffic_secret, tls_exporter, verify_finished,
};
pub(crate) use sign::{certificate_verify_content, verify_signature};
pub use suite::SupportedCipherSuite;
pub(crate) use suite::{
    SigKind, SuiteParams, default_suites, lookup as lookup_suite, lookup_tls12,
};

#[cfg(test)]
pub(crate) use aead::AeadKey;
#[cfg(test)]
pub(crate) use suite::{AeadAlg, lookup_any as lookup_any_suite};
