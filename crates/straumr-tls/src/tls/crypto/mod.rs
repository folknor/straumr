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

pub(crate) use aead::{AEAD_TAG_LEN, RecordCrypter};
pub(crate) use hash::Transcript;
#[cfg(test)]
pub(crate) use schedule::HashAlg;
pub(crate) use schedule::{KeySchedule, Secret, TrafficSecret, tls_exporter};
pub(crate) use sign::{certificate_verify_content, verify_signature};
pub use suite::SupportedCipherSuite;
pub(crate) use suite::{
    AeadAlg, SigKind, SuiteParams, default_suites, lookup as lookup_suite, lookup_tls12,
};

#[cfg(test)]
pub(crate) use suite::lookup_any as lookup_any_suite;
