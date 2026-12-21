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
pub(crate) mod record_prot;
mod schedule;
pub(crate) mod sign;
mod suite;

#[allow(unused_imports)]
pub(crate) use aead::{
    AEAD_TAG_LEN, Aead, AeadKey, KEY_UPDATE_SOFT_LIMIT, RecordCrypter, ct_find_last_nonzero,
};
#[allow(unused_imports)]
pub(crate) use hash::Transcript;
// `HashAlg` is exposed publicly so callers can store it in resumption sessions.
pub use schedule::HashAlg;
#[allow(unused_imports)]
pub(crate) use schedule::{
    KeySchedule, Secret, binder_finished_key, expand_label_dyn, extract, finished_verify_data,
    next_traffic_secret, psk_from_resumption, tls_exporter, verify_finished,
};
#[allow(unused_imports)]
pub(crate) use sign::{certificate_verify_content, verify_signature, verify_signature_tls12};
#[allow(unused_imports)]
pub(crate) use suite::{
    AeadAlg, SigKind, SuiteParams, SupportedCipherSuite, lookup as lookup_suite,
    lookup_any as lookup_any_suite, supported as supported_suites,
    supported_for as supported_suites_for,
};
