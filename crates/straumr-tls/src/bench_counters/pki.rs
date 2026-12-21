//! Counters at the path-search, CRL and RSA sites.
//!
//! Each counts one event at its call site, added once per call:
//!
//! * [`CRL_ENTRIES_CALLS`]: calls of `CertificateRevocationList::entries`,
//!   successful or not.
//! * [`CRL_ENTRIES_DECODED`]: entries returned by the successful ones, so
//!   the entries a workload re-decodes show beside the calls that did it.
//! * [`CRL_LOOKUPS`]: `contains_serial` and `is_revoked` lookups attempted.
//! * [`PATH_SPKI_ENCODINGS`]: `to_spki_der` re-encodings of a key at the
//!   path-search and revocation sites only (the signature memo, the
//!   untrusted self-signature check and the CRL issuer digest), not every
//!   encoding in the process.
//! * [`SIGNATURE_MEMO_HITS`], [`SIGNATURE_MEMO_MISSES`]: `Work::signature`
//!   calls answered from the edge memo, and those that were not.
//! * [`CERT_SIGNATURES_VERIFIED`]: certificate signatures a miss actually
//!   verified, after the signature allowance admitted it.
//! * [`RSA_PUBLIC_KEY_BUILDS`]: RSA public keys built from checked
//!   components, each of which builds a Montgomery context.
//! * [`MONT_MODULUS_BUILDS`]: `BoxedMontModulus::new` calls of any caller.

use super::Counter;

/// `entries()` calls.
pub static CRL_ENTRIES_CALLS: Counter = Counter::new();
/// Entries returned by successful `entries()` calls.
pub static CRL_ENTRIES_DECODED: Counter = Counter::new();
/// `contains_serial` and `is_revoked` lookups.
pub static CRL_LOOKUPS: Counter = Counter::new();
/// SPKI encodings at the path-search and revocation sites.
pub static PATH_SPKI_ENCODINGS: Counter = Counter::new();
/// `Work::signature` calls the edge memo answered.
pub static SIGNATURE_MEMO_HITS: Counter = Counter::new();
/// `Work::signature` calls the edge memo did not answer.
pub static SIGNATURE_MEMO_MISSES: Counter = Counter::new();
/// Certificate signatures verified by the path search.
pub static CERT_SIGNATURES_VERIFIED: Counter = Counter::new();
/// RSA public keys built from checked components.
pub static RSA_PUBLIC_KEY_BUILDS: Counter = Counter::new();
/// Montgomery contexts built for any modulus.
pub static MONT_MODULUS_BUILDS: Counter = Counter::new();

/// Every counter of this family by its report name, in a fixed order.
#[must_use]
pub fn snapshot() -> [(&'static str, u64); 9] {
    [
        ("crl_entries_calls", CRL_ENTRIES_CALLS.get()),
        ("crl_entries_decoded", CRL_ENTRIES_DECODED.get()),
        ("crl_lookups", CRL_LOOKUPS.get()),
        ("path_spki_encodings", PATH_SPKI_ENCODINGS.get()),
        ("signature_memo_hits", SIGNATURE_MEMO_HITS.get()),
        ("signature_memo_misses", SIGNATURE_MEMO_MISSES.get()),
        ("cert_signatures_verified", CERT_SIGNATURES_VERIFIED.get()),
        ("rsa_public_key_builds", RSA_PUBLIC_KEY_BUILDS.get()),
        ("mont_modulus_builds", MONT_MODULUS_BUILDS.get()),
    ]
}
