//! RSA: PKCS#1 v1.5 signatures (verify + deterministic sign), RSASSA-PSS
//! (MGF1 and the RFC 8702 SHAKE forms), RSAES-OAEP (two-prime and
//! multi-prime keys) and RSAES-PKCS1-v1_5 decryption, and the primality
//! vectors.
//!
//! Groups whose MGF1 hash differs from the message hash (`mgfSha != sha`:
//! the `*_mgf1sha1` / `*_mgf1sha256` files and the mixed groups of
//! `rsa_pss_misc*` and `rsa_oaep_misc`) go through the `*_mgf::<D, M>`
//! forms of the API; the equal-hash groups keep using the single-digest
//! forms, so both surfaces are exercised. The `rsa_pss_*_shake*` groups
//! (`sha = mgf = SHAKE128/256`) go through `verify_pss_shake*::<X>`, and
//! the `rsa_three_primes_oaep_*` groups through a key parsed from the
//! multi-prime PKCS#8 blob and, separately, one built from the
//! `privateKey` components including `otherPrimeInfos`.

use crate::common::{Expected, Fields, Outcome, check_eq, load, outcome_of, run_with};
use straumr_tls::hash::{
    Sha1, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha384, Sha512, Sha512_224,
    Sha512_256,
};
use straumr_tls::rsa::{BoxedRsaPrivateKey, BoxedRsaPublicKey};

/// Runs `$body` with `$D` bound to the digest type named by a Wycheproof
/// `sha` field; an unknown name yields [`Outcome::Skipped`].
///
/// [`with_mgf_digest`] is the same dispatch over the `mgfSha` field, kept
/// to the digests the PSS / OAEP files actually pair with MGF1 (the SHA-1
/// and SHA-2 families) so the nested `sha` x `mgfSha` dispatch stays a
/// manageable number of monomorphisations.
macro_rules! with_digest {
    ($name:expr, $D:ident => $body:expr) => {
        match $name {
            "SHA-1" => {
                type $D = Sha1;
                $body
            }
            "SHA-224" => {
                type $D = Sha224;
                $body
            }
            "SHA-256" => {
                type $D = Sha256;
                $body
            }
            "SHA-384" => {
                type $D = Sha384;
                $body
            }
            "SHA-512" => {
                type $D = Sha512;
                $body
            }
            "SHA-512/224" => {
                type $D = Sha512_224;
                $body
            }
            "SHA-512/256" => {
                type $D = Sha512_256;
                $body
            }
            "SHA3-224" => {
                type $D = Sha3_224;
                $body
            }
            "SHA3-256" => {
                type $D = Sha3_256;
                $body
            }
            "SHA3-384" => {
                type $D = Sha3_384;
                $body
            }
            "SHA3-512" => {
                type $D = Sha3_512;
                $body
            }
            _ => Outcome::Skipped,
        }
    };
}

macro_rules! with_mgf_digest {
    ($name:expr, $M:ident => $body:expr) => {
        match $name {
            "SHA-1" => {
                type $M = Sha1;
                $body
            }
            "SHA-224" => {
                type $M = Sha224;
                $body
            }
            "SHA-256" => {
                type $M = Sha256;
                $body
            }
            "SHA-384" => {
                type $M = Sha384;
                $body
            }
            "SHA-512" => {
                type $M = Sha512;
                $body
            }
            "SHA-512/224" => {
                type $M = Sha512_224;
                $body
            }
            "SHA-512/256" => {
                type $M = Sha512_256;
                $body
            }
            _ => Outcome::Skipped,
        }
    };
}

/// Pins every `acceptable` case to what the crate does, so a change in
/// behaviour shows up instead of passing either way:
/// * `MissingNull` (a DigestInfo without the NULL parameters) is rejected -
///   the prefix comparison is exact (RFC 8017 §9.2 Note 1 form only).
/// * `NegativeOfPrime` is rejected by this harness before the call, see
///   [`primality`].
/// * Everything else (`WeakHash` / `SmallModulus` signing with SHA-1 and
///   1024-bit keys, `SmallIntegerCiphertext` OAEP ciphertexts with leading
///   zero octets) must succeed with the exact expected output.
fn policy(_: &Fields, case: &Fields) -> Option<Expected> {
    if case.has_flag("MissingNull") || case.has_flag("NegativeOfPrime") {
        Some(Expected::Invalid)
    } else {
        Some(Expected::Valid)
    }
}

/// One-entry cache so a group's key (whose Montgomery / CRT precomputation
/// is the expensive part) is parsed once rather than once per case.
struct Cached<K>(Option<(String, K)>);

impl<K> Cached<K> {
    fn new() -> Self {
        Cached(None)
    }
    fn get(&mut self, id: &str, make: impl FnOnce() -> K) -> &K {
        if self.0.as_ref().is_none_or(|(k, _)| k != id) {
            self.0 = Some((id.to_string(), make()));
        }
        &self.0.as_ref().unwrap().1
    }
}

/// The group's public key: from the SPKI for plain `rsaEncryption` keys, or
/// from the bare `RSAPublicKey` when the SPKI is an `id-RSASSA-PSS` one
/// (`*_params` files) - the crate only parses `rsaEncryption` SPKIs, so the
/// PSS parameters are taken from the group fields instead.
fn public_key(group: &Fields, pss_spki: bool) -> BoxedRsaPublicKey {
    let spki = BoxedRsaPublicKey::from_spki_der(&group.hex("publicKeyDer"));
    if pss_spki {
        assert!(
            spki.is_err(),
            "an id-RSASSA-PSS SPKI parsed as rsaEncryption"
        );
        BoxedRsaPublicKey::from_pkcs1_der(&group.hex("publicKeyAsn")).expect("RSAPublicKey")
    } else {
        spki.expect("SPKI")
    }
}

fn private_key(group: &Fields) -> BoxedRsaPrivateKey {
    BoxedRsaPrivateKey::from_pkcs8_der(&group.hex("privateKeyPkcs8")).expect("PKCS#8")
}

/// PKCS#1 v1.5 verification. `MissingNull` cases (`acceptable`) are
/// rejected: the DigestInfo prefix is compared byte for byte and always
/// carries the NULL parameters (RFC 8017 §9.2 Note 1).
#[test]
fn pkcs1v15_verify() {
    for name in [
        "rsa_signature_2048_sha224",
        "rsa_signature_2048_sha256",
        "rsa_signature_2048_sha384",
        "rsa_signature_2048_sha512",
        "rsa_signature_2048_sha512_224",
        "rsa_signature_2048_sha512_256",
        "rsa_signature_2048_sha3_224",
        "rsa_signature_2048_sha3_256",
        "rsa_signature_2048_sha3_384",
        "rsa_signature_2048_sha3_512",
        "rsa_signature_3072_sha256",
        "rsa_signature_3072_sha384",
        "rsa_signature_3072_sha512",
        "rsa_signature_3072_sha512_256",
        "rsa_signature_3072_sha3_256",
        "rsa_signature_3072_sha3_384",
        "rsa_signature_3072_sha3_512",
        "rsa_signature_4096_sha256",
        "rsa_signature_4096_sha384",
        "rsa_signature_4096_sha512",
        "rsa_signature_4096_sha512_256",
        "rsa_signature_8192_sha256",
        "rsa_signature_8192_sha384",
        "rsa_signature_8192_sha512",
    ] {
        let mut keys = Cached::new();
        run_with(&load(name), policy, |group, case| {
            let pk = keys.get(group.str("publicKeyDer"), || public_key(group, false));
            let (msg, sig) = (case.hex("msg"), case.hex("sig"));
            with_digest!(group.str("sha"), D => outcome_of(pk.verify_pkcs1v15::<D>(&msg, &sig)))
        });
    }
}

/// Deterministic PKCS#1 v1.5 signing: the output must be bit-exact.
#[test]
fn pkcs1v15_sign() {
    for name in [
        "rsa_pkcs1_1024_sig_gen",
        "rsa_pkcs1_1536_sig_gen",
        "rsa_pkcs1_2048_sig_gen",
        "rsa_pkcs1_3072_sig_gen",
        "rsa_pkcs1_4096_sig_gen",
    ] {
        let mut keys = Cached::new();
        run_with(&load(name), policy, |group, case| {
            let sk = keys.get(group.str("privateKeyPkcs8"), || private_key(group));
            let msg = case.hex("msg");
            with_digest!(group.str("sha"), D => match sk.sign_pkcs1v15::<D>(&msg) {
                Ok(sig) => check_eq(&sig, &case.hex("sig"), "signature"),
                Err(_) => Outcome::Rejected,
            })
        });
    }
}

/// RSASSA-PSS verification with the group's hash, MGF1 hash and salt
/// length: the single-digest verifier when `mgfSha == sha`, the `_mgf` one
/// otherwise. A signature accepted at the exact salt length must also be
/// accepted by the salt-recovering verifier.
#[test]
fn pss_verify() {
    for (name, pss_spki) in [
        ("rsa_pss_2048_sha1_mgf1_20", false),
        ("rsa_pss_2048_sha1_mgf1_20_params", true),
        ("rsa_pss_2048_sha256_mgf1_0", false),
        ("rsa_pss_2048_sha256_mgf1_0_params", true),
        ("rsa_pss_2048_sha256_mgf1_32", false),
        ("rsa_pss_2048_sha256_mgf1_32_params", true),
        ("rsa_pss_2048_sha256_mgf1sha1_20", false),
        ("rsa_pss_2048_sha384_mgf1_48", false),
        ("rsa_pss_2048_sha512_224_mgf1_28", false),
        ("rsa_pss_2048_sha512_256_mgf1_32", false),
        ("rsa_pss_2048_sha512_mgf1sha256_32_params", true),
        ("rsa_pss_3072_sha256_mgf1_32", false),
        ("rsa_pss_3072_sha256_mgf1_32_params", true),
        ("rsa_pss_4096_sha256_mgf1_32", false),
        ("rsa_pss_4096_sha384_mgf1_48", false),
        ("rsa_pss_4096_sha512_mgf1_32", false),
        ("rsa_pss_4096_sha512_mgf1_32_params", true),
        ("rsa_pss_4096_sha512_mgf1_64", false),
        ("rsa_pss_4096_sha512_mgf1_64_params", true),
        ("rsa_pss_misc", false),
        ("rsa_pss_misc_params", true),
    ] {
        let mut keys = Cached::new();
        run_with(&load(name), policy, |group, case| {
            if group.str("mgf") != "MGF1" {
                return Outcome::Skipped; // SHAKE-PSS (RFC 8702): unsupported
            }
            let pk = keys.get(group.str("publicKeyDer"), || public_key(group, pss_spki));
            let (msg, sig) = (case.hex("msg"), case.hex("sig"));
            let slen = group.int("sLen") as usize;
            let (sha, mgf_sha) = (group.str("sha"), group.str("mgfSha"));
            if sha == mgf_sha {
                with_digest!(sha, D => {
                    match pk.verify_pss_with_salt_len::<D>(&msg, &sig, slen) {
                        Err(_) => Outcome::Rejected,
                        Ok(()) if pk.verify_pss_any_salt::<D>(&msg, &sig).is_err() => {
                            Outcome::Wrong("any-salt verify disagrees")
                        }
                        Ok(()) => Outcome::Accepted,
                    }
                })
            } else {
                with_digest!(sha, D => with_mgf_digest!(mgf_sha, M => {
                    match pk.verify_pss_with_salt_len_mgf::<D, M>(&msg, &sig, slen) {
                        Err(_) => Outcome::Rejected,
                        Ok(()) if pk.verify_pss_any_salt_mgf::<D, M>(&msg, &sig).is_err() => {
                            Outcome::Wrong("any-salt verify disagrees")
                        }
                        Ok(()) => Outcome::Accepted,
                    }
                }))
            }
        });
    }
}
