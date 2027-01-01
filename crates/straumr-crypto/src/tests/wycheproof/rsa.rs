//! PKCS#1 v1.5 signing and verification, and PSS verification including mixed MGF1 digests.
use super::common::{Expected, Fields, Outcome, check_eq, load, outcome_of, run_with};
use super::files::rsa as files;
use crate::hash::{Sha1, Sha256, Sha384, Sha512};
use crate::rsa::{Mgf1Scheme, PssSalt, PssSpec};
use crate::rsa::{RsaPrivateKey, RsaPublicKey};
use std::prelude::rust_2021::*;

/// Runs `$body` with `$D` bound to the digest type named by a Wycheproof
/// `sha` or `mgfSha` field. Unknown names fail the suite.
macro_rules! with_digest {
    ($name:expr, $D:ident => $body:expr) => {
        match $name {
            "SHA-1" => {
                type $D = Sha1;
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
            _ => core::panic!("unexpected digest {}", $name),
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
///   1024-bit keys) must succeed with the exact expected output.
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
/// (`*_params` files) - the PSS parameters are taken from the group fields
/// there, and the SPKI must never read as an `rsaEncryption` key.
fn public_key(group: &Fields, pss_spki: bool) -> RsaPublicKey {
    let spki = crate::keys::AnyPublicKey::from_spki_der(&group.hex("publicKeyDer"));
    if pss_spki {
        assert!(
            !matches!(spki, Ok(crate::keys::AnyPublicKey::Rsa(_))),
            "an id-RSASSA-PSS SPKI parsed as rsaEncryption"
        );
        RsaPublicKey::from_pkcs1_der(&group.hex("publicKeyAsn")).expect("RSAPublicKey")
    } else {
        let Ok(crate::keys::AnyPublicKey::Rsa(key)) = spki else {
            core::panic!("expected an rsaEncryption SPKI, got {spki:?}");
        };
        key
    }
}

fn private_key(group: &Fields) -> RsaPrivateKey {
    crate::keys::PrivateKeyReadOptions::new()
        .read_der_as::<RsaPrivateKey>(&group.hex("privateKeyPkcs8"))
        .expect("PKCS#8")
}

/// PKCS#1 v1.5 verification. `MissingNull` cases (`acceptable`) are
/// rejected: the DigestInfo prefix is compared byte for byte and always
/// carries the NULL parameters (RFC 8017 §9.2 Note 1).
#[test]
fn pkcs1v15_verify() {
    for name in [
        files::rsa_signature_2048_sha256(),
        files::rsa_signature_2048_sha384(),
        files::rsa_signature_2048_sha512(),
        files::rsa_signature_3072_sha256(),
        files::rsa_signature_3072_sha384(),
        files::rsa_signature_3072_sha512(),
        files::rsa_signature_4096_sha256(),
        files::rsa_signature_4096_sha384(),
        files::rsa_signature_4096_sha512(),
        files::rsa_signature_8192_sha256(),
        files::rsa_signature_8192_sha384(),
        files::rsa_signature_8192_sha512(),
    ] {
        let mut keys = Cached::new();
        run_with(&load(name), policy, |group, case| {
            let pk = keys.get(group.str("publicKeyDer"), || public_key(group, false));
            let (msg, sig) = (case.hex("msg"), case.hex("sig"));
            with_digest!(group.str("sha"), D => outcome_of(&pk.verify_pkcs1v15::<D>(&msg, crate::signature::Signature(&sig))))
        });
    }
}

/// Deterministic PKCS#1 v1.5 signing: the output must be bit-exact.
#[test]
fn pkcs1v15_sign() {
    for name in [
        files::rsa_pkcs1_1024_sig_gen(),
        files::rsa_pkcs1_1536_sig_gen(),
        files::rsa_pkcs1_2048_sig_gen(),
        files::rsa_pkcs1_3072_sig_gen(),
        files::rsa_pkcs1_4096_sig_gen(),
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
        (files::rsa_pss_2048_sha1_mgf1_20(), false),
        (files::rsa_pss_2048_sha1_mgf1_20_params(), true),
        (files::rsa_pss_2048_sha256_mgf1_0(), false),
        (files::rsa_pss_2048_sha256_mgf1_0_params(), true),
        (files::rsa_pss_2048_sha256_mgf1_32(), false),
        (files::rsa_pss_2048_sha256_mgf1_32_params(), true),
        (files::rsa_pss_2048_sha256_mgf1sha1_20(), false),
        (files::rsa_pss_2048_sha384_mgf1_48(), false),
        (files::rsa_pss_2048_sha512_mgf1sha256_32_params(), true),
        (files::rsa_pss_3072_sha256_mgf1_32(), false),
        (files::rsa_pss_3072_sha256_mgf1_32_params(), true),
        (files::rsa_pss_4096_sha256_mgf1_32(), false),
        (files::rsa_pss_4096_sha384_mgf1_48(), false),
        (files::rsa_pss_4096_sha512_mgf1_32(), false),
        (files::rsa_pss_4096_sha512_mgf1_32_params(), true),
        (files::rsa_pss_4096_sha512_mgf1_64(), false),
        (files::rsa_pss_4096_sha512_mgf1_64_params(), true),
        (files::rsa_pss_misc(), false),
        (files::rsa_pss_misc_params(), true),
    ] {
        let mut keys = Cached::new();
        run_with(&load(name), policy, |group, case| {
            assert_eq!(group.str("mgf"), "MGF1");
            let pk = keys.get(group.str("publicKeyDer"), || public_key(group, pss_spki));
            let (msg, sig) = (case.hex("msg"), case.hex("sig"));
            let slen = usize::try_from(group.int("sLen")).unwrap();
            let (sha, mgf_sha) = (group.str("sha"), group.str("mgfSha"));
            if sha == mgf_sha {
                with_digest!(sha, D => {
                    match PssSpec::<Mgf1Scheme<D>>::new(PssSalt::Exact(slen)).verify(pk,&msg,crate::signature::Signature(&sig)) {
                        Err(_) => Outcome::Rejected,
                        Ok(()) if PssSpec::<Mgf1Scheme<D, D>>::verify_any_salt(pk, &msg, crate::signature::Signature(&sig)).is_err() => {
                            Outcome::Wrong("any-salt verify disagrees")
                        }
                        Ok(()) => Outcome::Accepted,
                    }
                })
            } else {
                with_digest!(sha, D => with_digest!(mgf_sha, M => {
                    match PssSpec::<Mgf1Scheme<D, M>>::new(PssSalt::Exact(slen)).verify(pk,&msg,crate::signature::Signature(&sig)) {
                        Err(_) => Outcome::Rejected,
                        Ok(()) if PssSpec::<Mgf1Scheme<D, M>>::verify_any_salt(pk, &msg, crate::signature::Signature(&sig)).is_err() => {
                            Outcome::Wrong("any-salt verify disagrees")
                        }
                        Ok(()) => Outcome::Accepted,
                    }
                }))
            }
        });
    }
}

/// One verification and one signing file at every CPU capability level. The
/// other files run once, on what the host has: their portable ladders are
/// slow, and `bignum::boxed_montgomery` compares the two backends over every
/// width.
#[test]
fn pkcs1v15_at_every_level() {
    let verify = load(files::rsa_signature_2048_sha256());
    let sign = load(files::rsa_pkcs1_1024_sig_gen());
    let ran = crate::cpu::observed::at_every_level("rsa pkcs1v15", || {
        // The caches start empty: a parsed key keeps its backend. Signing
        // blinds with fresh randomness, which no dispatch depends on.
        let mut keys = Cached::new();
        run_with(&verify, policy, |group, case| {
            let pk = keys.get(group.str("publicKeyDer"), || public_key(group, false));
            outcome_of(&pk.verify_pkcs1v15::<Sha256>(
                &case.hex("msg"),
                crate::signature::Signature(&case.hex("sig")),
            ))
        });
        let mut keys = Cached::new();
        run_with(&sign, policy, |group, case| {
            let sk = keys.get(group.str("privateKeyPkcs8"), || private_key(group));
            let msg = case.hex("msg");
            with_digest!(group.str("sha"), D => match sk.sign_pkcs1v15::<D>(&msg) {
                Ok(sig) => check_eq(&sig, &case.hex("sig"), "signature"),
                Err(_) => Outcome::Rejected,
            })
        });
    });
    #[cfg(target_arch = "x86_64")]
    ran.expect(
        crate::cpu::levels::Level::IFMA_WITHOUT_VL,
        crate::cpu::observed::Kernel::BIGNUM_IFMA_LADDER,
    )
    .expect(
        crate::cpu::levels::Level::IFMA_WITHOUT_VL,
        crate::cpu::observed::Kernel::BIGNUM_IFMA_POW_PUBLIC,
    );
    #[cfg(not(target_arch = "x86_64"))]
    let _ = ran;
}
