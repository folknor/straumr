//! DER ECDSA signatures and SPKI public keys on the TLS curves.
use super::common::{Fields, Outcome, check, outcome_of};
use crate::ec::{BoxedEcdsaPublicKey, BoxedEcdsaSignature, CurveId};
use crate::hash::{Sha256, Sha384, Sha512};
use core::panic;
fn curve_of(name: &str) -> CurveId {
    match name {
        "secp256r1" => CurveId::P256,
        "secp384r1" => CurveId::P384,
        "secp521r1" => CurveId::P521,
        other => panic!("unsupported curve {other}"),
    }
}

/// The group's public key, parsed from SEC1. The SPKI form is parsed too and
/// must decode to the same point, so the DER key path is exercised on every
/// group (`x509::AnyPublicKey` owns the public SPKI parser).
fn public_key(group: &Fields) -> BoxedEcdsaPublicKey {
    let curve = curve_of(group.str("publicKey.curve"));
    let pk = BoxedEcdsaPublicKey::from_sec1(curve, &group.hex("publicKey.uncompressed"))
        .expect("group public key is valid");
    {
        use crate::x509::AnyPublicKey;
        match AnyPublicKey::from_spki_der(&group.hex("publicKeyDer")) {
            Ok(AnyPublicKey::Ecdsa(spki)) => {
                assert_eq!(spki.curve(), curve, "SPKI curve");
                assert_eq!(spki.to_sec1(), pk.to_sec1(), "SPKI key disagrees with SEC1");
            }
            other => panic!("SPKI parse of the group key: {other:?}"),
        }
    }
    pk
}

fn verify(pk: &BoxedEcdsaPublicKey, sha: &str, msg: &[u8], sig: &BoxedEcdsaSignature) -> Outcome {
    outcome_of(&match sha {
        "SHA-256" => pk.verify::<Sha256>(msg, sig),
        "SHA-384" => pk.verify::<Sha384>(msg, sig),
        "SHA-512" => pk.verify::<Sha512>(msg, sig),
        other => panic!("unsupported hash {other}"),
    })
}

fn ecdsa_file(file: &str) {
    check(file, |group, case| {
        let pk = public_key(group);
        match BoxedEcdsaSignature::from_der_for_curve(&case.hex("sig"), pk.curve()) {
            Err(_) => Outcome::Rejected,
            Ok(sig) => verify(&pk, group.str("sha"), &case.hex("msg"), &sig),
        }
    });
}
macro_rules! ecdsa_files {
    ($($name:ident),* $(,)?) => {
        $(
            // Test names mirror the vector file names, curve case included.
            #[test]
            #[allow(non_snake_case)]
            fn $name() {
                ecdsa_file(stringify!($name));
            }
        )*
    };
}

ecdsa_files! {
    ecdsa_secp256r1_sha256,
    ecdsa_secp256r1_sha512,
    ecdsa_secp384r1_sha256,
    ecdsa_secp384r1_sha384,
    ecdsa_secp384r1_sha512,
    ecdsa_secp521r1_sha512,
}
