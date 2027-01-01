//! DER ECDSA signatures and SPKI public keys on the TLS curves.
use super::common::{Fields, Outcome, check, outcome_of};
use super::files::ecdsa as files;
use crate::ec::{EcPublicKey, EcdsaSignature};
use crate::hash::{Sha256, Sha384, Sha512};
use core::panic;

/// The group's public key, parsed from SEC1. The SPKI form is parsed too and
/// must decode to the same point, so the DER key path is exercised on every
/// group (`keys::AnyPublicKey` owns the public SPKI parser).
fn public_key(group: &Fields) -> EcPublicKey {
    let curve = super::ec_agree::curve_id(group.str("publicKey.curve")).expect("supported curve");
    let pk = EcPublicKey::from_sec1(curve, &group.hex("publicKey.uncompressed"))
        .expect("group public key is valid");
    {
        use crate::keys::AnyPublicKey;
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

fn verify(pk: &EcPublicKey, sha: &str, msg: &[u8], sig: &EcdsaSignature) -> Outcome {
    outcome_of(&match sha {
        "SHA-256" => pk.verify::<Sha256>(msg, sig),
        "SHA-384" => pk.verify::<Sha384>(msg, sig),
        "SHA-512" => pk.verify::<Sha512>(msg, sig),
        other => panic!("unsupported hash {other}"),
    })
}

fn ecdsa_file(file: super::files::File) {
    check(file, |group, case| {
        let pk = public_key(group);
        match EcdsaSignature::from_der(&case.hex("sig"), pk.curve()) {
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
                ecdsa_file(files::$name());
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
