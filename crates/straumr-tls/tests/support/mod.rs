use straumr_tls::{
    ec::{BoxedEcdsaPrivateKey, CurveId, Ed25519PrivateKey},
    rng::OsRng,
    rsa::BoxedRsaPrivateKey,
    tls::{RootCertStore, SigningKey},
    x509::{CertSigner, Certificate, DistinguishedName, Time, Validity},
};
pub fn identity(kind: &str) -> (SigningKey, Certificate, String, RootCertStore) {
    let key = match kind {
        "rsa" | "pss256" | "pss384" | "pss512" => SigningKey::Rsa(
            BoxedRsaPrivateKey::from_pkcs1_pem(include_str!("../../testdata/rsa2048_test_a.pem"))
                .unwrap(),
        ),
        "ed" => SigningKey::Ed25519(Ed25519PrivateKey::generate(&mut OsRng)),
        curve => SigningKey::Ecdsa(
            BoxedEcdsaPrivateKey::try_generate(
                match curve {
                    "p256" => CurveId::P256,
                    "p384" => CurveId::P384,
                    "p521" => CurveId::P521,
                    _ => panic!(),
                },
                &mut OsRng,
            )
            .unwrap(),
        ),
    };
    let (signer, pem) = match &key {
        SigningKey::Rsa(k) if kind.starts_with("pss") => {
            use straumr_tls::{der::*, x509::PssHash};
            let signer = CertSigner::RsaPss(
                k,
                match kind {
                    "pss256" => PssHash::Sha256,
                    "pss384" => PssHash::Sha384,
                    "pss512" => PssHash::Sha512,
                    _ => unreachable!(),
                },
            );
            // Give OpenSSL the same PSS restrictions in PrivateKeyInfo and SPKI.
            let spki = signer.public_key().to_spki_der();
            let mut seq = Reader::new(&spki).read_sequence().unwrap();
            let alg = encode_sequence(seq.read_tlv(0x30).unwrap());
            let der = encode_sequence(
                &[
                    encode_integer(&[0]),
                    alg,
                    encode_octet_string(&k.to_pkcs1_der()),
                ]
                .concat(),
            );
            (signer, pem_encode("PRIVATE KEY", &der))
        }
        SigningKey::Rsa(k) => (CertSigner::Rsa(k), k.to_pkcs8_pem()),
        SigningKey::Ed25519(k) => (CertSigner::Ed25519(k), k.to_pkcs8_pem()),
        SigningKey::Ecdsa(k) => (CertSigner::Ecdsa(k), k.to_pkcs8_pem()),
        _ => panic!(),
    };
    let cert = Certificate::self_signed_general(
        &signer,
        &DistinguishedName::common_name("localhost"),
        &Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2045, 1, 1, 0, 0, 0),
        ),
        1,
        false,
        &["localhost"],
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der().to_vec()).unwrap();
    (key, cert, pem, roots)
}
