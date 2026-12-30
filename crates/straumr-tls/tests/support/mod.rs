pub mod dates;

use straumr_crypto::{
    ec::{CurveId, EcdsaPrivateKey},
    rng::OsRng,
    rsa::RsaPrivateKey,
};
use straumr_tls::{
    tls::{RootCertStore, SigningKey},
    x509::{CertSigner, Certificate, DistinguishedName},
};
pub fn identity(kind: &str) -> (SigningKey, Certificate, String, RootCertStore) {
    use straumr_crypto::mldsa::{ParameterSet, PrivateKey};
    let key = match kind {
        "mldsa44" | "mldsa65" | "mldsa87" => {
            let set = match kind {
                "mldsa44" => ParameterSet::MlDsa44,
                "mldsa65" => ParameterSet::MlDsa65,
                _ => ParameterSet::MlDsa87,
            };
            SigningKey::MlDsa(PrivateKey::try_generate(set, &mut OsRng).unwrap())
        }
        "rsa" | "pss256" | "pss384" | "pss512" => SigningKey::Rsa(
            straumr_crypto::keys::PrivateKeyReadOptions::new()
                .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
                .read_pem_as::<RsaPrivateKey>(straumr_test_support::pem::RSA_2048)
                .unwrap(),
        ),
        curve => SigningKey::Ecdsa(
            EcdsaPrivateKey::try_generate(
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
            use straumr_crypto::{der::*, hash::HashId};
            let signer = CertSigner::RsaPss(
                k,
                match kind {
                    "pss256" => HashId::Sha256,
                    "pss384" => HashId::Sha384,
                    "pss512" => HashId::Sha512,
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
            (
                signer,
                pem_encode_secret(straumr_crypto::der::PemLabel::PrivateKey, &der),
            )
        }
        SigningKey::MlDsa(k) => (CertSigner::MlDsa(k), k.to_pkcs8_pem()),
        SigningKey::Rsa(k) => (CertSigner::Rsa(k), k.to_pkcs8_pem()),
        SigningKey::Ecdsa(k) => (CertSigner::Ecdsa(k), k.to_pkcs8_pem()),
        _ => panic!(),
    };
    let cert = Certificate::self_signed_general(
        &signer,
        &DistinguishedName::common_name("localhost"),
        &dates::validity(),
        1,
        straumr_tls::x509::DeclaredRole::EndEntity,
        &["localhost"],
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der()).unwrap();
    (key, cert, pem.to_string(), roots)
}
