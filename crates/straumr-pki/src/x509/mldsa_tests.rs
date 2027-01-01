//! RFC 9881 through the algorithm-independent X.509 interfaces.
use super::*;
use crate::signature_registry::{self, AlgorithmId, SignaturePolicy, Use, find_by_oid};
use straumr_crypto::der::{
    encode_bit_string, encode_context, encode_integer, encode_octet_string, encode_sequence,
    pem_encode,
};
use straumr_crypto::keys::pbes2;
use straumr_crypto::keys::{AnyPrivateKey, AnyPublicKey, PrivateKeyReadOptions};
use straumr_crypto::mldsa::{MlDsaPrivateKey, ParameterSet};
use straumr_test_crypto::FixtureDrbg;

const SETS: [(ParameterSet, AlgorithmId); 3] = [
    (ParameterSet::MlDsa44, AlgorithmId::MlDsa44),
    (ParameterSet::MlDsa65, AlgorithmId::MlDsa65),
    (ParameterSet::MlDsa87, AlgorithmId::MlDsa87),
];

fn rng() -> FixtureDrbg<straumr_crypto::hash::Sha256> {
    straumr_test_crypto::drbg(b"RFC 9881", b"keys")
}

#[test]
fn containers_preserve_the_set_and_the_strict_public_field() {
    let mut source = rng();
    for (set, id) in SETS {
        let key = MlDsaPrivateKey::try_generate(set, &mut source).unwrap();
        let spki = key.public_key().to_spki_der();
        let public = AnyPublicKey::from_spki_der(&spki).unwrap();
        assert_eq!(public.to_spki_der(), spki);
        assert_eq!(
            AnyPublicKey::from_spki_pem(&public.to_spki_pem())
                .unwrap()
                .to_spki_der(),
            spki
        );
        let encoded = key.to_pkcs8_der();
        let load = |pem: &str| {
            PrivateKeyReadOptions::new()
                .password(straumr_crypto::kdf::Password(b"password"))
                .read_pem(pem)
                .map(|loaded| loaded.key)
        };
        let pem = pem_encode(straumr_crypto::der::PemLabel::PrivateKey, &encoded);
        let private = load(&pem).unwrap();
        assert_eq!(
            CertSigner::try_from(&private)
                .unwrap()
                .public_key()
                .to_spki_der(),
            spki
        );
        let alg = SignatureAlgorithm::MlDsa(set).algorithm_identifier();
        let expanded = encode_octet_string(key.expanded_bytes());
        let container = |public| {
            encode_sequence(
                &[
                    encode_integer(&[1]),
                    alg.clone(),
                    encode_octet_string(&expanded),
                    public,
                ]
                .concat(),
            )
        };
        let mut encrypt = |der: &[u8]| {
            pbes2::encrypt_pem(
                pbes2::Plaintext(der),
                straumr_crypto::kdf::Password(b"password"),
                &pbes2::Pbes2Params::new(
                    pbes2::Prf::Sha256,
                    10_000,
                    pbes2::CipherChoice::Aes256Gcm,
                    16,
                )
                .unwrap(),
                &mut source,
            )
            .unwrap()
        };
        let bits = key.public_key().as_bytes();
        let implicit = straumr_crypto::der::encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0x81>(),
            &[&[0][..], bits].concat(),
        );
        let explicit = encode_context::<1>(&encode_bit_string(bits));
        let AnyPrivateKey::MlDsa(read) = load(&encrypt(&container(implicit))).unwrap() else {
            panic!()
        };
        assert_eq!(read.expanded_bytes(), key.expanded_bytes());
        assert!(read.seed().is_none());
        assert!(load(&encrypt(&container(explicit))).is_err());
        assert_eq!(find_by_oid(set.oid()), Some(id));
    }
}

#[test]
fn registry_checks_the_set_even_without_policy() {
    for (set, id) in SETS {
        let key = MlDsaPrivateKey::from_seed(set, &[7; 32]);
        let public = CertSigner::MlDsa(&key).public_key();
        let sig = key.try_sign(&mut rng(), b"message").unwrap().into_bytes();
        let policy = SignaturePolicy::empty()
            .permit(id)
            .with_min_rsa_bits(u32::MAX);
        for (other, operation) in SETS {
            let alg = SignatureAlgorithmIdentifier::from_oid(other.oid()).unwrap();
            let only = SignaturePolicy::empty().permit(operation);
            for usage in [Use::Chain, Use::Proof] {
                assert_eq!(only.admit_key(usage, &public).is_ok(), set == other);
            }
            assert_eq!(
                operation
                    .with_key(&public)
                    .ok_or(Error::KeyMismatch)
                    .and_then(|pair| pair
                        .verify(b"message", straumr_crypto::signature::Signature(&sig))
                        .map_err(Error::from))
                    .is_ok(),
                set == other
            );
            assert_eq!(
                signature_registry::resolve(&public, &alg).is_ok(),
                set == other
            );
            assert_eq!(
                policy.permits_name(Use::Chain, operation, &public),
                set == other
            );
            assert!(
                operation
                    .with_key(&public)
                    .ok_or(Error::KeyMismatch)
                    .and_then(|pair| pair
                        .verify(b"changed", straumr_crypto::signature::Signature(&sig))
                        .map_err(Error::from))
                    .is_err()
            );
            assert!(
                SignatureAlgorithmIdentifier::from_der(&straumr_crypto::der::algorithm_identifier(
                    other.oid(),
                    straumr_crypto::der::Parameters::Null
                ))
                .is_err()
            );
        }
        assert!(policy.permits_some(Use::Chain, id));
        for default in [SignaturePolicy::modern(), SignaturePolicy::private()] {
            for usage in [Use::Chain, Use::Proof] {
                assert!(default.admit_key(usage, &public).is_err());
            }
        }
    }
}
