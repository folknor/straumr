//! The PS256 assertion must verify with the public key from the issued certificate.
use super::{CertSigner, Certificate, Issuer, Name, Profile, rng, validity};
use std::fs;
use straumr_crypto::{
    hash::HashId,
    jose::{Ps256Signer, Ps256Verifier},
    keys::AnyPublicKey,
    rsa::{Mgf1Scheme, PssSalt, PssSpec},
};

#[test]
fn pki_ps256_and_thumbprints() {
    use straumr_crypto::{
        hash::{Sha256, sha1, sha256},
        rsa::RsaPrivateKey,
    };
    let pem = straumr_test_support::pem::RSA_2048;
    let rsa = straumr_crypto::keys::PrivateKeyReadOptions::new()
        .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
        .read_pem_as::<RsaPrivateKey>(pem)
        .unwrap();
    for signer in [
        Ps256Signer::from_pem(pem),
        Ps256Signer::from_pem(&rsa.to_pkcs8_pem()),
        Ps256Signer::from_pkcs8_der(&rsa.to_pkcs8_der()),
    ] {
        let sig = signer
            .unwrap()
            .sign_with_rng(b"header.assertion", &mut rng(b"assertion"))
            .unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(
                rsa.public_key(),
                b"header.assertion",
                straumr_crypto::signature::Signature(&sig),
            )
            .unwrap();
        assert!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
                .verify(
                    rsa.public_key(),
                    b"other",
                    straumr_crypto::signature::Signature(&sig)
                )
                .is_err()
        );
    }
    // A JWT client assertion: the key has to be the certificate's, and what it
    // signed has to verify under that certificate.
    let signer = Ps256Signer::new(rsa).unwrap();
    let certify = |key: &CertSigner<'_>| {
        let name = Name::common_name("client");
        Issuer::self_signed(
            *key,
            Profile::new(
                &name,
                &key.public_key(),
                &validity(),
                1,
                straumr_pki::x509::DeclaredRole::EndEntity,
            ),
        )
        .unwrap()
    };
    let public = AnyPublicKey::Rsa(signer.public_key());
    let (own, own_pss) = (
        certify(&CertSigner::Rsa(
            &straumr_crypto::keys::PrivateKeyReadOptions::new()
                .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
                .read_pem_as::<RsaPrivateKey>(pem)
                .unwrap(),
        )),
        certify(&CertSigner::RsaPss(
            &straumr_crypto::keys::PrivateKeyReadOptions::new()
                .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
                .read_pem_as::<RsaPrivateKey>(pem)
                .unwrap(),
            HashId::Sha256,
        )),
    );
    let signature = signer
        .sign_with_rng(b"header.assertion", &mut rng(b"assertion"))
        .unwrap();
    for cert in [own, own_pss] {
        assert!(cert.subject_public_key_matches(&public));
        let verifier = Ps256Verifier::new(cert.decoded_key().clone()).unwrap();
        verifier
            .verify(
                b"header.assertion",
                straumr_crypto::signature::Signature(&signature),
            )
            .unwrap();
        assert!(
            verifier
                .verify(b"other", straumr_crypto::signature::Signature(&signature))
                .is_err()
        );
    }
    let (cert, _) = Certificate::loopback_server(&validity(), &[]).unwrap();
    assert!(!cert.subject_public_key_matches(&public));
    assert!(Ps256Verifier::new(cert.decoded_key().clone()).is_err());
    let parsed = Certificate::from_der((cert.to_der()).to_vec()).unwrap();
    assert_eq!(parsed.sha1_thumbprint().as_bytes(), &sha1(cert.to_der()));
    assert_eq!(*parsed.fingerprint().as_bytes(), sha256(cert.to_der()));
    assert!(Certificate::from_der([0x30, 0].to_vec()).is_err());
}

/// OpenSSL tests the primes and every component of the keys we generate, the CRT
/// values included, which our own reader computes anew.
#[test]
fn pki_openssl_accepts_generated_rsa_keys() {
    let openssl = straumr_test_support::test_peer(straumr_test_support::HostTool::OpenSsl);
    use straumr_crypto::rsa::RsaPrivateKey;
    let scratch = straumr_test_support::Scratch::new("rsa-keygen");
    for bits in [2048, 2049, 3072] {
        let key = RsaPrivateKey::try_generate(bits, &mut rng(&bits.to_le_bytes())).unwrap();
        assert_eq!(key.public_key().modulus_bits(), bits);
        let Some(openssl) = &openssl else {
            continue;
        };
        fs::write(scratch.path().join("key.pem"), key.to_pkcs8_pem()).unwrap();
        let output = openssl
            .command()
            .current_dir(scratch.path())
            .args(["rsa", "-in", "key.pem", "-check", "-noout"])
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && said.contains("RSA key ok"),
            "{bits}: {said}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
