//! Whole operations of the protocol and of certificates, each run twice: as any
//! program sees them, and in a build with `straumr_probe`, which shows what the
//! cryptography below did or gives it a lesser CPU.
//!
//! The unit tests of the cryptography look at the same places from their own
//! side. What is tested here is that the layers above get there.
//!
//! Every test function is in this file, not in a module, and no name of a test
//! is part of another: the probe's lanes and the workflows name them.

#[path = "support/party.rs"]
mod party;

use party::{HOST, Party, asking, client, connect, server, validity};
#[cfg(straumr_probe)]
use straumr_crypto::probe;
use straumr_crypto::{hash::HashId, keys::AnyPublicKey, rsa::RsaPrivateKey};
use straumr_pki::x509::{CertSigner, DistinguishedName};
use straumr_tls::{
    signature_registry::SignatureScheme,
    tls::{
        AlertDescription, ClientPolicy, Connection, Error, Identity, LocalSigner, NamedGroup,
        PrivateAuthentication as Auth, PrivateExchange as Exchange, ProtocolVersion,
        RecordSizeLimit, ServerPolicy, SigningKey, SupportedCipherSuite as Suite,
    },
};

fn rsa_key(pem: &str) -> RsaPrivateKey {
    straumr_crypto::keys::PrivateKeyReadOptions::new()
        .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
        .read_pem_as::<RsaPrivateKey>(pem)
        .unwrap()
}

/// What is done with a record.
enum Record {
    Sealed,
    Opened,
}

/// One full record of application data in each version, under AES-128-GCM. Each
/// of its two operations goes through `observe` once, and nothing else that the
/// connection does with the cipher.
fn full_records_arrive(mut observe: impl FnMut(Record, &mut dyn FnMut())) {
    let ca = Party::p256("records-ca");
    let server = server(
        ServerPolicy::public(),
        Party::p256("records-server").under(&ca),
    )
    .build()
    .unwrap();
    // The content type is within the ciphertext of TLS 1.3, the nonce of
    // TLS 1.2 before it.
    for (version, suite, overhead) in [
        (ProtocolVersion::TLSv1_3, Suite::Aes128GcmSha256, 1 + 16),
        (
            ProtocolVersion::TLSv1_2,
            Suite::EcdheEcdsaAes128GcmSha256,
            8 + 16,
        ),
    ] {
        let policy = ClientPolicy::public()
            .versions(&[version])
            .cipher_suites(&[suite]);
        let client = client(policy, &ca.roots()).build().unwrap();
        let (mut client, mut server) = connect(&client, &server);
        for end in [&mut client, &mut server] {
            assert_eq!(end.negotiated_version(), Some(version));
            assert_eq!(end.negotiated_cipher_suite(), Some(suite));
            assert!(end.pop().is_empty() && end.recv().is_empty());
        }

        let data: Vec<u8> = (0..=u8::MAX).cycle().take(1 << 14).collect();
        let mut wire = Vec::new();
        observe(Record::Sealed, &mut || {
            client.send(&data).unwrap();
            wire = client.pop();
        });
        let body = data.len() + overhead;
        assert_eq!(wire[..3], [23, 3, 3]);
        assert_eq!(wire[3..5], u16::try_from(body).unwrap().to_be_bytes());
        assert_eq!(wire.len(), 5 + body, "one record and nothing after it");
        let mut plain = Vec::new();
        observe(Record::Opened, &mut || {
            assert_eq!(server.feed(&wire).unwrap(), wire.len());
            plain = server.recv();
        });
        assert!(plain == data, "{version:?}");
    }
}

#[test]
fn full_records_arrive_in_both_versions() {
    full_records_arrive(|_, operation| operation());
}

/// The whole blocks of a record go through the stitched kernel of the widest
/// tier in one run, at every level of the CPU.
#[cfg(all(straumr_probe, target_arch = "x86_64"))]
#[test]
fn tls_gcm_dispatch() {
    probe::gcm_at_every_level("tls gcm", 4, |blocks| {
        full_records_arrive(|record, operation| match record {
            Record::Sealed => blocks.seal(1024, operation),
            Record::Opened => blocks.open(1024, operation),
        });
    });
}

/// Certificates larger than a record, in fragments of 64 bytes, in both
/// directions after a retry. The key is given to the engine or stands behind a
/// signer.
#[test]
fn mldsa87_fragmented_mutual_authentication_after_retry() {
    let (root, upper, lower) = (
        Party::mldsa87("root"),
        Party::mldsa87("upper"),
        Party::mldsa87("lower"),
    );
    let roots = root.roots();
    let chain = |party: &Party| {
        let chain = vec![lower.leaf(party), upper.ca(&lower), root.ca(&upper)];
        assert!(chain.iter().map(Vec::len).sum::<usize>() > 1 << 14);
        chain
    };
    let (client_key, server_key) = (Party::mldsa87("client"), Party::mldsa87("server"));
    for (exchange, group) in [
        (Exchange::X25519MlKem768, NamedGroup::X25519MlKem768),
        (Exchange::Secp384r1MlKem1024, NamedGroup::Secp384r1MlKem1024),
    ] {
        for external in [false, true] {
            let identity = |party: &Party| {
                if external {
                    let signer = std::sync::Arc::new(LocalSigner::new(party.key()).unwrap());
                    Identity::with_signer(chain(party), signer).unwrap()
                } else {
                    Identity::new(chain(party), party.key()).unwrap()
                }
            };
            let limit = RecordSizeLimit::new(64).unwrap();
            let client = client(
                ClientPolicy::private_with(exchange, Auth::MlDsa).first_shares(&[]),
                &roots,
            )
            .record_size_limit(limit)
            .identity(identity(&client_key))
            .build()
            .unwrap();
            let server = server(
                ServerPolicy::private_with(exchange, Auth::MlDsa),
                identity(&server_key),
            );
            let server = asking(server.record_size_limit(limit), &roots);
            let (client, server) = connect(&client, &server);
            for end in [&client, &server] {
                assert!(end.record_size_limit_negotiated());
                let info = end.handshake_info().unwrap();
                assert_eq!(
                    (info.retried(), info.group(), info.peer_signature_scheme()),
                    (true, group, Some(SignatureScheme::MLDSA87))
                );
                assert_eq!(end.peer_certificates().unwrap().as_slice().len(), 3);
            }
        }
    }
}

/// The CPU that everything is built for, and one whose lattice kernels are
/// fast and whose AES-GCM is not.
#[cfg(all(straumr_probe, target_arch = "x86_64"))]
#[test]
fn mldsa_on_baseline_and_avx2_without_aes() {
    for level in [probe::Level::SANDYBRIDGE, probe::Level::AVX2_NO_AES] {
        probe::at_level(level, mldsa87_fragmented_mutual_authentication_after_retry);
    }
}

/// A certificate signed with PSS, whose salt depends on public values alone.
fn issue_with_pss(key: &RsaPrivateKey) -> Vec<u8> {
    let signer = CertSigner::RsaPss(key, HashId::Sha256);
    let name = DistinguishedName::common_name(HOST);
    let certificate = Issuer::self_signed(
        signer,
        Profile::new(
            &name,
            &signer.public_key(),
            &validity(),
            1,
            straumr_pki::x509::DeclaredRole::EndEntity,
        )
        .with_names(&straumr_pki::x509::GeneralName::hosts([HOST]).unwrap())
        .unwrap(),
    )
    .unwrap();
    certificate
        .verify_signature_with(&signer.public_key())
        .unwrap();
    certificate.to_der().to_vec()
}

#[test]
fn issuing_with_pss_is_repeatable() {
    let key = rsa_key(straumr_test_base::pem::RSA_2048);
    assert_eq!(issue_with_pss(&key), issue_with_pss(&key.clone()));
}

/// If the blinding were derived from what the salt is derived from, two copies
/// of a key would repeat each other's.
#[cfg(straumr_probe)]
#[test]
fn deterministic_pss_issuance_does_not_repeat_the_blinding() {
    let key = rsa_key(straumr_test_base::pem::RSA_2048);
    let [first, second] = probe::assert_fresh_blinding(&key, issue_with_pss);
    assert_eq!(first, second);
}

/// A client that holds `broken` and a certificate for its public half notices
/// that its signature is wrong. The server gets the alert and no certificate,
/// which TLS 1.2 would send in the clear.
fn no_certificate_is_shown(broken: &RsaPrivateKey) {
    let ca = Party::p256("broken-ca");
    let server_key = Party::p256("broken-server");
    let leaf = ca
        .authority()
        .issue(Profile::new(
            &DistinguishedName::common_name("broken-client"),
            &AnyPublicKey::Rsa(broken.public_key().clone()),
            &validity(),
            3,
            straumr_pki::x509::DeclaredRole::EndEntity,
        ))
        .unwrap();
    let own = Identity::new(
        vec![leaf.to_der().to_vec()],
        SigningKey::Rsa(broken.clone()),
    )
    .unwrap();
    for version in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let client = client(ClientPolicy::public().versions(&[version]), &ca.roots())
            .identity(own.clone())
            .build()
            .unwrap();
        let server = server(ServerPolicy::public(), server_key.under(&ca));
        let mut client = Connection::client(&client).unwrap();
        let mut server = Connection::server(&asking(server, &ca.roots()));
        server.feed(&client.pop()).unwrap();
        assert_eq!(
            client.feed(&server.pop()),
            Err(Error::OwnSignatureInvalid),
            "{version:?}"
        );
        let output = client.pop();
        if version == ProtocolVersion::TLSv1_3 {
            assert_eq!(output.len(), 6 + 24, "change_cipher_spec and an alert");
        } else {
            assert_eq!(output, [21, 3, 3, 0, 2, 2, 80]);
        }
        assert_eq!(
            server.feed(&output),
            Err(Error::AlertReceived(AlertDescription::InternalError)),
            "{version:?}"
        );
    }
}

/// Such a key can come from a file: nobody tests its factors for being prime.
#[test]
fn a_client_whose_own_key_fails_shows_no_certificate() {
    no_certificate_is_shown(&rsa_key(straumr_test_base::pem::RSA_COMPOSITE_FACTOR));
}

/// The suites a client offers if nobody chose any, best first.
fn suites_offered() -> Vec<Suite> {
    let config = client(ClientPolicy::public(), &Party::p256("order-ca").roots())
        .build()
        .unwrap();
    config.offer().cipher_suites.clone()
}

#[test]
fn the_suites_offered_do_not_vary() {
    let offered = suites_offered();
    assert!(offered.contains(&Suite::ChaCha20Poly1305Sha256));
    assert!(offered.contains(&Suite::Aes128GcmSha256));
    assert_eq!(suites_offered(), offered);
}

/// A lesser CPU changes what a client prefers, and is over afterwards, however
/// it ended. With only portable kernels AES-GCM preference never asks
/// the detector, so there is no dispatch for at_level to observe.
#[cfg(all(straumr_probe, any(target_arch = "x86_64", target_arch = "aarch64")))]
#[test]
fn a_level_ends_with_what_ran_under_it() {
    let before = suites_offered();
    let portable = probe::at_level(probe::Level::PORTABLE, suites_offered);
    assert_eq!(portable[0], Suite::ChaCha20Poly1305Sha256);
    assert_eq!(suites_offered(), before);

    let entered = std::cell::Cell::new(false);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        probe::at_level(probe::Level::PORTABLE, || {
            assert_eq!(suites_offered(), portable);
            entered.set(true);
            std::panic::panic_any(0x5eed_u32);
        });
    }))
    .unwrap_err();
    assert!(entered.get());
    assert_eq!(panicked.downcast_ref(), Some(&0x5eed_u32));
    assert_eq!(suites_offered(), before);
}

use straumr_pki::issue::{Issuer, Profile};
