use std::fs;
use straumr_tls::rsa::{Mgf1Scheme, PssSalt, PssSpec};
use straumr_tls::{
    ec::{BoxedEcdsaPrivateKey, CurveId},
    rng::{OsRng, RngCore},
    rsa::Ps256Signer,
    tls::{CertificatePolicy, Config, ReferenceName, RootCertStore},
    x509::{
        CertSigner, Certificate, DistinguishedName as Name, Extension, GeneralName as San,
        KeyUsageBits as Ku, Time, Validity, extension::*, oid,
    },
};

fn validity() -> Validity {
    Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    )
}
fn now() -> Time {
    Time::utc(2027, 1, 1, 0, 0, 0)
}
fn key() -> BoxedEcdsaPrivateKey {
    BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap()
}

#[test]
fn pki_names_and_loopback() {
    let (cert, k) = Certificate::loopback_server(
        &validity(),
        &["::1", "localhost", "sæhrimnir.test", "saehrimnir.test"],
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&cert.to_pem()).unwrap();
    let chain = [cert.to_der().to_vec()];
    let policy = CertificatePolicy::new(roots);
    for host in [
        "127.0.0.1",
        "::1",
        "0:0::1",
        "localhost",
        "SÆHRIMNIR.test.",
        "saehrimnir.test",
    ] {
        policy
            .verify_server_chain(&chain, &ReferenceName::parse(host).unwrap(), &now())
            .unwrap();
    }
    for host in [
        "127.1",
        "127.0.0.1.",
        "127.0.0.01",
        "１２７。０。０。１",
        "::1:",
        "127.0.0.1::",
        "localhost..",
        "localhost\0",
        "*.test",
    ] {
        assert!(ReferenceName::parse(host).is_none(), "{host}");
    }
    let attacker = ReferenceName::parse("saehrimnir.test.attacker").unwrap();
    assert!(
        policy
            .verify_server_chain(&chain, &attacker, &now())
            .is_err()
    );
    Config::builder()
        .try_identity(chain.to_vec(), straumr_tls::tls::SigningKey::Ecdsa(k))
        .unwrap();
    assert!(policy.verify_client_chain(&chain, &now()).is_err());
}

#[test]
fn pki_ps256_and_thumbprints() {
    use straumr_tls::{
        hash::{Sha256, sha1, sha256},
        rsa::BoxedRsaPrivateKey,
    };
    let pem = include_str!("../testdata/rsa2048_test_a.pem");
    let rsa = BoxedRsaPrivateKey::from_pkcs1_pem(pem).unwrap();
    for signer in [
        Ps256Signer::from_pem(pem),
        Ps256Signer::from_pem(&rsa.to_pkcs8_pem()),
        Ps256Signer::from_pkcs8_der(&rsa.to_pkcs8_der()),
    ] {
        let sig = signer.unwrap().sign(b"header.assertion").unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(&rsa.public_key(), b"header.assertion", &sig)
            .unwrap();
        assert!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
                .verify(&rsa.public_key(), b"other", &sig)
                .is_err()
        );
    }
    let (cert, _) = Certificate::loopback_server(&validity(), &[]).unwrap();
    let parsed = Certificate::parse_der(cert.to_der()).unwrap();
    assert_eq!(parsed.sha1_thumbprint(), sha1(cert.to_der()));
    assert_eq!(parsed.sha256_thumbprint(), sha256(cert.to_der()));
    assert!(Certificate::parse_der(&[0x30, 0]).is_err());
}

struct Graph {
    root: Certificate,
    issuer: BoxedEcdsaPrivateKey,
    leaf: Certificate,
    ca: BoxedEcdsaPrivateKey,
}
impl Graph {
    fn new() -> Self {
        let ca = key();
        let issuer = key();
        let root = Certificate::self_signed_with_extensions(
            &CertSigner::Ecdsa(&ca),
            &Name::common_name("Root"),
            &validity(),
            1,
            &[
                basic_constraints(true, Some(1)),
                key_usage(Ku::KEY_CERT_SIGN | Ku::CRL_SIGN),
                subject_key_identifier_raw(&[1; 20]),
            ],
        )
        .unwrap();
        let leaf = Certificate::issue_with_extensions(
            &CertSigner::Ecdsa(&issuer),
            &Name::common_name("Issuer"),
            &Name::common_name("unused"),
            &CertSigner::Ecdsa(&key()).public_key(),
            &validity(),
            3,
            &[
                basic_constraints(false, None),
                key_usage(Ku::DIGITAL_SIGNATURE),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
                subject_alt_name(&[San::Dns("*.svc.example".into())]),
                authority_key_identifier(&[2; 20]),
            ],
        )
        .unwrap();
        Self {
            root,
            issuer,
            leaf,
            ca,
        }
    }
    fn intermediate(&self, ca: bool, usage: Ku, extra: Vec<Extension>) -> Certificate {
        let mut extensions = vec![
            basic_constraints(ca, None),
            key_usage(usage),
            subject_key_identifier_raw(&[2; 20]),
            authority_key_identifier(&[1; 20]),
        ];
        extensions.extend(extra);
        Certificate::issue_with_extensions(
            &CertSigner::Ecdsa(&self.ca),
            &Name::common_name("Root"),
            &Name::common_name("Issuer"),
            &CertSigner::Ecdsa(&self.issuer).public_key(),
            &validity(),
            2,
            &extensions,
        )
        .unwrap()
    }
    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::new();
        roots.add_der(self.root.to_der().to_vec()).unwrap();
        roots
    }
}

#[test]
fn pki_openssl_differential() {
    let g = Graph::new();
    let scratch = straumr_test_support::Scratch::new("verify");
    let dir = scratch.path();
    fs::write(dir.join("ca.pem"), g.root.to_pem()).unwrap();
    let good = g.intermediate(true, Ku::KEY_CERT_SIGN, vec![]);
    let mut broken = g.leaf.to_der().to_vec();
    *broken.last_mut().unwrap() ^= 1;
    let bad = Certificate::from_der(broken).unwrap();
    let host = "api.svc.example";
    let other = Time::utc(2040, 1, 1, 0, 0, 0);
    for (inter, leaf, name, time, expected) in [
        (good.clone(), &g.leaf, host, now(), true),
        (good.clone(), &bad, host, now(), false),
        (good.clone(), &g.leaf, host, other, false),
        (good.clone(), &g.leaf, "a.b.svc.example", now(), false),
        (
            g.intermediate(false, Ku::DIGITAL_SIGNATURE, vec![]),
            &g.leaf,
            host,
            now(),
            false,
        ),
        (
            g.intermediate(true, Ku::DIGITAL_SIGNATURE, vec![]),
            &g.leaf,
            host,
            now(),
            false,
        ),
        (
            g.intermediate(
                true,
                Ku::KEY_CERT_SIGN,
                vec![extended_key_usage(&[oid::ID_KP_CLIENT_AUTH])],
            ),
            &g.leaf,
            host,
            now(),
            false,
        ),
        (
            g.intermediate(
                true,
                Ku::KEY_CERT_SIGN,
                vec![name_constraints(
                    &[San::Dns("elsewhere.example".into())],
                    &[],
                )],
            ),
            &g.leaf,
            host,
            now(),
            false,
        ),
        (
            g.intermediate(
                true,
                Ku::KEY_CERT_SIGN,
                vec![Extension {
                    oid: vec![1, 2, 3, 4],
                    critical: true,
                    value: vec![5, 0],
                }],
            ),
            &g.leaf,
            host,
            now(),
            false,
        ),
    ] {
        fs::write(dir.join("issuer.pem"), inter.to_pem()).unwrap();
        fs::write(dir.join("leaf.pem"), leaf.to_pem()).unwrap();
        let output = straumr_test_support::require_peer("openssl")
            .current_dir(dir)
            .args([
                "verify",
                "-x509_strict",
                "-attime",
                &time.to_unix().to_string(),
                "-purpose",
                "sslserver",
                "-verify_hostname",
                name,
                "-trusted",
                "ca.pem",
                "-untrusted",
                "issuer.pem",
                "leaf.pem",
            ])
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            expected,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            CertificatePolicy::new(g.roots())
                .verify_server_chain(
                    &[leaf.to_der().to_vec(), inter.to_der().to_vec()],
                    &ReferenceName::parse(name).unwrap(),
                    &time
                )
                .is_ok(),
            expected
        );
    }
}

#[test]
fn pki_alternate_paths_and_mutations() {
    let g = Graph::new();
    let policy = CertificatePolicy::new(g.roots());
    let good = g
        .intermediate(true, Ku::KEY_CERT_SIGN, vec![])
        .to_der()
        .to_vec();
    let wrong = g
        .intermediate(
            true,
            Ku::KEY_CERT_SIGN,
            vec![extended_key_usage(&[oid::ID_KP_CLIENT_AUTH])],
        )
        .to_der()
        .to_vec();
    let host = &ReferenceName::parse("api.svc.example").unwrap();
    let leaf = g.leaf.to_der().to_vec();
    let loop_ca = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&g.issuer),
        &Name::common_name("Issuer"),
        &validity(),
        5,
        true,
        &[],
    )
    .unwrap()
    .to_der()
    .to_vec();
    for mut tail in [vec![wrong.clone(), loop_ca.clone()], vec![loop_ca, wrong]] {
        tail.insert(0, leaf.clone());
        assert!(policy.verify_server_chain(&tail, host, &now()).is_err());
        tail.push(good.clone());
        tail.push(vec![0x30, 0]);
        policy.verify_server_chain(&tail, host, &now()).unwrap();
    }
    let mut chain = [leaf.clone(), good];
    // One random bit in a signed certificate. Any accepted mutation would
    // need the original signature to authenticate the changed encoding.
    let mut random = [0u8; 1024];
    OsRng.fill_bytes(&mut random);
    for bytes in random.as_chunks::<4>().0 {
        let n = u32::from_le_bytes(*bytes) as usize;
        let index = n % leaf.len();
        chain[0][index] ^= 1 << ((n >> 20) % 8);
        assert!(
            policy.verify_server_chain(&chain, host, &now()).is_err(),
            "byte {index}"
        );
        chain[0][index] = leaf[index];
        assert!(Certificate::parse_der(&leaf[..index]).is_err());
        drop(Certificate::parse_der(&random[..n % random.len()]));
    }
}

#[cfg(feature = "webpki-roots")]
#[test]
#[ignore = "public TLS interop"]
fn pki_public_hosts() {
    if !straumr_test_support::has_peer("openssl") {
        return;
    }
    use std::{net::TcpStream, time::Duration};
    use straumr_tls::{
        TlsStream,
        tls::{Connection, Error},
    };
    for (host, expected) in [
        ("example.com", None),
        ("www.rust-lang.org", None),
        ("login.microsoftonline.com", None),
        ("github.com", None),
        ("expired.badssl.com", Some(Error::CertificateExpired)),
        (
            "wrong.host.badssl.com",
            Some(Error::CertificateNameMismatch),
        ),
        ("self-signed.badssl.com", Some(Error::SelfSignedCertificate)),
    ] {
        let tcp = TcpStream::connect((host, 443)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let cfg = Config::builder()
            .os_rng()
            .server_name(host)
            .roots(RootCertStore::mozilla())
            .build()
            .unwrap();
        match TlsStream::new(tcp, Connection::client(&cfg).unwrap()) {
            Ok(s) => {
                assert!(expected.is_none(), "{host}");
                let leaf =
                    Certificate::parse_der(s.connection().peer_certificates().unwrap().leaf())
                        .unwrap();
                eprintln!("{host} {:?}", leaf.issuer().unwrap().common_name);
            }
            Err(e) => {
                eprintln!("{host}: {e:?}");
                let error = e.get_ref().and_then(|e| e.downcast_ref::<Error>()).unwrap();
                let expected = expected.expect("valid public host");
                // The BadSSL TLS 1.2 servers omit EMS. Preserve the default
                // refusal, then feed the actual chain to the verifier directly.
                assert!(error == &Error::HandshakeFailure || error == &expected);
                let output = straumr_test_support::require_peer("openssl")
                    .args([
                        "s_client",
                        "-connect",
                        &format!("{host}:443"),
                        "-servername",
                        host,
                        "-showcerts",
                    ])
                    .output()
                    .unwrap();
                assert!(output.status.success());
                let text = String::from_utf8(output.stdout).unwrap();
                let chain: Vec<_> = text
                    .split_inclusive("-----END CERTIFICATE-----")
                    .filter_map(|s| {
                        s.find("-----BEGIN CERTIFICATE-----")
                            .map(|i| Certificate::from_pem(&s[i..]).unwrap().to_der().to_vec())
                    })
                    .collect();
                assert_eq!(
                    cfg.server_policy().unwrap().verify_server_chain(
                        &chain,
                        &ReferenceName::parse(host).unwrap(),
                        &Time::from_unix(
                            std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs()
                        ),
                    ),
                    Err(expected),
                    "{host}"
                );
            }
        }
    }
}
