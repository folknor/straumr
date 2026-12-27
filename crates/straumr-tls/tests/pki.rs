use std::fs;
use straumr_crypto::rsa::{Mgf1Scheme, PssSalt, PssSpec};
use straumr_crypto::{
    ec::{BoxedEcdsaPrivateKey, CurveId},
    hash::HashId,
    jose::{Ps256Signer, Ps256Verifier},
    keys::AnyPublicKey,
    rng::{OsRng, RngCore},
};
#[cfg(feature = "webpki-roots")]
use straumr_tls::tls::{ClientConfig, ClientPolicy, Trust};
use straumr_tls::{
    tls::{CertificatePolicy, Identity, ReferenceName, RootCertStore, ServerConfig, ServerPolicy},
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
    let key = straumr_tls::tls::SigningKey::Ecdsa(k);
    let identity = Identity::new(chain.to_vec(), key).unwrap();
    // What is generated is fit for both profiles.
    for policy in [ServerPolicy::public(), ServerPolicy::private()] {
        let server = ServerConfig::builder(policy, identity.clone());
        server.build().unwrap();
    }
    assert!(policy.verify_client_chain(&chain, &now()).is_err());
}

#[test]
fn pki_ps256_and_thumbprints() {
    use straumr_crypto::{
        hash::{Sha256, sha1, sha256},
        rsa::BoxedRsaPrivateKey,
    };
    let pem = include_str!("../../straumr-crypto/testdata/rsa2048_test_a.pem");
    let rsa = BoxedRsaPrivateKey::from_pkcs1_pem(pem).unwrap();
    for signer in [
        Ps256Signer::from_pem(pem),
        Ps256Signer::from_pem(&rsa.to_pkcs8_pem()),
        Ps256Signer::from_pkcs8_der(&rsa.to_pkcs8_der()),
    ] {
        let sig = signer.unwrap().sign(b"header.assertion").unwrap();
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .verify(rsa.public_key(), b"header.assertion", &sig)
            .unwrap();
        assert!(
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
                .verify(rsa.public_key(), b"other", &sig)
                .is_err()
        );
    }
    // A JWT client assertion: the key has to be the certificate's, and what it
    // signed has to verify under that certificate.
    let signer = Ps256Signer::new(rsa).unwrap();
    let certify = |key: &CertSigner<'_>| {
        let name = Name::common_name("client");
        Certificate::self_signed_general(key, &name, &validity(), 1, false, &[]).unwrap()
    };
    let public = AnyPublicKey::Rsa(signer.public_key());
    let (own, own_pss) = (
        certify(&CertSigner::Rsa(
            &BoxedRsaPrivateKey::from_pkcs1_pem(pem).unwrap(),
        )),
        certify(&CertSigner::RsaPss(
            &BoxedRsaPrivateKey::from_pkcs1_pem(pem).unwrap(),
            HashId::Sha256,
        )),
    );
    let signature = signer.sign(b"header.assertion").unwrap();
    for cert in [own, own_pss] {
        assert!(cert.subject_public_key_matches(&public).unwrap());
        let verifier = Ps256Verifier::new(cert.subject_public_key().unwrap()).unwrap();
        verifier.verify(b"header.assertion", &signature).unwrap();
        assert!(verifier.verify(b"other", &signature).is_err());
    }
    let (cert, _) = Certificate::loopback_server(&validity(), &[]).unwrap();
    assert!(!cert.subject_public_key_matches(&public).unwrap());
    assert!(Ps256Verifier::new(cert.subject_public_key().unwrap()).is_err());
    let parsed = Certificate::parse_der(cert.to_der()).unwrap();
    assert_eq!(parsed.sha1_thumbprint(), sha1(cert.to_der()));
    assert_eq!(parsed.sha256_thumbprint(), sha256(cert.to_der()));
    assert!(Certificate::parse_der(&[0x30, 0]).is_err());
}

/// OpenSSL tests the primes and every component of the keys we generate, the CRT
/// values included, which our own reader computes anew.
#[test]
fn pki_openssl_accepts_generated_rsa_keys() {
    let openssl = straumr_test_support::test_peer("openssl");
    use straumr_crypto::rsa::BoxedRsaPrivateKey;
    let scratch = straumr_test_support::Scratch::new("rsa-keygen");
    for bits in [2048, 2049, 3072] {
        let key = BoxedRsaPrivateKey::try_generate(bits, &mut OsRng).unwrap();
        assert_eq!(key.modulus().bit_len(), bits);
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
                basic_constraints(true, Some(1)).unwrap(),
                key_usage(Ku::KEY_CERT_SIGN | Ku::CRL_SIGN).unwrap(),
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
                basic_constraints(false, None).unwrap(),
                key_usage(Ku::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[San::Dns("*.svc.example".into())]).unwrap(),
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
            basic_constraints(ca, None).unwrap(),
            key_usage(usage).unwrap(),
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
    let openssl = straumr_test_support::test_peer("openssl");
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
                vec![extended_key_usage(&[oid::ID_KP_CLIENT_AUTH]).unwrap()],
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
                vec![name_constraints(&[San::Dns("elsewhere.example".into())], &[]).unwrap()],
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
                    oid: straumr_crypto::oid!(1, 2, 3, 4).into(),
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
        let Some(openssl) = &openssl else {
            continue;
        };
        fs::write(dir.join("issuer.pem"), inter.to_pem()).unwrap();
        fs::write(dir.join("leaf.pem"), leaf.to_pem()).unwrap();
        let output = openssl
            .command()
            .current_dir(dir)
            .args([
                "verify",
                "-x509_strict",
                "-attime",
                &time.to_unix_checked().unwrap().to_string(),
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
            vec![extended_key_usage(&[oid::ID_KP_CLIENT_AUTH]).unwrap()],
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
    OsRng.try_fill_bytes(&mut random).unwrap();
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

/// Live handshakes with public servers. Each refusal happens in the handshake,
/// so every server here must complete a modern one. The CA/Browser Forum has
/// CAs keep a site with an expired certificate online.
#[cfg(feature = "webpki-roots")]
#[test]
#[ignore = "requires public internet"]
fn pki_public_hosts() {
    use std::{
        net::TcpStream,
        sync::{Arc, Mutex},
        time::Duration,
    };
    use straumr_tls::{
        TlsStream,
        tls::{
            CertificateError, CertificateReason, CertificateVerification, CertificateVerifier,
            Connection, Error, PeerCertificates, VerifierError,
        },
    };

    /// Judges again what the handshake accepted, and keeps the time it was
    /// judged at.
    struct Again(CertificatePolicy, Mutex<Vec<Option<Time>>>);
    impl CertificateVerifier for Again {
        fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            assert_eq!(peer.verification(), CertificateVerification::ChainAndName);
            assert_eq!(peer.verify_server_with(&self.0), Ok(()));
            // A time that is not kept fails the count below.
            if let Ok(mut times) = self.1.lock() {
                times.push(peer.verification_time().copied());
            }
            Ok(())
        }
    }

    let mozilla = RootCertStore::mozilla;
    let (stranger, _) = Certificate::loopback_server(&validity(), &[]).unwrap();
    let mut strangers = RootCertStore::new();
    strangers.add_der(stranger.to_der().to_vec()).unwrap();
    let expired = Some(CertificateReason::Expired);
    for (host, name, roots, expected) in [
        ("example.com", "example.com", mozilla(), None),
        ("www.rust-lang.org", "www.rust-lang.org", mozilla(), None),
        (
            "login.microsoftonline.com",
            "login.microsoftonline.com",
            mozilla(),
            None,
        ),
        ("github.com", "github.com", mozilla(), None),
        (
            "global-root-g2-expired.chain-demos.digicert.com",
            "global-root-g2-expired.chain-demos.digicert.com",
            mozilla(),
            expired.clone(),
        ),
        (
            "digicert-tls-ecc-p384-root-g5-expired.chain-demos.digicert.com",
            "digicert-tls-ecc-p384-root-g5-expired.chain-demos.digicert.com",
            mozilla(),
            expired,
        ),
        // Answers a name it does not serve with its own certificate.
        (
            "github.com",
            "github.invalid",
            mozilla(),
            Some(CertificateReason::NameMismatch),
        ),
        (
            "github.com",
            "github.com",
            strangers,
            Some(CertificateReason::UnknownIssuer),
        ),
    ] {
        let tcp = TcpStream::connect((host, 443)).unwrap_or_else(|e| panic!("{host}: {e}"));
        let tcp = straumr_test_support::Peer::new(tcp, Duration::from_secs(10));
        let cfg = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
            .server_name(name)
            .build()
            .unwrap();
        let again = Arc::new(Again(cfg.server_policy().unwrap(), Mutex::default()));
        let cfg = cfg
            .to_builder()
            .certificate_verifier(Arc::<Again>::clone(&again))
            .build()
            .unwrap();
        let handshake = TlsStream::new(tcp, Connection::client(&cfg).unwrap());
        let times = again.1.lock().unwrap();
        if let Some(expected) = expected {
            let e = handshake.expect_err(host);
            let error = e.get_ref().and_then(|e| e.downcast_ref::<Error>());
            let reason = error
                .and_then(Error::certificate)
                .map(CertificateError::reason);
            assert_eq!(reason, Some(&expected), "{host} as {name}: {e:?}");
            assert!(times.is_empty(), "{host} as {name}");
            eprintln!("{host} as {name}: {expected:?}");
            continue;
        }
        let tls = handshake.unwrap_or_else(|e| panic!("{host}: {e:?}"));
        let [Some(time)] = &times[..] else {
            panic!("{host}: judged at {times:?}");
        };
        // The same chain on its own, at the time the handshake judged it.
        let chain = tls.connection().peer_certificates().unwrap();
        let leaf = Certificate::parse_der(chain.leaf()).unwrap();
        let past = leaf
            .validity()
            .unwrap()
            .not_after
            .to_unix_checked()
            .unwrap()
            + 1;
        let check = |policy: &CertificatePolicy, name, time: &Time| {
            let name = ReferenceName::parse(name).unwrap();
            policy
                .verify_server_chain(chain.as_slice(), &name, time)
                .map_err(|e| e.certificate().map(|refusal| refusal.reason().clone()))
        };
        assert_eq!(check(&again.0, host, time), Ok(()), "{host}");
        assert_eq!(
            check(&again.0, "github.invalid", time),
            Err(Some(CertificateReason::NameMismatch)),
            "{host}"
        );
        assert_eq!(
            check(&again.0, host, &Time::from_unix(past)),
            Err(Some(CertificateReason::Expired)),
            "{host}"
        );
        // Which reason depends on what else the server sent, an unusable copy
        // of its root for one.
        let nobody = CertificatePolicy::new(RootCertStore::new());
        assert!(check(&nobody, host, time).is_err(), "{host}");
        eprintln!("{host} {:?}", leaf.issuer().unwrap());
    }
}

/// One handshake with every server of the list in STRAUMR_SURVEY_HOSTS, one after the other
/// and a second apart, under `policy`, with `trust` and what `configure` changes. It prints
/// what comes of them and judges nothing, but that the list can be read. A line of
/// the list is `host:port`, with `/smtp` behind it for STARTTLS.
#[cfg(feature = "webpki-roots")]
fn survey(
    policy: &ClientPolicy,
    trust: &Trust,
    configure: impl Fn(straumr_tls::tls::ClientConfigBuilder) -> straumr_tls::tls::ClientConfigBuilder,
) {
    use std::{
        io::{self, BufRead, BufReader, Write},
        net::{TcpStream, ToSocketAddrs},
        time::Duration,
    };
    use straumr_tls::{
        TlsStream,
        tls::{Connection, Error},
    };

    /// A line of SMTP after the other, up to the last one of the reply.
    fn reply(from: &mut impl BufRead, code: &str) -> io::Result<()> {
        loop {
            let mut line = String::new();
            from.read_line(&mut line)?;
            if !line.starts_with(code) {
                return Err(io::Error::other("unexpected SMTP reply"));
            }
            if line.as_bytes().get(3) == Some(&b' ') {
                return Ok(());
            }
        }
    }
    let ask = |entry: &str| -> io::Result<String> {
        let limit = Duration::from_secs(10);
        let (address, smtp) = match entry.strip_suffix("/smtp") {
            Some(address) => (address, true),
            None => (entry, false),
        };
        let host = address.rsplit_once(':').map_or(address, |(host, _)| host);
        let mut tcp = Err(io::ErrorKind::NotFound.into());
        for address in address.to_socket_addrs()? {
            tcp = TcpStream::connect_timeout(&address, limit);
            if tcp.is_ok() {
                break;
            }
        }
        let mut tcp = straumr_test_support::Peer::new(tcp?, limit);
        if smtp {
            // Nothing follows the last reply before TLS, so the buffer is empty.
            let mut lines = BufReader::new(tcp.try_clone()?);
            reply(&mut lines, "220")?;
            tcp.write_all(b"EHLO localhost\r\n")?;
            reply(&mut lines, "250")?;
            tcp.write_all(b"STARTTLS\r\n")?;
            reply(&mut lines, "220")?;
        }
        let config =
            configure(ClientConfig::builder(policy.clone(), trust.clone()).server_name(host))
                .build()
                .map_err(io::Error::other)?;
        let connection = Connection::client(&config).map_err(io::Error::other)?;
        let mut tls = TlsStream::new(tcp, connection)?;
        let info = tls.connection().handshake_info().unwrap();
        let said = format!(
            "{:?} {} {} {} {:#06x}{}",
            info.version,
            info.group.name(),
            if info.retried { "retried" } else { "direct" },
            info.cipher_suite.name(),
            info.peer_signature_scheme.unwrap().0,
            match tls.connection().extended_master_secret() {
                Some(false) => " without EMS",
                _ => "",
            },
        );
        // The answer is known. How the server says goodbye does not matter.
        drop(tls.close());
        Ok(said)
    };
    let list = fs::read_to_string(straumr_test_support::survey_hosts()).unwrap();
    for entry in list.lines().filter(|line| !line.is_empty()) {
        match ask(entry) {
            Ok(said) => eprintln!("accepted  {entry}  {said}"),
            Err(e) => match Error::of(&e).and_then(Error::certificate) {
                Some(refusal) => eprintln!(
                    "refused   {entry}  {:?} at {:?}",
                    refusal.reason(),
                    refusal.position()
                ),
                None => eprintln!("failed    {entry}  {e} ({e:?})"),
            },
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// How servers fare without P-256 issuers.
#[cfg(feature = "webpki-roots")]
#[test]
#[ignore = "requires public internet and a list of servers in STRAUMR_SURVEY_HOSTS"]
fn survey_of_p256_issuers() {
    use straumr_tls::tls::IssuerPolicy;
    let policy = ClientPolicy::public().issuers(IssuerPolicy::refuse_p256());
    let trust = Trust::roots(RootCertStore::mozilla()).unwrap();
    survey(&policy, &trust, |config| config);
}

/// Which group, cipher suite and signature servers choose: from our default offer,
/// or with no other groups than those named in STRAUMR_SURVEY_GROUPS, separated by commas. Certificates are
/// not checked, since nothing is sent and an unknown root would hide the answer.
#[cfg(feature = "webpki-roots")]
#[test]
#[ignore = "requires public internet and a list of servers in STRAUMR_SURVEY_HOSTS"]
fn survey_of_key_exchange() {
    use straumr_tls::tls::NamedGroup;
    let policy = match straumr_test_support::survey_groups() {
        Some(names) => {
            let named = names.split(',').map(NamedGroup::from_name);
            let groups = named
                .collect::<Option<Vec<_>>>()
                .expect("unknown group in STRAUMR_SURVEY_GROUPS");
            ClientPolicy::public().key_exchange_groups(&groups)
        }
        None => ClientPolicy::public(),
    };
    let trust = Trust::dangerously_accept_invalid_certificates();
    survey(&policy, &trust, |config| {
        config.require_extended_master_secret(false)
    });
}
