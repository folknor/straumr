#[path = "pki/openssl_verify.rs"]
mod openssl_verify;
#[cfg(feature = "webpki-roots")]
#[path = "pki/visit.rs"]
mod visit;

use openssl_verify::{Answer, Fault};
use std::fs;
#[path = "../../straumr-crypto/src/fixture_drbg.rs"]
mod fixture_drbg;
use fixture_drbg::FixtureDrbg;
use straumr_crypto::rsa::{Mgf1Scheme, PssSalt, PssSpec};
use straumr_crypto::{
    ec::{CurveId, EcdsaPrivateKey},
    hash::HashId,
    jose::{Ps256Signer, Ps256Verifier},
    keys::AnyPublicKey,
};
#[cfg(feature = "webpki-roots")]
use straumr_tls::tls::{ClientConfig, ClientPolicy, Trust};
use straumr_tls::{
    tls::{
        CertificatePolicy, CertificateReason, Identity, NameForm, ReferenceName, RootCertStore,
        ServerConfig, ServerPolicy,
    },
    x509::{
        CertSigner, Certificate, DistinguishedName as Name, Extension, GeneralName as San,
        KeyUsageBit, KeyUsageBits as Ku, Time, extension::*, oid,
    },
};

use straumr_test_tls::validity;

fn now() -> Time {
    Time::from_unix(straumr_test_support::UnixValidity::CHECK_AT)
}
fn rng(label: &[u8]) -> FixtureDrbg<straumr_crypto::hash::Sha256> {
    FixtureDrbg::new(label, b"pki").unwrap()
}
fn key(label: &[u8]) -> EcdsaPrivateKey {
    EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng(label)).unwrap()
}

#[test]
fn pki_names_and_loopback() {
    let (cert, k) = Certificate::loopback_server(
        &validity(),
        &["::1", "localhost", "sæhrimnir.test", "saehrimnir.test"]
            .map(|name| ReferenceName::parse(name).unwrap()),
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
        let verified = policy
            .verify_server_chain(&chain, &ReferenceName::parse(host).unwrap(), &now())
            .unwrap();
        assert_eq!(verified.anchor, cert.fingerprint());
        assert_eq!(verified.crl_checked, 0);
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
        assert!(ReferenceName::parse(host).is_err(), "{host}");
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
                straumr_tls::x509::DeclaredRole::EndEntity,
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
    issuer: EcdsaPrivateKey,
    leaf: Certificate,
    ca: EcdsaPrivateKey,
}
impl Graph {
    fn new() -> Self {
        let ca = key(b"ca");
        let issuer = key(b"issuer");
        let root = Issuer::self_signed(
            CertSigner::Ecdsa(&ca),
            Profile::from_extensions(
                &Name::common_name("Root"),
                &CertSigner::Ecdsa(&ca).public_key(),
                &validity(),
                1,
                &[
                    basic_constraints(straumr_tls::x509::DeclaredRole::Ca { path_len: Some(1) }),
                    key_usage(Ku::KEY_CERT_SIGN | Ku::CRL_SIGN).unwrap(),
                ],
            ),
        )
        .unwrap();
        let middle = Issuer::from_certificate(&root, CertSigner::Ecdsa(&ca))
            .unwrap()
            .issue(Profile::new(
                &Name::common_name("Issuer"),
                &CertSigner::Ecdsa(&issuer).public_key(),
                &validity(),
                2,
                straumr_tls::x509::DeclaredRole::Ca { path_len: None },
            ))
            .unwrap();
        let leaf = Issuer::from_certificate(&middle, CertSigner::Ecdsa(&issuer))
            .unwrap()
            .issue(Profile::from_extensions(
                &Name::common_name("unused"),
                &CertSigner::Ecdsa(&key(b"leaf")).public_key(),
                &validity(),
                3,
                &[
                    basic_constraints(straumr_tls::x509::DeclaredRole::EndEntity),
                    key_usage(Ku::DIGITAL_SIGNATURE).unwrap(),
                    extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                    subject_alt_name(&[San::dns("*.svc.example").unwrap()]).unwrap(),
                ],
            ))
            .unwrap();
        Self {
            root,
            issuer,
            leaf,
            ca,
        }
    }
    fn intermediate(&self, ca: bool, usage: Option<Ku>, extra: Vec<Extension>) -> Certificate {
        let mut extensions = vec![basic_constraints(if ca {
            straumr_tls::x509::DeclaredRole::Ca { path_len: None }
        } else {
            straumr_tls::x509::DeclaredRole::EndEntity
        })];
        // Build the negative differential row by changing a valid grant
        // and re-signing its TBS. Issuance refuses a CA without keyCertSign.
        let forbidden = ca && usage == Some(Ku::DIGITAL_SIGNATURE);
        extensions
            .extend(usage.map(|usage| {
                key_usage(if forbidden { Ku::KEY_CERT_SIGN } else { usage }).unwrap()
            }));
        extensions.extend(extra);
        // Keep pathLenConstraint absent on the malformed CA. Its presence
        // with keyCertSign clear would be a second, independent violation.
        let signer = CertSigner::Ecdsa(&self.ca);
        let root = if forbidden {
            Issuer::self_signed(
                signer,
                Profile::new(
                    &self.root.subject(),
                    &signer.public_key(),
                    &validity(),
                    1,
                    straumr_tls::x509::DeclaredRole::Ca { path_len: None },
                ),
            )
            .unwrap()
        } else {
            self.root.clone()
        };
        let cert = Issuer::from_certificate(&root, signer)
            .unwrap()
            .issue(Profile::from_extensions(
                &Name::common_name("Issuer"),
                &CertSigner::Ecdsa(&self.issuer).public_key(),
                &validity(),
                2,
                &extensions,
            ))
            .unwrap();
        if !forbidden {
            return cert;
        }
        use straumr_crypto::der::{Reader, encode_bit_string, encode_sequence};
        let mut fields = Reader::only_sequence(cert.to_der()).unwrap();
        let mut tbs = fields.read_element().unwrap().encoded().to_vec();
        let algorithm = fields.read_element().unwrap().encoded();
        let before = key_usage(Ku::KEY_CERT_SIGN).unwrap().value;
        let offset = tbs
            .windows(before.len())
            .position(|bytes| bytes == before)
            .unwrap();
        tbs[offset..offset + before.len()]
            .copy_from_slice(&key_usage(Ku::DIGITAL_SIGNATURE).unwrap().value);
        let signature = CertSigner::Ecdsa(&self.ca)
            .sign_with_rng(&tbs, &mut rng(b"negative row"))
            .unwrap();
        Certificate::from_der(encode_sequence(
            &[&tbs[..], algorithm, &encode_bit_string(&signature)].concat(),
        ))
        .unwrap()
    }
    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::new();
        roots.add_der(self.root.to_der()).unwrap();
        roots
    }
}

/// One chain that both verifiers judge.
struct Row {
    what: &'static str,
    intermediate: Certificate,
    leaf: Certificate,
    host: &'static str,
    time: Time,
    /// `None` if both accept it.
    refusal: Option<Refusal>,
}

/// Why both refuse a chain. Without the reasons, a mistake in the chain or in the call would pass
/// for the refusal that the row is about.
struct Refusal {
    reason: CertificateReason,
    position: usize,
    /// What OpenSSL has to name.
    openssl: Fault,
    /// What it may name as well.
    besides: &'static [Fault],
}

fn differential_rows(g: &Graph) -> Vec<Row> {
    use CertificateReason::*;
    let issuing = |extra| g.intermediate(true, Some(Ku::KEY_CERT_SIGN), extra);
    let sound = |what, refusal| Row {
        what,
        intermediate: issuing(vec![]),
        leaf: g.leaf.clone(),
        host: "api.svc.example",
        time: now(),
        refusal,
    };
    let refused = |what, reason, position, openssl, besides| {
        let refusal = Refusal {
            reason,
            position,
            openssl,
            besides,
        };
        sound(what, Some(refusal))
    };
    let candidate = |reason| RejectedIssuerCandidate(Box::new(reason));
    let mut broken = g.leaf.to_der().to_vec();
    *broken.last_mut().unwrap() ^= 1;
    let unknown = straumr_crypto::oid!(1, 2, 3, 4);
    let wrong = straumr_tls::x509::Error::Ec(straumr_crypto::ec::VerificationFailed);
    vec![
        sound("a sound chain", None),
        Row {
            leaf: Certificate::from_der(broken).unwrap(),
            ..refused(
                "a flipped bit in the signature",
                InvalidSignature(Some(wrong)),
                0,
                (7, 0),
                &[],
            )
        },
        // OpenSSL looks at the dates of the root too.
        Row {
            time: Time::utc_checked(2050, 1, 1, 0, 0, 0).expect("valid fixture date"),
            ..refused("expired", Expired, 0, (10, 0), &[(10, 1), (10, 2)])
        },
        Row {
            host: "a.b.svc.example",
            ..refused("another name", NameMismatch, 0, (62, 0), &[])
        },
        // It has no key usage, so that nothing else is wrong with it.
        Row {
            intermediate: g.intermediate(false, None, vec![]),
            ..refused(
                "an issuer that is no CA",
                candidate(NotCa),
                1,
                (79, 1),
                &[(26, 1)],
            )
        },
        Row {
            intermediate: g.intermediate(true, Some(Ku::DIGITAL_SIGNATURE), vec![]),
            ..refused(
                "a CA that may not sign certificates",
                candidate(MissingKeyUsage(KeyUsageBit::KeyCertSign)),
                1,
                (32, 1),
                &[(79, 1), (26, 1)],
            )
        },
        Row {
            intermediate: issuing(vec![extended_key_usage(&[oid::ID_KP_CLIENT_AUTH]).unwrap()]),
            ..refused("a CA for clients", Purpose, 1, (26, 1), &[])
        },
        Row {
            intermediate: issuing(vec![
                name_constraints(straumr_tls::x509::ConstraintSet {
                    permitted: &[straumr_tls::x509::Subtree::Dns(
                        straumr_tls::x509::DnsBase::parse("elsewhere.example").unwrap(),
                    )],
                    excluded: &[],
                })
                .unwrap(),
            ]),
            ..refused(
                "a CA for other names",
                NameConstraint(NameForm::Dns),
                0,
                (47, 0),
                &[],
            )
        },
        Row {
            intermediate: issuing(vec![Extension {
                oid: unknown.into(),
                critical: true,
                value: vec![5, 0],
            }]),
            ..refused(
                "a CA with an unknown critical extension",
                candidate(UnsupportedCritical(unknown.into())),
                1,
                (34, 1),
                &[],
            )
        },
    ]
}

#[test]
fn pki_openssl_differential() {
    const ISSUER: &str = "issuer.pem";
    const LEAF: &str = "leaf.pem";
    let openssl = straumr_test_support::test_peer(straumr_test_support::HostTool::OpenSsl);
    let g = Graph::new();
    let scratch = straumr_test_support::Scratch::new("verify");
    let dir = scratch.path();
    fs::write(dir.join("ca.pem"), g.root.to_pem()).unwrap();
    for row in differential_rows(&g) {
        let what = row.what;
        let ours = CertificatePolicy::new(g.roots()).verify_server_chain(
            &[
                row.leaf.to_der().to_vec(),
                row.intermediate.to_der().to_vec(),
            ],
            &ReferenceName::parse(row.host).unwrap(),
            &row.time,
        );
        match &row.refusal {
            None => assert_eq!(ours.map(drop), Ok(()), "{what}"),
            Some(refusal) => {
                let ours = ours.expect_err(what);
                assert_eq!(ours.reason(), &refusal.reason, "{what}");
                assert_eq!(
                    ours.position().map(|i| i.0),
                    Some(refusal.position),
                    "{what}"
                );
                assert_eq!(ours.ocsp_position().map(|i| i.0), None, "{what}");
            }
        }
        let Some(openssl) = &openssl else {
            continue;
        };
        fs::write(dir.join(ISSUER), row.intermediate.to_pem()).unwrap();
        fs::write(dir.join(LEAF), row.leaf.to_pem()).unwrap();
        let output = openssl
            .command()
            .current_dir(dir)
            .args([
                "verify",
                "-x509_strict",
                "-attime",
                &row.time.to_unix_checked().unwrap().to_string(),
                "-purpose",
                "sslserver",
                "-verify_hostname",
                row.host,
                "-trusted",
                "ca.pem",
                "-untrusted",
                ISSUER,
                LEAF,
            ])
            .output()
            .unwrap();
        let theirs = openssl_verify::answer(
            output.status.code(),
            &String::from_utf8_lossy(&output.stdout),
            &String::from_utf8_lossy(&output.stderr),
            LEAF,
        );
        let theirs = theirs.unwrap_or_else(|error| panic!("{what}: {error}"));
        let alike = match &row.refusal {
            None => theirs == Answer::Verified,
            Some(refusal) => theirs.refuses_for(refusal.openssl, refusal.besides),
        };
        assert!(alike, "{what}: OpenSSL says {theirs:?}");
    }
}

#[test]
fn pki_alternate_paths_and_mutations() {
    let g = Graph::new();
    let policy = CertificatePolicy::new(g.roots());
    let good = g
        .intermediate(true, Some(Ku::KEY_CERT_SIGN), vec![])
        .to_der()
        .to_vec();
    let wrong = g
        .intermediate(
            true,
            Some(Ku::KEY_CERT_SIGN),
            vec![extended_key_usage(&[oid::ID_KP_CLIENT_AUTH]).unwrap()],
        )
        .to_der()
        .to_vec();
    let host = &ReferenceName::parse("api.svc.example").unwrap();
    let leaf = g.leaf.to_der().to_vec();
    let loop_ca = Issuer::self_signed(
        CertSigner::Ecdsa(&g.issuer),
        Profile::new(
            &Name::common_name("Issuer"),
            &CertSigner::Ecdsa(&g.issuer).public_key(),
            &validity(),
            5,
            straumr_tls::x509::DeclaredRole::Ca { path_len: None },
        ),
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
    straumr_test_support::random::Stream::seeded(0x504b_4921).fill(&mut random);
    for (case, bytes) in random.as_chunks::<4>().0.iter().enumerate() {
        let n = u32::from_le_bytes(*bytes) as usize;
        let index = n % leaf.len();
        let bit = (n >> 20) % 8;
        chain[0][index] ^= 1 << bit;
        assert!(
            policy.verify_server_chain(&chain, host, &now()).is_err(),
            "case {case}, byte {index}, bit {bit}"
        );
        chain[0][index] = leaf[index];
        assert!(Certificate::from_der(leaf[..index].to_vec()).is_err());
        drop(Certificate::from_der(random[..n % random.len()].to_vec()));
    }
}

/// Live handshakes with public servers. Each refusal happens in the handshake,
/// so every server here must complete a modern one. The CA/Browser Forum has
/// CAs keep a site with an expired certificate online.
#[cfg(feature = "webpki-roots")]
#[test]
#[ignore = "requires public internet"]
fn pki_public_hosts() {
    use std::sync::{Arc, Mutex};
    use straumr_tls::tls::{
        CertificateError, CertificateReason, CertificateVerification, CertificateVerifier,
        Connection, Error, PeerCertificates, VerifierError,
    };

    /// Judges again what the handshake accepted, and keeps the time it was
    /// judged at.
    struct Again(CertificatePolicy, Mutex<Vec<Option<Time>>>);
    impl CertificateVerifier for Again {
        fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            assert_eq!(peer.verification(), CertificateVerification::ChainAndName);
            peer.verify_with(&self.0)?;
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
    strangers.add_der(stranger.to_der()).unwrap();
    let expired = Some(CertificateReason::Expired);
    for (index, (host, override_name, roots, expected)) in [
        ("example.com", None, mozilla(), None),
        ("www.rust-lang.org", None, mozilla(), None),
        ("login.microsoftonline.com", None, mozilla(), None),
        ("github.com", None, mozilla(), None),
        (
            "global-root-g2-expired.chain-demos.digicert.com",
            None,
            mozilla(),
            expired.clone(),
        ),
        (
            "digicert-tls-ecc-p384-root-g5-expired.chain-demos.digicert.com",
            None,
            mozilla(),
            expired,
        ),
        // Answers a name it does not serve with its own certificate.
        (
            "github.com",
            Some("github.invalid"),
            mozilla(),
            Some(CertificateReason::NameMismatch),
        ),
        (
            "github.com",
            None,
            strangers,
            Some(CertificateReason::UnknownIssuer),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let name = override_name.unwrap_or(host);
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
        let connection = Connection::client(&cfg).unwrap();
        let handshake = visit::Target::https(host).handshake(connection);
        eprintln!(
            "{}",
            visit::report(
                index + 1,
                Some(host),
                handshake.as_ref().map(|_| "verified")
            )
        );
        let times = again.1.lock().unwrap();
        if let Some(expected) = expected {
            let e = handshake.expect_err(host);
            let error = e.get_ref().and_then(|e| e.downcast_ref::<Error>());
            let reason = error
                .and_then(Error::certificate)
                .map(CertificateError::reason);
            assert_eq!(reason, Some(&expected), "{host} as {name}: {e:?}");
            assert!(times.is_empty(), "{host} as {name}");
            continue;
        }
        let tls = handshake.unwrap_or_else(|e| panic!("{host}: {e:?}"));
        let [Some(time)] = &times[..] else {
            panic!("{host}: judged at {times:?}");
        };
        // The same chain on its own, at the time the handshake judged it.
        let chain = tls.connection().peer_certificates().unwrap();
        let leaf = Certificate::from_der((chain.leaf()).to_vec()).unwrap();
        let past = leaf.validity().not_after().to_unix_checked().unwrap() + 1;
        let check = |policy: &CertificatePolicy, name, time: &Time| {
            let name = ReferenceName::parse(name).unwrap();
            policy
                .verify_server_chain(chain.as_slice(), &name, time)
                .map(drop)
                .map_err(|e| Some(e.reason().clone()))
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
    configure: impl Fn(straumr_tls::tls::ClientTargetBuilder) -> straumr_tls::tls::ClientTargetBuilder,
) {
    use std::io;
    use straumr_tls::tls::Connection;

    let file = fs::File::open(straumr_test_support::survey_hosts()).expect("survey file");
    let targets = visit::list(file).expect("survey input");
    let cases = targets
        .into_iter()
        .enumerate()
        .map(|(index, target)| {
            let config = configure(
                ClientConfig::builder(policy.clone(), trust.clone()).server_name(&target.host),
            )
            .build()
            .unwrap_or_else(|_| panic!("invalid survey configuration for case {}", index + 1));
            (target, config)
        })
        .collect();
    let ask =
        |target: visit::Target, config: straumr_tls::tls::ClientTarget| -> io::Result<String> {
            let connection = Connection::client(&config).map_err(io::Error::other)?;
            let mut tls = target.handshake(connection)?;
            let info = tls.connection().handshake_info().unwrap();
            let said = format!(
                "{:?} {} {} {} {:#06x}{}",
                info.version(),
                info.group().name(),
                if info.retried() { "retried" } else { "direct" },
                info.cipher_suite().name(),
                info.peer_signature_scheme().unwrap().codepoint(),
                match tls.connection().extended_master_secret() {
                    Some(false) => " without EMS",
                    _ => "",
                },
            );
            // The answer is known. How the server says goodbye does not matter.
            drop(tls.close());
            Ok(said)
        };
    // real-time: pace live visits separately from their deadlines.
    visit::paced(cases, std::thread::sleep, |id, (target, config)| {
        eprintln!(
            "{}",
            visit::report(id, None, ask(target, config).as_deref())
        );
    });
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
    let policy = match straumr_test_support::survey_groups() {
        Some(names) => {
            let groups = visit::groups(&names).expect("unknown group in STRAUMR_SURVEY_GROUPS");
            ClientPolicy::public().key_exchange_groups(&groups)
        }
        None => ClientPolicy::public(),
    };
    let trust = Trust::dangerously_accept_invalid_certificates();
    survey(&policy, &trust, |config| {
        config.require_extended_master_secret(false)
    });
}

use straumr_tls::x509::{Issuer, Profile};
