#[path = "pki/openssl_verify.rs"]
mod openssl_verify;
use openssl_verify::{Answer, Fault};
use std::fs;
#[path = "../../straumr-crypto/src/fixture_drbg.rs"]
mod fixture_drbg;
use fixture_drbg::FixtureDrbg;
use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
use straumr_pki::issue::{Issuer, Profile};
use straumr_pki::{
    CertificatePolicy, CertificateReason, NameForm, ReferenceName, RootCertStore, x509::CertSigner,
    x509::Certificate, x509::DistinguishedName as Name, x509::Extension, x509::GeneralName as San,
    x509::KeyUsageBit, x509::KeyUsageBits as Ku, x509::Time, x509::extension::*, x509::oid,
};

fn validity() -> straumr_pki::x509::Validity {
    let dates = straumr_test_support::FIXTURE;
    straumr_pki::x509::Validity::new(
        Time::from_unix(dates.from()),
        Time::from_unix(dates.until()),
    )
    .unwrap()
}
fn now() -> Time {
    Time::from_unix(straumr_test_support::UnixValidity::CHECK_AT)
}
fn rng(label: &[u8]) -> FixtureDrbg<straumr_crypto::hash::Sha256> {
    FixtureDrbg::new(label, b"pki").unwrap()
}
fn key(label: &[u8]) -> EcdsaPrivateKey {
    EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng(label)).unwrap()
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
#[path = "pki/installed.rs"]
mod installed;
#[path = "pki/signing.rs"]
mod signing;

// This graph varies the encoding of the intermediate for an OpenSSL comparison.
// A builder limited to issuable certificates cannot express the invalid rows.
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
                    basic_constraints(straumr_pki::x509::DeclaredRole::Ca {
                        path_len: Some(straumr_pki::x509::CertificateCount(1)),
                    }),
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
                straumr_pki::x509::DeclaredRole::Ca { path_len: None },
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
                    basic_constraints(straumr_pki::x509::DeclaredRole::EndEntity),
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
            straumr_pki::x509::DeclaredRole::Ca { path_len: None }
        } else {
            straumr_pki::x509::DeclaredRole::EndEntity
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
                    straumr_pki::x509::DeclaredRole::Ca { path_len: None },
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
    let wrong = straumr_pki::x509::Error::Ec(straumr_crypto::ec::VerificationFailed);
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
                name_constraints(straumr_pki::x509::ConstraintSet {
                    permitted: &[straumr_pki::x509::Subtree::Dns(
                        straumr_pki::x509::DnsBase::parse("elsewhere.example").unwrap(),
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
                &row.time.unix_second().get().to_string(),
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
            straumr_pki::x509::DeclaredRole::Ca { path_len: None },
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
