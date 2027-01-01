//! Generated chains shared by the offline policy tests and the live OpenSSL comparison.
#![forbid(unsafe_code)]

use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
use straumr_pki::issue::{Issuer, Profile};
use straumr_pki::{
    CertificatePolicy, CertificateReason, NameForm, ReferenceName, RootCertStore, x509::CertSigner,
    x509::Certificate, x509::DistinguishedName as Name, x509::Extension, x509::GeneralName as San,
    x509::KeyUsageBit, x509::KeyUsageBits as Ku, x509::Time, x509::extension::*, x509::oid,
};
use straumr_test_crypto::FixtureDrbg;

pub fn validity() -> straumr_pki::x509::Validity {
    let dates = straumr_test_support::FIXTURE;
    straumr_pki::x509::Validity::new(
        Time::from_unix(dates.from()),
        Time::from_unix(dates.until()),
    )
    .unwrap()
}
pub fn now() -> Time {
    Time::from_unix(straumr_test_support::FIXTURE.at())
}
pub fn rng(label: &[u8]) -> FixtureDrbg<straumr_crypto::hash::Sha256> {
    FixtureDrbg::new(label, b"pki").unwrap()
}
fn key(label: &[u8]) -> EcdsaPrivateKey {
    EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng(label)).unwrap()
}

// This graph varies the encoding of the intermediate for an OpenSSL comparison.
// A builder limited to issuable certificates cannot express the invalid rows.
pub struct Graph {
    pub root: Certificate,
    pub issuer: EcdsaPrivateKey,
    pub leaf: Certificate,
    ca: EcdsaPrivateKey,
}
impl Graph {
    pub fn fixture() -> Self {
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
    pub fn intermediate(&self, ca: bool, usage: Option<Ku>, extra: Vec<Extension>) -> Certificate {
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
    pub fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::new();
        roots.add_der(self.root.to_der()).unwrap();
        roots
    }
}

/// OpenSSL verification error number and certificate depth from the leaf.
pub type Fault = (u32, u32);

/// One chain that both verifiers judge.
pub struct Row {
    pub what: &'static str,
    pub intermediate: Certificate,
    pub leaf: Certificate,
    pub host: &'static str,
    pub time: Time,
    /// `None` if both accept it.
    pub refusal: Option<Refusal>,
}

/// Why both refuse a chain. Without the reasons, a mistake in the chain or in the call would pass
/// for the refusal that the row is about.
pub struct Refusal {
    reason: CertificateReason,
    position: usize,
    /// What OpenSSL has to name.
    pub openssl: Fault,
    /// What it may name as well.
    pub besides: &'static [Fault],
}

impl Graph {
    pub fn differential_rows(&self) -> [Row; 9] {
        use CertificateReason::*;
        let issuing = |extra| self.intermediate(true, Some(Ku::KEY_CERT_SIGN), extra);
        let sound = |what, refusal| Row {
            what,
            intermediate: issuing(vec![]),
            leaf: self.leaf.clone(),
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
        let mut broken = self.leaf.to_der().to_vec();
        *broken.last_mut().unwrap() ^= 1;
        let unknown = straumr_crypto::oid!(1, 2, 3, 4);
        let wrong = straumr_pki::x509::Error::Ec(straumr_crypto::ec::VerificationFailed);
        [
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
                intermediate: self.intermediate(false, None, vec![]),
                ..refused(
                    "an issuer that is no CA",
                    candidate(NotCa),
                    1,
                    (79, 1),
                    &[(26, 1)],
                )
            },
            Row {
                intermediate: self.intermediate(true, Some(Ku::DIGITAL_SIGNATURE), vec![]),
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
}
impl Row {
    /// Require the exact policy decision, including the failing certificate.
    pub fn check(&self, graph: &Graph) {
        let what = self.what;
        let ours = CertificatePolicy::new(graph.roots()).verify_server_chain(
            &[
                self.leaf.to_der().to_vec(),
                self.intermediate.to_der().to_vec(),
            ],
            &ReferenceName::parse(self.host).unwrap(),
            &self.time,
        );
        match &self.refusal {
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
    }
}
