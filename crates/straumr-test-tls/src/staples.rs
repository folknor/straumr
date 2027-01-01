//! The chain, responses and client used for live and recorded OpenSSL stapling.
use straumr_crypto::ec::EcdsaPrivateKey;
use straumr_pki::{
    RootCertStore,
    issue::{Issuer, Profile},
    x509::Certificate,
};
use straumr_test_wire::replay::Inputs;
use straumr_tls::{
    TlsStream,
    tls::{ClientConfig, ClientPolicy, Connection, Error, ProtocolVersion::TLSv1_3, RootTrust},
};

pub const INPUTS: Inputs<'static> = Inputs {
    case: "tls.openssl_staples_for_the_whole_chain",
    entropy: "HMAC-DRBG SHA256 seed staples, nonce client",
    clock: "2030-06-01T00:00:00Z fixed",
    signer: "no client signer, P256 chain seed staples nonce keys, OpenSSL server nonce",
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Revoked {
    Leaf,
    Issuer,
}

pub struct Chain {
    pub leaf: Certificate,
    pub middle: Certificate,
    pub leaf_key: EcdsaPrivateKey,
    pub staples: [Vec<u8>; 2],
    roots: RootCertStore,
    revoked: Option<usize>,
}

impl Chain {
    pub fn new(revoked: Option<Revoked>) -> Self {
        use straumr_crypto::ec::CurveId;
        use straumr_crypto::keys::AnyPublicKey;

        use straumr_pki::x509::{
            CertSigner, DistinguishedName, Extension, GeneralName, OcspCertStatus, Time, extension,
        };

        let mut rng = straumr_test_crypto::drbg(b"staples", b"keys");
        let mut key = || EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let (root_key, middle_key, leaf_key) = (key(), key(), key());
        let [root_signer, middle_signer, leaf_signer] =
            [&root_key, &middle_key, &leaf_key].map(CertSigner::Ecdsa);
        let root_name = DistinguishedName::common_name("stapling root");
        let middle_name = DistinguishedName::common_name("stapling middle");
        let leaf_name = DistinguishedName::common_name("localhost");
        let validity = crate::validity();
        let until = validity.not_after();
        let root = Issuer::self_signed(
            root_signer,
            Profile::new(
                &root_name,
                &root_signer.public_key(),
                &validity,
                1,
                straumr_pki::x509::DeclaredRole::Ca { path_len: None },
            ),
        )
        .unwrap();
        let issue = |signer: &CertSigner<'_>,
                     issuer: &Certificate,
                     name: &DistinguishedName,
                     public: &AnyPublicKey,
                     serial,
                     extensions: &[Extension]| {
            Issuer::from_certificate(issuer, *signer)
                .unwrap()
                .issue(Profile::from_extensions(
                    name, public, &validity, serial, extensions,
                ))
                .unwrap()
        };
        let middle = issue(
            &root_signer,
            &root,
            &middle_name,
            &middle_signer.public_key(),
            2,
            &[extension::basic_constraints(
                straumr_pki::x509::DeclaredRole::Ca { path_len: None },
            )],
        );
        let leaf = issue(
            &middle_signer,
            &middle,
            &leaf_name,
            &leaf_signer.public_key(),
            3,
            &[
                extension::basic_constraints(straumr_pki::x509::DeclaredRole::EndEntity),
                extension::subject_alt_name(&[GeneralName::dns("localhost").unwrap()]).unwrap(),
            ],
        );
        let response =
            |cert: &Certificate, issuer: &Certificate, signer: &CertSigner<'_>, revoked| {
                let from = Time::utc_checked(2025, 1, 1, 0, 0, 0).expect("valid fixture date");
                let until = Some(until);
                let status = if revoked {
                    OcspCertStatus::Revoked {
                        revocation_time: from,
                        reason: None,
                    }
                } else {
                    OcspCertStatus::Good
                };
                let signed = Issuer::from_certificate(issuer, *signer)
                    .unwrap()
                    .ocsp(cert, status, from, until)
                    .unwrap()
                    .sign()
                    .unwrap();
                signed.to_der().to_vec()
            };

        let mut roots = RootCertStore::new();
        roots.add_der(root.to_der()).unwrap();
        let staples = [
            response(
                &leaf,
                &middle,
                &middle_signer,
                revoked == Some(Revoked::Leaf),
            ),
            response(
                &middle,
                &root,
                &root_signer,
                revoked == Some(Revoked::Issuer),
            ),
        ];
        Self {
            leaf,
            middle,
            leaf_key,
            roots,
            staples,
            revoked: revoked.map(|which| match which {
                Revoked::Leaf => 0,
                Revoked::Issuer => 1,
            }),
        }
    }

    pub fn check(&self, socket: impl std::io::Read + std::io::Write) {
        let config = ClientConfig::builder(
            ClientPolicy::public().versions(&[TLSv1_3]),
            RootTrust::new(self.roots.clone())
                .unwrap()
                .verification_time(crate::party::now()),
        )
        .server_name("localhost")
        .rng(crate::party::entropy(b"staples", b"client"))
        .build()
        .unwrap();
        let handshake = TlsStream::new(socket, Connection::client(&config).unwrap());
        if let Some(index) = self.revoked {
            let error = handshake.expect_err("a revoked certificate");
            let cause = error.get_ref().and_then(|e| e.downcast_ref::<Error>());
            let refusal = cause.and_then(Error::certificate);
            let refusal = refusal.unwrap_or_else(|| panic!("{error:?}"));
            assert_eq!(refusal.reason(), &straumr_pki::CertificateReason::Revoked);
            let at = Some(index);
            assert_eq!(
                (
                    refusal.position().map(|i| i.0),
                    refusal.ocsp_position().map(|i| i.0)
                ),
                (at, at)
            );
        } else {
            let tls = handshake.unwrap();
            for (index, staple) in self.staples.iter().enumerate() {
                assert_eq!(
                    tls.connection()
                        .peer_ocsp_response(straumr_pki::OcspIndex(index)),
                    Some(&staple[..])
                );
            }
        }
    }
}
