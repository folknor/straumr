use super::*;

/// A CRL the server staples is never thrown away unread: one that cannot be
/// read fails the built-in check and a verifier's own policy alike, for the
/// reason it was refused, whatever else would have sufficed. Every other fault
/// is reported first.
#[test]
fn an_unreadable_stapled_crl_is_refused() {
    use crate::x509::{CrlError, Fault as Rule};
    let s = Stapling::new(b"unreadable-crl-ca");
    let garbage = vec![0x30, 0x00];
    // The outer algorithm is no longer the inner one: the last arc of
    // ecdsa-with-SHA256 becomes ecdsa-with-SHA384.
    let mut mismatched = s.crl(9);
    let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let outer = mismatched.windows(8).rposition(|w| w == oid).unwrap();
    mismatched[outer + 7] = 0x03;
    // The cRLNumber extension, 1, gives way to one of the same length: an
    // issuingDistributionPoint (2.5.29.28) or a critical 2.5.29.99.
    let instead_of_number = |with: [u8; 10]| {
        let mut crl = s.crl(9);
        let number = [0x06, 0x03, 0x55, 0x1d, 0x14, 0x04, 0x03, 0x02, 0x01, 0x01];
        let at = crl.windows(10).position(|w| w == number).unwrap();
        crl[at..at + 10].copy_from_slice(&with);
        crl
    };
    // Leave both identifiers identical but give a non-RSA algorithm
    // forbidden NULL parameters. Structure remains inspectable.
    let mut invalid_algorithm = s.crl(9);
    for at in (2..=invalid_algorithm.len() - oid.len()).rev() {
        if invalid_algorithm[at..].starts_with(&oid) {
            invalid_algorithm[at - 1] = 6;
            invalid_algorithm[at + 6..at + 8].copy_from_slice(&[5, 0]);
        }
    }
    let missing = instead_of_number([6, 3, 0x55, 0x1d, 0x63, 4, 3, 2, 1, 1]);
    let invalid = instead_of_number([6, 3, 0x55, 0x1d, 0x14, 4, 3, 2, 1, 0xff]);
    for (index, der) in [missing, invalid, invalid_algorithm]
        .into_iter()
        .enumerate()
    {
        use crate::tls::{CrlLimits, CrlRefreshError};
        let inspected = crate::x509::CrlInspection::from_der(der.clone()).unwrap();
        let cause = inspected.check_admission().unwrap_err();
        assert!(matches!(
            (index, &cause),
            (0, CrlError::MissingNumber)
                | (1, CrlError::InvalidNumber(_))
                | (2, CrlError::InvalidAlgorithm(_))
        ));
        let own = Identity::new(vec![s.leaf.clone()], s.key.clone()).unwrap();
        assert_eq!(
            ServerIdentity::new(own).stapled_crl(der.clone()).err(),
            Some(crate::tls::ConfigError::StapledCrl(cause.clone()))
        );
        let mut store = store_of(s.crl(9));
        let limits = CrlLimits {
            lists: 2,
            bytes: 4096,
            budget: crate::x509::ParseBudget::STANDARD,
        };
        assert_eq!(
            store.refresh([s.crl(7), der.clone()], limits, |_, _| true),
            Err(CrlRefreshError::List {
                index: crate::tls::CrlInputIndex(1),
                cause
            })
        );
        assert_eq!(store.len(), 1);
        let server = s.server(Some(der));
        assert!(connect(s.client().crls(store), &server).0.is_ok());
    }
    let scoped = instead_of_number([0x06, 0x03, 0x55, 0x1d, 0x1c, 0x04, 0x03, 0x30, 0x01, 0x00]);
    let critical = instead_of_number([0x06, 0x03, 0x55, 0x1d, 0x63, 0x01, 0x01, 0xff, 0x04, 0x00]);
    let extension = |refusal: &CrlError, last: u8| {
        matches!(
            refusal,
            CrlError::UnsupportedExtension(e) if e.oid().body() == [0x55, 29, last]
        )
    };

    // The nextUpdate goes from after the thisUpdate, of 2030, to before it.
    let mut inverted = {
        let from = Time::utc(2030, 1, 1, 0, 0, 0);
        let until = Time::utc(2031, 1, 1, 0, 0, 0);
        s.signed(crate::x509::CrlFixture::new(&s.ca.ca_name, 1.into(), from, until).unwrap())
    };
    let next = inverted.windows(13).position(|w| w == b"310101000000Z");
    inverted[next.unwrap()..][..2].copy_from_slice(b"29");
    let unsigned = {
        use straumr_crypto::der::{Reader, encode_bit_string, encode_sequence};
        let crl = s.crl(9);
        let mut parts = Reader::only_sequence(&crl).unwrap();
        let mut body = parts.read_element().unwrap().encoded().to_vec();
        body.extend_from_slice(parts.read_element().unwrap().encoded());
        body.extend_from_slice(&encode_bit_string(&[]));
        encode_sequence(&body)
    };
    let malformed = |fault| CrlError::Invalid(crate::x509::Error::Malformed(fault));

    let reasons: [&dyn Fn(&CrlError) -> bool; 6] = [
        &|refusal| matches!(refusal, CrlError::Invalid(_)),
        &|refusal| *refusal == malformed(Rule::CrlWindow),
        &|refusal| *refusal == malformed(Rule::EmptySignature),
        &|refusal| *refusal == CrlError::AlgorithmMismatch,
        &|refusal| extension(refusal, 28),
        &|refusal| extension(refusal, 99),
    ];
    let crls = [
        garbage.clone(),
        inverted,
        unsigned,
        mismatched,
        scoped,
        critical,
    ];
    for (crl, reason) in crls.into_iter().zip(reasons) {
        let refusal = crate::tls::pki::StapledCrl::from_der(&crl).err().unwrap();
        assert!(reason(&refusal), "{refusal:?}");
        let expected = Error::from(Fault::from(Reason::StapledCrl(refusal.clone())));
        assert_eq!(expected.alert(), AlertDescription::BadCertificate);
        let server = s.server(Some(crl.clone()));
        let usable = store_of(s.crl(9));
        for client in [s.client(), s.pinned(), s.client().crls(usable)] {
            let (result, client) = connect(client, &server);
            assert_eq!(result, Err(expected.clone()));
            assert!(!client.is_handshake_complete());
        }

        // With verification off it is there to be looked at, and refused by
        // the policy a verifier brings.
        let unchecked = || {
            unverifying_client(V13, V13)
                .verification_time(now())
                .request_stapled_crl(true)
        };
        assert_eq!(connect(unchecked(), &server).0, Ok(()));
        let delegate = Delegate::new(crate::tls::CertificatePolicy::new(s.ca.roots()));
        let verifier = std::sync::Arc::<Delegate>::clone(&delegate);
        let (result, _) = connect(unchecked().certificate_verifier(verifier), &server);
        assert_eq!(result, Err(expected.clone()));
        assert_eq!(delegate.verdict(), Some(Err(expected)));

        // No server is given it.
        let own = Identity::new(vec![s.leaf.clone()], s.key.clone()).unwrap();
        assert_eq!(
            ServerIdentity::new(own).stapled_crl(crl).err(),
            Some(crate::tls::ConfigError::StapledCrl(refusal))
        );
    }

    let server = s.server(Some(garbage.clone()));
    for (client, expected) in [
        (
            verifying_client(V13, V13, CaFixture::new(b"stranger-ca").roots()),
            refused(Reason::UnknownIssuer),
        ),
        (
            s.client().server_name("other.example"),
            refused(Reason::NameMismatch),
        ),
        (
            s.client().crls(s.ca.crl_revoking(70)),
            refused(Reason::Revoked),
        ),
    ] {
        let (result, _) = connect(client.request_stapled_crl(true), &server);
        assert_eq!(result, Err(expected));
    }
    let server = s.server(Some(garbage)).to_builder();
    let server = server.staple(|own| own.stapled_ocsp_response(s.ca.ocsp(&s.leaf, true)));
    let server = server.build().unwrap();
    assert_eq!(
        why(connect(s.client(), &server).0),
        why_err(stapled(
            Reason::Revoked,
            crate::tls::ChainIndex(0),
            crate::tls::OcspIndex(0)
        ))
    );
}

/// A server gains nothing by a list without a nextUpdate: it can only speak
/// against the leaf, and a list of the client's own has to vouch for it.
#[test]
fn an_undated_stapled_crl_vouches_for_nobody() {
    let s = Stapling::new(b"undated-crl-ca");
    let undetermined = || {
        Fault::positioned(Reason::RevocationUndetermined, crate::tls::ChainIndex(0)).with_skips([(
            straumr_pki::model::PkiCrl::Stapled,
            straumr_pki::model::CrlRejection::MissingNextUpdate,
        )])
    };
    let revoked = || Fault::positioned(Reason::Revoked, crate::tls::ChainIndex(0));
    for (stapled, own, expected) in [
        (s.undated_crl(9), None, Some(undetermined())),
        (s.undated_crl(9), Some(s.crl(9)), None),
        (s.undated_crl(70), Some(s.crl(9)), Some(revoked())),
        (s.crl(9), Some(s.undated_crl(9)), None),
        (s.crl(9), Some(s.undated_crl(70)), Some(revoked())),
    ] {
        let server = s.server(Some(stapled));
        let client = match own {
            Some(crl) => s.client().crls(store_of(crl)),
            None => s.client(),
        };
        let (result, _) = connect(client, &server);
        assert_eq!(result.err().map(why_err), expected);
    }
}

/// The CRL is stapled for a client that asks and for no other, survives a
/// HelloRetryRequest, and costs a TLS 1.2 fallback nothing.
#[test]
fn a_crl_is_stapled_on_request_only() {
    use crate::tls::NamedGroup::{Secp384r1, X25519};
    /// Accepts, and keeps the CRL it was shown.
    #[derive(Default)]
    struct Seen(std::sync::Mutex<Option<Option<Vec<u8>>>>);
    impl crate::tls::CertificateVerifier for Seen {
        #[expect(
            clippy::unwrap_in_result,
            reason = "A poisoned fixture lock must fail the test"
        )]
        fn verify(
            &self,
            peer: &crate::tls::PeerCertificates<'_>,
        ) -> Result<(), crate::tls::VerifierError> {
            *self.0.lock().unwrap() = Some(peer.stapled_crl().map(<[u8]>::to_vec));
            Ok(())
        }
    }
    let s = Stapling::new(b"request-crl-ca");
    let crl = s.crl(9);
    let server = s.server(Some(crl.clone()));
    let taking = |group| {
        let builder = server.to_builder().policy(|p| p.with_groups(&[group]));
        builder.build().unwrap()
    };
    // The client has a key for the first and none for the second.
    let (direct, retrying) = (taking(Secp384r1), taking(X25519));
    for (server, retried) in [(&direct, false), (&retrying, true)] {
        for ask in [true, false] {
            let seen = std::sync::Arc::new(Seen::default());
            let client = s
                .client()
                .request_stapled_crl(ask)
                .certificate_verifier(std::sync::Arc::<Seen>::clone(&seen));
            let (result, client) = connect(client, server);
            assert_eq!(result, Ok(()));
            assert_eq!(client.hello_retry_request_used(), retried);
            let shown = seen.0.lock().unwrap().take().unwrap();
            assert_eq!(shown, ask.then(|| crl.clone()), "{retried}");
        }
    }

    let tls12 = ProtocolVersion::TLSv1_2;
    let old = server
        .to_builder()
        .identity(server.identity().clone().without_crl())
        .policy(|p| p.versions(&[tls12]))
        .build()
        .unwrap();
    let spanning = || verifying_client(tls12, V13, s.ca.roots()).request_stapled_crl(true);
    let (result, client) = connect(spanning(), &old);
    assert_eq!(result, Ok(()));
    assert_eq!(client.negotiated_version(), Some(tls12));
}

/// What is said about staples before there is a client: the size of the extension block to
/// the byte, and no request beside a platform verifier unless TLS 1.2 is all
/// there is.
#[test]
fn staples_are_checked_before_there_is_a_client() {
    use crate::tls::ConfigError;
    use crate::tls::codec::extension::check_staples;
    struct Platform;
    impl crate::tls::CertificateVerifier for Platform {
        fn verify(
            &self,
            _: &crate::tls::PeerCertificates<'_>,
        ) -> Result<(), crate::tls::VerifierError> {
            Ok(())
        }
    }
    let der = vec![0u8; 65535];
    let fits = |ocsp: Option<usize>, crl: Option<usize>| {
        check_staples(ocsp.map(|n| &der[..n]), crl.map(|n| &der[..n])).is_ok()
    };
    assert!(fits(None, None));
    assert!(fits(None, Some(65531)) && !fits(None, Some(65532)));
    assert!(fits(Some(65527), None) && !fits(Some(65528), None));
    assert!(fits(Some(5000), Some(60523)) && !fits(Some(5000), Some(60524)));

    let s = Stapling::new(b"build-crl-ca");
    let tls12 = ProtocolVersion::TLSv1_2;
    let server = |max| server_builder(tls12, max, vec![s.leaf.clone()], s.key.clone());
    let large = |size| {
        Some(ConfigError::StaplesTooLarge {
            size,
            maximum: 65535,
        })
    };
    let own = || ServerIdentity::new(Identity::new(vec![s.leaf.clone()], s.key.clone()).unwrap());
    // Its size comes first: this is no CRL either.
    assert_eq!(own().stapled_crl(der.clone()).err(), large(65539));
    let ocsp = |max| {
        let own = own().with_ocsp_size(der.len());
        server(max).identity(own).build()
    };
    assert_eq!(ocsp(V13).err(), large(65543));
    // A message of its own there, with a longer length.
    ocsp(tls12).unwrap();
    // Each fits, and both do not. TLS 1.2 alone does not send the CRL.
    let crl = s.crl(9);
    let both = |max, ocsp: usize| {
        let own = own().stapled_crl(crl.clone()).unwrap();
        let own = own.with_ocsp_size(ocsp);
        server(max).identity(own).build().err()
    };
    assert_eq!(both(V13, 5000), None);
    assert_eq!(both(V13, 65527), large(65539 + crl.len()));
    let boundary = 65535 - 12 - crl.len();
    assert_eq!(both(V13, boundary), None);
    assert_eq!(both(V13, boundary + 1), large(65536));
    let paired = own().stapled_crl(crl.clone()).unwrap().with_ocsp_size(500);
    let no_status = paired.clone().without_ocsp_response();
    assert_eq!(no_status.crl(), Some(crl.as_slice()));
    assert!(no_status.ocsp_response().is_none());
    let no_crl = paired.clone().without_crl();
    assert_eq!(no_crl.ocsp_response(), paired.ocsp_response());
    assert!(no_crl.crl().is_none());
    assert_eq!(both(tls12, 65527), Some(ConfigError::CrlWithoutTls13));
    // One that vouches for nobody.
    let undated = own().stapled_crl(s.undated_crl(9)).err();
    assert_eq!(undated, Some(ConfigError::StapledCrlUndated));

    let platform = |max| {
        ClientConfig::builder(
            ClientPolicy::public(),
            Trust::platform_verifier(std::sync::Arc::new(Platform)),
        )
        .policy(|p| p.between(tls12, max))
        .server_name(HOST)
        .request_stapled_crl(true)
        .build()
    };
    assert_eq!(platform(tls12).err(), Some(ConfigError::CrlWithoutTls13));
    assert_eq!(
        platform(V13).err(),
        Some(ConfigError::PlatformVerifierConflict(
            crate::tls::PlatformConflict::Tls13StapledCrl
        ))
    );
}
