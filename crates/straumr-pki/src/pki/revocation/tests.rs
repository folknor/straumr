use super::*;
use crate::model::CrlRejection as Skip;
use crate::pki::search::{ChainPurpose, Verifier};
use crate::pki::test_support::*;
use crate::refusal::expect::*;
use crate::x509::oid;
use crate::x509::{Certificate, DistinguishedName, Time};
use straumr_crypto::algorithm_oid;
use straumr_test_crypto::{rsa_test_key_a, rsa_test_key_b};

fn unknown_status(cause: Skip, count: usize) -> Fault {
    Fault::at(Reason::RevocationUndetermined, crate::ChainIndex(0)).with_skips((0..count).map(
        |i| {
            (
                crate::model::PkiCrl::Configured(crate::model::CrlIndex(i)),
                cause,
            )
        },
    ))
}

/// A CRL signed by the CA that revokes the leaf serial → chain
/// validation refuses the leaf; a sibling leaf with a different serial
/// validates normally.
#[test]
fn crl_revokes_leaf_serial() {
    use crate::issue::fixtures::CrlFixture;
    use crate::pki::CrlStore;
    use crate::x509::CertSigner;
    let ca_key = rsa_test_key_a();
    let leaf_key = rsa_test_key_b();
    let ca_name = DistinguishedName::common_name("CRL Test CA");

    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let leaf_revoked = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        crate::issue::Profile::new(
            &DistinguishedName::common_name("revoked.example"),
            &straumr_crypto::keys::AnyPublicKey::Rsa((leaf_key.public_key()).clone()),
            &validity(),
            42,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();
    let leaf_ok = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        crate::issue::Profile::new(
            &DistinguishedName::common_name("ok.example"),
            &straumr_crypto::keys::AnyPublicKey::Rsa((leaf_key.public_key()).clone()),
            &validity(),
            43,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();

    // Build a CRL that revokes serial 42.
    let signer_key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&signer_key);
    let mut b = CrlFixture::new(
        &ca_name,
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap();
    b.revoke(
        crate::x509::SerialNumber::from_magnitude(&[42]),
        Time::utc(2026, 1, 2, 0, 0, 0),
        None,
    );
    let crl = b.sign(&signer).unwrap();
    let mut crls = CrlStore::new();
    crls.add_der(crl.to_der().to_vec()).unwrap();

    // The OK leaf still validates.
    let chain = [leaf_ok.to_der().to_vec()];
    let verified = Verifier::new(
        &store,
        &crls,
        &Time::fixture(),
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&chain)
    .unwrap();
    assert_eq!(verified.path.anchor, root.fingerprint());
    assert_eq!(verified.path.crl_checked, 1);
    // The revoked leaf is rejected.
    assert_eq!(
        why(Verifier::new(
            &store,
            &crls,
            &Time::fixture(),
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[leaf_revoked.to_der().to_vec()])),
        Fault::at(Reason::Revoked, crate::ChainIndex(0))
    );
    // With an empty CRL store the revoked leaf would have passed (sanity
    // check that we're testing the CRL path, not a different bug).
    Verifier::new(
        &store,
        &CrlStore::new(),
        &Time::fixture(),
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&[leaf_revoked.to_der().to_vec()])
    .unwrap();
}

/// A numberless list is refused at configuration and skipped as a peer
/// staple. A number wider than anybody may issue counts in full.
#[test]
fn a_crl_counts_by_its_number() {
    use crate::model::CrlRejection;
    use crate::pki::{CrlStore, StapledCrl};
    use crate::telemetry::Event;
    use crate::x509::{
        CertSigner, CertificateRevocationList, CrlError, CrlNumber, Error, Extension,
    };
    use alloc::vec::Vec;
    use straumr_crypto::der::{
        self, encode_bit_string, encode_context, encode_integer, encode_sequence, encode_tlv, tag,
    };
    use straumr_test_support::observed_as;
    let ca_key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&ca_key);
    let ca_name = DistinguishedName::common_name("CRL Test CA");
    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let leaf = |serial: u64| {
        let name = DistinguishedName::common_name("leaf.example");
        let key = rsa_test_key_b();
        Certificate::fixture(
            &crate::x509::CertSigner::Rsa(&ca_key),
            &ca_name,
            crate::issue::Profile::new(
                &name,
                &straumr_crypto::keys::AnyPublicKey::Rsa((key.public_key()).clone()),
                &validity(),
                serial,
                crate::x509::DeclaredRole::EndEntity,
            )
            .fixture_names(&[]),
        )
        .unwrap()
        .to_der()
        .to_vec()
    };
    let (listed, unlisted) = ([leaf(42)], [leaf(43)]);
    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    // It lists 42, and is signed as it is, whatever its number.
    let list = |number: Option<&[u8]>, spoiled: bool| {
        let algorithm = signer.algorithm_identifier();
        let date = |year| {
            Time::utc(year, 1, 1, 0, 0, 0)
                .to_der_choice(crate::x509::fault::TimeField::Time)
                .unwrap()
        };
        let entry = encode_sequence(&[encode_integer(&[42]), date(2026)].concat());
        let mut tbs = [
            encode_integer(&[1]),
            algorithm.clone(),
            ca_name.to_der(),
            date(2026),
            date(2030),
            encode_sequence(&entry),
        ]
        .concat();
        if let Some(number) = number {
            let extension = Extension {
                oid: oid::CRL_NUMBER.into(),
                critical: false,
                value: number.to_vec(),
            };
            tbs.extend(encode_context::<0>(&encode_sequence(&extension.to_der())));
        }
        let tbs = encode_sequence(&tbs);
        let mut signature = signer.sign(&tbs).unwrap();
        signature[9] ^= u8::from(spoiled);
        let der = encode_sequence(&[tbs, algorithm, encode_bit_string(&signature)].concat());
        crate::x509::CrlInspection::from_der(der).unwrap()
    };
    let verify = |crl: &CertificateRevocationList, chain: &[Vec<u8>]| {
        let mut crls = CrlStore::new();
        crls.add(crl.clone()).unwrap();
        let (policy, time) = (policy(), &now);
        let search = Verifier::new(&store, &crls, time, &policy, ChainPurpose::Server);
        let (verdict, events) =
            observed_as::<crate::telemetry::Event, _>(|| search.verify(chain).err());
        let skipped = events.into_iter().filter_map(|event| match event {
            Event::PkiCrlSkipped { cause, .. } => Some(cause),
            _ => None,
        });
        (verdict, skipped.collect::<Vec<_>>())
    };

    // 21 octets of magnitude, and 22 with the sign pad.
    let mut wide = [0xab; 21];
    wide[20] = 1;
    let number = encode_integer(&wide);
    let good = list(Some(&number), false).into_list().unwrap();
    assert_eq!(good.crl_number(), Some(&CrlNumber::from_magnitude(&wide)));
    assert_eq!(good.crl_number().unwrap().magnitude(), wide);
    assert_eq!(verify(&good, &unlisted), (None, vec![]));
    let revoked = Some(Fault::at(Reason::Revoked, crate::ChainIndex(0)));
    assert_eq!(verify(&good, &listed), (revoked, vec![]));
    let forged = list(Some(&number), true).into_list().unwrap();
    let skipped = vec![CrlRejection::InvalidSignature];
    assert_eq!(
        verify(&forged, &unlisted),
        (Some(unknown_status(Skip::InvalidSignature, 1)), skipped)
    );

    // A current, numbered list signed by a namesake with a different
    // kind of key gives the same diagnostic as a spoiled signature.
    let ml = straumr_crypto::mldsa::MlDsaPrivateKey::from_seed(
        straumr_crypto::mldsa::ParameterSet::MlDsa44,
        &[7; 32],
    );
    let end = Time::utc(2099, 1, 1, 0, 0, 0);
    let namesake = crate::issue::fixtures::CrlFixture::new(&ca_name, 3.into(), now, end)
        .unwrap()
        .sign(&CertSigner::MlDsa(&ml))
        .unwrap();
    assert_eq!(
        verify(&namesake, &unlisted),
        (
            Some(unknown_status(Skip::InvalidSignature, 1)),
            vec![CrlRejection::InvalidSignature]
        )
    );

    let clean = crate::issue::fixtures::CrlFixture::new(&ca_name, 2.into(), now, now)
        .unwrap()
        .sign(&signer)
        .unwrap();
    let integer = |body: &[u8]| encode_tlv(tag::Tag::INTEGER, body);
    let octets = encode_tlv(tag::Tag::OCTET_STRING, &[1]);
    let malformed = |fault| der::Error::At {
        position: 0,
        expected: Some(tag::INTEGER),
        fault,
    };
    for (number, error) in [
        (None, None),
        (
            Some(integer(&[0x80])),
            Some(malformed(der::Fault::NegativeInteger)),
        ),
        (
            Some(integer(&[0, 0x7f])),
            Some(malformed(der::Fault::NonMinimalInteger)),
        ),
        (
            Some(integer(&[])),
            Some(malformed(der::Fault::EmptyInteger)),
        ),
        (
            Some([integer(&[1]), vec![5, 0]].concat()),
            Some(der::Error::TrailingData),
        ),
        (
            Some(octets),
            Some(der::Error::UnexpectedTag {
                expected: tag::INTEGER,
                found: tag::OCTET_STRING,
            }),
        ),
    ] {
        let crl = list(number.as_deref(), false);
        let expected = error.map_or(Ok(None), |error| Err(Error::Der(error)));
        assert_eq!(crl.crl_number(), expected);
        let cause = error.map_or(CrlError::MissingNumber, |e| {
            CrlError::InvalidNumber(Error::Der(e))
        });
        let refused = cause;
        let mut crls = CrlStore::new();
        assert_eq!(
            crl.clone().into_list().and_then(|list| crls.add(list)),
            Err(refused.clone())
        );
        assert_eq!(crls.add_der(crl.to_der().to_vec()), Err(refused.clone()));
        assert_eq!(crls.add_pem(&crl.to_pem()), Err(refused.clone()));
        let bundle = crls.add_all_pem(&crl.to_pem()).unwrap_err();
        assert_eq!(
            bundle.skipped,
            [crate::SkippedPem {
                index: crate::PemIndex(0),
                reason: refused.clone()
            }]
        );
        assert!(crls.is_empty());

        let staple = StapledCrl::from_der(crl.to_der()).unwrap();
        for chain in [&unlisted, &listed] {
            let policy = policy();
            let search = Verifier::new(&store, &crls, &now, &policy, ChainPurpose::Server)
                .with_stapled_crl(Some(&staple));
            let expected = Fault::at(Reason::RevocationUndetermined, crate::ChainIndex(0))
                .with_skips([(crate::model::PkiCrl::Stapled, Skip::MissingOrInvalidNumber)]);
            let (verdict, events) =
                observed_as::<crate::telemetry::Event, _>(|| search.verify(chain).err());
            assert_eq!(verdict, Some(expected));
            let skipped = events.into_iter().filter_map(|event| match event {
                Event::PkiCrlSkipped { cause, .. } => Some(cause),
                _ => None,
            });
            assert!(skipped.eq([Skip::MissingOrInvalidNumber]));
        }

        // An otherwise usable list must not mask a configuration error.
        let pem = alloc::format!("{}\n{}", clean.to_pem(), crl.to_pem());
        let report = crls.add_all_pem(&pem).unwrap();
        assert_eq!((report.accepted, report.loaded), (1, 1));
        assert_eq!(
            report.skipped,
            [crate::SkippedPem {
                index: crate::PemIndex(1),
                reason: refused.clone()
            }]
        );
        assert_eq!(
            crl.into_list().and_then(|list| crls.add(list)),
            Err(refused)
        );
        assert!(crls.iter().eq([&clean]));
        let policy = policy();
        Verifier::new(&store, &crls, &now, &policy, ChainPurpose::Server)
            .with_stapled_crl(Some(&staple))
            .verify(&listed)
            .unwrap();
    }
}

/// A CRL counts for the certificates of its issuer however it spells that
/// name (RFC 5280 §7.1), and has to be signed by it all the same.
#[test]
fn a_crl_counts_however_it_spells_its_issuer() {
    use crate::issue::fixtures::CrlFixture;
    use crate::pki::CrlStore;
    use crate::x509::CertSigner;
    let (ca_key, other_key) = (rsa_test_key_a(), rsa_test_key_b());
    let ca_name = DistinguishedName::common_name("CRL Test CA");
    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        crate::issue::Profile::new(
            &DistinguishedName::common_name("leaf.example"),
            &straumr_crypto::keys::AnyPublicKey::Rsa((other_key.public_key()).clone()),
            &validity(),
            42,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();
    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let chain = [leaf.to_der().to_vec()];
    let now = Time::fixture();
    let policy = policy();
    let (ca, other) = (CertSigner::Rsa(&ca_key), CertSigner::Rsa(&other_key));
    let at_leaf = |reason| Some(Fault::at(reason, crate::ChainIndex(0)));
    for (issuer, signer, serial, expected) in [
        ("CRL Test CA", &ca, 42, at_leaf(Reason::Revoked)),
        ("crl  test ca", &ca, 42, at_leaf(Reason::Revoked)),
        ("crl  test ca", &ca, 43, None),
        (
            "crl  test ca",
            &other,
            43,
            Some(unknown_status(Skip::InvalidSignature, 1)),
        ),
        // Another name asks for nothing.
        ("CRL Test CB", &ca, 42, None),
    ] {
        let issuer_name = DistinguishedName::common_name(issuer);
        let mut list =
            CrlFixture::new(&issuer_name, 1.into(), now, Time::utc(2099, 1, 1, 0, 0, 0)).unwrap();
        list.revoke(
            crate::x509::SerialNumber::from_magnitude(&[serial]),
            now,
            None,
        );
        let mut crls = CrlStore::new();
        crls.add(list.sign(signer).unwrap()).unwrap();
        let verdict =
            Verifier::new(&store, &crls, &now, &policy, ChainPurpose::Server).verify(&chain);
        let refusal = verdict.err();
        assert_eq!(refusal, expected, "{issuer} {serial}");
    }
}

/// A list without a nextUpdate revokes what it names, whatever the others
/// say, and vouches for nothing: alone it leaves the status undetermined.
#[test]
fn an_undated_crl_revokes_and_never_vouches() {
    use crate::issue::fixtures::CrlFixture;
    use crate::pki::CrlStore;
    use crate::x509::CertSigner;
    let (ca_key, other_key) = (rsa_test_key_a(), rsa_test_key_b());
    let ca_name = DistinguishedName::common_name("CRL Test CA");
    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        crate::issue::Profile::new(
            &DistinguishedName::common_name("leaf.example"),
            &straumr_crypto::keys::AnyPublicKey::Rsa((other_key.public_key()).clone()),
            &validity(),
            42,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();
    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let chain = [leaf.to_der().to_vec()];
    let now = Time::fixture();
    let later = Time::utc(2027, 1, 1, 0, 0, 0);
    let (ca, other) = (CertSigner::Rsa(&ca_key), CertSigner::Rsa(&other_key));
    let build = |serial: u8, from: &Time| {
        let mut list =
            CrlFixture::new(&ca_name, 1.into(), *from, Time::utc(2099, 1, 1, 0, 0, 0)).unwrap();
        list.revoke(
            crate::x509::SerialNumber::from_magnitude(&[serial]),
            now,
            None,
        );
        list
    };
    let clean = || build(43, &now).sign(&ca).unwrap();
    let undated = |serial| build(serial, &now).undated().sign(&ca).unwrap();
    let revoked = || Some(Fault::at(Reason::Revoked, crate::ChainIndex(0)));
    for (case, lists, expected) in [
        ("names it", vec![undated(42)], revoked()),
        (
            "does not",
            vec![undated(43)],
            Some(unknown_status(Skip::MissingNextUpdate, 1)),
        ),
        ("beside a dated one", vec![undated(43), clean()], None),
        ("the other way round", vec![clean(), undated(43)], None),
        ("against a dated one", vec![undated(42), clean()], revoked()),
        ("and behind it", vec![clean(), undated(42)], revoked()),
        (
            "two of them",
            vec![undated(43), undated(44)],
            Some(unknown_status(Skip::MissingNextUpdate, 2)),
        ),
        (
            "not issued yet",
            vec![build(42, &later).undated().sign(&ca).unwrap()],
            Some(unknown_status(Skip::OutsideValidity, 1)),
        ),
        (
            "of somebody else",
            vec![build(42, &now).undated().sign(&other).unwrap(), clean()],
            None,
        ),
    ] {
        let mut crls = CrlStore::new();
        for list in lists {
            crls.add(list).unwrap();
        }
        let verdict =
            Verifier::new(&store, &crls, &now, &policy(), ChainPurpose::Server).verify(&chain);
        assert_eq!(verdict.err(), expected, "{case}");
    }
}

/// A CRL outside its `thisUpdate..=nextUpdate` window cannot say whether
/// the leaf is revoked now, and it is the only CRL for the issuer: the
/// status is undetermined and the chain fails closed.
#[test]
fn expired_crl_fails_closed() {
    use crate::issue::fixtures::CrlFixture;
    use crate::pki::CrlStore;
    use crate::x509::CertSigner;
    let ca_key = rsa_test_key_a();
    let leaf_key = rsa_test_key_b();
    let ca_name = DistinguishedName::common_name("CRL Test CA");

    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        crate::issue::Profile::new(
            &DistinguishedName::common_name("leaf.example"),
            &straumr_crypto::keys::AnyPublicKey::Rsa((leaf_key.public_key()).clone()),
            &validity(),
            7,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();

    let signer_key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&signer_key);
    // CRL window: 2024-01-01 .. 2024-12-31. We verify at `now =
    // 2026-01-01`, which is past nextUpdate ⇒ the CRL is treated as
    // not covering this point in time.
    let mut b = CrlFixture::new(
        &ca_name,
        1.into(),
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2024, 12, 31, 0, 0, 0),
    )
    .unwrap();
    b.revoke(
        crate::x509::SerialNumber::from_magnitude(&[7]),
        Time::utc(2024, 6, 1, 0, 0, 0),
        None,
    );
    let crl = b.sign(&signer).unwrap();
    let mut crls = CrlStore::new();
    crls.add_der(crl.to_der().to_vec()).unwrap();

    let now = Time::fixture();
    assert_eq!(
        Verifier::new(&store, &crls, &now, &policy(), ChainPurpose::Server)
            .verify(&[leaf.to_der().to_vec()])
            .err()
            .unwrap(),
        unknown_status(Skip::OutsideValidity, 1)
    );
    // Inside its window the same CRL revokes.
    assert_eq!(
        Verifier::new(
            &store,
            &crls,
            &Time::utc(2024, 7, 1, 0, 0, 0),
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[leaf.to_der().to_vec()])
        .err()
        .unwrap(),
        Fault::at(Reason::Revoked, crate::ChainIndex(0))
    );
}

/// A CRL whose signature does not verify under the issuer key cannot
/// revoke anything, but it cannot vouch for the leaf either: with no
/// authentic CRL for the issuer the chain fails closed rather than
/// passing as unrevoked.
#[test]
fn crl_signed_by_wrong_key_fails_closed() {
    use crate::issue::fixtures::CrlFixture;
    use crate::pki::CrlStore;
    use crate::x509::CertSigner;
    let ca_key = rsa_test_key_a();
    let other_key = rsa_test_key_b();
    let ca_name = DistinguishedName::common_name("CRL Test CA");

    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        crate::issue::Profile::new(
            &DistinguishedName::common_name("leaf.example"),
            &straumr_crypto::keys::AnyPublicKey::Rsa((other_key.public_key()).clone()),
            &validity(),
            55,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();

    // CRL signed by the OTHER key, not the CA. contains_serial would say
    // true, but the signature won't verify under the CA.
    let bogus_signer_key = rsa_test_key_b();
    let bogus_signer = CertSigner::Rsa(&bogus_signer_key);
    let mut b = CrlFixture::new(
        &ca_name,
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap();
    b.revoke(
        crate::x509::SerialNumber::from_magnitude(&[55]),
        Time::utc(2026, 1, 2, 0, 0, 0),
        None,
    );
    let crl = b.sign(&bogus_signer).unwrap();
    let mut crls = CrlStore::new();
    crls.add_der(crl.to_der().to_vec()).unwrap();

    assert_eq!(
        Verifier::new(
            &store,
            &crls,
            &Time::fixture(),
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[leaf.to_der().to_vec()])
        .err()
        .unwrap(),
        unknown_status(Skip::InvalidSignature, 1)
    );
}

/// RFC 5280 §6.3.3: a key used to sign a CRL must assert `cRLSign` in its
/// keyUsage extension when one is present. An intermediate CA that carries
/// keyUsage with `keyCertSign` but WITHOUT `cRLSign` cannot validly sign a
/// CRL, so the CRL it signs is not authoritative and the leaf's status is
/// undetermined: the chain fails closed. The companion
/// `crl_with_crlsign_issuer_revokes` test confirms an issuer that *does*
/// assert `cRLSign` revokes as expected.
#[test]
fn crl_issuer_without_crlsign_fails_closed() {
    use crate::issue::fixtures::CrlFixture;
    use crate::pki::CrlStore;
    use crate::x509::{
        CertSigner, KeyUsageBits,
        extension::{basic_constraints, extended_key_usage, key_usage},
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

    let mut rng = straumr_test_crypto::drbg(b"crlsign-ku", b"n");
    let root_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let int_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let leaf_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let root_signer = CertSigner::Ecdsa(&root_key);
    let int_signer = CertSigner::Ecdsa(&int_key);

    let root_name = DistinguishedName::common_name("crlku-root");
    let int_name = DistinguishedName::common_name("crlku-int");
    let leaf_name = DistinguishedName::common_name("crlku-leaf");

    let root = Certificate::fixture_self(
        &root_signer,
        &root_name,
        &validity(),
        1,
        &[
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ],
    )
    .unwrap();

    // Intermediate CA: keyCertSign is set (so it may sign the leaf) but
    // cRLSign is deliberately omitted.
    let int_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key());
    let int = Certificate::fixture(
        &root_signer,
        &root_name,
        Ok(crate::issue::Profile::from_extensions(
            &int_name,
            &int_pub,
            &validity(),
            2,
            &[
                basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
                key_usage(KeyUsageBits::KEY_CERT_SIGN).unwrap(),
            ],
        )),
    )
    .unwrap();

    let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
    let leaf = Certificate::fixture(
        &int_signer,
        &int_name,
        Ok(crate::issue::Profile::from_extensions(
            &leaf_name,
            &leaf_pub,
            &validity(),
            77,
            &[
                basic_constraints(crate::x509::DeclaredRole::EndEntity),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
            ],
        )),
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();

    // The intermediate signs a CRL that does not even list the leaf.
    // Because the intermediate lacks cRLSign, it is not a valid CRL
    // signer, and the empty list proves nothing either way.
    let b = CrlFixture::new(
        &int_name,
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap();
    let crl = b.sign(&int_signer).unwrap();
    let mut crls = CrlStore::new();
    crls.add_der(crl.to_der().to_vec()).unwrap();

    let now = Time::fixture();
    let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
    assert_eq!(
        Verifier::new(&store, &crls, &now, &policy(), ChainPurpose::Server)
            .verify(&chain)
            .err()
            .unwrap(),
        Fault::at(
            Reason::MissingKeyUsage(crate::x509::KeyUsageBit::CrlSign),
            crate::ChainIndex(1)
        )
    );
    // Without the CRL nothing asked for revocation checking.
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&chain)
    .unwrap();
}

/// Sanity counterpart to `crl_issuer_without_crlsign_is_ignored`: the same
/// chain shape, but the intermediate asserts `cRLSign`, so its CRL is
/// honored and the leaf is revoked.
#[test]
fn crl_with_crlsign_issuer_revokes() {
    use crate::issue::fixtures::CrlFixture;
    use crate::pki::CrlStore;
    use crate::x509::{
        CertSigner, KeyUsageBits,
        extension::{basic_constraints, extended_key_usage, key_usage},
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

    let mut rng = straumr_test_crypto::drbg(b"crlsign-ok", b"n");
    let root_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let int_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let leaf_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let root_signer = CertSigner::Ecdsa(&root_key);
    let int_signer = CertSigner::Ecdsa(&int_key);

    let root_name = DistinguishedName::common_name("crlok-root");
    let int_name = DistinguishedName::common_name("crlok-int");
    let leaf_name = DistinguishedName::common_name("crlok-leaf");

    let root = Certificate::fixture_self(
        &root_signer,
        &root_name,
        &validity(),
        1,
        &[
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ],
    )
    .unwrap();

    let int_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key());
    let int = Certificate::fixture(
        &root_signer,
        &root_name,
        Ok(crate::issue::Profile::from_extensions(
            &int_name,
            &int_pub,
            &validity(),
            2,
            &[
                basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            ],
        )),
    )
    .unwrap();

    let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
    let leaf = Certificate::fixture(
        &int_signer,
        &int_name,
        Ok(crate::issue::Profile::from_extensions(
            &leaf_name,
            &leaf_pub,
            &validity(),
            77,
            &[
                basic_constraints(crate::x509::DeclaredRole::EndEntity),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
            ],
        )),
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();

    let mut b = CrlFixture::new(
        &int_name,
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap();
    b.revoke(
        crate::x509::SerialNumber::from_magnitude(&[77]),
        Time::utc(2026, 1, 2, 0, 0, 0),
        None,
    );
    let crl = b.sign(&int_signer).unwrap();
    let mut crls = CrlStore::new();
    crls.add_der(crl.to_der().to_vec()).unwrap();

    let now = Time::fixture();
    let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
    assert_eq!(
        why(Verifier::new(&store, &crls, &now, &policy(), ChainPurpose::Server).verify(&chain)),
        Fault::at(Reason::Revoked, crate::ChainIndex(0))
    );
}

/// A revoking CRL after several bad signatures must still be checked.
/// Exhaustion of the shared signature budget must fail the path.
#[test]
fn crl_verification_budget_is_bounded_but_not_tight() {
    use crate::issue::fixtures::CrlFixture;
    use crate::pki::CrlStore;
    use crate::x509::{
        CertSigner, KeyUsageBits,
        extension::{basic_constraints, extended_key_usage, key_usage},
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

    let mut rng = straumr_test_crypto::drbg(b"crl-budget", b"n");
    let root_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let junk_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let leaf_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let root_signer = CertSigner::Ecdsa(&root_key);
    let junk_signer = CertSigner::Ecdsa(&junk_key);

    let root_name = DistinguishedName::common_name("budget-root");
    let leaf_name = DistinguishedName::common_name("budget-leaf");
    let root = Certificate::fixture_self(
        &root_signer,
        &root_name,
        &validity(),
        1,
        &[
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ],
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &root_signer,
        &root_name,
        Ok(crate::issue::Profile::from_extensions(
            &leaf_name,
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            77,
            &[
                basic_constraints(crate::x509::DeclaredRole::EndEntity),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
            ],
        )),
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let now = Time::fixture();
    let chain = alloc::vec![leaf.to_der().to_vec()];

    // Well-formed, fresh, correctly-issuer-named CRLs signed by the WRONG
    // key: each survives every cheap filter and burns one verification.
    let junk = |serial: usize| {
        let mut b = CrlFixture::new(
            &root_name,
            1.into(),
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        b.revoke(
            crate::x509::SerialNumber::from_magnitude(&serial.to_be_bytes()),
            Time::utc(2026, 1, 2, 0, 0, 0),
            None,
        );
        b.sign(&junk_signer).unwrap().to_der().to_vec()
    };
    // The genuine one, revoking the leaf.
    let mut real = CrlFixture::new(
        &root_name,
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap();
    real.revoke(
        crate::x509::SerialNumber::from_magnitude(&[77]),
        Time::utc(2026, 1, 2, 0, 0, 0),
        None,
    );
    let real = real.sign(&root_signer).unwrap().to_der().to_vec();

    // The root verifies the leaf directly. Spend the last remaining
    // signature on the genuine CRL after distinct bad ones.
    let leaf_signature = 1;
    let fits = VERIFY_LIMITS.signatures - leaf_signature;
    let mut flood = CrlStore::new();
    for serial in 1..fits {
        flood.add_der(junk(serial)).unwrap();
    }
    let mut crls = flood.clone();
    crls.add_der(real.clone()).unwrap();
    assert_eq!(
        why(Verifier::new(&store, &crls, &now, &policy(), ChainPurpose::Server).verify(&chain)),
        Fault::at(Reason::Revoked, crate::ChainIndex(0))
    );

    // Sanity: the genuine CRL alone revokes (the filler above is inert).
    let mut only_real = CrlStore::new();
    only_real.add_der(real).unwrap();
    assert_eq!(
        why(
            Verifier::new(&store, &only_real, &now, &policy(), ChainPurpose::Server).verify(&chain)
        ),
        Fault::at(Reason::Revoked, crate::ChainIndex(0))
    );

    // A pure flood holds no authentic CRL for the issuer, so the status
    // is undetermined; past the budget the work bound decides first.
    flood.add_der(junk(fits)).unwrap();
    assert_eq!(
        why(Verifier::new(&store, &flood, &now, &policy(), ChainPurpose::Server).verify(&chain)),
        unknown_status(Skip::InvalidSignature, fits)
    );
    flood.add_der(junk(fits + 1)).unwrap();
    assert_eq!(
        why(Verifier::new(&store, &flood, &now, &policy(), ChainPurpose::Server).verify(&chain)),
        Fault::from(Reason::Limit(PathLimit::Signatures))
    );
}

/// The issuer of a certificate is refused for its key before its CRLs are looked at,
/// so what a list may be signed with is asked of the check alone. The very same lists,
/// good in every other respect, count or do not.
#[test]
fn a_crl_is_signed_with_what_the_policy_permits() {
    use super::super::{keys::IssuerKey, search::work::SignatureWork};
    use crate::issue::fixtures::CrlFixture;
    use crate::x509::CertSigner;
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    let mut rng = straumr_test_crypto::drbg(b"crl-policy", b"n");
    let mut on = |curve| EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
    let (p256, p384, p521) = (on(CurveId::P256), on(CurveId::P384), on(CurveId::P521));
    let rsa = rsa_test_key_a();
    let name = DistinguishedName::common_name("CRL policy CA");
    let since = Time::utc(2026, 1, 1, 0, 0, 0);
    let now = Time::utc(2026, 6, 1, 0, 0, 0);
    let public = SignaturePolicy::modern;
    let without = || public().without_curve(CurveId::P256);
    let with_ml = |base: SignaturePolicy| {
        use crate::signature_registry::AlgorithmId;
        base.permit(AlgorithmId::MlDsa87)
            .permit(AlgorithmId::MlDsa65)
            .permit(AlgorithmId::MlDsa44)
    };
    use straumr_crypto::mldsa::{MlDsaPrivateKey, ParameterSet};
    let keys = [
        ParameterSet::MlDsa44,
        ParameterSet::MlDsa65,
        ParameterSet::MlDsa87,
    ]
    .map(|set| MlDsaPrivateKey::from_seed(set, &[7; 32]));
    for (signer, by_public, by_the_ban, by_private) in [
        (CertSigner::MlDsa(&keys[0]), false, false, false),
        (CertSigner::MlDsa(&keys[1]), false, false, false),
        (CertSigner::MlDsa(&keys[2]), false, false, false),
        (CertSigner::Ecdsa(&p256), true, false, false),
        (CertSigner::Ecdsa(&p384), true, true, true),
        (CertSigner::Ecdsa(&p521), true, true, false),
        (CertSigner::Rsa(&rsa), true, true, false),
    ] {
        let issuer = Certificate::fixture_self_hosts(
            &signer,
            &name,
            &validity(),
            1,
            crate::x509::DeclaredRole::Ca { path_len: None },
            &[],
        );
        let issuer = issuer.unwrap();
        let issuer = Certificate::decode_checked(issuer.to_der()).unwrap();
        let leaf = Certificate::fixture(
            &signer,
            &name,
            crate::issue::Profile::new(
                &DistinguishedName::common_name("crl.example"),
                &signer.public_key(),
                &validity(),
                7,
                crate::x509::DeclaredRole::EndEntity,
            )
            .fixture_names(&[]),
        );
        let leaf = leaf.unwrap();
        let leaf = Certificate::decode_checked(leaf.to_der()).unwrap().fields;
        let key = IssuerKey::new(issuer.key);
        let view = IssuerView {
            fingerprint: crate::CertSha256::of_der(&[0; 32]),
            position: None,
            name: issuer.fields.subject_der(),
            spki: issuer.fields.spki_der(),
            key: &key,
            usage: issuer.fields.usage,
        };
        for revoked in [false, true] {
            let mut list =
                CrlFixture::new(&name, 1.into(), since, Time::utc(2099, 1, 1, 0, 0, 0)).unwrap();
            list.revoke(
                crate::x509::SerialNumber::from_magnitude(&[if revoked { 7 } else { 8 }]),
                since,
                None,
            );
            let mut crls = CrlStore::new();
            crls.add(list.sign(&signer).unwrap()).unwrap();
            for (policy, counts) in [
                (public(), by_public),
                (without(), by_the_ban),
                (SignaturePolicy::private(), by_private),
                (
                    with_ml(SignaturePolicy::empty()),
                    matches!(signer, CertSigner::MlDsa(_)),
                ),
                (
                    with_ml(SignaturePolicy::private()),
                    by_private || matches!(signer, CertSigner::MlDsa(_)),
                ),
            ] {
                let rules = Rules {
                    roots: &RootCertStore::new(),
                    distrust: &DistrustList::new(),
                    crls: Lists::of(&crls),
                    time: &now,
                    policy: &policy,
                };
                let mut work = SignatureWork::new(crate::pki::Judgement::begin());
                let said = check_revocation(
                    (leaf.issuer(), &leaf.serial),
                    Some(crate::model::ChainIndex(0)),
                    &view,
                    &rules,
                    &mut work,
                );
                let expected = match (counts, revoked) {
                    (true, false) => Ok(true),
                    (true, true) => Err(Fault::at(Reason::Revoked, crate::ChainIndex(0))),
                    // The same ECDSA digest can be allowed on another curve.
                    (false, _)
                        if matches!(signer, CertSigner::Ecdsa(_))
                            && policy.permits_curve(
                                crate::signature_registry::Use::Chain,
                                CurveId::P384,
                            ) =>
                    {
                        Err(unknown_status(Skip::DisallowedKey, 1))
                    }
                    (false, _) => Err(unknown_status(Skip::DisallowedAlgorithm, 1)),
                };
                assert_eq!(said, expected);
                // Nor is the signature of one that cannot count checked.
                assert_eq!(work.spent(), usize::from(counts));
            }
        }
    }
}

/// RFC 5280 §5.1.1.2: weak CRL signature algorithms must be
/// gated by the same `SignaturePolicy` that gates the certificate
/// path. A CRL signed with SHA-1-RSA under `SignaturePolicy::modern()`
/// is not usable, so it neither revokes nor vouches. Under an explicit
/// `permit("rsa-pkcs1-sha1")` opt-in, the same CRL is consulted and
/// revokes the leaf.
#[test]
fn crl_signed_with_sha1_rejected_under_modern_policy() {
    use crate::pki::CrlStore;
    use crate::x509::CertificateRevocationList;
    use straumr_crypto::der::algorithm_identifier;
    use straumr_crypto::der::{encode_bit_string, encode_sequence};
    use straumr_crypto::hash::Sha1;

    let ca_key = rsa_test_key_a();
    let leaf_key = rsa_test_key_b();
    let ca_name = DistinguishedName::common_name("CRL SHA-1 Test CA");

    let root = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        crate::issue::Profile::new(
            &DistinguishedName::common_name("sha1crl.example"),
            &straumr_crypto::keys::AnyPublicKey::Rsa((leaf_key.public_key()).clone()),
            &validity(),
            99,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&[]),
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();

    // Hand-build a SHA-1-RSA-signed CRL that revokes serial 99. The
    // inner and outer AlgorithmIdentifiers both carry
    // sha1WithRSAEncryption; the signature is computed under SHA-1
    // so it would verify under the issuer key - except `policy()`
    // refuses SHA-1, so the CRL is silently dropped.
    let algid_sha1 = algorithm_identifier(
        algorithm_oid::SHA1_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    // Revoked-certificates SEQUENCE: one entry { serial=99, revoked_at }.
    let serial = straumr_crypto::der::encode_integer(&[99]);
    let revoked_at = Time::utc(2026, 1, 2, 0, 0, 0)
        .to_der_choice(crate::x509::fault::TimeField::Time)
        .unwrap();
    let entry = encode_sequence(&[serial, revoked_at].concat());
    // Build the TBS body manually so we can splice in a revoked entry
    // (the in-tree `CrlFixture` always uses the signer's chosen algid,
    // which for `RsaPrivateKey` is SHA-256-RSA - we need SHA-1
    // here).
    let mut body = alloc::vec::Vec::new();
    body.extend_from_slice(&straumr_crypto::der::encode_integer(&[1])); // version v2
    body.extend_from_slice(&algid_sha1);
    body.extend_from_slice(&ca_name.to_der());
    body.extend_from_slice(
        &Time::fixture()
            .to_der_choice(crate::x509::fault::TimeField::Time)
            .unwrap(),
    );
    body.extend_from_slice(&encode_sequence(&entry));
    // crlExtensions [0] { cRLNumber 1 }.
    body.extend_from_slice(&[
        0xa0, 0x0e, 0x30, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x1d, 0x14, 0x04, 0x03, 0x02, 0x01,
        0x01,
    ]);
    let tbs = encode_sequence(&body);
    let sig = ca_key.sign_pkcs1v15::<Sha1>(&tbs).unwrap();
    let crl_der = encode_sequence(&[tbs, algid_sha1, encode_bit_string(&sig)].concat());
    let crl = CertificateRevocationList::from_der(crl_der).unwrap();

    let mut crls = CrlStore::new();
    crls.add_der(crl.to_der().to_vec()).unwrap();

    // Under modern policy the CRL cannot be used, and it is the only one
    // for the issuer: the status is undetermined and the chain refused.
    assert_eq!(
        Verifier::new(
            &store,
            &crls,
            &Time::fixture(),
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[leaf.to_der().to_vec()])
        .err()
        .unwrap(),
        unknown_status(Skip::DisallowedAlgorithm, 1)
    );

    // Sanity: under an explicit SHA-1 opt-in, the same CRL revokes the leaf.
    let with_sha1 =
        SignaturePolicy::modern().permit(crate::signature_registry::AlgorithmId::Pkcs1Sha1);
    assert_eq!(
        why(Verifier::new(
            &store,
            &crls,
            &Time::fixture(),
            &with_sha1,
            ChainPurpose::Server
        )
        .verify(&[leaf.to_der().to_vec()])),
        Fault::at(Reason::Revoked, crate::ChainIndex(0))
    );
}
