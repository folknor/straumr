use super::{PemError, PemLabel, PemRootsError, StoreError};

fn pem() -> alloc::string::String {
    use crate::x509::{Certificate, Time, Validity};
    let valid = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    );
    Certificate::loopback_server(&valid, &[])
        .unwrap()
        .0
        .to_pem()
}

/// The certificates that can be used are added, and the others named with what
/// `add_pem` says of each.
#[test]
fn a_text_of_roots_is_added_with_a_report() {
    use straumr_crypto::der::pem_encode;
    let (one, two) = (pem(), pem());
    let request = pem_encode(PemLabel::CertificateRequest, &[0x30, 0]);
    let bad = pem_encode(PemLabel::Certificate, &[0x30, 0]);
    let trusted = one.replace(" CERT", " TRUSTED CERT");
    let cut = one.replace("-----END CERTIFICATE-----", "");
    let text = [&request, &one, &bad, &trusted, &cut, &two, &one]
        .map(|s| &**s)
        .concat();
    let mut store = super::RootCertStore::new();
    let report = store.add_all_pem(&text).unwrap();
    assert_eq!((report.accepted, report.loaded, store.len()), (3, 2, 2));
    let indices: alloc::vec::Vec<_> = report.skipped.iter().map(|s| s.index).collect();
    assert_eq!(indices, [1, 2, 3]);
    for (skipped, alone) in report.skipped.iter().zip([&bad, &trusted, &cut]) {
        assert_eq!(Err(skipped.reason.clone()), store.add_pem(alone));
    }
    let again = store.add_all_pem(&two).unwrap();
    assert_eq!((again.accepted, again.loaded), (1, 0));

    let refused = store.add_all_pem(&[&*bad, &*cut].concat()).unwrap_err();
    assert!(
        core::error::Error::source(&refused)
            .unwrap()
            .is::<StoreError>()
    );
    let PemRootsError::Refused(skipped) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(skipped.len(), 2);
    let found = Some(PemLabel::CertificateRequest);
    for (text, expected) in [
        ("", PemError::NoBlock),
        (&request, PemError::OtherLabel { found }),
    ] {
        let error = store.add_all_pem(text).unwrap_err();
        assert!(matches!(error, PemRootsError::NoCertificate(cause) if cause == expected));
    }
    assert_eq!(store.len(), 2);
}

/// Whoever adds a root grants it all that it says, as with `add_pem`.
#[cfg(feature = "webpki-roots")]
#[test]
fn a_root_that_is_added_by_hand_loses_the_limit_of_mozilla() {
    let mut store = super::RootCertStore::mozilla();
    let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter();
    let limited = roots
        .map(AsRef::<[u8]>::as_ref)
        .find(|der| super::imposed_names(&straumr_crypto::hash::sha256(der)).is_some())
        .unwrap();
    let text = straumr_crypto::der::pem_encode(PemLabel::Certificate, limited);
    let subject = crate::x509::Certificate::decode_checked(limited)
        .unwrap()
        .fields
        .subject;
    let names = |store: &super::RootCertStore| {
        let anchors = store.anchors_with_subject(subject);
        anchors.map(|a| a.names().count()).sum::<usize>()
    };
    let before = names(&store);
    let report = store.add_all_pem(&text).unwrap();
    assert_eq!((report.accepted, report.loaded), (1, 0));
    assert_eq!(names(&store), before - 1);
}

/// Every root of the bundle is accounted for by name. A new version of
/// `webpki-root-certs` with a root that this crate cannot use fails here. Mend the
/// parser, or add the fingerprint and the reason to `REFUSED` if it is refused
/// on purpose.
#[cfg(feature = "webpki-roots")]
#[test]
fn mozilla_bundle() {
    use alloc::{collections::BTreeSet, format, string::String, vec::Vec};
    /// By SHA-256 fingerprint, with the reason as `why` puts it.
    const REFUSED: &[(&str, &str)] = &[];
    let why = |reason: &crate::tls::StoreError| match reason {
        // Its `Debug` leaves the identifier out.
        crate::tls::StoreError::UnsupportedCritical(extension) => {
            format!("critical {}", extension.oid())
        }
        reason => format!("{reason:?}"),
    };
    let bundle = webpki_root_certs::TLS_SERVER_ROOT_CERTS;
    let mut store = super::RootCertStore::new();
    let report = store.add_webpki_roots();
    let mut unexpected: Vec<String> = Vec::new();
    let mut expected = REFUSED.to_vec();
    for root in &report.skipped {
        let why = why(&root.reason);
        let print = format!(
            "{}",
            super::CertSha256(straumr_crypto::hash::sha256(root.der))
        );
        let known = expected
            .iter()
            .position(|expected| *expected == (print.as_str(), why.as_str()));
        if let Some(known) = known {
            expected.remove(known);
            continue;
        }
        // Its name can be the very thing that is not understood.
        let name =
            crate::x509::Certificate::from_der(root.der.to_vec()).and_then(|cert| cert.subject());
        unexpected.push(format!("{name:?} {print}: {why}"));
    }
    assert!(unexpected.is_empty(), "not loaded: {unexpected:#?}");
    assert!(expected.is_empty(), "no longer refused: {expected:#?}");
    let distinct: BTreeSet<_> = bundle.iter().map(AsRef::<[u8]>::as_ref).collect();
    assert_eq!(report.loaded + REFUSED.len(), distinct.len());
    assert_eq!(report.loaded, store.len());
    assert!(report.loaded > 100, "{} roots", report.loaded);
    assert_eq!(super::RootCertStore::mozilla().len(), report.loaded);

    let again = store.add_webpki_roots();
    assert_eq!((again.loaded, again.skipped.len()), (0, REFUSED.len()));
    assert_eq!(store.len(), report.loaded);
}

/// `webpki-roots` publishes the same roots with the name constraints that Mozilla
/// imposes on some, which no certificate says. A new one there, or one that is
/// lifted, fails here. Mend `imposed_names`.
#[cfg(feature = "webpki-roots")]
#[test]
fn bundled_roots_have_the_constraints_of_mozilla() {
    use crate::{tls::pki::TrustAnchor, x509::NameConstraints};
    use alloc::{collections::BTreeMap, vec::Vec};
    use straumr_crypto::der::encode_sequence;
    // By subject and key, as often as there are certificates for them.
    type Names = Vec<NameConstraints>;
    let mut expected: BTreeMap<_, Vec<Names>> = BTreeMap::new();
    for root in webpki_roots::TLS_SERVER_ROOTS {
        let imposed = root.name_constraints.as_ref();
        let imposed = imposed.map(|der| NameConstraints::from_der(&encode_sequence(der)).unwrap());
        expected
            .entry((
                encode_sequence(&root.subject),
                encode_sequence(&root.subject_public_key_info),
            ))
            .or_default()
            .push(imposed.into_iter().collect());
    }
    let store = super::RootCertStore::mozilla();
    let mut constrained = 0;
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        let bare = crate::x509::Certificate::decode_checked(der).unwrap();
        let bare = TrustAnchor::new(bare).unwrap();
        let loaded = store
            .anchors_with_subject(&bare.subject_der)
            .find(|anchor| anchor.cert_sha256 == bare.cert_sha256)
            .unwrap();
        let listed = expected
            .get_mut(&(bare.subject_der.clone(), bare.spki_der.clone()))
            .and_then(Vec::pop)
            .unwrap_or_else(|| {
                panic!(
                    "{} is not in webpki-roots",
                    super::CertSha256(bare.cert_sha256)
                )
            });
        let own = bare.names().cloned();
        let wanted: Vec<_> = own.chain(listed).collect();
        constrained += usize::from(!wanted.is_empty());
        let names: Vec<_> = loaded.names().cloned().collect();
        assert_eq!(names, wanted, "{}", super::CertSha256(bare.cert_sha256));
    }
    assert!(expected.values().all(Vec::is_empty), "only in webpki-roots");
    // Or this would compare nothing with nothing.
    assert_ne!(constrained, 0);
}

/// A root that cannot be used costs none of the others and is named.
#[cfg(feature = "webpki-roots")]
#[test]
fn a_bundled_root_that_is_left_out_is_reported() {
    let good = webpki_root_certs::TLS_SERVER_ROOT_CERTS[0].as_ref();
    let bad: &'static [u8] = &[0x30, 0];
    let mut store = super::RootCertStore::new();
    let report = store.add_bundle([bad, good, good].into_iter());
    assert_eq!((report.loaded, store.len()), (1, 1));
    let [skipped] = &report.skipped[..] else {
        panic!("{report:?}");
    };
    assert_eq!(skipped.der, bad);
    assert_eq!(
        alloc::format!("{skipped}"),
        "e4f60d0aa6d7f3d3b6a6494b1c861b99f649c6f9ec51abaf201b20f297327c95: \
         the trust anchor is not a usable certificate"
    );
}

/// The union is never empty: a store that trusts nobody would blame every
/// server for what this build lacks.
#[test]
fn configured_has_roots_or_fails() {
    let result = super::RootCertStore::configured();
    if let Ok(store) = &result {
        assert!(!store.is_empty());
    }
    // With `native-roots` the rest is up to the host and its environment.
    if cfg!(not(feature = "native-roots")) {
        assert_eq!(result.is_ok(), cfg!(feature = "webpki-roots"));
    }
    // Whatever it is, it is still there for whoever has it as an I/O error.
    if let Err(error) = result {
        let (kind, text) = (error.kind(), alloc::format!("{error:?}"));
        let error = std::io::Error::from(error);
        let inner: &super::RootsError = error.get_ref().unwrap().downcast_ref().unwrap();
        assert_eq!((error.kind(), alloc::format!("{inner:?}")), (kind, text));
    }
    let none = std::io::Error::from(super::RootsError::NoSource);
    assert_eq!(none.kind(), std::io::ErrorKind::NotFound);
    assert!(none.get_ref().unwrap().is::<super::RootsError>());
}

#[cfg(all(feature = "native-roots", target_os = "linux"))]
#[test]
#[ignore = "reads the trusted roots of the host"]
fn native_bundle() {
    let mut store = super::RootCertStore::new();
    let loaded = store.add_native_roots().unwrap();
    std::eprintln!("loaded {loaded} native certificates");
    assert!(loaded > 0);
}
