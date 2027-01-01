use super::PemRootsError;
use crate::StoreError;
use crate::test_dates::validity;
use straumr_crypto::der::{PemError, PemLabel};

/// A fresh self-signed certificate, a new key every call.
pub(super) fn pem() -> alloc::string::String {
    use crate::x509::Certificate;
    let valid = validity();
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
    assert_eq!(indices, [1, 2, 3].map(crate::PemIndex));
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    {
        let scratch = straumr_test_base::Scratch::new("mixed-pem");
        let file = scratch.path().join("bundle");
        std::fs::write(&file, &text).unwrap();
        let mut native = super::RootCertStore::new();
        let installed = super::RootPlan::with_overrides(Some(&file), Some(&[]))
            .unwrap()
            .load(&mut native);
        let installed = installed.unwrap();
        assert_eq!((installed.report().usable(), installed.loaded()), (3, 2));
        assert!(
            installed
                .report()
                .skipped()
                .iter()
                .map(|skip| skip.index)
                .eq(indices.iter().copied().map(Some))
        );
    }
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
    use crate::{CertSha256, pki::Origin};
    let mut store = super::RootCertStore::mozilla();
    let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter();
    let limited = roots
        .map(AsRef::<[u8]>::as_ref)
        .find(|der| Origin::Bundle.imposed(CertSha256::of_der(der)).is_some())
        .unwrap();
    let text = straumr_crypto::der::pem_encode(PemLabel::Certificate, limited);
    let subject = crate::x509::Certificate::decode_checked(limited)
        .unwrap()
        .fields
        .subject_der();
    let names = |store: &super::RootCertStore| {
        let anchors = store.anchors_with_subject(subject);
        anchors.map(|a| a.names().count()).sum::<usize>()
    };
    let before = names(&store);
    let report = store.add_all_pem(&text).unwrap();
    assert_eq!((report.accepted, report.loaded), (1, 0));
    assert_eq!(report.relaxed, 1);
    assert_eq!(store.add_all_pem(&text).unwrap().relaxed, 0);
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
    let why = |reason: &crate::StoreError| match reason {
        // Its `Debug` leaves the identifier out.
        crate::StoreError::UnsupportedCritical(extension) => {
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
        let print = format!("{}", crate::CertSha256::of_der(root.der));
        let known = expected
            .iter()
            .position(|expected| *expected == (print.as_str(), why.as_str()));
        if let Some(known) = known {
            expected.remove(known);
            continue;
        }
        // Its name can be the very thing that is not understood.
        let name = crate::x509::Certificate::from_der(root.der.to_vec()).map(|cert| cert.subject());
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
/// lifted, fails here. Mend `mozilla_names`.
#[cfg(feature = "webpki-roots")]
#[test]
fn bundled_roots_have_the_constraints_of_mozilla() {
    use crate::{pki::RootInput, x509::NameConstraints};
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
        let (bare, ()) = RootInput::new(der)
            .anchor::<_, crate::StoreError>(None, |_| Ok(()))
            .unwrap();
        let loaded = store
            .anchors_with_subject(bare.subject_der.borrow())
            .find(|anchor| anchor.cert_sha256 == bare.cert_sha256)
            .unwrap();
        let listed = expected
            .get_mut(&(
                bare.subject_der.borrow().as_bytes().to_vec(),
                bare.spki_der.borrow().as_bytes().to_vec(),
            ))
            .and_then(Vec::pop)
            .unwrap_or_else(|| panic!("{} is not in webpki-roots", bare.cert_sha256));
        let own = bare.names().cloned();
        let wanted: Vec<_> = own.chain(listed).collect();
        constrained += usize::from(!wanted.is_empty());
        let names: Vec<_> = loaded.names().cloned().collect();
        assert_eq!(names, wanted, "{}", bare.cert_sha256);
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
    let cache = std::sync::OnceLock::new();
    let (store, report) = super::RootCertStore::cached_bundle(&cache, |roots| {
        roots.add_bundle([bad, good, good].into_iter())
    });
    let later = super::RootCertStore::cached_bundle(&cache, |_| panic!("already loaded"));
    assert!(core::ptr::eq(report, &later.1));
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

fn check_io_error(error: super::RootsError) {
    let (kind, text) = (error.kind(), alloc::format!("{error:?}"));
    let error = std::io::Error::from(error);
    let inner: &super::RootsError = error.get_ref().unwrap().downcast_ref().unwrap();
    assert_eq!((error.kind(), alloc::format!("{inner:?}")), (kind, text));
}

#[test]
fn no_source_is_not_found() {
    let none = super::RootsError::NoSource;
    assert_eq!(none.kind(), std::io::ErrorKind::NotFound);
    check_io_error(none);
}

#[cfg(not(feature = "native-roots"))]
#[test]
fn configured_uses_only_the_compiled_bundle() {
    // Even with system-trust, configured reads no files without native-roots.
    let result = super::RootCertStore::configured(); // machine trust
    #[cfg(feature = "webpki-roots")]
    assert_eq!(result.unwrap().len(), super::RootCertStore::mozilla().len());
    #[cfg(not(feature = "webpki-roots"))]
    assert!(matches!(result, Err(super::RootsError::NoSource)));
}

#[cfg(feature = "native-roots")]
#[test]
fn configured_includes_the_named_bundle() {
    let file = straumr_test_base::pem::TEST_ROOT;
    let test = "roots::tests::configured_includes_the_named_bundle";
    straumr_test_support::with_bundle(test, file.as_ref(), || {
        let mut native = super::RootCertStore::new();
        let plan = super::RootPlan::from_env().unwrap(); // machine trust
        assert_eq!(plan.load(&mut native).unwrap().loaded(), 1);
        let mut union = super::RootCertStore::configured().unwrap(); // machine trust
        #[cfg(feature = "webpki-roots")]
        let bundled = super::RootCertStore::mozilla().len();
        #[cfg(not(feature = "webpki-roots"))]
        let bundled = 0;
        assert_eq!(union.len(), bundled + 1);
        // The extra root must be the one we supplied.
        union
            .add_pem(&std::fs::read_to_string(file).unwrap())
            .unwrap();
        assert_eq!(union.len(), bundled + 1);
    });
}

/// A directory in place of the file fails even beside Mozilla roots.
#[cfg(feature = "native-roots")]
#[test]
fn configured_requires_the_named_bundle() {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata");
    let test = "roots::tests::configured_requires_the_named_bundle";
    straumr_test_support::with_bundle(test, directory.as_ref(), || {
        let result = super::RootCertStore::configured(); // machine trust
        let Err(error) = result else {
            panic!("accepted a directory as a root bundle");
        };
        let super::RootsError::Installed(installed) = &error else {
            panic!("{error:?}");
        };
        assert!(matches!(
            installed.reason(),
            super::InstalledRootsReason::Stopped(super::LoadStop::Unreadable {
                setting: super::RootSetting::EnvFile,
                ..
            })
        ));
        // Whichever of the two is converted, the payload is the same type.
        let direct = std::io::Error::from(installed.clone());
        assert!(direct.get_ref().unwrap().is::<super::RootsError>());
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        check_io_error(error);
    });
}

#[cfg(all(feature = "native-roots", target_os = "linux"))]
#[test]
#[ignore = "reads the trusted roots of the host"]
fn native_bundle() {
    let mut store = super::RootCertStore::new();
    let plan = super::RootPlan::from_env().unwrap(); // machine trust
    let loaded = plan.load(&mut store).unwrap().loaded();
    assert!(loaded > 0, "loaded {loaded} native certificates");
}

/// The store may impose additional requirements on an anchor. A malformed
/// certificate must never reach the store, including through a duplicate.
#[test]
fn certificate_refusal_prevents_admission() {
    use crate::x509::{Certificate, Error, Fault};
    let (cert, _) = Certificate::loopback_server(&validity(), &[]).unwrap();
    let der = cert.to_der();
    let mut original = crate::RootCertStore::new();
    original.add_der(der).unwrap();
    let check = |bytes: &[u8]| {
        let Err(error) = Certificate::from_der(bytes.to_vec()) else {
            return;
        };
        let mut store = original.clone();
        let refusal = store.add_der(bytes).unwrap_err();
        match error {
            Error::Malformed(Fault::MlDsaKeyUsage) => {
                assert!(matches!(refusal, StoreError::ForbiddenKeyUsage(_)));
            }
            _ => assert_eq!(refusal, StoreError::Certificate(error)),
        }
        assert_eq!(store.len(), original.len());
    };
    let mut changed = der.to_vec();
    for i in 0..der.len() {
        check(&der[..i]);
        changed[i] ^= 0x80;
        check(&changed);
        changed[i] ^= 0x80;
    }
}
