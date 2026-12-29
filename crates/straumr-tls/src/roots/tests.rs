use super::{PemError, PemLabel, PemRootsError, StoreError};
use crate::test_dates::validity;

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
        let bare = TrustAnchor::new(bare, straumr_crypto::hash::sha256(der)).unwrap();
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

/// Supply both parts of the source plan in a child process. Even on macOS and
/// Windows, where on_test_machine runs in place, these constructors read files.
#[cfg(feature = "native-roots")]
fn with_bundle(test: &str, file: &std::path::Path, check: impl FnOnce()) {
    use super::native::{ENV_DIR, ENV_FILE};
    use alloc::string::String;
    use std::{env, process::Command};

    // A nonempty list with no directories suppresses the platform defaults.
    let dirs = env::join_paths(["", ""]).unwrap();
    if env::var_os(ENV_FILE).as_deref() == Some(file.as_os_str())
        && env::var_os(ENV_DIR).as_ref() == Some(&dirs)
    {
        return check();
    }

    let run = Command::new(env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(ENV_FILE, file)
        .env(ENV_DIR, dirs)
        .output()
        .unwrap();
    let [out, err] = [&run.stdout, &run.stderr].map(|text| String::from_utf8_lossy(text));
    // A stale filter that ran no test also exits successfully.
    let ran = out.contains("test result: ok. 1 passed; 0 failed; 0 ignored;");
    assert!(run.status.success() && ran, "{test}: {out}{err}");
}

#[cfg(feature = "native-roots")]
#[test]
fn configured_includes_the_named_bundle() {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/ed25519_refusal_root.pem"
    );
    let test = "roots::tests::configured_includes_the_named_bundle";
    with_bundle(test, file.as_ref(), || {
        let native = super::RootCertStore::native().unwrap(); // machine trust
        assert_eq!(native.len(), 1);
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
    with_bundle(test, directory.as_ref(), || {
        let result = super::RootCertStore::configured(); // machine trust
        let Err(error) = result else {
            panic!("accepted a directory as a root bundle");
        };
        assert!(matches!(
            error,
            super::RootsError::Unreadable {
                setting: super::RootSetting::EnvFile,
                ..
            }
        ));
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        check_io_error(error);
    });
}

#[cfg(all(feature = "native-roots", target_os = "linux"))]
#[test]
#[ignore = "reads the trusted roots of the host"]
fn native_bundle() {
    let mut store = super::RootCertStore::new();
    let loaded = store.add_native_roots().unwrap(); // machine trust
    assert!(loaded > 0, "loaded {loaded} native certificates");
}
