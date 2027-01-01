use super::load::{Budget, Failure, decode, hashed, open_root, read, run};
use super::plan::{ENV_DIR, ENV_FILE, HAS_KNOWN_LOCATIONS, Selection, listed_dirs};
use super::report::{Place, Recorder};
use super::*;
use crate::RootCertStore;
use crate::roots::limits::{HASHED_ROOT_BYTES, ROOT_BUNDLE_BYTES};
use crate::roots::tests::pem;
use crate::test_dates::validity;
use alloc::{string::ToString, vec::Vec};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use straumr_base::time::UnixSecond;
use straumr_crypto::der::PemError;

fn read_with(
    path: &Path,
    limit: u64,
    open: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> Result<Vec<u8>, SkipReason> {
    read(path, limit, &mut Budget::default(), open).map_err(|failure| match failure {
        Failure::Entry(reason) => reason,
        Failure::Exhausted(error) => panic!("unexpected shortage: {error}"),
        Failure::Stop(_) => panic!("test exceeds aggregate limit"),
    })
}

fn read_root_file(path: &Path, limit: u64) -> Result<Vec<u8>, SkipReason> {
    read_with(path, limit, open_root)
}

/// What is in one bundle: how many roots it adds to an empty store, and the report.
fn read_bundle(bytes: impl AsRef<[u8]>) -> (usize, RootLoadReport) {
    let mut store = RootCertStore::new();
    let mut recorder = Recorder::new();
    let (left, path) = (&mut Budget::default(), Path::new("bundle.pem"));
    let bytes = bytes.as_ref();
    decode(&mut store, &mut recorder, left, Place::Bundle, path, bytes).unwrap();
    let (loaded, report) = match recorder.finish(Ok(())) {
        Ok(roots) => (roots.loaded(), roots.into_report()),
        Err(error) => (0, error.report().clone()),
    };
    assert_eq!(store.len(), loaded);
    (loaded, report)
}

fn stop(error: &InstalledRootsError) -> &LoadStop {
    match error.reason() {
        InstalledRootsReason::Stopped(stop) => stop,
        other => panic!("{other:?}"),
    }
}

#[test]
fn aborted_load_reports_all_skips_once() {
    use crate::telemetry::Event::PkiInstalledRootsSkipped;
    use straumr_test_events::observed;

    let scratch = straumr_test_base::Scratch::new("aborted-roots");
    let missing = scratch.path().join("missing");
    let mut store = RootCertStore::new();
    let (result, events) = observed(|| {
        RootPlan::with_overrides(Some(&missing), Some(&[]))
            .unwrap()
            .load(&mut store)
    });
    let error = result.unwrap_err();
    assert!(matches!(stop(&error), LoadStop::Unreadable { .. }));
    assert_eq!(error.report().skipped().len(), 1);
    assert_eq!(
        events,
        [PkiInstalledRootsSkipped {
            load: crate::model::PkiRootLoad {
                unreadable: 1,
                ..Default::default()
            },
            aborted: true
        }]
    );

    let bundle = scratch.path().join("bundle.pem");
    let bad = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(&bundle, pem() + bad).unwrap();
    let (result, events) = observed(|| {
        RootPlan::with_overrides(Some(&bundle), Some(&[missing]))
            .unwrap()
            .load(&mut store)
    });
    let error = result.unwrap_err();
    assert!(matches!(stop(&error), LoadStop::Unreadable { .. }));
    assert!(store.is_empty());
    let report = error.report();
    assert_eq!((report.skipped().len(), report.skipped_count()), (2, 2));
    assert_eq!(
        events,
        [PkiInstalledRootsSkipped {
            load: report.summary(),
            aborted: true
        }]
    );
    let expected = crate::model::PkiRootLoad {
        bundle: 1,
        unreadable: 1,
        refused: 1,
        ..Default::default()
    };
    assert_eq!((report.summary(), report.usable()), (expected, 1));
}

/// A stop is an event also if nothing was skipped. A load that found nothing at all is none.
#[test]
fn an_event_tells_of_skips_and_of_stops() {
    use crate::telemetry::Event::PkiInstalledRootsSkipped;
    use straumr_test_events::observed;
    let scratch = straumr_test_base::Scratch::new("told-roots");
    let bundle = scratch.path().join("bundle.pem");
    std::fs::write(&bundle, pem()).unwrap();
    let named = RootPlan::with_overrides(Some(&bundle), Some(&[])).unwrap();
    let none = Budget {
        certificates: 0,
        ..Budget::default()
    };
    let store = &mut RootCertStore::new();
    let (result, events) =
        observed(|| run(store, &named, RootRequirement::Aggregate, none, open_root));
    assert!(matches!(
        stop(&result.unwrap_err()),
        LoadStop::Limit(RootLimit::Certificates)
    ));
    let load = Default::default();
    let aborted = true;
    assert_eq!(events, [PkiInstalledRootsSkipped { load, aborted }]);

    let empty = scratch.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let usual = |dirs| RootPlan::fixture(Selection::Disabled, Selection::Usual(dirs));
    for (plan, found) in [
        (usual(alloc::vec![empty.clone()]), true),
        (usual(alloc::vec![empty.join("missing")]), false),
    ] {
        let (result, events) = observed(|| plan.load(store));
        let error = result.unwrap_err();
        match error.reason() {
            InstalledRootsReason::Unusable(None) => assert!(found),
            InstalledRootsReason::NotInstalled => assert!(!found),
            other => panic!("{other:?}"),
        }
        assert!(events.is_empty(), "{events:?}");
    }
}

#[test]
fn explicitly_named_directory_needs_hash_names() {
    let scratch = straumr_test_base::Scratch::new("unhashed");
    let dir = scratch.path();
    let bundle = dir.join("corp-ca.pem");
    std::fs::write(&bundle, pem()).unwrap();
    let mut store = RootCertStore::new();
    let plan = RootPlan::with_overrides(Some(&bundle), Some(&[dir.to_path_buf()])).unwrap();
    let roots = plan.load(&mut store).unwrap();
    let report = roots.report();
    assert_eq!(roots.loaded(), 1);
    assert_eq!(report.skipped().len(), 1);
    assert_eq!(report.skipped()[0].path, dir);
    assert_eq!(report.skipped()[0].index, None);
    assert!(matches!(
        report.skipped()[0].reason,
        SkipReason::NoHashedFiles
    ));
}

#[test]
fn hashed_names() {
    assert!(hashed("5ad8a5d6.0"));
    assert!(hashed("5AD8A5D6.12"));
    assert!(!hashed("5ad8a5d6.r0"));
    assert!(!hashed("ca-certificates.crt"));
    assert!(!hashed("5ad8a5d.0"));
}

/// Bad entries are skipped and reported, good ones still load, a
/// root seen in the bundle and in the directory counts once, and the
/// bundle in the hashed directory is not read.
#[test]
fn skips_and_reports() {
    let dir = straumr_test_base::Scratch::new("skips");
    let dir = dir.path();
    let good = pem();
    let other = pem();
    let bundle = dir.join("bundle.pem");
    let broken = good.replace("MI", "!!");
    std::fs::write(
        &bundle,
        alloc::format!(
            "{good}{broken}-----BEGIN X509 CRL-----\nAA==\n-----END X509 CRL-----\n{other}"
        ),
    )
    .unwrap();
    let hashed_dir = dir.join("certs");
    std::fs::create_dir_all(&hashed_dir).unwrap();
    std::fs::write(hashed_dir.join("00000000.0"), &good).unwrap();
    std::fs::write(hashed_dir.join("00000001.0"), "garbage").unwrap();
    std::fs::write(hashed_dir.join("ca-certificates.crt"), "garbage").unwrap();
    let sources = RootPlan::fixture(
        Selection::Usual(alloc::vec![dir.join("missing.pem"), bundle.clone()]),
        Selection::Usual(alloc::vec![hashed_dir.clone(), dir.join("nowhere")]),
    );
    let mut store = RootCertStore::new();
    let roots = sources.load(&mut store).unwrap();
    let report = roots.report();
    assert_eq!(roots.loaded(), 2, "{report:?}");
    assert_eq!(store.len(), 2);
    assert_eq!(report.sources(), [bundle.clone(), hashed_dir.clone()]);
    let skipped: Vec<_> = report
        .skipped()
        .iter()
        .map(|s| (s.path.clone(), s.index))
        .collect();
    assert_eq!(
        skipped,
        [
            (bundle, Some(crate::PemIndex(1))),
            (hashed_dir.join("00000001.0"), None)
        ],
        "{report:?}"
    );
}

/// Installed bundles come from Mozilla too, and have lost what it imposes.
#[cfg(feature = "webpki-roots")]
#[test]
fn an_installed_root_has_the_constraint_of_mozilla() {
    let scratch = straumr_test_base::Scratch::new("imposed");
    let bundle = scratch.path().join("bundle.pem");
    let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter();
    let pem: alloc::string::String = roots
        .map(|der| straumr_crypto::der::pem_encode(straumr_crypto::der::PemLabel::Certificate, der))
        .collect();
    std::fs::write(&bundle, pem).unwrap();
    let mut store = RootCertStore::new();
    RootPlan::with_overrides(Some(&bundle), Some(&[]))
        .unwrap()
        .load(&mut store)
        .unwrap();
    let bundled = RootCertStore::mozilla();
    let mut limited = 0;
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        let cert = crate::x509::Certificate::decode_checked(der).unwrap();
        let subject = cert.fields.subject_der();
        let names = |store: &RootCertStore| -> Vec<_> {
            let anchors = store.anchors_with_subject(subject);
            anchors.flat_map(|a| a.names().cloned()).collect()
        };
        assert_eq!(names(&store), names(&bundled));
        limited += names(&store).len();
    }
    assert_ne!(limited, 0);
}

#[cfg(unix)]
#[test]
fn a_dangling_hash_link_reports_the_read_error() {
    let scratch = straumr_test_base::Scratch::new("dangling");
    let dir = scratch.path();
    let link = dir.join("00000001.0");
    std::os::unix::fs::symlink("missing.pem", &link).unwrap();
    let bundle = dir.join("bundle.pem");
    std::fs::write(&bundle, pem()).unwrap();
    let mut store = RootCertStore::new();
    let plan = RootPlan::with_overrides(Some(&bundle), Some(&[dir.to_path_buf()])).unwrap();
    let roots = plan.load(&mut store).unwrap();
    let report = roots.report();
    assert_eq!(roots.loaded(), 1);
    let [skipped] = report.skipped() else {
        panic!("{report:?}");
    };
    assert_eq!(skipped.path, link);
    assert_eq!(skipped.index, None);
    assert!(matches!(&skipped.reason, SkipReason::Io(e) if e.kind() == ErrorKind::NotFound));
}

#[test]
fn an_installed_root_already_in_the_store_is_usable_once() {
    let scratch = straumr_test_base::Scratch::new("overlap");
    let bundle = scratch.path().join("bundle.pem");
    let root = pem();
    let mut store = RootCertStore::new();
    store.add_pem(&root).unwrap();
    std::fs::write(&bundle, &root).unwrap();
    let plan = RootPlan::with_overrides(Some(&bundle), Some(&[])).unwrap();
    let roots = plan.load(&mut store).unwrap();
    assert!(roots.report().skipped().is_empty());
    assert_eq!((roots.loaded(), roots.report().usable()), (0, 1));
    assert_eq!(store.len(), 1);

    // A different certificate with the very same subject still counts.
    std::fs::write(&bundle, alloc::format!("{root}{}", pem())).unwrap();
    assert_eq!(plan.load(&mut store).unwrap().loaded(), 1);
    assert_eq!(store.len(), 2);
}

#[test]
fn a_broken_block_does_not_consume_the_next_certificate() {
    let good = pem();
    let broken = "-----BEGIN CERTIFICATE-----\nAA==\n";
    for (bundle, loaded, index) in [
        (alloc::format!("{broken}{good}"), 1, 0),
        (alloc::format!("{good}{broken}"), 1, 1),
        (broken.to_string(), 0, 0),
    ] {
        let (found, report) = read_bundle(&bundle);
        assert_eq!(found, loaded);
        let [skipped] = report.skipped() else {
            panic!("{report:?}");
        };
        assert_eq!(skipped.index, Some(crate::PemIndex(index)));
        let unterminated = matches!(skipped.reason, SkipReason::Pem(PemError::Unterminated));
        assert!(unterminated);
    }
    for prefix in ["", broken] {
        let (loaded, report) = read_bundle(alloc::format!("{prefix}# {good}"));
        assert_eq!(loaded, 0);
        assert_eq!(report.skipped().len(), 1);
    }
}

/// Files that were joined without a line end between them.
#[test]
fn a_block_can_follow_another_in_its_line() {
    let (first, second) = (pem(), pem());
    let (loaded, report) = read_bundle([first.trim_end(), &second].concat());
    assert_eq!(loaded, 2, "{report:?}");
    assert!(report.skipped().is_empty());
}

/// The comments of a bundle are of no concern, and neither is their encoding.
#[test]
fn text_that_is_not_utf8_costs_no_certificate() {
    let latin1 = &b"# Autorit\xe9 Racine\n"[..];
    let (first, second) = (pem(), pem());
    let bundle = [latin1, first.as_bytes(), latin1, second.as_bytes()].concat();
    let (loaded, report) = read_bundle(&bundle);
    assert_eq!(loaded, 2, "{report:?}");
    assert!(report.skipped().is_empty());

    // Inside a certificate it does count.
    let broken = first.replace("MI", "??").into_bytes();
    let broken = broken.iter().map(|&b| if b == b'?' { 0xe9 } else { b });
    let (loaded, report) = read_bundle(broken.collect::<Vec<_>>());
    assert_eq!(loaded, 0);
    assert!(matches!(
        report.skipped()[0].reason,
        SkipReason::Pem(PemError::Base64)
    ));
    for (bytes, text) in [(latin1, false), (&b"# nothing"[..], true)] {
        let (_, report) = read_bundle(bytes);
        let [skipped] = report.skipped() else {
            panic!("{report:?}");
        };
        assert_eq!(matches!(skipped.reason, SkipReason::NoCertificate), text);
        assert_eq!(matches!(skipped.reason, SkipReason::UnknownFormat), !text);
    }
}

/// The tag of a SEQUENCE is the digit 0. A file of DER is never searched for PEM, not even
/// if it is refused, since what is within it is no root that anybody installed.
#[test]
fn text_can_begin_with_the_digit_0_and_der_is_never_text() {
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Extension};
    use crate::x509::{Time, Validity};
    let read = |bytes: &[u8]| {
        let (loaded, report) = read_bundle(bytes);
        let skipped = report
            .skipped()
            .iter()
            .map(|s| (s.index.map(|i| i.0), s.reason.clone()));
        (loaded, skipped.collect::<Vec<_>>())
    };
    let good = pem();
    // The last two are in Latin-1 and in Shift-JIS.
    for before in [
        &b"0 roots\n"[..],
        b"0\r\n\t\n",
        b"01 Root\n",
        b"0\xe9\n",
        b"0\x81\x46\n",
    ] {
        let (loaded, skipped) = read(&[before, good.as_bytes()].concat());
        assert_eq!(loaded, 1, "{before:02x?}");
        assert!(skipped.is_empty());
        let (_, skipped) = read(before);
        let [(None, reason)] = &skipped[..] else {
            panic!("{skipped:?}");
        };
        let text = core::str::from_utf8(before).is_ok();
        assert_eq!(matches!(reason, SkipReason::NoCertificate), text);
        assert_eq!(matches!(reason, SkipReason::UnknownFormat), !text);
    }

    // One with a whole block of PEM in it, and one that is refused besides.
    let key = straumr_test_crypto::p384_key(b"nested");
    let nested = |critical| {
        let comment = Extension {
            oid: straumr_crypto::oid!(1, 2, 3, 4).into(),
            critical,
            value: [b"\n", good.as_bytes()].concat(),
        };
        let valid = Validity::new(
            Time::from_unix(UnixSecond::new(1)),
            Time::from_unix(UnixSecond::new(2)),
        )
        .unwrap();
        let name = DistinguishedName::common_name("nested");
        let signer = CertSigner::Ecdsa(&key);
        Certificate::fixture_self(&signer, &name, &valid, 1, &[comment])
            .unwrap()
            .to_der()
            .to_vec()
    };
    let sound = nested(false);
    let (loaded, skipped) = read(&sound);
    assert_eq!((loaded, skipped.len()), (1, 0));
    let mut damaged = alloc::vec![nested(true), [&sound[..], b"\n"].concat()];
    damaged.push(sound[..sound.len() - 1].to_vec());
    // Of the outer length: indefinite, not the shortest, and a short one.
    assert_eq!(sound[..2], [0x30, 0x82]);
    for (length, rest) in [(&[0x80][..], 4), (&[0x84, 0, 0], 2), (&[2], 2)] {
        damaged.push([&[0x30], length, &sound[rest..]].concat());
    }
    for file in damaged {
        let (loaded, skipped) = read(&file);
        assert_eq!(loaded, 0);
        assert!(matches!(skipped[..], [(None, SkipReason::Refused(_))]));
    }
}

#[test]
fn environment_overrides_each_source_independently() {
    let scratch = straumr_test_base::Scratch::new("environment");
    let base = RootPlan::relative_to(scratch.path()).unwrap();
    let resolve = |file: &str, dirs: &str| {
        base.resolve(|name| match name {
            ENV_FILE => Some(file.into()),
            ENV_DIR => Some(dirs.into()),
            _ => panic!("unexpected variable {name}"),
        })
        .unwrap()
    };
    let defaults = base.resolve(|_| None).unwrap();
    let empty = resolve("", "");
    assert_eq!(empty.file_setting(), None);
    assert_eq!(empty.directory_setting(), None);
    assert_eq!(empty.files(), defaults.files());
    assert_eq!(empty.directories(), defaults.directories());
    let file = resolve("bundle", "");
    assert_eq!(file.file_setting(), Some(RootSetting::EnvFile));
    assert_eq!(file.directory_setting(), None);
    assert_eq!(file.files(), [scratch.path().join("bundle")]);
    assert_eq!(file.directories(), defaults.directories());
    let dirs = resolve("", "certs");
    assert_eq!(dirs.file_setting(), None);
    assert_eq!(dirs.directory_setting(), Some(RootSetting::EnvDirs));
    assert_eq!(dirs.files(), defaults.files());
    assert_eq!(dirs.directories(), [scratch.path().join("certs")]);
    let separators = std::env::join_paths(["", ""]).unwrap();
    let none = resolve("", separators.to_str().unwrap());
    assert!(
        none.directory_setting() == Some(RootSetting::EnvDirs) && none.directories().is_empty()
    );
}

#[test]
fn root_file_limits() {
    let dir = straumr_test_base::Scratch::new("root-limits");
    let path = dir.path().join("roots");
    std::fs::write(&path, b"abc").unwrap();
    assert_eq!(read_root_file(&path, 3).unwrap(), b"abc");
    for limit in [HASHED_ROOT_BYTES, ROOT_BUNDLE_BYTES] {
        std::fs::File::create(&path)
            .unwrap()
            .set_len(limit + 1)
            .unwrap();
        assert!(matches!(
            read_root_file(&path, limit),
            Err(SkipReason::TooLarge {limit: cap, observed}) if cap == limit && observed == limit + 1
        ));
    }
    let sources = RootPlan::with_overrides(Some(&path), Some(&[])).unwrap();
    let error = sources.load(&mut RootCertStore::new()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
}

#[test]
fn an_empty_entry_names_no_directory() {
    let joined = |dirs: &[&str]| std::env::join_paths(dirs).unwrap();
    for (value, expected) in [
        (joined(&["a", ""]), &["a"][..]),
        (joined(&["", "a", "", "b"]), &["a", "b"]),
        (joined(&["", ""]), &[]),
    ] {
        let expected: Vec<_> = expected.iter().map(PathBuf::from).collect();
        assert_eq!(listed_dirs(&value), expected);
    }
}

#[test]
fn each_refused_root_is_reported_where_it_was_found() {
    let bad =
        straumr_crypto::der::pem_encode(straumr_crypto::der::PemLabel::Certificate, &[0x30, 0]);
    let (loaded, report) = read_bundle(bad.repeat(2));
    assert_eq!(loaded, 0);
    assert_eq!(report.skipped().len(), 2);
    for (index, skipped) in report.skipped().iter().enumerate() {
        assert_eq!(skipped.index, Some(crate::PemIndex(index)));
        assert!(matches!(skipped.reason, SkipReason::Refused(_)));
    }
}

#[test]
fn named_directory_missing_rolls_back_bundle() {
    let dir = straumr_test_base::Scratch::new("named-directory");
    let bundle = dir.path().join("bundle.pem");
    std::fs::write(&bundle, pem()).unwrap();
    let missing = dir.path().join("missing");
    let sources = RootPlan::fixture(
        Selection::Usual(alloc::vec![bundle]),
        Selection::Supplied(alloc::vec![dir.path().to_path_buf(), missing.clone()]),
    );
    let mut store = RootCertStore::new();
    let failure = sources.load(&mut store).unwrap_err();
    // The stop is the reason, though entries were skipped before and one root was usable.
    assert!(matches!(
        stop(&failure),
        LoadStop::Unreadable {
            ordinal: crate::RootSourceIndex(1),
            ..
        }
    ));
    assert_eq!(failure.report().usable(), 1);
    assert_eq!(failure.report().skipped_count(), 2);
    assert!(failure.to_string().contains("#2"));
    let error = std::io::Error::from(failure);
    assert_eq!(store.len(), 0);
    assert_eq!(error.kind(), ErrorKind::NotFound);
    // The path is the setting's value, which the caller has.
    let said = alloc::format!("{error} {error:?}");
    assert!(said.contains("a given directory"), "{said}");
    assert!(!said.contains(&missing.display().to_string()), "{said}");
}

/// Only where there is no place to look may the native roots be left
/// out. A bundle that is missing, unreadable or empty stays an error
/// beside other roots, and changes nothing.
#[test]
fn native_roots_are_left_out_only_with_nowhere_to_look() {
    let scratch = straumr_test_base::Scratch::new("expected");
    let dir = scratch.path();
    let (empty, bundle) = (dir.join("empty.pem"), dir.join("bundle.pem"));
    std::fs::write(&empty, "").unwrap();
    std::fs::write(&bundle, pem()).unwrap();
    let missing = dir.join("missing");
    let sources = |files: &[&PathBuf], dirs: &[&PathBuf], named: bool| {
        RootPlan::fixture(
            if named {
                files
                    .first()
                    .map_or(Selection::Disabled, |p| Selection::Supplied((*p).clone()))
            } else {
                Selection::Usual(files.iter().copied().cloned().collect())
            },
            if named {
                Selection::Supplied(dirs.iter().copied().cloned().collect())
            } else {
                Selection::Usual(dirs.iter().copied().cloned().collect())
            },
        )
    };
    let nowhere = sources(&[], &[], false);
    for (sources, expected) in [
        (&nowhere, Ok(0)),
        (&sources(&[&bundle], &[], false), Ok(1)),
        (&sources(&[&bundle], &[], true), Ok(1)),
        (
            &sources(&[&missing], &[&missing], false),
            Err(ErrorKind::NotFound),
        ),
        (&sources(&[&missing], &[], true), Err(ErrorKind::NotFound)),
        (&sources(&[], &[&missing], true), Err(ErrorKind::NotFound)),
        (&sources(&[&empty], &[], false), Err(ErrorKind::InvalidData)),
    ] {
        let mut store = RootCertStore::new();
        store.add_pem(&pem()).unwrap();
        let result = sources.load_if_expected(&mut store);
        assert_eq!(
            result.map(|()| store.len() - 1).map_err(|e| e.kind()),
            expected
        );
        if expected.is_err() {
            assert_eq!(store.len(), 1);
        }
    }
    // Asked for alone they are never left out.
    let alone = nowhere.load(&mut RootCertStore::new());
    assert_eq!(alone.unwrap_err().kind(), ErrorKind::NotFound);
}

/// Naming one source leaves the other to the known locations, of
/// which only Unix has any.
#[test]
fn known_locations_are_those_of_unix() {
    let named = [std::env::current_dir().unwrap().join("named")];
    let sources = RootPlan::with_overrides(None, None).unwrap();
    assert_eq!(sources.files().is_empty(), !HAS_KNOWN_LOCATIONS);
    assert_eq!(sources.directories().is_empty(), !HAS_KNOWN_LOCATIONS);
    let sources = RootPlan::with_overrides(Some(&named[0]), None).unwrap();
    assert_eq!(sources.files(), named);
    assert_eq!(sources.directories().is_empty(), !HAS_KNOWN_LOCATIONS);
    let sources = RootPlan::with_overrides(None, Some(&named)).unwrap();
    assert_eq!(sources.files().is_empty(), !HAS_KNOWN_LOCATIONS);
    assert_eq!(sources.directories(), named);
}

/// Whoever names a file and no directory trusts what is in it and nothing else, also
/// where the system has a verifier of its own. Without the file nobody is trusted.
#[test]
fn a_named_file_is_all_that_is_trusted_on_every_system() {
    use crate::ReferenceName;
    use crate::x509::{Certificate, Time};
    let valid = validity();
    let server = || {
        Certificate::loopback_server(&valid, &[crate::ReferenceName::parse("localhost").unwrap()])
            .unwrap()
            .0
    };
    let (known, stranger) = (server(), server());
    let scratch = straumr_test_base::Scratch::new("named-alone");
    let file = scratch.path().join("roots.pem");
    std::fs::write(&file, known.to_pem()).unwrap();
    let mut roots = RootCertStore::new();
    let loaded = RootPlan::with_overrides(Some(&file), Some(&[]))
        .unwrap()
        .load(&mut roots);
    assert_eq!((loaded.unwrap().loaded(), roots.len()), (1, 1));
    let policy = crate::CertificatePolicy::new(roots);
    let now = Time::fixture();
    let name = ReferenceName::parse("localhost").unwrap();
    for (cert, trusted) in [(&known, true), (&stranger, false)] {
        let chain = [cert.to_der().to_vec()];
        let verdict = policy.verify_server_chain(&chain, &name, &now);
        assert_eq!(verdict.is_ok(), trusted, "{verdict:?}");
    }

    let absent = scratch.path().join("absent.pem");
    let mut roots = RootCertStore::new();
    let plan = RootPlan::with_overrides(Some(&absent), Some(&[])).unwrap();
    let error = plan.load(&mut roots).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
    assert!(roots.is_empty());
}

/// A named file that is missing is reported, not silently passed.
#[test]
fn named_file_missing() {
    let dir = straumr_test_base::Scratch::new("named");
    let sources = RootPlan::fixture(
        Selection::Supplied(dir.path().join("absent.pem")),
        Selection::Usual(alloc::vec![dir.path().to_path_buf()]),
    );
    std::fs::write(dir.path().join("00000000.0"), pem()).unwrap();
    let mut store = RootCertStore::new();
    let e = sources.load(&mut store).unwrap_err();
    assert_eq!(store.len(), 0);
    assert_eq!(e.report().skipped().len(), 1);
    assert_eq!(e.kind(), ErrorKind::NotFound);
    assert!(e.to_string().contains("given file"), "{e}");
}

/// A failure keeps its reason, and names the variable only if that is where
/// the source comes from.
#[test]
fn an_unusable_named_file_says_why() {
    let dir = straumr_test_base::Scratch::new("unreadable");
    // A directory is no regular file. Unlike a file without permission it
    // also fails for root.
    for (env, expected) in [(true, RootSetting::EnvFile), (false, RootSetting::File)] {
        let sources = RootPlan::fixture(
            if env {
                Selection::Environment(dir.path().to_path_buf())
            } else {
                Selection::Supplied(dir.path().to_path_buf())
            },
            Selection::Disabled,
        );
        let error = sources.load(&mut RootCertStore::new()).unwrap_err();
        assert!(matches!(
            error.report().skipped()[0].reason,
            SkipReason::NotAFile
        ));
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        let LoadStop::Unreadable {
            setting, source, ..
        } = stop(&error)
        else {
            panic!("{error:?}");
        };
        assert_eq!(*setting, expected);
        let reason = source.get_ref().unwrap().downcast_ref::<SkipReason>();
        assert!(matches!(reason, Some(SkipReason::NotAFile)));
        assert_eq!(error.to_string().contains(ENV_FILE), env);
    }
}

#[test]
fn a_parse_error_does_not_hide_the_first_read_error() {
    let dir = straumr_test_base::Scratch::new("mixed-errors");
    let bundle = dir.path().join("bundle.pem");
    let sources = RootPlan::fixture(
        Selection::Supplied(bundle.clone()),
        Selection::Usual(alloc::vec![bundle.clone()]),
    );
    let sample = crate::roots::limits::ROOT_LOAD_DETAILS;
    let block = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    // Also if the sample has no room for it.
    for (text, before) in [
        ("no certificates".to_string(), 1),
        (block.repeat(sample), sample),
    ] {
        std::fs::write(&bundle, text).unwrap();
        let system = std::fs::read_dir(&bundle).unwrap_err();
        let error = sources.load(&mut RootCertStore::new()).unwrap_err();
        let report = error.report();
        assert_eq!(report.skipped_count(), before + 1);
        assert_eq!(report.skipped().len(), (before + 1).min(sample));
        // The sample is of the first ones, in their order, and nothing is put in for the reason.
        for (index, skipped) in report.skipped().iter().take(before).enumerate() {
            assert!(!matches!(skipped.reason, SkipReason::Io(_)));
            let expected = (before == sample).then_some(crate::PemIndex(index));
            assert_eq!(skipped.index, expected);
        }
        assert_eq!(error.kind(), system.kind());
        let InstalledRootsReason::Unusable(Some(SkipReason::Io(source))) = error.reason() else {
            panic!("{error:?}");
        };
        assert_eq!(source.raw_os_error(), system.raw_os_error());
    }
}

/// The first read failure is the one that is told, not the last.
#[test]
fn the_first_of_two_read_errors_is_the_reason() {
    let mut recorder = Recorder::new();
    let path = Path::new("bundle.pem");
    let io = |code| SkipReason::Io(std::io::Error::from_raw_os_error(code).into());
    for reason in [
        SkipReason::NotAFile,
        io(13),
        io(2),
        SkipReason::NoCertificate,
    ] {
        recorder.skip(path, None, reason);
    }
    let error = recorder.finish(Ok(())).unwrap_err();
    let InstalledRootsReason::Unusable(Some(SkipReason::Io(source))) = error.reason() else {
        panic!("{error:?}");
    };
    assert_eq!(source.raw_os_error(), Some(13));
}

/// A usual place that is there and cannot be read is not a missing one.
#[test]
fn an_unreadable_usual_place_is_not_called_missing() {
    let dir = straumr_test_base::Scratch::new("unreadable-usual");
    let sources = RootPlan::fixture(
        Selection::Usual(alloc::vec![
            dir.path().join("missing"),
            dir.path().to_path_buf()
        ]),
        Selection::Supplied(Vec::new()),
    );
    let error = sources.load(&mut RootCertStore::new()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert!(matches!(
        error.reason(),
        InstalledRootsReason::Unusable(Some(SkipReason::NotAFile))
    ));
}

/// A label comes from the file, which may be something else entirely.
#[test]
fn nothing_from_a_file_is_quoted() {
    const MARKER: &str = "hunter2";
    let dir = straumr_test_base::Scratch::new("marker");
    let file = dir.path().join("roots.pem");
    let label = alloc::format!("{MARKER} CERTIFICATE");
    let body = alloc::format!("-----BEGIN {label}-----\nAA==\n-----END {label}-----\n");
    std::fs::write(&file, body).unwrap();
    let sources = RootPlan::with_overrides(Some(&file), Some(&[])).unwrap();
    let error = sources.load(&mut RootCertStore::new()).unwrap_err();
    let skipped = &error.report().skipped()[0];
    let other = PemError::OtherLabel { found: None };
    assert!(matches!(skipped.reason, SkipReason::Pem(cause) if cause == other));
    assert_eq!(skipped.index, Some(crate::PemIndex(0)));
    let mut said = alloc::format!("{skipped} {skipped:?}");
    assert!(said.contains("the PEM block cannot be used"), "{said}");
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    said += &alloc::format!("{error} {error:?}");
    let mut next = std::error::Error::source(&error);
    while let Some(cause) = next {
        said += &alloc::format!("{cause}");
        next = cause.source();
    }
    assert!(!said.contains(MARKER), "{said}");
}

/// A usual directory that is there and empty gives no reason but itself.
/// One that was named is told that it has no hash names.
#[test]
fn an_empty_directory_holds_no_usable_root() {
    let dir = straumr_test_base::Scratch::new("empty-directory");
    for explicit_dirs in [false, true] {
        let sources = RootPlan::fixture(
            Selection::Disabled,
            if explicit_dirs {
                Selection::Supplied(alloc::vec![dir.path().to_path_buf()])
            } else {
                Selection::Usual(alloc::vec![dir.path().to_path_buf()])
            },
        );
        let error = sources.load(&mut RootCertStore::new()).unwrap_err();
        let InstalledRootsReason::Unusable(reason) = error.reason() else {
            panic!("{error:?}");
        };
        match reason {
            None => assert!(!explicit_dirs),
            Some(SkipReason::NoHashedFiles) => assert!(explicit_dirs),
            Some(other) => panic!("{other:?}"),
        }
    }
}

#[cfg(unix)]
#[test]
fn a_substituted_fifo_is_refused_at_open() {
    use rustix::fs::{CWD, Mode, mkfifoat};
    let dir = straumr_test_base::Scratch::new("root-fifo");
    let path = dir.path().join("root");
    std::fs::write(&path, b"regular").unwrap();
    let result = read_with(&path, HASHED_ROOT_BYTES, |file| {
        std::fs::remove_file(file)?;
        mkfifoat(CWD, file, Mode::RUSR | Mode::WUSR)?;
        open_root(file)
    });
    assert!(matches!(result, Err(SkipReason::NotAFile)));
}

#[test]
fn installed_roots_plan_pins_relative_paths_and_can_disable_bundles() {
    let scratch = straumr_test_base::Scratch::new("root-plan");
    let directory = scratch.path().join("certs");
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(directory.join("aaaaaaaa.0"), pem()).unwrap();
    let plan = RootPlan::relative_to(scratch.path())
        .unwrap()
        .with_overrides(None, Some(&[PathBuf::from("certs")]))
        .unwrap()
        .without_bundle();
    assert!(plan.files().is_empty());
    assert_eq!(plan.directories(), [directory]);
    let roots = plan.load(&mut RootCertStore::new()).unwrap();
    assert_eq!(roots.loaded(), 1);
}

#[cfg(unix)]
#[test]
fn installed_roots_search_order() {
    let plan = RootPlan::with_overrides(None, None).unwrap();
    let paths = |items: &[&str]| items.iter().map(PathBuf::from).collect::<Vec<_>>();
    assert_eq!(
        plan.files(),
        paths(&[
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            "/etc/pki/tls/cacert.pem",
            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
            "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
            "/etc/ssl/cert.pem",
            "/usr/local/etc/ssl/cert.pem",
            "/usr/local/share/certs/ca-root-nss.crt",
            "/etc/openssl/certs/ca-certificates.crt",
        ])
    );
    assert_eq!(
        plan.directories(),
        paths(&[
            "/etc/ssl/certs",
            "/etc/pki/tls/certs",
            "/usr/local/share/certs",
            "/etc/openssl/certs"
        ])
    );
}

#[test]
fn aggregate_limits_roll_back_after_a_good_bundle() {
    let space = straumr_test_base::Scratch::new("installed-budget");
    let dir = space.path();
    let bundle = dir.join("roots.pem");
    let text = pem();
    std::fs::write(&bundle, &text).unwrap();
    std::fs::write(dir.join("12345678.0"), &text).unwrap();
    let plan = RootPlan::with_overrides(Some(&bundle), Some(&[dir.to_path_buf()])).unwrap();
    // Two selected locations and both directory entries, including the non-hash.
    let exact = Budget {
        bytes: 2 * text.len() as u64,
        entries: 4,
        certificates: 2,
    };
    for (budget, limit) in [
        (
            Budget {
                bytes: exact.bytes - 1,
                ..exact
            },
            RootLimit::Bytes,
        ),
        (
            Budget {
                entries: 3,
                ..exact
            },
            RootLimit::Entries,
        ),
        (
            Budget {
                certificates: 1,
                ..exact
            },
            RootLimit::Certificates,
        ),
    ] {
        let mut store = RootCertStore::new();
        let error = run(
            &mut store,
            &plan,
            RootRequirement::Aggregate,
            budget,
            open_root,
        )
        .unwrap_err();
        assert!(matches!(stop(&error), LoadStop::Limit(got) if *got == limit));
        assert!(store.is_empty());
        assert_eq!(error.report().usable(), 1);
    }
    let out = run(
        &mut RootCertStore::new(),
        &plan,
        RootRequirement::EachNamed,
        exact,
        open_root,
    )
    .unwrap();
    assert_eq!(out.loaded(), 1);
    let summary = out.report().summary();
    assert_eq!((summary.bundle, summary.directories), (1, 1));
}

#[test]
fn named_sources_can_be_required_and_failure_samples_are_bounded() {
    use crate::telemetry::Event::PkiInstalledRootsSkipped;
    use straumr_test_events::observed;
    let space = straumr_test_base::Scratch::new("installed-required");
    let dir = space.path();
    let bad = dir.join("bad");
    let good = dir.join("12345678.0");
    let count = crate::roots::limits::ROOT_LOAD_DETAILS + 3;
    let block = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(&bad, block.repeat(count)).unwrap();
    std::fs::write(&good, pem()).unwrap();
    let mut store = RootCertStore::new();
    let plan = RootPlan::with_overrides(Some(&bad), Some(&[dir.to_path_buf()])).unwrap();
    let out = plan.load_with(&mut store, RootRequirement::EachNamed);
    assert!(matches!(stop(&out.unwrap_err()), LoadStop::Required { .. }));
    assert!(store.is_empty());
    let (out, events) = observed(|| plan.load(&mut store).unwrap());
    assert_eq!(out.loaded(), 1);
    let report = out.report();
    // Nobody has an error, so the event has to tell.
    let load = crate::model::PkiRootLoad {
        directories: 1,
        refused: count,
        ..Default::default()
    };
    assert_eq!(
        events,
        [PkiInstalledRootsSkipped {
            load,
            aborted: false
        }]
    );
    let clean = RootPlan::with_overrides(Some(&good), Some(&[])).unwrap();
    let (_, events) = observed(|| clean.load(&mut RootCertStore::new()).unwrap());
    assert!(events.is_empty(), "{events:?}");
    assert_eq!(report.skipped_count(), count);
    assert_eq!(
        report.skipped().len(),
        crate::roots::limits::ROOT_LOAD_DETAILS
    );
    let summary = report.summary();
    assert_eq!((summary.bundle, summary.directories), (0, 1));

    // What one named source gave does not count for the next.
    let empty = dir.join("empty");
    std::fs::create_dir(&empty).unwrap();
    let plan = RootPlan::with_overrides(Some(&good), Some(&[empty])).unwrap();
    let store = &mut RootCertStore::new();
    let error = plan
        .load_with(store, RootRequirement::EachNamed)
        .unwrap_err();
    assert!(matches!(
        stop(&error),
        LoadStop::Required {
            setting: RootSetting::Dirs,
            ordinal: RootSourceIndex(0)
        }
    ));
    assert!(store.is_empty());
    assert_eq!(error.report().usable(), 1);

    let usual = RootPlan::fixture(
        Selection::Usual(alloc::vec![bad, good]),
        Selection::Disabled,
    );
    let error = usual.load(&mut RootCertStore::new()).unwrap_err();
    assert_eq!(error.report().sources().len(), 1);
}

#[test]
fn a_shortage_ends_the_bundle_search_even_after_the_sample_is_full() {
    let scratch = straumr_test_base::Scratch::new("bundle-shortage");
    let bundle = scratch.path().join("bundle.pem");
    std::fs::write(&bundle, pem()).unwrap();
    let sample = crate::roots::limits::ROOT_LOAD_DETAILS;
    let plan = RootPlan::fixture(
        Selection::Usual(alloc::vec![bundle; sample + 2]),
        Selection::Disabled,
    );
    let mut calls = 0;
    let error = run(
        &mut RootCertStore::new(),
        &plan,
        RootRequirement::Aggregate,
        Budget::default(),
        |_| {
            calls += 1;
            if calls <= sample {
                Err(ErrorKind::PermissionDenied.into())
            } else {
                Err(ErrorKind::OutOfMemory.into())
            }
        },
    )
    .unwrap_err();
    assert_eq!(calls, sample + 1);
    assert_eq!(error.report().skipped_count(), calls);
    assert_eq!(error.report().skipped().len(), sample);
    assert!(matches!(
        stop(&error),
        LoadStop::Exhausted { named: None, .. }
    ));
    assert_eq!(error.kind(), ErrorKind::OutOfMemory);
    let roots = crate::RootsError::from(error);
    let cause = roots.shortage().unwrap();
    assert_eq!(cause.kind(), ErrorKind::OutOfMemory);
    assert!(core::ptr::eq(
        cause,
        core::error::Error::source(&roots)
            .unwrap()
            .downcast_ref()
            .unwrap()
    ));
}

#[test]
fn a_shortage_in_a_hash_directory_rolls_back_the_bundle() {
    use crate::telemetry::Event::PkiInstalledRootsSkipped;
    use straumr_test_events::observed;

    let scratch = straumr_test_base::Scratch::new("member-shortage");
    let dir = scratch.path();
    let empty = dir.join("empty");
    std::fs::create_dir(&empty).unwrap();
    let bundle = dir.join("bundle.pem");
    let member = dir.join("aaaaaaaa.0");
    std::fs::write(&bundle, pem()).unwrap();
    std::fs::write(&member, pem()).unwrap();
    let dirs = alloc::vec![empty, dir.to_path_buf()];
    for (selection, named) in [
        (Selection::Usual(dirs.clone()), None),
        (
            Selection::Environment(dirs),
            Some((RootSetting::EnvDirs, RootSourceIndex(1))),
        ),
    ] {
        let plan = RootPlan::fixture(Selection::Supplied(bundle.clone()), selection);
        let mut store = RootCertStore::new();
        store.add_pem(&pem()).unwrap();
        let (result, events) = observed(|| {
            run(
                &mut store,
                &plan,
                RootRequirement::Aggregate,
                Budget::default(),
                |path| {
                    if path == member {
                        Err(ErrorKind::OutOfMemory.into())
                    } else {
                        open_root(path)
                    }
                },
            )
        });
        let error = result.unwrap_err();
        assert!(matches!(stop(&error), LoadStop::Exhausted { named: got, .. } if *got == named));
        let report = error.report();
        assert_eq!(report.usable(), 1);
        assert_eq!(report.skipped_count(), 1 + usize::from(named.is_some()));
        let last = report.skipped().last().unwrap();
        assert_eq!(last.path, member);
        assert!(
            matches!(&last.reason, SkipReason::Io(e) if core::ptr::eq(&**e, error.shortage().unwrap()))
        );
        assert_eq!(
            events,
            [PkiInstalledRootsSkipped {
                load: report.summary(),
                aborted: true
            }]
        );
        assert_eq!(store.len(), 1);
        assert_eq!(plan.load(&mut store).unwrap().loaded(), 2);
        assert_eq!(store.len(), 3);
    }
}

#[test]
fn resolution_and_reads_agree_on_shortages() {
    use super::load::resolve_error;
    assert!(matches!(
        resolve_error(ErrorKind::OutOfMemory.into()),
        LoadStop::Exhausted { named: None, .. }
    ));
    for kind in [
        ErrorKind::NotFound,
        ErrorKind::PermissionDenied,
        ErrorKind::WouldBlock,
        ErrorKind::QuotaExceeded,
    ] {
        assert!(matches!(resolve_error(kind.into()), LoadStop::Resolve(_)));
        assert!(matches!(
            Failure::from(std::io::Error::from(kind)),
            Failure::Entry(SkipReason::Io(_))
        ));
    }
}
