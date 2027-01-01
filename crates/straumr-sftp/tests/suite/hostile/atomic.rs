use super::*;

on_both! {
    a_failed_atomic_upload_removes_only_its_own_file,
    a_temporary_file_that_stays_is_reported,
    a_refused_rename_without_a_file_to_remove_is_an_unknown_outcome,
    a_connection_lost_during_the_rename_is_an_unknown_outcome,
}

/// A server for atomic uploads: `fault` picks the status for a request or ends
/// the connection.
fn atomic(
    driver: Driver,
    fault: impl Fn(&Seen) -> Option<StatusCode> + Send + 'static,
) -> (Served, Arc<Mutex<Vec<u8>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let kinds = Arc::clone(&log);
    let sftp = answering(driver, quick(), POSIX_RENAME, move |r| {
        kinds.lock().unwrap().push(r.kind);
        Some(match fault(r)? {
            StatusCode::Ok if r.kind == OPEN => handle(r.id, b"h"),
            StatusCode::Ok if r.kind == FSTAT => status(r.id, StatusCode::OpUnsupported),
            code => status(r.id, code),
        })
    });
    (sftp, log)
}

fn a_failed_atomic_upload_removes_only_its_own_file(driver: Driver) {
    // Which request fails, and what must follow it.
    use straumr_sftp::Op;
    for (bad, expected, rest) in [
        (OPEN, Op::Open, &[][..]),
        (WRITE, Op::Write, &[CLOSE, REMOVE]),
        (CLOSE, Op::Close, &[REMOVE]),
        (EXTENDED, Op::PosixRename, &[REMOVE]),
    ] {
        let (mut sftp, log) = atomic(driver, move |r| {
            Some(if r.kind == bad {
                StatusCode::Failure
            } else {
                StatusCode::Ok
            })
        });
        let error = sftp
            .upload_atomic(common::remote("/d/a"), &b"x"[..], &UploadOptions::default())
            .unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::Failure), "{bad}");
        assert!(matches!(error, Error::Status {operation, ..} if operation == expected));
        let log = log.lock().unwrap();
        let after = log.iter().position(|&kind| kind == bad).unwrap() + 1;
        assert_eq!(&log[after..], rest, "{bad}");
        if bad != OPEN {
            let record = sftp.interrupted_upload().unwrap();
            assert_eq!(record.publication(), Publication::NotPublished);
            assert_eq!(record.leftover(), Leftover::None);
            assert!(record.temporary.as_bytes().starts_with(b"/d/.straumr-"));
        }
    }
}

fn a_temporary_file_that_stays_is_reported(driver: Driver) {
    let (mut sftp, _) = atomic(driver, |r| {
        Some(if matches!(r.kind, EXTENDED | REMOVE) {
            StatusCode::PermissionDenied
        } else {
            StatusCode::Ok
        })
    });
    let options = UploadOptions::default();
    let error = sftp
        .upload_atomic(common::remote("/a"), &b"x"[..], &options)
        .unwrap_err();
    assert!(error.is_permission_denied(), "{error}");
    assert!(matches!(
        sftp.interrupted_upload().unwrap().cleanup(),
        Some(straumr_sftp::Outcome::Refused {
            code: StatusCode::PermissionDenied,
            ..
        })
    ));
    assert_eq!(
        sftp.interrupted_upload().unwrap().leftover(),
        Leftover::Present
    );
}

/// Over NFS a rename that is sent again after it was done finds its source gone.
fn a_refused_rename_without_a_file_to_remove_is_an_unknown_outcome(driver: Driver) {
    let absent = StatusCode::NoSuchFile;
    for code in [absent, StatusCode::Failure] {
        for exclusive in [false, true] {
            let (mut sftp, log) = atomic(driver, move |r| {
                Some(match r.kind {
                    EXTENDED | kind::RENAME => code,
                    REMOVE => absent,
                    _ => StatusCode::Ok,
                })
            });
            let options = UploadOptions {
                overwrite: if exclusive {
                    straumr_sftp::Overwrite::Exclusive
                } else {
                    straumr_sftp::Overwrite::Replace
                },
                ..UploadOptions::default()
            };
            let error = sftp
                .upload_atomic(remote("/a"), &b"x"[..], &options)
                .unwrap_err();
            assert_eq!(error.status(), None);
            assert!(!error.is_not_found());
            let Error::CommitUnknown {
                temporary, source, ..
            } = &error
            else {
                panic!("{error}");
            };
            assert!(
                matches!(&**source, Error::Status { path, .. } if *path == remote("/a")),
                "{source}"
            );
            assert_eq!(source.status(), Some(code));
            let record = sftp.interrupted_upload().unwrap();
            assert_eq!(&record.temporary, temporary);
            assert_eq!(record.publication(), Publication::Unknown);
            assert_eq!(record.leftover(), Leftover::None);
            assert!(sftp.is_usable());
            let rename = if exclusive { kind::RENAME } else { EXTENDED };
            assert!(log.lock().unwrap().ends_with(&[rename, REMOVE]));
        }
    }

    // Without a rename nothing contradicts anything.
    let (mut sftp, _) = atomic(driver, move |r| {
        Some(match r.kind {
            WRITE => StatusCode::Failure,
            REMOVE => absent,
            _ => StatusCode::Ok,
        })
    });
    let error = sftp
        .upload_atomic(remote("/a"), &b"x"[..], &UploadOptions::default())
        .unwrap_err();
    assert_eq!(error.status(), Some(StatusCode::Failure));
    let record = sftp.interrupted_upload().unwrap();
    assert_eq!(record.publication(), Publication::NotPublished);
    assert_eq!(record.leftover(), Leftover::None);
}

fn a_connection_lost_during_the_rename_is_an_unknown_outcome(driver: Driver) {
    let (mut sftp, _) = atomic(driver, |r| (r.kind != EXTENDED).then_some(StatusCode::Ok));
    let options = UploadOptions::default();
    let error = sftp
        .upload_atomic(common::remote("/a"), &b"x"[..], &options)
        .unwrap_err();
    let Error::CommitUnknown {
        temporary, source, ..
    } = &error
    else {
        panic!("{error}");
    };
    assert!(matches!(**source, Error::Closed(_)));
    let record = sftp.interrupted_upload().unwrap();
    assert_eq!(&record.temporary, temporary);
    assert_eq!(record.publication(), Publication::Unknown);
    assert_eq!(record.leftover(), Leftover::Unknown);

    // Lost earlier, the target is certainly untouched.
    let (mut sftp, _) = atomic(driver, |r| (r.kind != WRITE).then_some(StatusCode::Ok));
    let error = sftp
        .upload_atomic(common::remote("/a"), &b"x"[..], &options)
        .unwrap_err();
    assert!(matches!(error, Error::Closed(_)), "{error}");
    let record = sftp.interrupted_upload().unwrap();
    assert_eq!(record.publication(), Publication::NotPublished);
    assert_eq!(record.leftover(), Leftover::Present);
}
