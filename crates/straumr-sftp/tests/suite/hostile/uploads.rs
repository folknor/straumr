use super::*;

on_both! {
    an_upload_checkpoint_stops_at_the_first_failed_write,
    resume_requires_a_size_from_the_open_file,
    an_upload_resumes_only_onto_a_long_enough_file,
    a_failed_close_or_wrong_size_fails_the_upload,
    upload_does_not_queue_an_overflowing_chunk_for_cleanup_to_send,
    only_a_missing_fstat_is_forgiven,
    an_exclusive_upload_continues_in_the_file_it_made,
    a_lost_connection_is_noticed_before_the_source_is_read_again,
    missing_file_evidence_survives_optional_checks,
    source_failure_does_not_hide_a_refused_cleanup_close,
    unsupported_sync_leaves_both_upload_sources_unbound,
}

fn an_upload_checkpoint_stops_at_the_first_failed_write(driver: Driver) {
    let (sender, handles) = mpsc::channel();
    let mut writes = 0;
    let mut sftp = answering(driver, quick(), &[], move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            // The fourth write fails, and those after it succeed.
            WRITE => {
                writes += 1;
                status(
                    r.id,
                    if writes == 4 {
                        StatusCode::Failure
                    } else {
                        StatusCode::Ok
                    },
                )
            }
            CLOSE => {
                sender.send(r.field().0.to_vec()).unwrap();
                status(r.id, StatusCode::Ok)
            }
            kind => panic!("request {kind}"),
        })
    });
    let mut checkpoint = UploadCheckpoint::default();
    let chunk = sftp.transfer_limits().write_bytes.get();
    let source = pattern((8 * chunk).max(1_000_000));
    let error = sftp
        .upload_with(
            common::remote("/a"),
            source.as_slice(),
            &UploadOptions::default(),
            &mut checkpoint,
        )
        .unwrap_err();
    assert_eq!(error.status(), Some(StatusCode::Failure));
    assert_eq!(checkpoint.offset().get(), 3 * chunk as u64);
    assert_eq!(handles.recv().unwrap(), b"h", "the file was closed");
    assert!(sftp.is_usable());
}

fn resume_requires_a_size_from_the_open_file(driver: Driver) {
    for code in [StatusCode::Failure, StatusCode::OpUnsupported] {
        let mut sftp = answering(driver, quick(), &[], move |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                FSTAT => status(r.id, code),
                CLOSE => status(r.id, StatusCode::Ok),
                kind => panic!("request {kind}"),
            })
        });
        let mut checkpoint = UploadCheckpoint::resume(
            remote("/a"),
            straumr_sftp::Offset::new(11),
            straumr_sftp::Provenance::MadeByThisUpload,
        );
        let options = UploadOptions::default();
        let error = sftp
            .upload_with(common::remote("/a"), io::empty(), &options, &mut checkpoint)
            .unwrap_err();
        assert!(
            matches!(&error, Error::SizeUnknown { path, .. } if *path == remote("/a")),
            "{error}"
        );
    }
}

fn an_upload_resumes_only_onto_a_long_enough_file(driver: Driver) {
    let mut sftp = answering(driver, quick(), &[], |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            FSTAT => attrs(r.id, 10, 1),
            CLOSE => status(r.id, StatusCode::Ok),
            kind => panic!("request {kind}"),
        })
    });
    let mut checkpoint = UploadCheckpoint::resume(
        remote("/a"),
        straumr_sftp::Offset::new(11),
        straumr_sftp::Provenance::MadeByThisUpload,
    );
    let options = UploadOptions::default();
    let error = sftp
        .upload_with(common::remote("/a"), io::empty(), &options, &mut checkpoint)
        .unwrap_err();
    assert!(
        matches!(error, Error::Changed(_, Change::ShorterThanCheckpoint)),
        "{error}"
    );
    assert_eq!(checkpoint, UploadCheckpoint::default());
}

fn a_failed_close_or_wrong_size_fails_the_upload(driver: Driver) {
    for (size, close) in [(5, StatusCode::Failure), (4, StatusCode::Ok)] {
        let mut closes = 0;
        let mut sftp = answering(driver, quick(), &[], move |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                FSTAT => attrs(r.id, size, 1),
                CLOSE => {
                    closes += 1;
                    assert_eq!(closes, 1);
                    status(r.id, close)
                }
                _ => status(r.id, StatusCode::Ok),
            })
        });
        let mut checkpoint = UploadCheckpoint::default();
        let options = UploadOptions::default();
        let result = sftp.upload_with(
            common::remote("/a"),
            &b"12345"[..],
            &options,
            &mut checkpoint,
        );
        match result.unwrap_err() {
            Error::SizeMismatch {
                expected, actual, ..
            } if expected.get() == 5 && actual.get() == 4 => assert_eq!(size, 4),
            error => assert_eq!((error.status(), size), (Some(StatusCode::Failure), 5)),
        }
        assert_eq!(checkpoint == UploadCheckpoint::default(), size == 4);
        sftp.remove_file(common::remote("/a")).unwrap();
    }
}

fn upload_does_not_queue_an_overflowing_chunk_for_cleanup_to_send(driver: Driver) {
    let mut sftp = answering(driver, quick(), &[], |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            FSTAT => attrs(r.id, u64::MAX, 1),
            kind::FSETSTAT | CLOSE => status(r.id, StatusCode::Ok),
            kind => panic!("request {kind}"),
        })
    });
    let mut checkpoint = UploadCheckpoint::resume(
        remote("/a"),
        straumr_sftp::Offset::new(u64::MAX),
        straumr_sftp::Provenance::MadeByThisUpload,
    );
    assert!(matches!(
        sftp.upload_with(
            remote("/a"),
            &b"x"[..],
            &UploadOptions::default(),
            &mut checkpoint
        ),
        Err(Error::LimitExceeded(Limit::Offset))
    ));
    assert!(sftp.is_usable());
}

fn only_a_missing_fstat_is_forgiven(driver: Driver) {
    for (code, fine) in [
        (StatusCode::OpUnsupported, true),
        (StatusCode::Failure, true),
        (StatusCode::PermissionDenied, false),
        (StatusCode::NoSuchFile, false),
    ] {
        let mut sftp = answering(driver, quick(), &[], move |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                FSTAT => status(r.id, code),
                _ => status(r.id, StatusCode::Ok),
            })
        });
        assert_eq!(
            sftp.upload(common::remote("/a"), &b"x"[..]).is_ok(),
            fine,
            "{code:?}"
        );
    }
}

fn an_exclusive_upload_continues_in_the_file_it_made(driver: Driver) {
    let mut exists = false;
    let mut failed = false;
    let mut sftp = answering(driver, quick(), &[], move |r| {
        Some(match r.kind {
            OPEN => {
                let exclusive = r.field().1[3] & 0x20 != 0;
                if exclusive && std::mem::replace(&mut exists, true) {
                    status(r.id, StatusCode::Failure)
                } else {
                    handle(r.id, b"h")
                }
            }
            FSTAT => attrs(r.id, 0, 1),
            WRITE if !std::mem::replace(&mut failed, true) => status(r.id, StatusCode::Failure),
            _ => status(r.id, StatusCode::Ok),
        })
    });
    let options = UploadOptions {
        overwrite: straumr_sftp::Overwrite::Exclusive,
        ..UploadOptions::default()
    };
    let mut checkpoint = UploadCheckpoint::default();
    let data = &b"x"[..];
    sftp.upload_with(common::remote("/a"), data, &options, &mut checkpoint)
        .unwrap_err();
    assert_eq!(
        (
            checkpoint.offset().get(),
            checkpoint.provenance() == straumr_sftp::Provenance::MadeByThisUpload
        ),
        (0, true)
    );
    // The second attempt gets past the open. This server then states a size
    // of zero, so the upload as a whole still fails.
    let error = sftp
        .upload_with(common::remote("/a"), data, &options, &mut checkpoint)
        .unwrap_err();
    assert!(matches!(error, Error::SizeMismatch { .. }), "{error}");
    // Somebody else may have written to it or replaced it, so it counts as
    // somebody else's from here on, and that is refused.
    assert_eq!(checkpoint, UploadCheckpoint::default());
    let error = sftp
        .upload_with(common::remote("/a"), data, &options, &mut checkpoint)
        .unwrap_err();
    assert_eq!(error.status(), Some(StatusCode::Failure));
    assert!(checkpoint.provenance() != straumr_sftp::Provenance::MadeByThisUpload);
    // A caller who knows better goes on in it, from the start.
    let mut known = UploadCheckpoint::resume(
        remote("/a"),
        straumr_sftp::Offset::new(0),
        straumr_sftp::Provenance::MadeByThisUpload,
    );
    let sent = sftp
        .upload_with(common::remote("/a"), &b""[..], &options, &mut known)
        .unwrap();
    assert_eq!(
        (
            sent.end.get(),
            known.provenance() == straumr_sftp::Provenance::MadeByThisUpload
        ),
        (0, true)
    );

    // The same goes for a file that is shorter than the checkpoint.
    let mut longer = UploadCheckpoint::resume(
        remote("/a"),
        straumr_sftp::Offset::new(1),
        straumr_sftp::Provenance::MadeByThisUpload,
    );
    let error = sftp
        .upload_with(common::remote("/a"), data, &options, &mut longer)
        .unwrap_err();
    assert!(
        matches!(error, Error::Changed(_, Change::ShorterThanCheckpoint)),
        "{error}"
    );
    assert_eq!(longer, UploadCheckpoint::default());
}

/// Hands out one chunk at a time, each only after the server has the last.
struct InStep(mpsc::Receiver<()>, u32);

impl Read for InStep {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1 == 0 {
            return Ok(0);
        }
        if self.1 < 20 {
            self.0
                .recv_timeout(straumr_test_support::patience())
                .map_err(io::Error::other)?;
        }
        self.1 -= 1;
        buf.fill(1);
        Ok(buf.len())
    }
}

#[test]
fn chunks_are_sent_while_the_source_blocks() {
    let (sender, arrived) = mpsc::channel();
    let mut sftp = answering(Driver::Blocking, quick(), &[], move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            FSTAT => status(r.id, StatusCode::OpUnsupported),
            WRITE => {
                sender.send(()).unwrap();
                status(r.id, StatusCode::Ok)
            }
            _ => status(r.id, StatusCode::Ok),
        })
    });
    let sent = sftp
        .upload(common::remote("/a"), InStep(arrived, 20))
        .unwrap();
    assert_eq!(
        sent.end.get(),
        20 * sftp.transfer_limits().write_bytes.get() as u64
    );
}

fn a_lost_connection_is_noticed_before_the_source_is_read_again(driver: Driver) {
    struct Source(bool);
    impl Read for Source {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(
                !std::mem::replace(&mut self.0, true),
                "read beyond the unacknowledged window"
            );
            Ok(buf.len())
        }
    }
    let mut options = quick();
    options.window = straumr_sftp::TransferWindow::new(1).unwrap();
    let mut sftp = answering(driver, options, &[], |r| match r.kind {
        OPEN => Some(handle(r.id, b"h")),
        WRITE => None,
        unexpected => panic!("unexpected request {unexpected}"),
    });
    let error = sftp
        .upload(common::remote("/a"), Source(false))
        .unwrap_err();
    assert!(matches!(error, Error::Closed(_)), "{error}");
}

fn missing_file_evidence_survives_optional_checks(driver: Driver) {
    use straumr_sftp::FileEvidence;
    for code in [
        StatusCode::Ok,
        StatusCode::Failure,
        StatusCode::OpUnsupported,
    ] {
        let mut sftp = answering(driver, quick(), &[], move |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                FSTAT if code == StatusCode::Ok => fields().u32(r.id).u32(0).message(kind::ATTRS),
                FSTAT => status(r.id, code),
                READ => status(r.id, StatusCode::Eof),
                CLOSE => status(r.id, StatusCode::Ok),
                kind => panic!("request {kind}"),
            })
        });
        let path = remote("/a");
        let mut checkpoint = UploadCheckpoint::resume(
            path.clone(),
            straumr_sftp::Offset::new(1),
            straumr_sftp::Provenance::Unknown,
        );
        let options = UploadOptions::default();
        let refused = sftp
            .upload_with(&path, io::empty(), &options, &mut checkpoint)
            .unwrap_err();
        let Error::SizeUnknown { evidence, .. } = refused else {
            panic!("{refused}");
        };
        for evidence in [
            sftp.download(&path, io::sink()).unwrap().evidence,
            sftp.upload(&path, io::empty()).unwrap().evidence,
            evidence,
        ] {
            match evidence {
                FileEvidence::Reported(of) if of.size.is_none() => {
                    assert_eq!(code, StatusCode::Ok);
                }
                FileEvidence::Failed(s) => {
                    assert_eq!((code, s.code), (StatusCode::Failure, StatusCode::Failure));
                }
                FileEvidence::Unsupported(s) => {
                    assert_eq!(
                        (code, s.code),
                        (StatusCode::OpUnsupported, StatusCode::OpUnsupported)
                    );
                }
                other => panic!("{other:?}"),
            }
        }
    }
}

fn source_failure_does_not_hide_a_refused_cleanup_close(driver: Driver) {
    struct Failed;
    impl std::io::Read for Failed {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("source"))
        }
    }
    let mut sftp = answering(driver, quick(), &[], |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            CLOSE => status(r.id, StatusCode::PermissionDenied),
            kind => panic!("request {kind}"),
        })
    });
    let error = sftp
        .upload_with(
            common::remote("/target"),
            Failed,
            &UploadOptions::default(),
            &mut UploadCheckpoint::default(),
        )
        .unwrap_err();
    assert!(matches!(error, Error::Local { .. }));
    let report = sftp.take_dropped_changes();
    assert_eq!(report.changes.len(), 1);
    let close = &report.changes[0];
    assert_eq!(close.change().path().as_bytes(), b"/target");
    assert!(matches!(
        close.outcome(),
        straumr_sftp::Outcome::Refused {
            code: StatusCode::PermissionDenied,
            ..
        }
    ));
}

fn unsupported_sync_leaves_both_upload_sources_unbound(driver: Driver) {
    let mut sftp = answering(driver, quick(), &[], |_| panic!("unexpected request"));
    let options = UploadOptions {
        durability: straumr_sftp::Durability::Fsync,
        ..UploadOptions::default()
    };
    let path = common::remote("/a");
    let mut checkpoint = UploadCheckpoint::default();
    assert!(matches!(
        sftp.upload_with(&path, io::empty(), &options, &mut checkpoint),
        Err(Error::Unsupported(_))
    ));
    assert_eq!(checkpoint.path(), None);
    assert!(matches!(
        sftp.upload_file(
            &common::local("/there/is/no/such/file"),
            &path,
            &options,
            &mut checkpoint
        ),
        Err(Error::Unsupported(_))
    ));
    assert_eq!(checkpoint.path(), None);
}
