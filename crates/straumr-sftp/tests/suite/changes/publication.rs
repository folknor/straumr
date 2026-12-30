use super::*;

#[test]
fn a_publication_that_was_answered_is_known_whatever_follows() {
    with_peers(async |peers| {
        // In one read with the end of the session.
        let mut sftp = scripted_async(peers, EXTENSIONS, |r| async move {
            Some(match r.kind {
                EXTENDED => [done(r.kind, r.id), BROKEN.to_vec()].concat(),
                kind => done(kind, r.id),
            })
        })
        .await;
        let options = UploadOptions::default();
        let sent = sftp.upload_atomic(remote("/a"), &b"x"[..], &options).await;
        assert_eq!(sent.unwrap().get(), 1);
        assert_eq!(sftp.interrupted_upload(), None);
        assert!(broken(stat(&mut sftp).await));
    });
}

#[test]
fn a_dropped_atomic_upload_outlives_the_next_one() {
    for (code, publication) in [
        (StatusCode::Ok, Publication::Published),
        (StatusCode::Failure, Publication::NotPublished),
    ] {
        with_peers(async |peers| {
            let asked = Arc::new(Notify::new());
            let gate = Arc::new(Notify::new());
            let (at_rename, go) = (Arc::clone(&asked), Arc::clone(&gate));
            let mut renames = 0;
            let mut sftp = scripted_async(peers, EXTENSIONS, move |r| {
                renames += u32::from(r.kind == EXTENDED);
                let first = r.kind == EXTENDED && renames == 1;
                let (asked, gate) = (Arc::clone(&asked), Arc::clone(&gate));
                async move {
                    if first {
                        asked.notify_one();
                        gate.notified().await;
                        return Some(status(r.id, code));
                    }
                    Some(done(r.kind, r.id))
                }
            })
            .await;
            let options = UploadOptions::default();
            tokio::select! {
                biased;
                result = sftp.upload_atomic(remote("/a"), &b"x"[..], &options) => panic!("{result:?}"),
                () = at_rename.notified() => {}
            }
            let [open] = sftp
                .take_dropped_changes()
                .uploads
                .try_into()
                .expect("one upload");
            assert_eq!(open.publication(), Publication::Unknown);
            go.notify_one();
            sftp.upload_atomic(remote("/b"), &b"x"[..], &options)
                .await
                .unwrap();
            let dropped = sftp.take_dropped_changes();
            assert!(dropped.changes.is_empty(), "{dropped:?}");
            let [upload] = dropped.uploads.try_into().expect("one upload");
            assert_eq!(upload.id, open.id);
            assert_eq!(upload.temporary, open.temporary);
            assert_eq!(upload.publication(), publication);
            assert_eq!(upload.leftover(), Leftover::None);
            sftp.close().await.unwrap();
        });
    }
}

/// The call is dropped while the temporary file is being removed, and that then
/// casts doubt on the refusal of the rename. Only a call that asks the server
/// something brings it out.
#[test]
fn a_refused_rename_can_become_unknown_after_its_call_was_dropped() {
    for asks in [true, false] {
        with_peers(async |peers| {
            let asked = Arc::new(Notify::new());
            let gate = Arc::new(Notify::new());
            let (at_removal, go) = (Arc::clone(&asked), Arc::clone(&gate));
            let mut sftp = scripted_async(peers, EXTENSIONS, move |r| {
                let (asked, gate) = (Arc::clone(&asked), Arc::clone(&gate));
                async move {
                    Some(match r.kind {
                        EXTENDED => status(r.id, StatusCode::Failure),
                        REMOVE => {
                            asked.notify_one();
                            gate.notified().await;
                            status(r.id, StatusCode::NoSuchFile)
                        }
                        kind => done(kind, r.id),
                    })
                }
            })
            .await;
            let options = UploadOptions::default();
            tokio::select! {
                biased;
                result = sftp.upload_atomic(remote("/a"), &b"x"[..], &options) => panic!("{result:?}"),
                () = at_removal.notified() => {}
            }
            let mut checkpoint = UploadCheckpoint::default();
            let missing = "/there/is/no/such/file";
            let local = sftp.upload_file(missing, remote("/b"), &options, &mut checkpoint);
            let error = local.await.unwrap_err();
            assert!(matches!(error, Error::LocalFile { .. }), "{error}");
            let [open] = sftp
                .take_dropped_changes()
                .uploads
                .try_into()
                .expect("one upload");
            assert_eq!(open.publication(), Publication::NotPublished);
            assert_eq!(open.leftover(), Leftover::Unknown);

            go.notify_one();
            let uploads = if asks {
                stat(&mut sftp).await.unwrap();
                let uploads = sftp.take_dropped_changes().uploads;
                sftp.close().await.unwrap();
                uploads
            } else {
                let error = sftp.close().await.unwrap_err();
                assert!(error.to_string().contains("atomic upload of /a"), "{error}");
                let Error::Unsettled { dropped, source } = error else {
                    panic!("{error}");
                };
                assert!(source.is_none(), "{source:?}");
                dropped.uploads
            };
            let [upload] = uploads.try_into().expect("one upload");
            assert_eq!(upload.id, open.id);
            assert_eq!(upload.temporary, open.temporary);
            assert_eq!(upload.publication(), Publication::Unknown);
            assert_eq!(upload.leftover(), Leftover::None);
        });
    }
}

/// An atomic upload that was cleaned up has left nothing to tell, and none that
/// was cut off before anything was sent leaves something behind.
#[test]
fn an_atomic_upload_that_begins_too_late_keeps_the_last_record() {
    with_peers(async |peers| {
        let mut sftp = scripted_async(peers, EXTENSIONS, |r| async move {
            Some(match r.kind {
                EXTENDED => status(r.id, StatusCode::Failure),
                kind => done(kind, r.id),
            })
        })
        .await;
        let options = UploadOptions::default();
        let upload = sftp.upload_atomic(remote("/a"), &b"x"[..], &options);
        let error = upload.await.unwrap_err();
        assert!(matches!(&error, Error::Status { path, .. } if *path == remote("/a")));
        let record = sftp.interrupted_upload().unwrap();
        sftp.set_deadline(Duration::ZERO);
        let upload = sftp.upload_atomic(remote("/b"), &b"x"[..], &options);
        assert!(matches!(upload.await, Err(Error::TimedOut { .. })));
        assert_eq!(sftp.interrupted_upload(), Some(record));
        assert_eq!(sftp.take_dropped_changes(), DroppedChanges::default());
    });
}

fn exclusive() -> UploadOptions {
    UploadOptions {
        overwrite: straumr_sftp::Overwrite::Exclusive,
        ..UploadOptions::default()
    }
}

/// Holds back the first exclusive open. The file exists from then on if `made`.
async fn creates(peers: &Peers, made: bool) -> (Sftp, Arc<Stage>, Arc<Mutex<Vec<(u32, Vec<u8>)>>>) {
    let stage = Arc::new(Stage::default());
    let server = Arc::clone(&stage);
    let opens = Arc::new(Mutex::new(Vec::new()));
    let flags = Arc::clone(&opens);
    let sftp = scripted_async(peers, &[], move |r| {
        let stage = Arc::clone(&server);
        let mut held = false;
        let mut refused = false;
        if r.kind == OPEN {
            let (bits, attrs) = r.field().1.split_at(4);
            let bits = u32::from_be_bytes(bits.try_into().unwrap());
            let mut flags = flags.lock().unwrap();
            held = flags.is_empty();
            refused = bits & 0x20 != 0 && (!made || !held);
            flags.push((bits, attrs.to_vec()));
        }
        async move {
            if held {
                stage.asked.notify_one();
                stage.go.notified().await;
            }
            Some(match r.kind {
                _ if refused => status(r.id, StatusCode::Failure),
                FSTAT => attrs(r.id, 0, 1),
                kind => done(kind, r.id),
            })
        }
    })
    .await;
    (sftp, stage, opens)
}

#[test]
fn an_exclusive_upload_finds_the_file_that_a_dropped_call_made() {
    for made in [true, false] {
        with_peers(async |peers| {
            let (mut sftp, stage, opens) = creates(peers, made).await;
            let options = UploadOptions {
                mode: UploadMode::OnCreate(Mode::new(0o640)),
                ..exclusive()
            };
            let creating = (
                0x2a,
                [4_u32.to_be_bytes(), 0o640_u32.to_be_bytes()].concat(),
            );
            let path = remote("/a");
            let before = UploadCheckpoint::default();
            let mut checkpoint = before.clone();
            tokio::select! {
                biased;
                result = sftp.upload_with(&path, &b""[..], &options, &mut checkpoint) =>
                    panic!("{result:?}"),
                () = stage.asked.notified() => {}
            }
            assert!(checkpoint.provenance() != straumr_sftp::Provenance::MadeByThisUpload);
            let mut other_path = checkpoint.clone();
            let mut other_policy = checkpoint.clone();

            // Another file, or another idea of what may be overwritten, is
            // refused once the dropped call is settled, and nothing is asked.
            stage.go.notify_one();
            let result = sftp
                .upload_with(remote("/b"), &b""[..], &options, &mut other_path)
                .await;
            assert!(matches!(result, Err(Error::CheckpointMismatch)));
            let replace = UploadOptions {
                overwrite: straumr_sftp::Overwrite::Replace,
                ..options.clone()
            };
            let result = sftp
                .upload_with(&path, &b""[..], &replace, &mut other_policy)
                .await;
            assert!(matches!(result, Err(Error::CheckpointMismatch)));

            let result = sftp
                .upload_with(&path, &b""[..], &options, &mut checkpoint)
                .await;
            assert_eq!(
                checkpoint.provenance() == straumr_sftp::Provenance::MadeByThisUpload,
                made
            );
            assert_eq!(
                other_path.provenance() == straumr_sftp::Provenance::MadeByThisUpload,
                made,
                "a clone made after the open"
            );
            assert!(
                before.provenance() != straumr_sftp::Provenance::MadeByThisUpload,
                "a clone made before it"
            );
            if made {
                assert_eq!(result.unwrap().get(), 0);
                // The second open is an ordinary one that creates nothing, so it
                // has no permissions either.
                let resuming = (0x02, vec![0; 4]);
                assert_eq!(*opens.lock().unwrap(), [creating, resuming]);
            } else {
                assert_eq!(result.unwrap_err().status(), Some(StatusCode::Failure));
                assert_eq!(*opens.lock().unwrap(), [creating.clone(), creating]);
            }

            // One that was never used is free for a file that exists.
            let mut fresh = before;
            let result = sftp
                .upload_with(remote("/c"), &b""[..], &options, &mut fresh)
                .await;
            assert_eq!(result.unwrap_err().status(), Some(StatusCode::Failure));
        });
    }
}

#[test]
fn an_open_creation_on_another_session_permits_no_ordinary_open_and_is_not_forgotten() {
    with_peers(async |peers| {
        let (mut one, stage, _) = creates(peers, true).await;
        let options = exclusive();
        let path = remote("/a");
        let mut checkpoint = UploadCheckpoint::default();
        tokio::select! {
            biased;
            result = one.upload_with(&path, &b""[..], &options, &mut checkpoint) =>
                panic!("{result:?}"),
            () = stage.asked.notified() => {}
        }
        let opens = Arc::new(Mutex::new(Vec::new()));
        let flags = Arc::clone(&opens);
        let mut two = scripted_async(peers, &[], move |r| {
            assert_eq!(r.kind, OPEN);
            flags.lock().unwrap().push(r.field().1[3]);
            async move { Some(status(r.id, StatusCode::Failure)) }
        })
        .await;
        two.upload_with(&path, &b""[..], &options, &mut checkpoint)
            .await
            .unwrap_err();
        assert_eq!(*opens.lock().unwrap(), [0x2a], "exclusive again");
        assert!(checkpoint.provenance() != straumr_sftp::Provenance::MadeByThisUpload);
        stage.go.notify_one();
        stat(&mut one).await.unwrap();
        assert!(checkpoint.provenance() == straumr_sftp::Provenance::MadeByThisUpload);
    });
}

#[test]
fn reused_temporary_names_have_distinct_attempts() {
    with_peers(async |peers| {
        let settings = SessionOptions {
            entropy: straumr_sftp::straumr_crypto::rng::entropy_source(|bytes| {
                bytes.fill(0);
                Ok(())
            }),
            ..quick()
        };
        let mut sftp = common::scripted_async_with(peers, settings, EXTENSIONS, |r| async move {
            Some(if r.kind == EXTENDED {
                status(r.id, StatusCode::Failure)
            } else {
                done(r.kind, r.id)
            })
        })
        .await;
        let mut previous = None;
        for _ in 0..2 {
            let result = sftp
                .upload_atomic(remote("/a"), &b"x"[..], &UploadOptions::default())
                .await;
            assert!(matches!(result, Err(Error::Status { .. })));
            let record = sftp.interrupted_upload().unwrap();
            assert_eq!(record.leftover(), Leftover::None);
            if let Some((id, name)) = previous {
                assert_eq!(record.temporary, name);
                assert_ne!(record.id, id);
            }
            previous = Some((record.id, record.temporary));
        }
    });
}

#[test]
fn oversized_publication_never_opens_or_reads() {
    with_peers(async |peers| {
        let mut sftp = scripted_async(peers, EXTENSIONS, |r| async move {
            assert_eq!(r.kind, STAT);
            Some(done(r.kind, r.id))
        })
        .await;
        let long = remote(&"x".repeat(300_000));
        for options in [exclusive(), UploadOptions::default()] {
            let mut source = &b"untouched"[..];
            let result = sftp.upload_atomic(&long, &mut source, &options).await;
            assert!(matches!(result, Err(Error::LimitExceeded(_))), "{result:?}");
            assert_eq!(source, b"untouched");
        }
        stat(&mut sftp).await.unwrap();
    });
}

#[test]
fn a_request_that_is_refused_here_leaves_no_trace() {
    with_peers(async |peers| {
        let mut sftp = scripted_async(peers, &[], |r| async move {
            assert_eq!(r.kind, STAT);
            Some(done(r.kind, r.id))
        })
        .await;
        let long = remote(&"x".repeat(300_000));
        let mut checkpoint = UploadCheckpoint::default();
        let result = sftp
            .upload_with(&long, &b""[..], &exclusive(), &mut checkpoint)
            .await;
        assert!(matches!(result, Err(Error::LimitExceeded(_))), "{result:?}");
        assert!(checkpoint.provenance() != straumr_sftp::Provenance::MadeByThisUpload);
        let result = sftp.remove_file(&long).await;
        assert!(matches!(result, Err(Error::LimitExceeded(_))), "{result:?}");
        stat(&mut sftp).await.unwrap();
        assert_eq!(sftp.take_dropped_changes(), DroppedChanges::default());
    });
}

#[test]
fn a_temporary_name_is_never_the_target() {
    with_peers(async |peers| {
        let settings = SessionOptions {
            entropy: straumr_sftp::straumr_crypto::rng::entropy_source(|bytes| {
                bytes.fill(0);
                Ok(())
            }),
            ..quick()
        };
        let mut sftp = common::scripted_async_with(peers, settings, EXTENSIONS, |r| async move {
            panic!("request {}", r.kind);
            #[expect(unreachable_code, reason = "gives the block its type")]
            None
        })
        .await;
        let name = format!("/d/.straumr-{}.part", "0".repeat(32));
        let options = UploadOptions::default();
        let upload = sftp.upload_atomic(remote(&name), &b"x"[..], &options);
        assert!(matches!(upload.await, Err(Error::TemporaryNameCollision)));
    });
}
