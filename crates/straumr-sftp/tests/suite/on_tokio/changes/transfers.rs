use super::*;

/// One byte per write, and the third gets `reply` once it is let go.
async fn third_write(
    peers: &Peers,
    reply: impl Fn(u32) -> Option<Vec<u8>> + Send + Clone + 'static,
) -> (Sftp, Arc<Stage>) {
    let options = SessionOptions {
        chunk_size: straumr_sftp::ChunkSize::new(1).unwrap(),
        ..quick()
    };
    let stage = Arc::new(Stage::default());
    let server = Arc::clone(&stage);
    let mut writes = 0;
    let sftp = scripted_async_with(peers, options, &[], move |r| {
        writes += u32::from(r.kind == WRITE);
        let reply = (r.kind == WRITE && writes == 3).then(|| reply.clone());
        let stage = Arc::clone(&server);
        async move {
            match reply {
                Some(reply) => {
                    stage.asked.notify_one();
                    stage.go.notified().await;
                    reply(r.id)
                }
                None => Some(done(r.kind, r.id)),
            }
        }
    })
    .await;
    (sftp, stage)
}

#[test]
fn a_write_that_fails_halfway_says_how_far_it_came() {
    with_peers(async |peers| {
        let refuse = |id| Some(status(id, StatusCode::PermissionDenied));
        let (mut sftp, stage) = third_write(peers, refuse).await;
        stage.go.notify_one();
        let file = open_for_writing(&mut sftp).await;
        let error = sftp
            .write_at(&file, straumr_sftp::Offset::new(7), b"12345")
            .await
            .unwrap_err();
        assert!(matches!(error, Error::PartialWrite { confirmed, .. } if confirmed.get() == 2));
        assert!(error.is_permission_denied());
        assert!(sftp.is_usable());

        let (mut sftp, stage) = third_write(peers, |_| None).await;
        stage.go.notify_one();
        let file = open_for_writing(&mut sftp).await;
        let error = sftp
            .write_at(&file, straumr_sftp::Offset::new(7), b"12345")
            .await
            .unwrap_err();
        let Error::Unconfirmed { change, .. } = error else {
            panic!("{error}");
        };
        let Mutation::Write {
            path,
            placement,
            progress,
        } = change
        else {
            panic!("{change:?}")
        };
        assert_eq!(path, remote("/a"));
        assert_eq!(
            placement,
            straumr_sftp::Placement::At(straumr_sftp::Offset::new(7))
        );
        assert_eq!(
            (
                progress.length().get(),
                progress.submitted().get(),
                progress.confirmed().get()
            ),
            (5, 3, 2)
        );

        // The third is confirmed, and the fourth cannot be sent any more.
        let end = |id| Some([status(id, StatusCode::Ok), BROKEN.to_vec()].concat());
        let (mut sftp, stage) = third_write(peers, end).await;
        stage.go.notify_one();
        let file = open_for_writing(&mut sftp).await;
        let error = sftp
            .write_at(&file, straumr_sftp::Offset::new(7), b"12345")
            .await
            .unwrap_err();
        let Error::PartialWrite { confirmed, source } = error else {
            panic!("{error}");
        };
        assert_eq!(confirmed.get(), 3);
        assert!(broken::<()>(Err(*source)));
        // That was the end of the session, and it is told once.
        assert!(matches!(stat(&mut sftp).await, Err(Error::Disconnected)));
    });
}

#[test]
fn a_dropped_write_stops_where_it_was() {
    with_peers(async |peers| {
        let (mut sftp, stage) = third_write(peers, |id| Some(status(id, StatusCode::Ok))).await;
        let append = OpenOptions::write().append();
        let file = sftp.open(remote("/a"), append, &AttrPatch::default()).await;
        let file = file.unwrap();
        tokio::select! {
            biased;
            result = sftp.write_at(&file, straumr_sftp::Offset::new(0), b"12345") => panic!("{result:?}"),
            () = stage.asked.notified() => {}
        }
        stage.go.notify_one();
        stat(&mut sftp).await.unwrap();
        let dropped = only(sftp.take_dropped_changes());
        assert_eq!(dropped.outcome(), &Outcome::Stopped);
        assert!(matches!(
            dropped.change(),
            Mutation::Write {
                placement: straumr_sftp::Placement::Append,
                progress,
                ..
            } if (progress.submitted().get(), progress.confirmed().get()) == (3, 3)
        ));
    });
}

/// Fails with an error of its own.
struct Sentinel;

impl AsyncWrite for Sentinel {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::other(Mark(7))))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Sentinel {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other(Mark(8))))
    }
}

#[test]
fn the_error_of_a_sink_or_source_comes_back_as_it_was() {
    with_peers(async |peers| {
        let serve = |r: common::Seen| async move {
            Some(match r.kind {
                FSTAT => attrs(r.id, 3, 1),
                READ => data(r.id, b"abc"),
                kind => done(kind, r.id),
            })
        };
        let mut sftp = scripted_async(peers, &[], serve).await;
        let down = sftp.download(remote("/a"), Sentinel).await.unwrap_err();
        let up = sftp.upload(remote("/a"), Sentinel).await.unwrap_err();
        for (error, on, mark) in [(down, LocalOp::WriteSink, 7), (up, LocalOp::ReadSource, 8)] {
            assert!(!format!("{error} {error:?}").contains("mark"), "{error:?}");
            let Error::Local {
                operation,
                source: straumr_sftp::LocalFault::Io(source),
            } = error
            else {
                panic!("{error}");
            };
            assert_eq!(operation, on);
            let own = source.get_ref().and_then(|e| e.downcast_ref::<Mark>());
            assert_eq!(own.expect("the original error").0, mark);
        }
        assert!(sftp.is_usable());
    });
}

/// Everything that came before the end is delivered, also part of a reply that
/// is shorter than asked for.
#[test]
fn a_download_delivers_what_came_before_the_end() {
    with_peers(async |peers| {
        let options = SessionOptions {
            chunk_size: straumr_sftp::ChunkSize::new(4).unwrap(),
            ..quick()
        };
        let mut reads = Vec::new();
        let mut sftp = scripted_async_with(peers, options, &[], move |r| {
            let mut reply = Vec::new();
            match r.kind {
                FSTAT => reply = attrs(r.id, 16, 1),
                READ if r.range().0 == 0 => reply = data(r.id, b"abcd"),
                READ => {
                    reads.push(r.id);
                    // The window has grown to two by now. The first is short.
                    if let [first, second] = reads[..] {
                        reply =
                            [data(second, b"ijkl"), data(first, b"ef"), BROKEN.to_vec()].concat();
                    }
                }
                kind => reply = done(kind, r.id),
            }
            async move { Some(reply) }
        })
        .await;
        let mut got = Vec::new();
        let mut checkpoint = DownloadCheckpoint::default();
        let options = DownloadOptions::default();
        let result = sftp
            .download_with(remote("/a"), &mut got, &options, &mut checkpoint)
            .await;
        assert!(broken(result));
        assert_eq!(got, b"abcdef");
        assert_eq!(checkpoint.offset().get(), 6);
        assert!(matches!(stat(&mut sftp).await, Err(Error::Disconnected)));
    });
}

/// The third write is refused, and that is known before the others are
/// answered. The source would never come back.
#[test]
fn a_refused_write_ends_the_wait_for_the_source() {
    for breaks in [false, true] {
        with_peers(async |peers| {
            let options = SessionOptions {
                chunk_size: straumr_sftp::ChunkSize::new(4).unwrap(),
                ..quick()
            };
            let mut writes = Vec::new();
            let mut sftp = scripted_async_with(peers, options, &[], move |r| {
                let mut reply = Vec::new();
                if r.kind == WRITE {
                    writes.push(r.id);
                    if let [a, b, c] = writes[..] {
                        reply =
                            [status(b, StatusCode::Ok), status(c, StatusCode::Failure)].concat();
                        // With the end behind it the first is never answered.
                        reply.extend(if breaks {
                            BROKEN.to_vec()
                        } else {
                            status(a, StatusCode::Ok)
                        });
                    }
                } else {
                    reply = done(r.kind, r.id);
                }
                async move { Some(reply) }
            })
            .await;
            let mut checkpoint = UploadCheckpoint::default();
            let options = UploadOptions::default();
            let result = sftp
                .upload_with(remote("/a"), Stuck(3), &options, &mut checkpoint)
                .await;
            assert!(
                matches!(
                    &result,
                    Err(Error::Status {
                        operation: Op::Write,
                        ..
                    })
                ),
                "{result:?}"
            );
            assert_eq!(checkpoint.offset().get(), if breaks { 0 } else { 8 });
            assert_eq!(broken(stat(&mut sftp).await), breaks);
        });
    }
}

/// The checkpoint counts what is answered while the source is waited for, even
/// if the upload is dropped there.
#[test]
fn a_checkpoint_moves_while_the_source_is_waited_for() {
    with_peers_paused(async |peers| {
        let options = SessionOptions {
            chunk_size: straumr_sftp::ChunkSize::new(4).unwrap(),
            ..quick()
        };
        let mut sftp =
            scripted_async_with(
                peers,
                options,
                &[],
                |r| async move { Some(done(r.kind, r.id)) },
            )
            .await;
        let mut checkpoint = UploadCheckpoint::default();
        let options = UploadOptions::default();
        let upload = sftp.upload_with(remote("/a"), Stuck(3), &options, &mut checkpoint);
        // Everything has been answered long before that.
        paused::within(Duration::from_millis(200), upload)
            .await
            .unwrap_err();
        assert_eq!(checkpoint.offset().get(), 12);
    });
}

/// The end comes together with a write that is answered, while the source is
/// waited for: the upload ends at once, and the write counts.
#[test]
fn an_answer_with_the_end_behind_it_moves_the_checkpoint() {
    with_peers(async |peers| {
        let options = SessionOptions {
            chunk_size: straumr_sftp::ChunkSize::new(4).unwrap(),
            ..quick()
        };
        let mut sftp = scripted_async_with(peers, options, &[], |r| async move {
            let mut reply = done(r.kind, r.id);
            if r.kind == WRITE {
                reply.extend(BROKEN);
            }
            Some(reply)
        })
        .await;
        let mut checkpoint = UploadCheckpoint::default();
        let options = UploadOptions::default();
        let result = sftp
            .upload_with(remote("/a"), Stuck(1), &options, &mut checkpoint)
            .await;
        assert!(broken(result));
        assert_eq!(checkpoint.offset().get(), 4);
        assert!(matches!(stat(&mut sftp).await, Err(Error::Disconnected)));
    });
}

/// A check that could not be made is not a change of the file.
#[test]
fn a_download_that_cannot_be_checked_keeps_its_checkpoint() {
    with_peers(async |peers| {
        let mut stats = 0;
        let mut sftp = scripted_async(peers, &[], move |r| {
            stats += u32::from(r.kind == FSTAT);
            let first = stats == 1;
            async move {
                Some(match r.kind {
                    FSTAT if first => attrs(r.id, 3, 1),
                    FSTAT => status(r.id, StatusCode::Failure),
                    READ => data(r.id, b"abc"),
                    kind => done(kind, r.id),
                })
            }
        })
        .await;
        let mut checkpoint = DownloadCheckpoint::default();
        let options = DownloadOptions::default();
        let mut got = Vec::new();
        for _ in 0..2 {
            let result = sftp
                .download_with(remote("/a"), &mut got, &options, &mut checkpoint)
                .await;
            assert!(
                matches!(
                    &result,
                    Err(Error::Status {
                        operation: Op::Fstat,
                        ..
                    })
                ),
                "{result:?}"
            );
            assert_eq!((checkpoint.offset().get(), got.len()), (3, 3));
        }
    });
}

#[test]
fn a_server_that_begins_to_say_more_has_changed_no_file() {
    with_peers(async |peers| {
        let mut sftp = scripted_async(peers, &[], |r| async move {
            Some(match r.kind {
                FSTAT => attrs(r.id, 6, 7),
                READ => data(r.id, b"def"),
                kind => done(kind, r.id),
            })
        })
        .await;
        for size in [None, Some(straumr_sftp::ByteCount::new(6))] {
            let mut checkpoint =
                DownloadCheckpoint::resume(remote("/a"), straumr_sftp::Offset::new(3), size, None);
            let options = DownloadOptions::default();
            let mut got = Vec::new();
            let result = sftp
                .download_with(remote("/a"), &mut got, &options, &mut checkpoint)
                .await;
            assert_eq!(result.unwrap().end.get(), 6);
            assert_eq!(got, b"def");
            assert_eq!(
                (
                    checkpoint.size().map(straumr_sftp::ByteCount::get),
                    checkpoint.mtime().map(straumr_sftp::UnixSeconds::get)
                ),
                (Some(6), Some(7))
            );
        }
    });
}

/// The server says one thing more in the end and leaves out another. What it
/// said counts for the next attempt.
#[test]
fn a_checkpoint_learns_from_an_incomplete_answer() {
    with_peers(async |peers| {
        let mut stats = 0;
        let mut sftp = scripted_async(peers, &[], move |r| {
            stats += u32::from(r.kind == FSTAT);
            let only_size = common::fields().u32(r.id).u32(1).u64(3);
            let only_time = common::fields().u32(r.id).u32(8).u32(0).u32(7);
            let answer = match stats {
                1 => only_size.message(ATTRS),
                2 => only_time.message(ATTRS),
                _ => attrs(r.id, 3, 8),
            };
            async move {
                Some(match r.kind {
                    FSTAT => answer,
                    READ => data(r.id, b"abc"),
                    kind => done(kind, r.id),
                })
            }
        })
        .await;
        let mut checkpoint = DownloadCheckpoint::default();
        let options = DownloadOptions::default();
        let mut got = Vec::new();
        let result = sftp
            .download_with(remote("/a"), &mut got, &options, &mut checkpoint)
            .await;
        assert!(matches!(result, Err(Error::Unsupported(_))), "{result:?}");
        assert_eq!(
            (
                checkpoint.size().map(straumr_sftp::ByteCount::get),
                checkpoint.mtime().map(straumr_sftp::UnixSeconds::get)
            ),
            (Some(3), Some(7))
        );
        let result = sftp
            .download_with(remote("/a"), &mut got, &options, &mut checkpoint)
            .await;
        assert!(matches!(result, Err(Error::Changed(_, _))), "{result:?}");
    });
}
