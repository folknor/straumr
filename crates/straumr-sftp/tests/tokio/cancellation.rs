use super::*;

/// Poll `future` until it has been pending `times` times, then drop it.
/// Returns its output if it ended before that.
async fn drop_after<T>(times: usize, future: impl Future<Output = T>) -> Option<T> {
    let mut future = Box::pin(future);
    for _ in 0..times {
        let polled = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
        if let Poll::Ready(value) = polled {
            return Some(value);
        }
        // Let the runtime and the server move.
        tokio::time::sleep(Duration::from_micros(200)).await;
    }
    None
}

#[test]
fn a_dropped_download_resumes_exactly() {
    run(async {
        let dir = Scratch::new();
        let content = pattern(3_000_000);
        fs::write(dir.path("f"), &content).unwrap();
        let options = DownloadOptions::default();
        let mut sftp = connect().await;
        let mut dropped = 0;
        for times in 0..40 {
            let mut got = Vec::new();
            let mut checkpoint = DownloadCheckpoint::default();
            let path = dir.remote("f");
            let download = sftp.download_with(&path, &mut got, &options, &mut checkpoint);
            let ended = drop_after(times, download).await;
            assert_eq!(got.len() as u64, checkpoint.offset());
            if ended.is_none() {
                dropped += 1;
                sftp.download_with(&path, &mut got, &options, &mut checkpoint)
                    .await
                    .unwrap();
            }
            assert!(got == content, "dropped after {times}");
        }
        assert!(dropped > 10, "{dropped}");
        sftp.close().await.unwrap();
    });
}

#[test]
fn a_dropped_upload_resumes_exactly() {
    run(async {
        let dir = Scratch::new();
        let content = pattern(3_000_000);
        let options = UploadOptions::default();
        let mut sftp = connect().await;
        for times in 0..40 {
            let name = format!("f{times}");
            let path = dir.remote(&name);
            let mut checkpoint = UploadCheckpoint::default();
            let upload = sftp.upload_with(&path, &content[..], &options, &mut checkpoint);
            if drop_after(times, upload).await.is_none() {
                let rest = &content[usize::try_from(checkpoint.offset())
                    .expect("the offset is within the content")..];
                sftp.upload_with(&path, rest, &options, &mut checkpoint)
                    .await
                    .unwrap();
            }
            assert!(
                fs::read(dir.path(&name)).unwrap() == content,
                "dropped after {times}"
            );
        }
        sftp.close().await.unwrap();
    });
}

#[test]
fn a_dropped_atomic_upload_is_cleaned_up_and_accounted_for() {
    run(async {
        let dir = Scratch::new();
        let new = pattern(200_000);
        let options = UploadOptions::default();
        let mut sftp = connect().await;
        let (mut published, mut not) = (0, 0);
        for times in 1..60 {
            fs::write(dir.path("f"), "old").unwrap();
            let upload = sftp.upload_atomic(dir.remote("f"), &new[..], &options);
            let ended = drop_after(times, upload).await;
            // The next operation cleans up, and here it is dropped a few times
            // itself.
            for times in 0..3 {
                drop_after(times, sftp.stat(common::remote("/"))).await;
            }
            let entries = sftp.read_dir(dir.remote("")).await.unwrap();
            assert_eq!(entries.len(), 1, "dropped after {times}: {entries:?}");
            let content = fs::read(dir.path("f")).unwrap();
            if let Some(result) = ended {
                result.unwrap();
                assert!(content == new);
                continue;
            }
            let record = sftp.interrupted_upload().unwrap();
            assert_eq!(record.leftover, Leftover::None);
            match record.publication {
                Publication::Published => {
                    published += 1;
                    assert!(content == new);
                }
                Publication::NotPublished => {
                    not += 1;
                    assert!(content == b"old");
                }
                Publication::Unknown => panic!("dropped after {times}"),
            }
        }
        assert!(not > 0, "{published} {not}");
        sftp.close().await.unwrap();
    });
}

#[test]
fn a_rename_outlives_the_future_that_asked_for_it() {
    for (reply, expected) in [
        (Some(0), Publication::Published),
        (Some(4), Publication::NotPublished),
        (None, Publication::Unknown),
    ] {
        run(async {
            let asked = Arc::new(Notify::new());
            let gate = Arc::new(Notify::new());
            let (at_rename, go) = (Arc::clone(&asked), Arc::clone(&gate));
            let mut sftp = scripted(&[(Extension::POSIX_RENAME.name, "1")], move |r| {
                let (asked, gate) = (Arc::clone(&asked), Arc::clone(&gate));
                async move {
                    match r.kind {
                        OPEN => Some(handle(r.id, b"h")),
                        FSTAT => Some(status(r.id, StatusCode::OpUnsupported.as_raw())),
                        STAT => Some(attrs(r.id, 1, 1)),
                        EXTENDED => {
                            asked.notify_one();
                            gate.notified().await;
                            reply.map(|code| status(r.id, code))
                        }
                        _ => Some(status(r.id, StatusCode::Ok.as_raw())),
                    }
                }
            })
            .await;
            let options = UploadOptions::default();
            tokio::select! {
                result = sftp.upload_atomic(common::remote("/a"), &b"x"[..], &options) => panic!("{result:?}"),
                () = at_rename.notified() => {}
            }
            let before = sftp.interrupted_upload().unwrap();
            assert_eq!(before.publication, Publication::Unknown);
            go.notify_one();
            assert_eq!(
                sftp.stat(common::remote("/a")).await.is_ok(),
                reply.is_some()
            );
            let record = sftp.interrupted_upload().unwrap();
            assert_eq!(record.publication, expected);
            assert_eq!(record.temporary, before.temporary);
        });
    }
}

#[test]
fn a_file_whose_close_is_dropped_is_closed_by_the_next_operation() {
    // The close is dropped at each point, beginning with the wait for an
    // earlier dropped request.
    for times in 1..12 {
        run(async {
            let closes = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&closes);
            let mut sftp = scripted(&[], move |r| {
                if r.kind == CLOSE {
                    count.fetch_add(1, Ordering::Relaxed);
                }
                async move {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    Some(match r.kind {
                        OPEN => handle(r.id, b"h"),
                        STAT => attrs(r.id, 1, 1),
                        _ => status(r.id, StatusCode::Ok.as_raw()),
                    })
                }
            })
            .await;
            let file = sftp
                .open(
                    common::remote("/a"),
                    straumr_sftp::OpenOptions::read(),
                    &Attrs::default(),
                )
                .await
                .unwrap();
            assert!(
                drop_after(1, sftp.stat(common::remote("/b")))
                    .await
                    .is_none()
            );
            drop_after(times, sftp.close_file(file)).await;
            sftp.stat(common::remote("/c")).await.unwrap();
            assert_eq!(closes.load(Ordering::Relaxed), 1, "dropped after {times}");
        });
    }
}
