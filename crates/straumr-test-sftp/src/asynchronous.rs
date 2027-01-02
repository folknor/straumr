use crate::{self as common, Scratch, pattern};
use std::{
    fs,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use straumr_sftp::{
    DownloadCheckpoint, DownloadOptions, Error, Leftover, Publication, UploadCheckpoint,
    UploadOptions, tokio::Sftp,
};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
/// Poll `future` until it has been pending `times` times, then drop it.
/// Returns its output if it ended before that.
async fn drop_after<T>(times: usize, future: impl Future<Output = T>) -> Option<T> {
    let mut future = std::pin::pin!(future);
    let mut left = times;
    straumr_test_wait::woken_within(
        straumr_test_wait::patience(),
        std::future::poll_fn(|cx| {
            if left == 0 {
                return Poll::Ready(None);
            }
            match future.as_mut().poll(cx) {
                Poll::Ready(value) => Poll::Ready(Some(value)),
                Poll::Pending => {
                    left -= 1;
                    if left == 0 {
                        Poll::Ready(None)
                    } else {
                        Poll::Pending
                    }
                }
            }
        }),
    )
    .await
    .expect("transfer wakes after each pending poll")
}

/// Even a peer that keeps the pipe full must give the caller a chance
/// to cancel. Accept at most 32 KiB between consecutive yields.
struct Sink<'a> {
    bytes: &'a mut Vec<u8>,
    room: usize,
}

impl AsyncWrite for Sink<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.room == 0 {
            self.room = 32 * 1024;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let n = input.len().min(self.room);
        self.bytes.extend_from_slice(&input[..n]);
        self.room -= n;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_flush(cx)
    }
}

pub async fn the_round_trip_works(sftp: &mut Sftp) {
    let dir = Scratch::new();

    let content = pattern(10_000_000);
    for size in [0, 1, 32_768, 10_000_000] {
        let content = &content[..size];
        sftp.upload(dir.remote("f"), content).await.unwrap();
        assert!(
            sftp.read(dir.remote("f"), straumr_sftp::ByteCount::new(u64::MAX))
                .await
                .unwrap()
                == content
        );
    }
    let options = UploadOptions::default();
    sftp.upload_atomic(dir.remote("g"), &content[..], &options)
        .await
        .unwrap();
    assert_eq!(sftp.read_dir(dir.remote("")).await.unwrap().len(), 2);
    assert!(sftp.stat(dir.remote("x")).await.unwrap_err().is_not_found());
}
pub async fn a_dropped_download_resumes_exactly(sftp: &mut Sftp) {
    let dir = Scratch::new();
    let content = pattern(3_000_000);
    fs::write(dir.path("f"), &content).unwrap();
    let options = DownloadOptions::default();

    for times in 0..40 {
        let mut got = Vec::new();
        let mut checkpoint = DownloadCheckpoint::default();
        let path = dir.remote("f");
        let sink = Sink {
            bytes: &mut got,
            room: 0,
        };
        let download = sftp.download_with(&path, sink, &options, &mut checkpoint);
        assert!(
            drop_after(times, download).await.is_none(),
            "ended before poll {times}"
        );
        assert_eq!(got.len() as u64, checkpoint.offset().get());
        sftp.download_with(&path, &mut got, &options, &mut checkpoint)
            .await
            .unwrap();
        assert!(got == content, "dropped after {times}");
    }
}
pub async fn a_dropped_upload_resumes_exactly(sftp: &mut Sftp) {
    let dir = Scratch::new();
    let content = pattern(3_000_000);
    let options = UploadOptions::default();

    for times in 0..40 {
        let name = format!("f{times}");
        let path = dir.remote(&name);
        let mut checkpoint = UploadCheckpoint::default();
        let upload = sftp.upload_with(&path, &content[..], &options, &mut checkpoint);
        if drop_after(times, upload).await.is_none() {
            let rest = &content[usize::try_from(checkpoint.offset().get())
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
}
pub async fn a_dropped_atomic_upload_is_cleaned_up_and_accounted_for(sftp: &mut Sftp) {
    let dir = Scratch::new();
    let new = pattern(200_000);
    let options = UploadOptions::default();

    let (mut published, mut not) = (0, 0);
    for times in 1..60 {
        fs::write(dir.path("f"), "old").unwrap();
        let upload = sftp.upload_atomic(dir.remote("f"), &new[..], &options);
        let ended = drop_after(times, upload).await;
        // The next operation cleans up, and here it is dropped a few times
        // itself.
        for times in 0..3 {
            drop_after(times, sftp.stat(dir.remote(""))).await;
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
        assert_eq!(record.leftover(), Leftover::None);
        match record.publication() {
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
}
pub async fn the_last_instant_of_the_clock_is_a_usable_deadline(sftp: &mut Sftp) {
    let dir = Scratch::new();
    sftp.set_deadline(Duration::MAX - Duration::from_nanos(1));
    let content = pattern(1000);

    let (source, mut writer) = tokio::io::duplex(10);
    // The end of the source comes with the end of this.
    let write = async {
        let written = writer.write_all(&content).await;
        drop(writer);
        written
    };
    let upload = sftp.upload(dir.remote("f"), source);
    let (sent, written) = straumr_test_wait::join_woken!(upload, write);
    written.unwrap();
    assert_eq!(sent.unwrap().end.get(), 1000);

    let (sink, mut reader) = tokio::io::duplex(10);
    let mut got = Vec::new();
    let (options, mut checkpoint) = (DownloadOptions::default(), DownloadCheckpoint::default());
    let (received, read) = straumr_test_wait::join_woken!(
        sftp.download_with(dir.remote("f"), sink, &options, &mut checkpoint),
        reader.read_to_end(&mut got)
    );
    received.unwrap();
    read.unwrap();
    assert!(got == content);
}
pub async fn named_transfer_preflight_precedes_io(sftp: &mut Sftp) {
    let scratch = Scratch::new();

    let remote = scratch.remote("remote");
    let mut checkpoint = UploadCheckpoint::resume(
        scratch.remote("other"),
        straumr_sftp::Offset::new(1),
        straumr_sftp::Provenance::Unknown,
    );
    let result = sftp
        .upload_file(
            &common::local(scratch.path("absent")),
            &remote,
            &UploadOptions::default(),
            &mut checkpoint,
        )
        .await;
    assert!(matches!(result, Err(Error::CheckpointMismatch)));
    let local = common::local(scratch.path("missing/target"));
    for content in [&b""[..], &b"x"[..]] {
        sftp.upload(&remote, content).await.unwrap();
        let error = sftp
            .download_file(
                &remote,
                &local,
                &DownloadOptions::default(),
                &mut DownloadCheckpoint::default(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::LocalFile {
                    operation: straumr_sftp::LocalOp::OpenTarget,
                    ..
                }
            ),
            "{error}"
        );
    }
}
pub async fn named_transfers_refuse_a_fifo_without_a_peer(sftp: &mut Sftp) {
    let dir = Scratch::new();
    let path = dir.path("fifo");
    fs::write(dir.path("remote"), "content").unwrap();
    straumr_test_base::program::fifo(&path);

    let upload = sftp
        .upload_file(
            &common::local(&path),
            dir.remote("up"),
            &UploadOptions::default(),
            &mut UploadCheckpoint::default(),
        )
        .await;
    assert!(matches!(upload, Err(Error::LocalFile { .. })));
    assert!(!dir.path("up").exists());
    let download = sftp
        .download_file(
            dir.remote("remote"),
            &common::local(&path),
            &DownloadOptions::default(),
            &mut DownloadCheckpoint::default(),
        )
        .await;
    assert!(matches!(download, Err(Error::LocalFile { .. })));
}
pub async fn a_local_path_is_opened_as_it_was_given(sftp: &mut Sftp) {
    let dir = Scratch::new();
    fs::write(dir.path("remote"), "content").unwrap();
    fs::write(dir.path("precious"), "precious").unwrap();

    // Nothing says beforehand that this is a file, so what is below it is only refused
    // when it is opened.
    let path = common::local(dir.path("precious/below"));
    let options = DownloadOptions::default();
    let mut checkpoint = DownloadCheckpoint::default();
    let error = sftp
        .download_file(dir.remote("remote"), &path, &options, &mut checkpoint)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::LocalFile { .. }), "{error}");
    let (options, mut checkpoint) = (UploadOptions::default(), UploadCheckpoint::default());
    let error = sftp
        .upload_file(&path, dir.remote("up"), &options, &mut checkpoint)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::LocalFile { .. }), "{error}");

    for path in [dir.path("precious/."), dir.path("precious/"), "".into()] {
        assert!(straumr_sftp::LocalPath::resolve(path).is_err());
    }
    assert_eq!(fs::read(dir.path("precious")).unwrap(), b"precious");
    assert!(!dir.path("up").exists());
}
pub async fn local_files_resume_and_preserve_unopened_destination(sftp: &mut Sftp) {
    let scratch = Scratch::new();

    let remote = scratch.remote("remote");
    let source = scratch.path("source");
    let target = scratch.path("target");
    fs::write(&source, b"abcdef").unwrap();
    sftp.upload(&remote, &b"abc"[..]).await.unwrap();
    let mut upload = UploadCheckpoint::resume(
        remote.clone(),
        straumr_sftp::Offset::new(3),
        straumr_sftp::Provenance::Unknown,
    );
    assert_eq!(
        sftp.upload_file(
            &common::local(&source),
            &remote,
            &UploadOptions::default(),
            &mut upload
        )
        .await
        .unwrap()
        .end
        .get(),
        6
    );
    fs::write(&source, b"ab").unwrap();
    let before = upload.clone();
    let error = sftp
        .upload_file(
            &common::local(&source),
            &remote,
            &UploadOptions::default(),
            &mut upload,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::LocalFile { source:straumr_sftp::LocalFault::ShortPrefix{required,actual}, .. } if required.get()>actual.get())
    );
    assert_eq!(upload, before);
    fs::write(&target, b"abc stale bytes").unwrap();
    let mut download = DownloadCheckpoint::default();
    sftp.download_file(
        &remote,
        &common::local(&target),
        &DownloadOptions::default(),
        &mut download,
    )
    .await
    .unwrap();
    download = DownloadCheckpoint::resume(
        remote.clone(),
        straumr_sftp::Offset::new(3),
        download.size(),
        download.mtime(),
    );
    fs::write(&target, b"abc stale bytes").unwrap();
    sftp.download_file(
        &remote,
        &common::local(&target),
        &DownloadOptions::default(),
        &mut download,
    )
    .await
    .unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"abcdef");
    assert!(
        sftp.download_file(
            scratch.remote("missing"),
            &common::local(&target),
            &DownloadOptions::default(),
            &mut DownloadCheckpoint::default()
        )
        .await
        .is_err()
    );
    assert_eq!(fs::read(&target).unwrap(), b"abcdef");
}
