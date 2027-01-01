use super::server::connect;
use super::*;
use crate::common::{Scratch, sftp_server};
use std::fs;
use straumr_sftp::tokio::local_file_at_rest;
use straumr_sftp::{DownloadCheckpoint, DownloadOptions, UploadCheckpoint};
use straumr_test_support::{WhenWoken, patience, when_woken, woken_within};

#[test]
fn named_transfer_preflight_precedes_io() {
    run(async {
        let scratch = Scratch::new();
        let mut sftp = connect().await;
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
    });
}

#[test]
fn local_files_resume_and_preserve_unopened_destination() {
    run(async {
        let scratch = Scratch::new();
        let mut sftp = connect().await;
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
    });
}

/// A runtime with so many threads for blocking jobs.
fn with_blocking_threads(count: usize) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(count)
        .build()
        .unwrap()
}

/// Keep the only blocking thread of `runtime` busy, from the return on and until
/// the sender is dropped.
fn occupy(runtime: &tokio::runtime::Runtime) -> std::sync::mpsc::Sender<()> {
    let (hold, held) = std::sync::mpsc::channel::<()>();
    let (begun, has_begun) = std::sync::mpsc::channel();
    drop(runtime.spawn_blocking(move || {
        begun.send(()).unwrap();
        held.recv().is_err()
    }));
    has_begun.recv().unwrap();
    hold
}

/// Return once every job handed over before has ended.
fn drain(runtime: &tokio::runtime::Runtime) {
    runtime.block_on(runtime.spawn_blocking(|| {})).unwrap();
}

const HOUR: Duration = Duration::from_secs(3600);

/// A session for `stuck`.
async fn on_hand(clock: &Arc<HandClock>) -> Sftp {
    let mut sftp = Sftp::from_command(sftp_server(), on(clock)).await.unwrap();
    sftp.set_deadline(HOUR);
    sftp
}

/// Poll `future` until it waits for something local that it got to after `ready`
/// said so. Only that wait is as long as the deadline: one for the server ends
/// with the idle timeout. It is polled by its own wakes alone, also by whoever gets it back.
async fn stuck<F: Future>(
    clock: &HandClock,
    future: F,
    mut ready: impl FnMut() -> bool,
) -> Pin<Box<WhenWoken<F>>> {
    let mut future = Box::pin(when_woken(future));
    eventually_async("the local wait", async || {
        let ready = ready();
        assert!(once(future.as_mut()).await.is_pending(), "not stuck");
        ready && clock.waiting(straumr_test_support::Wait::One(HOUR))
    })
    .await;
    future
}

/// Drop the call, or let its deadline pass.
async fn give_up<T: std::fmt::Debug>(
    clock: &HandClock,
    call: Pin<Box<WhenWoken<impl Future<Output = straumr_sftp::Result<T>>>>>,
    late: bool,
) {
    if late {
        clock.advance(HOUR);
        assert!(matches!(
            woken_within(patience(), call)
                .await
                .expect("woken by the clock"),
            Err(Error::TimedOut {
                limit: straumr_sftp::Expired::Deadline,
                ..
            })
        ));
    }
}

#[test]
fn a_write_of_a_call_given_up_does_not_land_in_the_next_one() {
    for late in [false, true] {
        let dir = Scratch::new();
        let (remote, local) = (dir.remote("remote"), common::local(dir.path("local")));
        let content = pattern(3_000_000);
        fs::write(dir.path("remote"), &content).unwrap();
        let first = with_blocking_threads(1);
        let mut hold = None;
        first.block_on(async {
            let clock = HandClock::new();
            let mut sftp = on_hand(&clock).await;
            let options = DownloadOptions::default();
            let mut checkpoint = DownloadCheckpoint::default();
            let download = sftp.download_file(&remote, &local, &options, &mut checkpoint);
            let begun = || {
                let begun = fs::metadata(&local).is_ok_and(|meta| meta.len() > 0);
                if begun && hold.is_none() {
                    hold = Some(occupy(&first));
                }
                begun
            };
            let download = stuck(&clock, download, begun).await;
            give_up(&clock, download, late).await;
            assert!(checkpoint.offset().get() < content.len() as u64);
        });
        // Another file by now, in another session, on another runtime.
        let content = vec![b'x'; 100_000];
        fs::write(dir.path("remote"), &content).unwrap();
        run(async {
            let mut checkpoint = DownloadCheckpoint::default();
            let options = DownloadOptions::default();
            connect()
                .await
                .download_file(&remote, &local, &options, &mut checkpoint)
                .await
                .unwrap();
        });
        drop(hold);
        drain(&first);
        assert!(fs::read(&local).unwrap() == content);
    }
}

#[test]
fn a_download_given_up_does_not_make_its_file_later() {
    for late in [false, true] {
        let dir = Scratch::new();
        let (remote, local) = (dir.remote("remote"), common::local(dir.path("local")));
        fs::write(dir.path("remote"), "content").unwrap();
        let runtime = with_blocking_threads(1);
        // Process launch also needs the blocking thread. Occupy it only for the file step.
        let clock = HandClock::new();
        let mut sftp = runtime.block_on(on_hand(&clock));
        let hold = occupy(&runtime);
        runtime.block_on(async {
            let options = DownloadOptions::default();
            let mut checkpoint = DownloadCheckpoint::default();
            let download = sftp.download_file(&remote, &local, &options, &mut checkpoint);
            let download = stuck(&clock, download, || true).await;
            give_up(&clock, download, late).await;
            // It has no thread yet, and is not waited for.
            local_file_at_rest(&local).await;
        });
        drop(hold);
        drain(&runtime);
        assert!(!local.as_ref().exists());
    }
}

#[test]
fn named_transfers_refuse_a_fifo_without_a_peer() {
    let dir = Scratch::new();
    let path = dir.path("fifo");
    fs::write(dir.path("remote"), "content").unwrap();
    let made = straumr_test_support::HostTool::Mkfifo
        .command()
        .arg(&path)
        .status()
        .unwrap();
    assert!(made.success());
    run(async {
        let mut sftp = connect().await;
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
    });
}

/// The step that was dropped still has no thread, and the one that opens the file
/// next has the only one.
#[test]
fn a_step_without_a_thread_is_not_waited_for() {
    let dir = Scratch::new();
    let (remote, path) = (dir.remote("remote"), common::local(dir.path("local")));
    fs::write(dir.path("remote"), "content").unwrap();
    let runtime = with_blocking_threads(1);
    let clock = HandClock::new();
    let mut sftp = runtime.block_on(on_hand(&clock));
    let (go, wait) = std::sync::mpsc::channel();
    let (from, to) = (remote.clone(), path.clone());
    let blocking = runtime.spawn_blocking(move || {
        wait.recv().unwrap();
        let mut sftp = straumr_sftp::Sftp::from_command(sftp_server(), quick()).unwrap();
        let options = DownloadOptions::default();
        sftp.download_file(from, &to, &options, &mut DownloadCheckpoint::default())
            .unwrap()
    });
    runtime.block_on(async {
        let (options, mut checkpoint) = (DownloadOptions::default(), DownloadCheckpoint::default());
        let download = sftp.download_file(&remote, &path, &options, &mut checkpoint);
        drop(stuck(&clock, download, || true).await);
        go.send(()).unwrap();
        let ended = woken_within(patience(), blocking).await;
        assert_eq!(ended.expect("a deadlock").unwrap().end.get(), 7);
    });
    drain(&runtime);
    assert_eq!(fs::read(&path).unwrap(), b"content");
}

#[test]
fn a_local_path_is_opened_as_it_was_given() {
    let dir = Scratch::new();
    fs::write(dir.path("remote"), "content").unwrap();
    fs::write(dir.path("precious"), "precious").unwrap();
    run(async {
        let mut sftp = connect().await;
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
    });
    for path in [dir.path("precious/."), dir.path("precious/"), "".into()] {
        assert!(straumr_sftp::LocalPath::resolve(path).is_err());
    }
    assert_eq!(fs::read(dir.path("precious")).unwrap(), b"precious");
    assert!(!dir.path("up").exists());
}
