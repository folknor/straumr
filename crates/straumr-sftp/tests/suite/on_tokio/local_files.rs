use super::server::connect;
use super::*;
use crate::common::{Peer, Scratch, filesystem};
use std::fs;
use straumr_sftp::tokio::local_file_at_rest;
use straumr_sftp::{DownloadCheckpoint, DownloadOptions};
use straumr_test_wait::{WhenWoken, patience, when_woken, woken_within};

#[test]
fn named_transfer_preflight_precedes_io() {
    run(async {
        let (_peer, mut sftp) = connect().await;
        straumr_test_sftp::asynchronous::named_transfer_preflight_precedes_io(&mut sftp).await;
    });
}

#[test]
fn local_files_resume_and_preserve_unopened_destination() {
    run(async {
        let (_peer, mut sftp) = connect().await;
        straumr_test_sftp::asynchronous::local_files_resume_and_preserve_unopened_destination(
            &mut sftp,
        )
        .await;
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
async fn on_hand(clock: &Arc<HandClock>) -> (Peer, Sftp) {
    let (peer, mut sftp) = filesystem::asynchronous(on(clock)).await;
    sftp.set_deadline(HOUR);
    (peer, sftp)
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
            let (_peer, mut sftp) = on_hand(&clock).await;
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
            let (_peer, mut sftp) = connect().await;
            sftp.download_file(&remote, &local, &options, &mut checkpoint)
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
        let clock = HandClock::new();
        let (_peer, mut sftp) = runtime.block_on(on_hand(&clock));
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
    run(async {
        let (_peer, mut sftp) = connect().await;
        straumr_test_sftp::asynchronous::named_transfers_refuse_a_fifo_without_a_peer(&mut sftp)
            .await;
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
    let (_peer, mut sftp) = runtime.block_on(on_hand(&clock));
    let (go, wait) = std::sync::mpsc::channel();
    let (from, to) = (remote.clone(), path.clone());
    let blocking = runtime.spawn_blocking(move || {
        wait.recv().unwrap();
        let (_peer, mut sftp) = filesystem::blocking(quick());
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
    run(async {
        let (_peer, mut sftp) = connect().await;
        straumr_test_sftp::asynchronous::a_local_path_is_opened_as_it_was_given(&mut sftp).await;
    });
}
