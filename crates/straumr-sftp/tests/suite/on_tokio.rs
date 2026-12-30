//! The Tokio driver, and futures dropped at every point.

use crate::common;

mod cancellation;
mod deadlines;
mod local_files;
mod process;

use straumr_sftp::Extension;
use straumr_sftp::proto::StatusCode;

use std::fs;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};

use common::{
    HandClock, Peers, Scratch, attrs, handle, on, pattern, quick, scripted_async as scripted,
    scripted_async_with as scripted_with, sftp_server, status, version, with_peers,
    with_peers_paused,
};
use straumr_sftp::AttrPatch;
use straumr_sftp::proto::kinds::{CLOSE, EXTENDED, FSTAT, OPEN, STAT, WRITE};
use straumr_sftp::tokio::{Sftp, local_file_at_rest};
use straumr_sftp::{
    DownloadCheckpoint, DownloadOptions, Error, Leftover, Publication, SessionOptions, SshConfig,
    UploadCheckpoint, UploadOptions,
};
use straumr_test_support::{eventually_async, paused};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::Notify;

/// Polls it once, whatever woke this task.
async fn once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    let mut future = Some(future);
    std::future::poll_fn(|cx| Poll::Ready(future.take().unwrap().poll(cx))).await
}

pub(super) fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

async fn connect() -> Sftp {
    Sftp::from_command(sftp_server(), quick()).await.unwrap()
}

#[test]
fn futures_can_move_between_threads() {
    fn check<T: Send>(value: T) -> T {
        value
    }
    let config = SshConfig::new("h").unwrap();
    drop(check(Sftp::connect(&config)));
    run(async {
        let mut sftp = check(connect().await);
        drop(check(
            sftp.read(common::remote("/a"), straumr_sftp::ByteCount::new(1)),
        ));
        drop(check(sftp.read_dir(common::remote("/a"))));
        let options = UploadOptions::default();
        drop(check(sftp.upload_atomic(
            common::remote("/a"),
            tokio::io::empty(),
            &options,
        )));
    });
}

#[test]
fn the_round_trip_works() {
    run(async {
        let dir = Scratch::new();
        let mut sftp = connect().await;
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
        sftp.close().await.unwrap();
    });
}

#[test]
fn any_stream_will_do() {
    with_peers(async |peers| {
        let (client, mut server) = tokio::io::duplex(100);
        let (read, write) = tokio::io::split(client);
        let mut child = tokio::process::Command::from(sftp_server())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipes = tokio::io::join(child.stdout.take().unwrap(), child.stdin.take().unwrap());
        peers.start(async move {
            let copied = tokio::io::copy_bidirectional(&mut server, &mut pipes).await;
            copied.map(drop)
        });
        let mut sftp = Sftp::from_io(read, write, quick()).await.unwrap();
        let dir = Scratch::new();
        let content = pattern(300_000);
        sftp.upload(dir.remote("f"), &content[..]).await.unwrap();
        assert!(
            sftp.read(dir.remote("f"), straumr_sftp::ByteCount::new(u64::MAX))
                .await
                .unwrap()
                == content
        );
        sftp.close().await.unwrap();
        // The relay cannot pass the end of the stream on: Tokio closes a
        // child's input only when it is dropped.
        child.kill().await.unwrap();
    });
}

/// Is ready once for each time the server has received a chunk.
struct InStep(tokio::sync::mpsc::UnboundedReceiver<()>, u32);

impl AsyncRead for InStep {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.1 == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(self.0.poll_recv(cx));
        self.1 -= 1;
        let room = buf.remaining();
        buf.put_slice(&vec![1; room]);
        Poll::Ready(Ok(()))
    }
}

#[test]
fn chunks_are_sent_while_the_source_waits() {
    // The pipe takes a hundred bytes at a time, so each chunk needs many
    // turns of the writer while the upload waits for its source.
    with_peers(async |peers| {
        let (sender, arrived) = tokio::sync::mpsc::unbounded_channel();
        sender.send(()).unwrap();
        let mut sftp = scripted(peers, &[], move |r| {
            if r.kind == WRITE {
                let _sent = sender.send(());
            }
            async move {
                Some(match r.kind {
                    OPEN => handle(r.id, b"h"),
                    FSTAT => status(r.id, StatusCode::OpUnsupported),
                    // Far more than the pipe holds: the server takes the next
                    // chunk only once this has been read.
                    _ => {
                        let body = common::fields().u32(r.id).u32(0);
                        body.bytes(&[b'.'; 10_000])
                            .bytes(b"")
                            .message(straumr_sftp::proto::kinds::STATUS)
                    }
                })
            }
        })
        .await;
        let upload = sftp.upload(common::remote("/a"), InStep(arrived, 5));
        let sent =
            straumr_test_support::woken_within(straumr_test_support::patience(), upload).await;
        assert_eq!(
            sent.unwrap().unwrap().get(),
            5 * sftp.transfer_limits().write_bytes.get() as u64
        );
    });
}

/// Notes that it was woken.
struct Woken(AtomicBool);

impl std::task::Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn a_later_waker_replaces_an_earlier_one() {
    with_peers_paused(async |peers| {
        let (asked, gate) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let (at_request, go) = (Arc::clone(&asked), Arc::clone(&gate));
        let mut sftp = scripted(peers, &[], move |r| {
            let (asked, gate) = (Arc::clone(&asked), Arc::clone(&gate));
            async move {
                asked.notify_one();
                gate.notified().await;
                Some(attrs(r.id, 1, 1))
            }
        })
        .await;
        let mut stat = std::pin::pin!(sftp.stat(common::remote("/")));
        let mut idle = Context::from_waker(Waker::noop());
        assert!(stat.as_mut().poll(&mut idle).is_pending());
        // The server has all of the request, and this has nothing left to write.
        at_request.notified().await;
        assert!(stat.as_mut().poll(&mut idle).is_pending());
        let woken = Arc::new(Woken(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&woken));
        let mut later = Context::from_waker(&waker);
        assert!(stat.as_mut().poll(&mut later).is_pending());
        paused::settle().await;
        woken.0.store(false, Ordering::SeqCst);
        go.notify_one();
        paused::settle().await;
        assert!(woken.0.load(Ordering::SeqCst), "the reply woke nobody");
        assert!(stat.as_mut().poll(&mut later).is_ready());
    });
}

#[test]
fn a_lost_connection_ends_an_upload_that_waits_for_its_source() {
    with_peers(async |peers| {
        let mut sftp = scripted(peers, &[], move |r| async move {
            (r.kind == OPEN).then(|| handle(r.id, b"h"))
        })
        .await;
        let (source, mut writer) = tokio::io::duplex(100_000);
        // One chunk and a bit, then silence. The server hangs up on the chunk.
        writer.write_all(&pattern(40_000)).await.unwrap();
        let upload = sftp.upload(common::remote("/a"), source);
        let result =
            straumr_test_support::woken_within(straumr_test_support::patience(), upload).await;
        assert!(matches!(result.unwrap(), Err(Error::Closed(_))));
    });
}
