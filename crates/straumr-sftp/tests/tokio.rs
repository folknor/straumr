//! The Tokio driver, and futures dropped at every point.
#![cfg(all(unix, feature = "tokio"))]
#![expect(
    clippy::disallowed_methods,
    reason = "test peers and callers can stall independently of the session clock"
)]

mod common;

#[path = "tokio/cancellation.rs"]
mod cancellation;
#[path = "tokio/deadlines.rs"]
mod deadlines;
#[path = "tokio/local_files.rs"]
mod local_files;
#[path = "tokio/process.rs"]
mod process;

use straumr_sftp::Extension;
use straumr_sftp::proto::StatusCode;

use std::fs;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};

use common::{
    HandClock, Scratch, attrs, handle, on, pattern, quick, scripted_async as scripted,
    scripted_async_with as scripted_with, sftp_server, status, version,
};
use straumr_sftp::Attrs;
use straumr_sftp::proto::kinds::{CLOSE, EXTENDED, FSTAT, OPEN, STAT, WRITE};
use straumr_sftp::tokio::{Sftp, local_file_at_rest};
use straumr_sftp::{
    DownloadCheckpoint, DownloadOptions, Error, Leftover, Publication, SessionOptions, SshConfig,
    Timeout, UploadCheckpoint, UploadOptions,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::sync::Notify;

fn run<T>(future: impl Future<Output = T>) -> T {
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
    let config = SshConfig::new("h");
    drop(check(Sftp::connect(&config)));
    run(async {
        let mut sftp = check(connect().await);
        drop(check(sftp.read(common::remote("/a"), 1)));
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
            assert!(sftp.read(dir.remote("f"), u64::MAX).await.unwrap() == content);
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
    run(async {
        let (client, server) = tokio::io::duplex(100);
        let (read, write) = tokio::io::split(client);
        let mut child = tokio::process::Command::from(sftp_server())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipes = tokio::io::join(child.stdout.take().unwrap(), child.stdin.take().unwrap());
        tokio::spawn(async move {
            let mut server = server;
            drop(tokio::io::copy_bidirectional(&mut server, &mut pipes).await);
        });
        let mut sftp = Sftp::from_io(read, write, quick()).await.unwrap();
        let dir = Scratch::new();
        let content = pattern(300_000);
        sftp.upload(dir.remote("f"), &content[..]).await.unwrap();
        assert!(sftp.read(dir.remote("f"), u64::MAX).await.unwrap() == content);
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
    run(async {
        let (sender, arrived) = tokio::sync::mpsc::unbounded_channel();
        sender.send(()).unwrap();
        let mut sftp = scripted(&[], move |r| {
            if r.kind == WRITE {
                let _sent = sender.send(());
            }
            async move {
                Some(match r.kind {
                    OPEN => handle(r.id, b"h"),
                    FSTAT => status(r.id, StatusCode::OpUnsupported.as_raw()),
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
        let sent = tokio::time::timeout(straumr_test_support::patience(), upload).await;
        assert_eq!(sent.unwrap().unwrap(), 5 * 32 * 1024);
    });
}

#[test]
fn a_later_waker_replaces_an_earlier_one() {
    run(async {
        let gate = Arc::new(Notify::new());
        let go = Arc::clone(&gate);
        let mut sftp = scripted(&[], move |r| {
            let gate = Arc::clone(&gate);
            async move {
                gate.notified().await;
                Some(attrs(r.id, 1, 1))
            }
        })
        .await;
        let mut stat = Box::pin(sftp.stat(common::remote("/")));
        // Polled with a waker that does nothing, until everything is sent.
        for _ in 0..10 {
            let mut idle = Context::from_waker(Waker::noop());
            assert!(stat.as_mut().poll(&mut idle).is_pending());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // The reply can come only after a poll with the real one.
        let polled = std::future::poll_fn(|cx| Poll::Ready(stat.as_mut().poll(cx))).await;
        assert!(polled.is_pending());
        go.notify_one();
        tokio::time::timeout(straumr_test_support::patience(), stat)
            .await
            .unwrap()
            .unwrap();
    });
}

#[test]
fn a_lost_connection_ends_an_upload_that_waits_for_its_source() {
    run(async {
        let mut sftp = scripted(&[], move |r| async move {
            (r.kind == OPEN).then(|| handle(r.id, b"h"))
        })
        .await;
        let (source, mut writer) = tokio::io::duplex(100_000);
        // One chunk and a bit, then silence. The server hangs up on the chunk.
        writer.write_all(&pattern(40_000)).await.unwrap();
        let upload = sftp.upload(common::remote("/a"), source);
        let result = tokio::time::timeout(straumr_test_support::patience(), upload).await;
        assert!(matches!(result.unwrap(), Err(Error::Closed(_))));
    });
}
