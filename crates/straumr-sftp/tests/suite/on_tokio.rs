//! The Tokio driver, and futures dropped at every point.

use crate::common;

mod cancellation;
mod changes;
mod deadlines;
#[cfg(unix)]
mod local_files;
#[cfg(unix)]
mod process;
#[cfg(unix)]
mod server;

use straumr_sftp::Extension;
use straumr_sftp::StatusCode;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use common::{
    HandClock, Peers, attrs, handle, on, pattern, quick, scripted_async as scripted,
    scripted_async_with as scripted_with, status, version, with_peers, with_peers_paused,
};
use straumr_sftp::AttrPatch;
use straumr_sftp::proto::kinds::{CLOSE, EXTENDED, FSTAT, OPEN, STAT, WRITE};
use straumr_sftp::tokio::Sftp;
use straumr_sftp::{Error, Publication, SessionOptions, UploadOptions};
use straumr_test_support::{eventually_async, paused};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::Notify;

/// Polls it once, whatever woke this task.
async fn once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    let mut future = Some(future);
    std::future::poll_fn(|cx| Poll::Ready(future.take().unwrap().poll(cx))).await
}

#[cfg(unix)]
pub(super) fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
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
            sent.unwrap().unwrap().end.get(),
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
