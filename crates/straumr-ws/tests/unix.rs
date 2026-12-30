//! The Tokio driver over a Unix socket whose peer reads no more, which Linux tells nobody who
//! waits for room.
#![cfg(all(target_os = "linux", feature = "tokio"))]

use std::{
    io,
    net::Shutdown,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use straumr_ws::{
    Connection, Error,
    tokio::{UnixStream, WebSocket},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    task::coop::has_budget_remaining,
};

/// More than the socket takes, which the test sees for itself.
const LARGE: usize = 1 << 23;

/// Tells when a write waits for room after others went well.
struct Observed {
    socket: UnixStream,
    wrote: bool,
    full: Arc<Notify>,
}
impl AsyncRead for Observed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}
impl AsyncWrite for Observed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.socket).poll_write(cx, data);
        if matches!(written, Poll::Ready(Ok(1..))) {
            self.wrote = true;
        } else if self.wrote && has_budget_remaining() {
            self.full.notify_one();
        }
        written
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

/// Without a write timeout or any other: a send alone, and one in a task beside that of a
/// receive that waits for input.
#[tokio::test]
async fn a_send_ends_if_the_peer_of_a_unix_socket_reads_no_more() {
    for split in [false, true] {
        let (near, far) = tokio::net::UnixStream::pair().unwrap();
        let full = Arc::new(Notify::new());
        let near = Observed {
            socket: near.into(),
            wrote: false,
            full: Arc::clone(&full),
        };
        let mut ws = WebSocket::from_upgraded(near, &[], Connection::server()).unwrap();
        let (send, receive) = if split {
            let (mut recv, mut send) = ws.split();
            let receive = tokio::spawn(async move { while let Some(Ok(_)) = recv.recv().await {} });
            let send = tokio::spawn(async move { send.send(vec![0; LARGE]).await });
            (send, Some(receive))
        } else {
            let send = tokio::spawn(async move { ws.send(vec![0; LARGE]).await });
            (send, None)
        };
        let ended = async {
            full.notified().await;
            socket2::SockRef::from(&far)
                .shutdown(Shutdown::Read)
                .unwrap();
            let ended = send.await.unwrap();
            if let Some(receive) = receive {
                receive.await.unwrap();
            }
            ended
        };
        let ended =
            straumr_test_support::woken_within(straumr_test_support::patience(), ended).await;
        let error = ended.expect("nobody noticed").unwrap_err();
        assert!(
            matches!(&error, Error::Io(e) if e.kind() == io::ErrorKind::BrokenPipe),
            "{error:?}"
        );
    }
}
