//! The transport requests come from real adapters. The async run abandons
//! the caller once at every I/O boundary, keeping the same transport.
use crate::common::{client_frame, decode_frames, server_frame};
use std::{
    io::{self, Read, Write},
    pin::Pin,
    task::{Context, Poll},
};
use straumr_ws::{Connection, Error, Message, frame::Opcode};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default)]
struct Peer {
    input: io::Cursor<Vec<u8>>,
    output: Vec<u8>,
    calls: usize,
    pending: bool,
    flushed: usize,
    shut: bool,
}
impl straumr_host::stream::BoundedIo for Peer {
    fn bounded(&self) -> bool {
        false
    }
}
impl Read for Peer {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        let n = out.len().min(2);
        self.input.read(&mut out[..n])
    }
}
impl Write for Peer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        assert!(!self.shut);
        self.calls += 1;
        self.output.write(&bytes[..bytes.len().min(1)])
    }
    fn flush(&mut self) -> io::Result<()> {
        self.calls += 1;
        self.flushed = self.output.len();
        Ok(())
    }
}
impl Peer {
    fn turn(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.pending = !self.pending;
        if self.pending {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}
impl AsyncRead for Peer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        std::task::ready!(self.turn(cx));
        let n = self.read(buf.initialize_unfilled())?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Peer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        std::task::ready!(self.turn(cx));
        Poll::Ready(self.write(buf))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.turn(cx));
        Poll::Ready(self.flush())
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.turn(cx));
        assert!(!self.shut);
        self.shut = true;
        self.calls += 1;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(start_paused = true)]
async fn both_adapters_preserve_the_transcript_across_short_io() {
    for client in [false, true] {
        let setup = || {
            let frame = if client { server_frame } else { client_frame };
            let input = [frame(1, true, b"ready"), frame(8, true, &[])].concat();
            let peer = Peer {
                input: io::Cursor::new(input),
                ..Peer::default()
            };
            let conn = if client {
                straumr_test_ws::client([9; 32])
            } else {
                Connection::server()
            };
            (peer, conn)
        };
        let (peer, conn) = setup();
        let mut sync = straumr_ws::blocking::WebSocket::from_upgraded(peer, &[], conn);
        let (peer, conn) = setup();
        let mut polled = straumr_ws::tokio::WebSocket::from_upgraded(peer, &[], conn).unwrap();
        for expected in [Message::text("ready"), Message::Close(None)] {
            assert_eq!(sync.read().unwrap(), expected);
            let mut turns = 0;
            let got = std::future::poll_fn(|cx| {
                turns += 1;
                assert!(turns < 128);
                std::pin::pin!(polled.recv()).poll(cx)
            })
            .await;
            assert_eq!(got.unwrap().unwrap(), expected);
        }
        let calls = (sync.get_ref().calls, polled.get_ref().calls);
        assert!(matches!(sync.read(), Err(Error::Closed)));
        assert!(polled.recv().await.is_none());
        assert_eq!(calls, (sync.get_ref().calls, polled.get_ref().calls));
        let (a, b) = (sync.into_inner(), polled.into_inner());
        assert_eq!(a.output, b.output);
        assert_eq!(a.flushed, a.output.len());
        assert_eq!(b.flushed, b.output.len());
        assert_eq!(decode_frames(&a.output), [(Opcode::Close, true, vec![])]);
        assert_eq!(a.output[1] & 128 != 0, client);
    }
}

#[tokio::test(start_paused = true)]
async fn both_adapters_feed_fragments_and_send_prepared_frames() {
    use straumr_ws::{Outgoing, PreparedMessage};
    let mut sync =
        straumr_ws::blocking::WebSocket::from_upgraded(Peer::default(), &[], Connection::server());
    let mut polled =
        straumr_ws::tokio::WebSocket::from_upgraded(Peer::default(), &[], Connection::server())
            .unwrap();
    for (part, last) in [("he", false), ("llo", true)] {
        sync.feed(Outgoing::TextFragment(part, last)).unwrap();
        polled
            .feed(Outgoing::TextFragment(part, last))
            .await
            .unwrap();
    }
    assert_eq!((sync.get_ref().flushed, polled.get_ref().flushed), (0, 0));
    let tick = PreparedMessage::new("tick", &Default::default()).unwrap();
    sync.send(&tick).unwrap();
    polled.send(&tick).await.unwrap();
    sync.release_memory();
    polled.release_memory();
    let (a, b) = (sync.get_mut(), polled.get_mut());
    assert_eq!(a.output, b.output);
    assert_eq!(a.flushed, a.output.len());
    assert_eq!(b.flushed, b.output.len());
    assert_eq!(
        decode_frames(&a.output),
        [
            (Opcode::Text, false, b"he".to_vec()),
            (Opcode::Continuation, true, b"llo".to_vec()),
            (Opcode::Text, true, b"tick".to_vec())
        ]
    );
}
