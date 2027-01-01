//! What both Unix streams that are polled promise, whatever their reactor does. What only one of
//! them has is tested beside it.
use super::{async_io::UnixStream as OnAsyncIo, tokio::UnixStream as OnTokio};
use futures_lite::AsyncWrite as _;
use std::{
    future::poll_fn,
    io::{self, Read, Write as _},
    net::Shutdown,
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    pin::Pin,
    task::{Context, Poll},
};
use straumr_test_wait::{patience, woken_within};
use tokio::io::AsyncWrite as _;

trait Near: AsFd {
    fn poll(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>>;
    /// Whether a look is set, as it is while the last write waits for room. Tokio can put a task
    /// off too.
    fn waits(&self) -> bool;
}
impl Near for OnTokio {
    fn poll(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(self).poll_write(cx, data)
    }
    fn waits(&self) -> bool {
        Self::waits(self)
    }
}
impl Near for OnAsyncIo {
    fn poll(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(self).poll_write(cx, data)
    }
    fn waits(&self) -> bool {
        Self::waits(self)
    }
}

/// Each with no room left, its blocking peer, and how much is under way.
fn each() -> [(Box<dyn Near>, UnixStream, usize); 2] {
    // Filled before a reactor knows of it, which may not have heard of its room yet.
    let full = || {
        let (near, far) = UnixStream::pair().unwrap();
        near.set_nonblocking(true).unwrap();
        let mut sent = 0;
        loop {
            match (&near).write(&[1; 1 << 16]) {
                Ok(n) => sent += n,
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                    return (near, far, sent);
                }
            }
        }
    };
    let (on_tokio, far, sent) = full();
    let on_tokio = tokio::net::UnixStream::from_std(on_tokio).unwrap();
    let (on_async_io, other, under_way) = full();
    let on_async_io = async_io::Async::new_nonblocking(on_async_io).unwrap();
    [
        (Box::new(OnTokio::from(on_tokio)), far, sent),
        (Box::new(OnAsyncIo::from(on_async_io)), other, under_way),
    ]
}

#[tokio::test]
async fn a_socket_that_is_shut_down_ends_a_wait_for_room() {
    // On macOS the peer's end of reading says nothing to whoever writes.
    let peers: &[bool] = if cfg!(target_os = "linux") {
        &[false, true]
    } else {
        &[false]
    };
    for &by_the_peer in peers {
        for (mut near, far, _) in each() {
            let own = UnixStream::from(near.as_fd().try_clone_to_owned().unwrap());
            let mut vain = 0;
            // It has found no room twice and a look is set. No timer of the test can wake it.
            let write = poll_fn(|cx| {
                let written = near.poll(cx, b"x");
                if written.is_pending() && near.waits() {
                    vain += 1;
                    if vain == 2 {
                        if by_the_peer {
                            far.shutdown(Shutdown::Read).unwrap();
                        } else {
                            own.shutdown(Shutdown::Write).unwrap();
                        }
                    }
                }
                written
            });
            let ended = woken_within(patience(), write).await;
            let ended = ended.expect("nobody noticed");
            assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        }
    }
}

/// With the usual buffers Linux does not tell of as little room as this makes. What goes out is
/// what the caller has by then, and it is counted once.
#[tokio::test]
async fn a_look_that_finds_room_sends_what_there_is_now() {
    for (mut near, mut far, sent) in each() {
        let mut taken = vec![0; 1 << 16];
        let (mut polls, mut first) = (0, 0);
        let write = poll_fn(|cx| {
            polls += 1;
            let written = near.poll(cx, if polls == 1 { b"zz" } else { b"ab" });
            if polls == 1 {
                assert!(written.is_pending());
                first = far.read(&mut taken).unwrap();
            }
            written
        });
        let n = woken_within(patience(), write).await;
        let n = n.expect("nobody looks").unwrap();
        assert!(n > 0 && polls > 1);
        drop(near);
        let mut rest = Vec::new();
        far.read_to_end(&mut rest).unwrap();
        assert_eq!(first + rest.len(), sent + n);
        let (old, new) = rest.split_at(sent - first);
        assert!(taken[..first].iter().chain(old).all(|b| *b == 1));
        assert_eq!(new, &b"ab"[..n]);
    }
}

/// Nothing to write needs no room, and is no sign that the socket takes nothing.
#[tokio::test]
async fn empty_output_is_written_at_once() {
    for (mut near, ..) in each() {
        let written = poll_fn(|cx| near.poll(cx, b"")).await;
        assert_eq!(written.unwrap(), 0);
    }
}

#[test]
fn nobody_is_shown_the_socket() {
    let (near, _far) = UnixStream::pair().unwrap();
    let near = async_io::Async::new(near).unwrap();
    let near = OnAsyncIo::from(near);
    assert_eq!(format!("{near:?}"), "UnixStream(..)");
    let _own: OwnedFd = near.as_fd().try_clone_to_owned().unwrap();
}
