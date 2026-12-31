//! A body that comes as a stream of pieces.
use super::sync::terminal;
use futures_lite::{AsyncRead, Stream};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use crate::tuning::streaming::EMPTY_PIECES;

/// Reads the pieces one after the other, and asks for the next only once it has
/// given out the one before. Whoever sends them joins those that are ready, see
/// [`Blocks`](super::blocks::Blocks), and has room for them.
pub(super) struct Chunks<S> {
    /// Gone once it has ended, failed or panicked.
    stream: Option<Pin<Box<S>>>,
    ended: bool,
    /// Only the unread suffix of a piece that did not fit in the first read.
    rest: io::Cursor<Box<[u8]>>,
}
impl<S> Chunks<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream: Some(Box::pin(stream)),
            ended: false,
            rest: io::Cursor::default(),
        }
    }
}
impl<S, B> AsyncRead for Chunks<S>
where
    S: Stream<Item = io::Result<B>>,
    B: AsRef<[u8]>,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if out.is_empty() || this.ended {
            return Poll::Ready(Ok(0));
        }
        let n = io::Read::read(&mut this.rest, out)?;
        if n > 0 {
            if this.rest.position() == this.rest.get_ref().len() as u64 {
                this.rest = io::Cursor::default();
            }
            return Poll::Ready(Ok(n));
        }
        let mut passed = 0;
        while passed < EMPTY_PIECES {
            // It comes back only if there may be more, so a panic lets go of it
            // too.
            let Some(mut stream) = this.stream.take() else {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            };
            let Poll::Ready(next) = stream.as_mut().poll_next(cx) else {
                this.stream = Some(stream);
                return Poll::Pending;
            };
            match next {
                Some(Ok(chunk)) => {
                    // AsRef does not promise the same view on a later call.
                    let bytes = chunk.as_ref();
                    let n = out.len().min(bytes.len());
                    out[..n].copy_from_slice(&bytes[..n]);
                    if n < bytes.len() {
                        this.rest = io::Cursor::new(Box::from(&bytes[n..]));
                    }
                    this.stream = Some(stream);
                    if n > 0 {
                        return Poll::Ready(Ok(n));
                    }
                    passed += 1;
                }
                Some(Err(error)) => return Poll::Ready(Err(terminal(error))),
                None => {
                    this.ended = true;
                    return Poll::Ready(Ok(0));
                }
            }
        }
        straumr_base::time::repoll(cx.waker());
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_lite::{AsyncReadExt, future::block_on, stream};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    fn poll<S, B>(chunks: &mut Chunks<S>, out: &mut [u8]) -> Poll<io::Result<usize>>
    where
        S: Stream<Item = io::Result<B>>,
        B: AsRef<[u8]>,
    {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        Pin::new(chunks).poll_read(&mut cx, out)
    }

    #[test]
    fn the_next_piece_is_asked_for_once_the_last_is_out() {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let pieces = ["abc", "", "de"].into_iter().map(Ok);
        let mut chunks = Chunks::new(stream::iter(pieces.inspect(move |_| {
            count.fetch_add(1, Ordering::Relaxed);
        })));
        assert!(matches!(poll(&mut chunks, &mut []), Poll::Ready(Ok(0))));
        assert_eq!(asked.load(Ordering::Relaxed), 0);
        let mut out = [0; 2];
        for (piece, count) in [("ab", 1), ("c", 1), ("de", 3)] {
            let n = block_on(chunks.read(&mut out)).unwrap();
            assert_eq!(&out[..n], piece.as_bytes());
            assert_eq!(asked.load(Ordering::Relaxed), count);
        }
        for _ in 0..2 {
            assert_eq!(block_on(chunks.read(&mut out)).unwrap(), 0);
        }
        assert!(chunks.stream.is_none());
    }

    #[test]
    fn a_partial_piece_uses_its_first_view_only() {
        struct Changing(std::cell::Cell<bool>);
        impl AsRef<[u8]> for Changing {
            fn as_ref(&self) -> &[u8] {
                if self.0.replace(true) {
                    b"x"
                } else {
                    b"initial"
                }
            }
        }
        let mut chunks = Chunks::new(stream::iter([Ok(Changing(false.into()))]));
        let mut out = [0; 7];
        for byte in &mut out {
            assert_eq!(
                block_on(chunks.read(std::slice::from_mut(byte))).unwrap(),
                1
            );
        }
        assert_eq!(&out, b"initial");
        assert_eq!(block_on(chunks.read(&mut out)).unwrap(), 0);
    }

    #[test]
    fn many_empty_pieces_let_others_have_a_turn() {
        struct Count(AtomicUsize);
        impl std::task::Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        for (empty, turns) in [
            (EMPTY_PIECES - 1, 0),
            (EMPTY_PIECES, 1),
            (2 * EMPTY_PIECES, 2),
        ] {
            let pieces = std::iter::repeat_n("", empty).chain(["ready"]);
            let mut chunks = Chunks::new(stream::iter(pieces.map(Ok)));
            let count = Arc::new(Count(AtomicUsize::new(0)));
            let waker = Arc::clone(&count).into();
            let mut cx = Context::from_waker(&waker);
            let mut out = [0; 9];
            for turn in 0..turns {
                let read = Pin::new(&mut chunks).poll_read(&mut cx, &mut out);
                assert!(read.is_pending());
                assert_eq!(count.0.load(Ordering::Relaxed), turn + 1);
            }
            let read = Pin::new(&mut chunks).poll_read(&mut cx, &mut out);
            assert!(matches!(read, Poll::Ready(Ok(5))), "{empty}");
        }
    }

    #[test]
    fn a_failure_is_final_and_lets_go_of_the_stream() {
        let failing = [Ok("a"), Err(io::ErrorKind::Interrupted.into()), Ok("b")];
        let mut chunks = Chunks::new(stream::iter(failing));
        assert_eq!(block_on(chunks.read(&mut [0; 9])).unwrap(), 1);
        for kind in [io::ErrorKind::Other, io::ErrorKind::UnexpectedEof] {
            let error = block_on(chunks.read(&mut [0; 9])).unwrap_err();
            assert_eq!(error.kind(), kind);
            assert!(chunks.stream.is_none());
        }

        let panics = stream::poll_fn(|_| -> Poll<Option<io::Result<Vec<u8>>>> {
            std::panic::panic_any("test stream panic")
        });
        let mut chunks = Chunks::new(panics);
        let read = std::panic::AssertUnwindSafe(|| poll(&mut chunks, &mut [0]));
        std::panic::catch_unwind(read).unwrap_err();
        assert!(chunks.stream.is_none());
    }
}
