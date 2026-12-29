//! Who sees to the end of a stream that is on its way to its user.
use crate::connector::network::NetworkStream;
use futures_lite::AsyncWrite;
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::{Context, Poll, Waker},
};
use straumr_base::panics::contain;
#[cfg(feature = "http-connector")]
use {futures_lite::AsyncRead, std::io};

/// A stream that can tell its peer that the end is meant.
pub(crate) trait Leave {
    /// Says so if that can be done at once, and drops the stream. For a place where nobody
    /// may be held up.
    fn leave(self);
}

/// A stream that nobody else has got yet. If it is given up, however that comes about, it
/// [leaves](Leave::leave): on an error, when the time is up, and when the future that holds it
/// is dropped. Whoever has got it decides about its end from then on, since only they know
/// whether they were done with it.
pub(crate) struct Unclaimed<T: Leave> {
    /// Taken only by what consumes this.
    io: Option<T>,
    /// Of its [`Claim`], if there is one.
    claimed: Option<Arc<AtomicBool>>,
}
impl<T: Leave> Unclaimed<T> {
    pub fn new(io: T) -> Self {
        Self {
            io: Some(io),
            claimed: None,
        }
    }
    pub fn get_mut(&mut self) -> &mut T {
        self.io.as_mut().expect("only consumed streams are taken")
    }
    pub fn into_inner(mut self) -> T {
        self.io.take().expect("only consumed streams are taken")
    }
    /// For where the stream is out of reach once it is ready, inside of another.
    #[cfg(feature = "http-connector")]
    pub fn claim(&mut self) -> Claim {
        Claim(Arc::clone(self.claimed.get_or_insert_default()))
    }
}
impl<T: Leave> Drop for Unclaimed<T> {
    fn drop(&mut self) {
        // While this thread unwinds, a second panic from the stream would end the process.
        if let Some(io) = self.io.take()
            && !self.claimed.as_ref().is_some_and(|c| c.load(SeqCst))
            && !std::thread::panicking()
        {
            io.leave();
        }
    }
}

#[cfg(feature = "http-connector")]
pub(crate) struct Claim(Arc<AtomicBool>);
#[cfg(feature = "http-connector")]
impl Claim {
    /// The stream is handed over.
    pub fn settle(self) {
        self.0.store(true, SeqCst);
    }
}

/// Offers the stream its last words once. They are given up if it does not take and flush all
/// of them right away, since nobody polls it again.
pub(crate) fn last_words(io: &mut NetworkStream, words: &[u8]) {
    // It can be a stream of the caller's. Its panic must not take the place of the error that
    // is being returned, nor come out of the drop of a future.
    contain(|| {
        let mut cx = Context::from_waker(Waker::noop());
        let written = Pin::new(&mut *io).poll_write(&mut cx, words);
        if matches!(written, Poll::Ready(Ok(n)) if n == words.len()) {
            // Whether it worked makes no difference to anybody.
            drop(Pin::new(io).poll_flush(&mut cx));
        }
    });
}

#[cfg(feature = "http-connector")]
impl<T: Leave + AsyncRead + Unpin> AsyncRead for Unclaimed<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.get_mut().get_mut()).poll_read(cx, buf)
    }
}
#[cfg(feature = "http-connector")]
impl<T: Leave + AsyncWrite + Unpin> AsyncWrite for Unclaimed<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.get_mut().get_mut()).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().get_mut()).poll_flush(cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().get_mut()).poll_close(cx)
    }
}
