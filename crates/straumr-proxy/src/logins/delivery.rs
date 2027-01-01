//! Whether a password can have left.
#[cfg(feature = "http-connector")]
use crate::error::{HandshakeError as Error, HandshakeResult};
#[cfg(feature = "http-connector")]
use futures_lite::{AsyncRead, AsyncWrite};
#[cfg(feature = "http-connector")]
use std::{
    io,
    pin::Pin,
    sync::{Arc, Weak},
    task::Context,
};
use std::{
    sync::atomic::{AtomicBool, Ordering::SeqCst},
    task::Poll,
};

/// What of a message with the password was taken.
pub(super) enum Delivery {
    Local(AtomicBool),
    /// The stream sees it for itself.
    #[cfg(feature = "http-connector")]
    Forward(Arc<AtomicBool>),
}
impl Delivery {
    /// Nothing yet of a message that the attempt itself writes.
    pub fn none() -> Self {
        Self::Local(AtomicBool::new(false))
    }
    /// Only this exchange owns the registration. Dropping or answering it
    /// invalidates the stream's weak reference before another can register.
    #[cfg(feature = "http-connector")]
    pub fn registered(slot: &Writing) -> HandshakeResult<Self> {
        let mut current = slot.lock();
        if current.upgrade().is_some() {
            return Err(Error::Misuse(crate::error::Misuse::OutOfOrder));
        }
        let flag = Arc::new(AtomicBool::new(false));
        *current = Arc::downgrade(&flag);
        Ok(Self::Forward(flag))
    }
    pub fn flag(&self) -> &AtomicBool {
        match self {
            Self::Local(flag) => flag,
            #[cfg(feature = "http-connector")]
            Self::Forward(flag) => flag,
        }
    }
}

/// A layer may take plaintext before failing or unwinding. Only pending
/// and an explicit zero establish that this poll took nothing. Neither
/// cancels evidence from a previous poll of the message.
pub(super) fn sending<E>(
    flag: &AtomicBool,
    write: impl FnOnce() -> Poll<std::result::Result<usize, E>>,
) -> Poll<std::result::Result<usize, E>> {
    let previous = flag.swap(true, SeqCst);
    let written = write();
    if matches!(written, Poll::Pending | Poll::Ready(Ok(0))) {
        flag.store(previous, SeqCst);
    }
    written
}

#[cfg(feature = "http-connector")]
pub(crate) type Writing = crate::locks::WritingLock<Weak<AtomicBool>>;

/// The stream that forwarded requests are written to, one after the other. It sees for itself
/// whether the last one can have left, whoever writes it and however that ends.
/// Approval precedes the write. Only here can we distinguish a poll that
/// took nothing from one that unwound, even for a third-party driver that
/// never reports a response. A wrapper must preserve byte acceptance.
#[cfg(feature = "http-connector")]
pub(crate) struct Watched<T> {
    io: T,
    /// Some of what was written of the last request was taken, or may have been.
    taken: Arc<Writing>,
}
#[cfg(feature = "http-connector")]
impl<T: AsyncRead + Unpin> AsyncRead for Watched<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}
#[cfg(feature = "http-connector")]
impl<T: AsyncWrite + Unpin> AsyncWrite for Watched<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }
        // Never hold the registration lock over a foreign write.
        let active = this.taken.lock().upgrade();
        let mut write = || Pin::new(&mut this.io).poll_write(cx, buf);
        match active {
            Some(flag) => sending(&flag, write),
            None => write(),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_close(cx)
    }
}

#[cfg(feature = "http-connector")]
impl<T> Watched<T> {
    /// The stream for the requests. What it takes counts as sent. The second is for
    /// the login of each of them.
    pub fn new(io: T) -> (Self, Arc<Writing>) {
        let taken = Arc::<Writing>::default();
        let of = Arc::clone(&taken);
        (Self { io, taken: of }, taken)
    }
}
