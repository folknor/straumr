//! Draining child output. The caller supplies storage, cancellation and
//! interpretation. EOF and process exit are independent observations.
use super::watch::live_pauses;
use std::{io, time::Duration};
use straumr_base::time::Backoff;

#[derive(Debug)]
pub enum Unread {
    Expired,
    TooLong,
    Failed(io::Error),
}

/// Read to EOF into a buffer with one extra byte to distinguish an exact
/// fit from overflow. Check cancellation even between interrupted reads.
pub fn bounded(
    mut source: impl io::Read,
    out: &mut [u8],
    mut expired: impl FnMut() -> bool,
) -> Result<usize, Unread> {
    let mut len = 0;
    while len < out.len() {
        if expired() {
            return Err(Unread::Expired);
        }
        match source.read(&mut out[len..]) {
            Ok(0) => return Ok(len),
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Unread::Failed(e)),
        }
    }
    Err(Unread::TooLong)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CollectionStep {
    Continue,
    Stop,
}

/// The read driver handles platform readiness and returns None on cancellation.
pub fn drain<E>(
    buf: &mut [u8],
    mut read: impl FnMut(&mut [u8]) -> Option<Result<usize, E>>,
    mut record: impl FnMut(&[u8], Result<usize, E>) -> CollectionStep,
) -> CollectionStep {
    while let Some(result) = read(buf) {
        if record(buf, result) == CollectionStep::Stop {
            return CollectionStep::Stop;
        }
    }
    CollectionStep::Continue
}

/// Yield after every read, even an interruption, so an endless writer
/// cannot starve cancellation and deadline checks.
#[cfg(feature = "tokio-process")]
pub async fn drain_async(
    mut source: impl tokio::io::AsyncRead + Unpin,
    buf: &mut [u8],
    mut record: impl FnMut(&[u8], io::Result<usize>) -> CollectionStep,
) {
    use tokio::io::AsyncReadExt;
    loop {
        let read = source.read(buf).await;
        if !matches!(&read, Err(e) if e.kind() == io::ErrorKind::Interrupted)
            && record(buf, read) == CollectionStep::Stop
        {
            return;
        }
        tokio::task::yield_now().await;
    }
}

/// A temporarily empty pipe backs off. An interruption says nothing about
/// readiness and must not restart the delay.
pub struct PipePoll(Backoff);

impl Default for PipePoll {
    fn default() -> Self {
        Self(live_pauses())
    }
}

impl PipePoll {
    pub fn delay(&mut self, kind: Option<io::ErrorKind>) -> Option<Duration> {
        match kind {
            Some(io::ErrorKind::WouldBlock) => Some(self.0.pause()),
            Some(io::ErrorKind::Interrupted) => None,
            _ => {
                self.0 = live_pauses();
                None
            }
        }
    }
}

#[cfg(feature = "tokio-process")]
pub use polled::Polled;
#[cfg(feature = "tokio-process")]
mod polled {
    use std::io::{self, Read};
    use std::pin::Pin;
    use std::task::{Context, Poll, ready};

    use ::tokio::io::{AsyncRead, ReadBuf};
    use ::tokio::time::Sleep;

    use super::PipePoll;

    /// A reader that says `WouldBlock` and cannot say when to ask again. So it is
    /// asked after a while.
    ///
    /// Reads that find something are not charged to Tokio's budget: whoever reads
    /// in a loop has to yield.
    pub struct Polled<R> {
        reader: R,
        backoff: PipePoll,
        pause: Option<Pin<Box<Sleep>>>,
    }

    impl<R> Polled<R> {
        pub fn new(reader: R) -> Self {
            Self {
                reader,
                backoff: PipePoll::default(),
                pause: None,
            }
        }
    }

    impl<R: Read + Unpin> AsyncRead for Polled<R> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            loop {
                if let Some(pause) = &mut this.pause {
                    ready!(pause.as_mut().poll(cx));
                    this.pause = None;
                }
                let result = this.reader.read(buf.initialize_unfilled());
                if let Some(delay) = this
                    .backoff
                    .delay(result.as_ref().err().map(io::Error::kind))
                {
                    // real-time: how often to ask goes by the runtime, and no clock of a session tells of input.
                    let pause = ::tokio::time::sleep(delay);
                    this.pause = Some(Box::pin(pause));
                    continue;
                }
                return Poll::Ready(result.map(|count| buf.advance(count)));
            }
        }
    }
}

#[test]
fn an_interrupted_read_rechecks_the_budget() {
    struct Interrupted;
    impl io::Read for Interrupted {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::Interrupted.into())
        }
    }
    let mut checks = 0;
    let result = bounded(Interrupted, &mut [0; 2], || {
        checks += 1;
        checks > 1
    });
    assert!(matches!(result, Err(Unread::Expired)));
    assert_eq!(checks, 2);
}
