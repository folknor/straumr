//! Call results before projection onto standard I/O traits.
use super::*;
use core::num::NonZeroUsize;

/// What can make a suspended call progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Needs {
    Input,
    Room,
    Either,
    /// A turn was exhausted or the call was interrupted.
    Retry,
    /// The caller must observe a simultaneous output failure first.
    Loss,
    /// The transport ended the read for a reason of its own, and nobody looked for input. Whoever
    /// called is to hear of it at once. See `straumr_host::stream::recalled`.
    Recalled,
}

/// Only close_notify produces End. An empty buffer probes nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Received {
    Data(NonZeroUsize),
    EmptyBuffer,
    End,
}

impl Received {
    pub fn count(self) -> usize {
        match self {
            Self::Data(n) => n.get(),
            Self::EmptyBuffer | Self::End => 0,
        }
    }
}

/// An owned failure with evidence of its immediate origin.
pub struct StreamError(pub(super) io::Error);
impl fmt::Debug for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("StreamError")
            .field(&straumr_base::Shown::new(&self.0))
            .finish()
    }
}
impl StreamError {
    pub fn origin(&self) -> StreamFailure<'_> {
        StreamFailure::of(&self.0)
    }
    pub fn into_io(self) -> io::Error {
        self.0
    }
}
impl core::ops::Deref for StreamError {
    type Target = io::Error;
    fn deref(&self) -> &io::Error {
        &self.0
    }
}
impl From<StreamError> for io::Error {
    fn from(e: StreamError) -> Self {
        e.0
    }
}
impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl core::error::Error for StreamError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        // Its text is that of the error in here, so that is no link of its own.
        self.0.source()
    }
}
impl straumr_base::QuotesNobody for StreamError {}

/// A blocking suspension retains the transport's exact retry token.
/// A polled suspension has already arranged a wake.
#[must_use]
#[derive(Debug)]
pub enum Attempt<T, H = io::Error> {
    Done(T),
    Later { needs: Needs, reason: H },
    Failed(StreamError),
}
impl<T> Attempt<T> {
    pub fn into_io(self) -> io::Result<T> {
        match self {
            Self::Done(t) => Ok(t),
            Self::Later { reason, .. } => Err(reason),
            Self::Failed(e) => Err(e.into_io()),
        }
    }
}

#[test]
fn a_stream_error_quotes_nobody() {
    let error = StreamError(io::Error::new(io::ErrorKind::BrokenPipe, "hunter2"));
    let shown = std::format!("{error:?}");
    assert_eq!(shown, "StreamError(Custom { kind: BrokenPipe, .. })");
}
