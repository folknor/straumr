//! Why the server has turned a request away that it had no room for.
use super::{NoPlace, NoWorker};
use std::{error::Error, fmt};
use straumr_diagnostics::ServerRefusal;

/// What there was too little of for a request. It has got a 503 for that, or on HTTP/2 its
/// stream was refused before the application saw it. A layer finds it in
/// [`Reply::refusal`](super::Reply::refusal), and
/// [`ListenerEvent::Refused`](crate::ListenerEvent::Refused) tells of it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Refusal {
    /// A worker, for a synchronous handler, layer or body.
    Worker(NoWorker),
    /// A place under a [`Concurrency`](super::Concurrency) limit.
    Place(NoPlace),
    /// Streams of its HTTP/2 connection. The client has not opened more than
    /// [`max_concurrent_streams`](super::Http2::try_max_concurrent_streams), but work goes on
    /// for some that it has cancelled.
    Streams,
}
impl Refusal {
    pub(crate) fn diagnostic(&self) -> ServerRefusal {
        match self {
            Self::Worker(NoWorker::Full) => ServerRefusal::Workers,
            Self::Worker(NoWorker::NoResult) => ServerRefusal::WorkerLost,
            Self::Worker(NoWorker::NoThread(_)) => ServerRefusal::WorkerThread,
            Self::Place(NoPlace::Full) => ServerRefusal::Places,
            Self::Place(NoPlace::TimedOut) => ServerRefusal::PlaceTimeout,
            Self::Place(NoPlace::NoThread(_)) => ServerRefusal::PlaceThread,
            Self::Streams => ServerRefusal::Streams,
        }
    }
}
impl From<NoWorker> for Refusal {
    fn from(error: NoWorker) -> Self {
        Self::Worker(error)
    }
}
impl From<NoPlace> for Refusal {
    fn from(error: NoPlace) -> Self {
        Self::Place(error)
    }
}
/// The sentence and the source are those of what it holds.
impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Worker(error) => error.fmt(f),
            Self::Place(error) => error.fmt(f),
            Self::Streams => {
                f.write_str("the connection has work under way for as many requests as it may")
            }
        }
    }
}
impl Error for Refusal
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Worker(error) => error.source(),
            Self::Place(error) => error.source(),
            Self::Streams => None,
        }
    }
}
