//! What a server can have too little of for a request.
use crate::{BodyError, model::ServerRefusal};
use std::{error::Error, fmt, io};

/// There is no place under a [`Concurrency`](crate::web::Concurrency) limit. A handler or layer that
/// returns this, or an [`io::Error`] with it as its cause, answers 503.
#[derive(Clone)]
#[non_exhaustive]
pub enum NoPlace {
    /// All are taken, and as many wait as may.
    Full,
    /// None was free in time.
    TimedOut,
    /// The system has no thread to give that would keep the time of the wait.
    NoThread(straumr_base::Shared<io::Error>),
    /// The timer stopped before the wait ended.
    TimerStopped,
}
impl fmt::Debug for NoPlace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => f.write_str("Full"),
            Self::TimedOut => f.write_str("TimedOut"),
            Self::TimerStopped => f.write_str("TimerStopped"),
            Self::NoThread(error) => f
                .debug_tuple("NoThread")
                .field(&straumr_base::Shown::new(&**error))
                .finish(),
        }
    }
}
impl fmt::Display for NoPlace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Full => "every place under the concurrency limit is taken",
            Self::TimedOut => "no place under the concurrency limit was free in time",
            Self::NoThread(_) => "no thread could be started for a wait with a timeout",
            Self::TimerStopped => "the timer stopped while waiting for a place",
        })
    }
}
impl Error for NoPlace
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NoThread(error) => Some(&**error),
            Self::Full | Self::TimedOut | Self::TimerStopped => None,
        }
    }
}
impl straumr_base::QuotesNobody for NoPlace {}
impl From<NoPlace> for io::Error {
    fn from(error: NoPlace) -> Self {
        let kind = match &error {
            NoPlace::Full => io::ErrorKind::WouldBlock,
            NoPlace::TimedOut => io::ErrorKind::TimedOut,
            NoPlace::NoThread(error) => error.kind(),
            NoPlace::TimerStopped => io::ErrorKind::Other,
        };
        Self::new(kind, error)
    }
}
/// There is no worker for synchronous code. It is the cause of the
/// [`io::Error`] from [`Reply::into_reader`](crate::web::Reply::into_reader) and
/// [`Reply::into_blocking_reader`](crate::web::Reply::into_blocking_reader), and a handler or layer that returns that
/// error answers 503.
#[derive(Clone)]
#[non_exhaustive]
pub enum NoWorker {
    /// As many run as [`App::max_workers`](crate::web::App::max_workers) or the limit of the [`Workers`](crate::web::Workers) allows.
    Full,
    /// The system has no thread to give.
    NoThread(straumr_base::Shared<io::Error>),
    /// The result channel closed without delivering a result.
    NoResult,
}
impl NoWorker {
    pub(crate) fn thread(error: io::Error) -> Self {
        Self::NoThread(error.into())
    }
}
impl fmt::Debug for NoWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => f.write_str("Full"),
            Self::NoResult => f.write_str("NoResult"),
            Self::NoThread(error) => f
                .debug_tuple("NoThread")
                .field(&straumr_base::Shown::new(&**error))
                .finish(),
        }
    }
}
impl fmt::Display for NoWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Full => "every worker under the limit is taken",
            Self::NoResult => "the worker returned no result",
            Self::NoThread(_) => "no thread could be started for a worker",
        })
    }
}
impl Error for NoWorker
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Full | Self::NoResult => None,
            Self::NoThread(error) => Some(&**error),
        }
    }
}
impl straumr_base::QuotesNobody for NoWorker {}
impl From<NoWorker> for io::Error {
    fn from(error: NoWorker) -> Self {
        let kind = match &error {
            NoWorker::Full => io::ErrorKind::WouldBlock,
            NoWorker::NoResult => io::ErrorKind::BrokenPipe,
            NoWorker::NoThread(error) => error.kind(),
        };
        Self::new(kind, error)
    }
}
/// What there was too little of for a request. It has got a 503 for that, or on HTTP/2 its
/// stream was refused before the application saw it. A layer finds it in
/// [`Reply::outcome`](crate::web::Reply::outcome), and
/// [`ListenerEvent::Refused`](crate::ListenerEvent::Refused) tells of it.
#[derive(Clone)]
#[non_exhaustive]
pub enum Refusal {
    /// A worker, for a synchronous handler, layer or body.
    Worker(NoWorker),
    /// A place under a [`Concurrency`](crate::web::Concurrency) limit.
    Place(NoPlace),
    /// A thread to wait for the next bytes of the upload.
    Upload(straumr_base::Shared<io::Error>),
    /// Streams of its HTTP/2 connection. The client has not opened more than
    /// `max_concurrent_streams`, but work goes on
    /// for some that it has cancelled.
    Streams,
}
impl Refusal {
    /// Recognise a refusal carried directly by an I/O error. A refusal deeper
    /// in the source chain need not be what failed this request.
    pub fn of(error: &io::Error) -> Option<Self> {
        Self::direct(error).or_else(|| Self::upload(BodyError::of(error)?))
    }

    pub(super) fn direct(error: &io::Error) -> Option<Self> {
        let payload = error.get_ref()?;
        if let Some(reason) = payload.downcast_ref::<Self>() {
            return Some(reason.clone());
        }
        if let Some(worker) = payload.downcast_ref::<NoWorker>() {
            return Some(worker.clone().into());
        }
        if let Some(place) = payload.downcast_ref::<NoPlace>() {
            return Some(place.clone().into());
        }
        None
    }

    /// The capacity failure that can also arrive through the upload state.
    pub(crate) fn upload(error: &BodyError) -> Option<Self> {
        match error {
            BodyError::NoThread(error) => Some(Self::Upload(error.clone())),
            _ => None,
        }
    }

    pub(crate) fn diagnostic(&self) -> ServerRefusal {
        match self {
            Self::Worker(NoWorker::Full) => ServerRefusal::Workers,
            Self::Worker(NoWorker::NoResult) => ServerRefusal::WorkerLost,
            // The blocking upload runs on a worker from the same thread pool.
            Self::Worker(NoWorker::NoThread(_)) | Self::Upload(_) => ServerRefusal::WorkerThread,
            Self::Place(NoPlace::Full) => ServerRefusal::Places,
            Self::Place(NoPlace::TimedOut) => ServerRefusal::PlaceTimeout,
            Self::Place(NoPlace::NoThread(_)) => ServerRefusal::PlaceThread,
            Self::Place(NoPlace::TimerStopped) => ServerRefusal::PlaceTimerStopped,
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
impl fmt::Debug for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Worker(error) => f.debug_tuple("Worker").field(error).finish(),
            Self::Place(error) => f.debug_tuple("Place").field(error).finish(),
            Self::Upload(error) => f
                .debug_tuple("Upload")
                .field(&straumr_base::Shown::new(&**error))
                .finish(),
            Self::Streams => f.write_str("Streams"),
        }
    }
}
/// The sentence and the source are those of what it holds.
impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Worker(error) => error.fmt(f),
            Self::Place(error) => error.fmt(f),
            Self::Upload(_) => f.write_str("there is no thread to wait for the request body"),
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
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Worker(error) => error.source(),
            Self::Place(error) => error.source(),
            Self::Upload(error) => Some(&**error),
            Self::Streams => None,
        }
    }
}
impl straumr_base::QuotesNobody for Refusal {}
