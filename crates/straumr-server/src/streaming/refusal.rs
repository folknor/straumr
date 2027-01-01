//! Why the server has turned a request away that it had no room for.
use super::{NoPlace, NoWorker, Reply, Whose};
use crate::BodyError;
use crate::model::ServerRefusal;
use std::{error::Error, fmt, io, sync::Arc};

/// What there was too little of for a request. It has got a 503 for that, or on HTTP/2 its
/// stream was refused before the application saw it. A layer finds it in
/// [`Reply::refusal`](super::Reply::refusal), and
/// [`ListenerEvent::Refused`](crate::ListenerEvent::Refused) tells of it.
#[derive(Clone)]
#[non_exhaustive]
pub enum Refusal {
    /// A worker, for a synchronous handler, layer or body.
    Worker(NoWorker),
    /// A place under a [`Concurrency`](super::Concurrency) limit.
    Place(NoPlace),
    /// A thread to wait for the next bytes of the upload.
    Upload(Arc<io::Error>),
    /// Streams of its HTTP/2 connection. The client has not opened more than
    /// `max_concurrent_streams`, but work goes on
    /// for some that it has cancelled.
    Streams,
}
impl Refusal {
    /// Recognise a refusal carried directly by an I/O error. A refusal deeper
    /// in the source chain need not be what failed this request.
    pub fn of(error: &io::Error) -> Option<Self> {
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
        Self::upload(BodyError::of(error)?)
    }

    /// The capacity failure that can also arrive through the upload state.
    pub(crate) fn upload(error: &BodyError) -> Option<Self> {
        match error {
            BodyError::NoThread(error) => Some(Self::Upload(Arc::clone(error))),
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
/// A 503 that keeps the reason for the layers and the listener.
impl From<Refusal> for Reply {
    fn from(reason: Refusal) -> Self {
        let mut reply = Self::from(crate::failure::NO_CAPACITY);
        reply.trouble().refusal = Some(reason);
        reply
    }
}
impl Reply {
    /// Keep the close flag, layer values and any earlier error when the
    /// response has to give way to a refusal.
    pub(crate) fn replace_refused(&mut self, mut reply: Self) {
        self.trouble().refusal = reply.trouble().refusal.take();
        self.substitute(reply);
    }

    /// Report before a layer can replace the reply, including when an
    /// encoder or body worker is the first to find no room after dispatch.
    pub(crate) fn report_refusal(&self, whose: &Whose) {
        if let Some(reason) = self.refusal() {
            whose.refused(reason);
        }
    }
}
impl fmt::Debug for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Worker(error) => f.debug_tuple("Worker").field(error).finish(),
            Self::Place(error) => f.debug_tuple("Place").field(error).finish(),
            Self::Upload(error) => f
                .debug_tuple("Upload")
                .field(&straumr_base::Shown::new(error))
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
