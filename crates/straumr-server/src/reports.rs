//! Outcomes shared with the listener and workers. None of these keeps a
//! reader, a driver waker or the upload clock alive.
use crate::{
    BodyError, HttpRule,
    failure::{Failed, Loss},
    time::Halt,
};
use std::{
    io,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
};

/// Record who reports the first failure together with the error. Losing the
/// connection later cannot change whose failure the reader saw.
pub(crate) enum UploadFailure {
    Body(BodyError),
    Connection(BodyError),
}
impl UploadFailure {
    pub fn error(&self) -> &BodyError {
        match self {
            Self::Body(error) | Self::Connection(error) => error,
        }
    }
}

/// What the request's event sink and workers keep, even after the
/// driver has stopped feeding the body.
#[derive(Default)]
pub(crate) struct Reports {
    failure: OnceLock<UploadFailure>,
    told: AtomicBool,
    /// It has been told that there was no room for the request.
    refused: AtomicBool,
    pub reply: Writers,
}

#[derive(Default)]
pub(crate) struct Writers {
    /// The first loss of the connection or stream, whatever the upload was at.
    loss: OnceLock<Loss>,
    /// The workers that write for a reader of the reply. One that is done is gone.
    workers: crate::locks::WritersLock<Vec<Weak<Fate>>>,
}
/// What a worker is told once its reader has gone: why, or None if whoever had
/// that did not want the rest.
type Fate = OnceLock<Option<Loss>>;
/// The worker's side of a [`Reading`]. Let go of it before the outcome of the work
/// is told: an error is only shared with those that still have one.
#[derive(Default)]
pub(crate) struct Writing(Arc<Fate>);
impl Writing {
    /// The error of a write once nobody reads any more. Without a reason that says
    /// nothing of the client.
    pub fn error(&self) -> io::Error {
        match self.0.get() {
            Some(Some(end)) => end.told(),
            _ => io::ErrorKind::BrokenPipe.into(),
        }
    }
}
/// Held by whoever reads what a worker writes for a reply, and dropped before the
/// channels between the two. The reason is settled then: what ends the exchange
/// later has not ended this.
pub(crate) struct Reading {
    /// None if no server drives this.
    reports: Option<Arc<Reports>>,
    fate: Weak<Fate>,
}
impl Reading {
    pub fn new(reports: Option<Arc<Reports>>) -> (Self, Writing) {
        let writing = Writing::default();
        let fate = Arc::downgrade(&writing.0);
        if let Some(exchange) = &reports {
            let mut workers = exchange.reply.workers();
            workers.retain(|fate| fate.strong_count() > 0);
            workers.push(Weak::clone(&fate));
        }
        (Self { reports, fate }, writing)
    }
}
impl Drop for Reading {
    fn drop(&mut self) {
        if let Some(fate) = self.fate.upgrade() {
            let loss = self
                .reports
                .as_ref()
                .and_then(|e| e.reply.loss.get().cloned());
            let _first = fate.set(loss);
        }
    }
}
impl Reports {
    /// How the upload has failed first. Whoever feeds it says when, under its own lock.
    pub fn failure(&self) -> Option<&UploadFailure> {
        self.failure.get()
    }
    /// The first failure stays. A later one comes back: it can hold code of others.
    pub fn record(&self, failure: UploadFailure) -> Result<(), UploadFailure> {
        self.failure.set(failure)
    }
    /// The same, and which one it is.
    pub fn first(&self, failure: impl FnOnce() -> UploadFailure) -> &UploadFailure {
        self.failure.get_or_init(failure)
    }
    /// Whether whoever asks is the first to have a refusal of this request to tell. A
    /// layer can answer one refusal with a call that is refused as well.
    pub fn claim_refusal(&self) -> bool {
        !self.refused.swap(true, Ordering::Relaxed)
    }
    /// The failure of the upload itself, for whoever is the first to ask. That one
    /// reports it. An upload that the client has cut short by leaving is none
    /// once it is told that the exchange has ended over that.
    pub fn untold(&self) -> Option<&BodyError> {
        let UploadFailure::Body(error) = self.failure.get()? else {
            return None;
        };
        let short = matches!(
            error,
            BodyError::Receive(crate::ReceiveError::Peer(HttpRule::UnexpectedEof))
        );
        let left = matches!(
            self.reply.loss.get(),
            Some(Halt::Over(crate::Cancelled::InputEnded))
        );
        if short && left {
            return None;
        }
        (!self.told.swap(true, Ordering::Relaxed)).then_some(error)
    }
}
impl Writers {
    fn workers(&self) -> straumr_base::RankedGuard<'_, Vec<Weak<Fate>>> {
        self.workers.lock()
    }
    /// The exchange has lost its client, also if no upload fails with that. Tell
    /// this before a reader of the reply is dropped.
    pub fn end(&self, loss: &Loss) {
        self.loss.get_or_init(|| loss.clone());
    }
    /// This side breaks the reply off, over an error that it reports. Tell this
    /// before a reader of the reply is dropped. The workers of this exchange get the
    /// same error once their readers go. If there are none it stays as it is, and nobody else has any of it: the
    /// request may get another reply, or its body be read on.
    pub fn break_off(&self, failed: Failed) -> Failed {
        let fates: Vec<_> = std::mem::take(&mut *self.workers())
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|fate| fate.get().is_none())
            .collect();
        if fates.is_empty() || self.loss.get().is_some() {
            return failed;
        }
        failed.shared(|kept| {
            for fate in &fates {
                let _first = fate.set(Some(kept.clone()));
            }
        })
    }
}
