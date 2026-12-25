//! What a server tells about its connections: to its own channel, if it has
//! one, and in short to the process-wide diagnostics.
//!
//! The channel belongs to the driver, its connections, and a worker that still
//! owes a report. Everybody else knows it weakly, so that a receiver hears the
//! end once the server is done and nothing is left to report, whatever requests
//! the application has kept.
#[cfg(feature = "web")]
use crate::exchange::UploadState;
use crate::{
    BodyError, Peer, Phase,
    failure::{Failed, FailureCause, Shown},
};
#[cfg(feature = "web")]
use std::sync::atomic::AtomicUsize;
use std::{
    fmt, io,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
        mpsc::SyncSender,
    },
};

/// Best-effort reports. On a listener the IDs start at one and include
/// rejected accepts.
///
/// Debug output includes peer addresses, which may be personal data. The
/// process-wide diagnostics omit these addresses.
#[non_exhaustive]
pub enum ListenerEvent {
    Rejected {
        id: u64,
        peer: Peer,
        listener: usize,
        total: u64,
    },
    /// This listener accepts nobody any more. The others go on, and the server
    /// ends with the last one.
    AcceptFailed {
        listener: usize,
        kind: io::ErrorKind,
    },
    /// Once per listener and streak until a successful accept.
    AcceptRetry {
        listener: usize,
        error: io::Error,
    },
    /// Something failed that the server has answered, or that ended the
    /// connection.
    Failure {
        id: u64,
        peer: Peer,
        listener: usize,
        phase: Phase,
        cause: FailureCause,
        error: io::Error,
    },
    Panicked {
        id: u64,
        peer: Peer,
        listener: usize,
        phase: Phase,
    },
    LingerLimit {
        id: u64,
    },
}
impl fmt::Debug for ListenerEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected {
                id,
                peer,
                listener,
                total,
            } => f
                .debug_struct("Rejected")
                .field("id", id)
                .field("peer", peer)
                .field("listener", listener)
                .field("total", total)
                .finish(),
            Self::AcceptFailed { listener, kind } => f
                .debug_struct("AcceptFailed")
                .field("listener", listener)
                .field("kind", kind)
                .finish(),
            Self::AcceptRetry { listener, error } => f
                .debug_struct("AcceptRetry")
                .field("listener", listener)
                .field("error", &Shown(error))
                .finish(),
            Self::Failure {
                id,
                peer,
                listener,
                phase,
                cause,
                error,
            } => f
                .debug_struct("Failure")
                .field("id", id)
                .field("peer", peer)
                .field("listener", listener)
                .field("phase", phase)
                .field("cause", cause)
                .field("error", &Shown(error))
                .finish(),
            Self::Panicked {
                id,
                peer,
                listener,
                phase,
            } => f
                .debug_struct("Panicked")
                .field("id", id)
                .field("peer", peer)
                .field("listener", listener)
                .field("phase", phase)
                .finish(),
            Self::LingerLimit { id } => f.debug_struct("LingerLimit").field("id", id).finish(),
        }
    }
}
impl ListenerEvent {
    fn diagnostic(&self) -> straumr_diagnostics::Event {
        use straumr_diagnostics::Event;
        match self {
            Self::Rejected { id, .. } => Event::ServerRejected { id: *id },
            Self::AcceptFailed { listener, kind } => Event::ServerAcceptFailed {
                listener: *listener,
                kind: *kind,
            },
            Self::AcceptRetry { error, .. } => Event::ServerAcceptRetry { kind: error.kind() },
            Self::Failure {
                id,
                listener,
                phase,
                cause,
                error,
                ..
            } => Event::ServerFailed {
                cause: cause.diagnostic(),
                id: *id,
                listener: *listener,
                phase: *phase,
                kind: error.kind(),
            },
            Self::Panicked {
                id,
                listener,
                phase,
                ..
            } => Event::ServerPanicked {
                id: *id,
                listener: *listener,
                phase: *phase,
            },
            Self::LingerLimit { id } => Event::ServerLingerLimit { id: *id },
        }
    }
}

struct Channel {
    tx: SyncSender<ListenerEvent>,
    dropped: Arc<AtomicU64>,
}
/// Where a driver of a single connection, such as
/// [`blocking::serve_connection`](crate::blocking::serve_connection), reports
/// what it has dealt with itself. What ends the connection it returns instead,
/// and never both. The default is nowhere.
///
/// Clones share the channel and its count, one for each connection of an accept
/// loop. The channel closes with the last of them, and with the last work on
/// another thread for one of these connections. Such work may still have a panic
/// to report, until it is done and whoever waits for it has heard so or is gone.
/// An application that has started some and keeps the future of a
/// [`Next::run`](crate::web::Next::run) or the reader of a
/// [`Reply::into_reader`](crate::web::Reply::into_reader) without polling it holds
/// the channel open.
#[derive(Clone, Default)]
pub struct EventSink(Option<Arc<Channel>>);
impl EventSink {
    /// A receiver that is slow or gone loses events and holds up nothing.
    pub fn new(tx: SyncSender<ListenerEvent>) -> Self {
        Self::counting(tx, Arc::default())
    }
    /// With the count of what is lost in the hands of somebody else as well,
    /// who does not keep the channel open.
    pub(crate) fn counting(tx: SyncSender<ListenerEvent>, dropped: Arc<AtomicU64>) -> Self {
        Self(Some(Arc::new(Channel { tx, dropped })))
    }
    /// The events that found no room or no receiver.
    pub fn dropped_events(&self) -> u64 {
        self.0
            .as_ref()
            .map_or(0, |channel| channel.dropped.load(Ordering::Relaxed))
    }
    pub(crate) fn emit(&self, event: ListenerEvent) {
        straumr_diagnostics::report!(event.diagnostic());
        if let Some(channel) = &self.0
            && channel.tx.try_send(event).is_err()
        {
            channel.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub(crate) fn weak(&self) -> WeakSink {
        WeakSink(self.0.as_ref().map(Arc::downgrade))
    }
}
impl fmt::Debug for EventSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventSink")
            .field("open", &self.0.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default)]
pub(crate) struct WeakSink(Option<Weak<Channel>>);
impl WeakSink {
    fn upgrade(&self) -> EventSink {
        EventSink(self.0.as_ref().and_then(Weak::upgrade))
    }
}

/// The connection that something is reported for, and where to.
#[derive(Clone, Default)]
pub(crate) struct Whose {
    pub id: u64,
    pub peer: Peer,
    pub listener: usize,
    pub events: WeakSink,
    /// How many [`Owing`]s there are, if this is for one request alone and its
    /// connection wants to know what goes on for it.
    #[cfg(feature = "web")]
    pub busy: Option<Arc<AtomicUsize>>,
    /// That of the request, for what becomes of its upload and its reply.
    #[cfg(feature = "web")]
    pub exchange: Option<Arc<UploadState>>,
}
impl Whose {
    pub fn failure(&self, phase: Phase, failed: Failed) {
        self.events.upgrade().emit(ListenerEvent::Failure {
            id: self.id,
            peer: self.peer,
            listener: self.listener,
            phase: failed.phase.unwrap_or(phase),
            cause: failed.cause,
            error: failed.error,
        });
    }
    /// An upload that failed and was answered.
    pub fn upload_failure(&self, error: &BodyError) {
        self.failure(Phase::Body, error.clone().into());
    }
    /// Report how the upload of the request has failed, if it has and nobody did so
    /// before. Whoever may be the last to know calls this: the handler need not
    /// come back.
    #[cfg(feature = "web")]
    pub fn upload_over(&self) {
        if let Some(error) = self.exchange.as_ref().and_then(|e| e.untold()) {
            self.upload_failure(error);
        }
    }
    /// See [`UploadState::break_off`].
    #[cfg(feature = "web")]
    pub fn break_off(&self, failed: Failed) -> Failed {
        match &self.exchange {
            Some(exchange) => exchange.break_off(failed),
            None => failed,
        }
    }
    pub fn panicked(&self, phase: Phase) {
        self.events.upgrade().emit(ListenerEvent::Panicked {
            id: self.id,
            peer: self.peer,
            listener: self.listener,
            phase,
        });
    }
    pub fn linger_limit(&self) {
        let event = ListenerEvent::LingerLimit { id: self.id };
        self.events.upgrade().emit(event);
    }
    /// For work that may outlast the connection. Ask while that is there: a
    /// worker could find the channel closed.
    #[cfg(feature = "web")]
    pub fn owing(self) -> Owing {
        if let Some(busy) = &self.busy {
            busy.fetch_add(1, Ordering::AcqRel);
        }
        Owing {
            _open: self.events.upgrade(),
            whose: self,
        }
    }
}
/// Held by whoever still has to report how some work went.
#[cfg(feature = "web")]
pub(crate) struct Owing {
    whose: Whose,
    _open: EventSink,
}
#[cfg(feature = "web")]
impl Owing {
    pub fn panicked(&self, phase: Phase) {
        self.whose.panicked(phase);
    }
}
#[cfg(feature = "web")]
impl Drop for Owing {
    fn drop(&mut self) {
        if let Some(busy) = &self.whose.busy {
            busy.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

#[test]
fn fatal_accept_keeps_listener_and_kind() {
    use straumr_diagnostics::{Event, Level};
    let event = ListenerEvent::AcceptFailed {
        listener: 3,
        kind: io::ErrorKind::InvalidInput,
    };
    assert!(matches!(
        event.diagnostic(),
        Event::ServerAcceptFailed {
            listener: 3,
            kind: io::ErrorKind::InvalidInput,
        }
    ));
    assert_eq!(event.diagnostic().level(), Level::Error);
}
