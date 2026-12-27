//! What a server tells about itself and its connections: to its own channel, if it
//! has one, and in short to the process-wide diagnostics. All of it goes through
//! here, so that the channel misses nothing the diagnostics hear of this server but
//! what [`EventSink::accepted`] says.
//!
//! The channel belongs to the driver, its connections, its poller, and a worker that
//! still owes a report. Everybody else knows it weakly, so that a receiver hears the
//! end once the server is done and nothing is left to report, whatever requests
//! the application has kept.
#[cfg(feature = "web")]
use crate::exchange::UploadState;
use crate::{
    BodyError, Peer, Phase,
    failure::{Failed, FailureCause, shown},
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
    /// A request was turned away since there was no room for it: a handler or a layer has
    /// come back with a [`Refusal`](crate::web::Refusal), its body has found no worker, or
    /// its HTTP/2 stream was refused. `total` counts these for the server.
    ///
    /// This is told once for each request, for the first refusal that comes up. It does not
    /// say what the client got: a layer can put another answer in its place, and so can the
    /// time of the request. There is none for a [`NoPlace`](crate::web::NoPlace) or a
    /// [`NoWorker`](crate::web::NoWorker) that the application has dealt with itself, nor
    /// for one that got nowhere since whoever waited had given up. An upload that found no
    /// thread is a [`Failure`](Self::Failure).
    #[cfg(feature = "web")]
    Refused {
        id: u64,
        peer: Peer,
        listener: usize,
        refusal: crate::web::Refusal,
        total: u64,
    },
    /// The system gives this server no thread for its connections and its synchronous
    /// work. Whoever needed it is refused, or waits and tries again. Once per streak,
    /// until a thread has started again.
    #[cfg(feature = "web")]
    NoThread {
        kind: io::ErrorKind,
    },
    /// The system could not wait for these, and the server tries again after a pause.
    /// Once per streak, until a wait has succeeded.
    PollWaitFailed {
        waits_for: WaitsFor,
        error: io::Error,
    },
    /// The system cannot wait for the listeners, and never will. The server ends with
    /// this error.
    PollWaitFatal {
        kind: io::ErrorKind,
    },
    /// The system does not watch the sockets of parked connections. Such a connection is
    /// looked at now and then instead. Once per streak, until a socket was taken
    /// again: `id` is the connection that began it, and others can be affected.
    #[cfg(feature = "web")]
    PollRegistrationFailed {
        id: u64,
        error: io::Error,
    },
    /// These connections, which had nothing to do or were slow with a request, have to
    /// close, since other peers wait for a place. That is no failure of theirs.
    Evicted {
        ids: Vec<u64>,
    },
    /// The server takes nobody any more. With `forced` it cuts off whoever is left as
    /// well: it was aborted, the time for the drain is over, or whatever ran it was dropped
    /// or has panicked. A stop that is forced later is told twice, in this order.
    ///
    /// A server that was stopped before it began to listen says so once it does.
    Stopping {
        forced: bool,
    },
    /// The server waits no longer for its connections, of which this many were left. That is
    /// how it was at that moment: some may be about to end, and what still runs can have
    /// more to report. There is none from a server whose run was dropped or has panicked.
    Drained {
        survivors: usize,
    },
    /// The task of a connection has panicked outside of anything that is told as
    /// [`Panicked`](Self::Panicked), such as in the `Drop` of what it held.
    #[cfg(feature = "tokio")]
    TaskPanicked,
}
/// What the server could not wait for, in [`ListenerEvent::PollWaitFailed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WaitsFor {
    /// New connections. Nobody is accepted meanwhile.
    Listeners,
    /// The connections that are parked without a thread. Their input is not noticed
    /// meanwhile, but their times are.
    Connections,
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
                .field("error", &shown(error))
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
                .field("error", &shown(error))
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
            #[cfg(feature = "web")]
            Self::Refused {
                id,
                peer,
                listener,
                refusal,
                total,
            } => f
                .debug_struct("Refused")
                .field("id", id)
                .field("peer", peer)
                .field("listener", listener)
                .field("refusal", refusal)
                .field("total", total)
                .finish(),
            #[cfg(feature = "web")]
            Self::NoThread { kind } => f.debug_struct("NoThread").field("kind", kind).finish(),
            Self::PollWaitFailed { waits_for, error } => f
                .debug_struct("PollWaitFailed")
                .field("waits_for", waits_for)
                .field("error", &shown(error))
                .finish(),
            Self::PollWaitFatal { kind } => {
                f.debug_struct("PollWaitFatal").field("kind", kind).finish()
            }
            #[cfg(feature = "web")]
            Self::PollRegistrationFailed { id, error } => f
                .debug_struct("PollRegistrationFailed")
                .field("id", id)
                .field("error", &shown(error))
                .finish(),
            Self::Evicted { ids } => f.debug_struct("Evicted").field("ids", ids).finish(),
            Self::Stopping { forced } => {
                f.debug_struct("Stopping").field("forced", forced).finish()
            }
            Self::Drained { survivors } => f
                .debug_struct("Drained")
                .field("survivors", survivors)
                .finish(),
            #[cfg(feature = "tokio")]
            Self::TaskPanicked => f.write_str("TaskPanicked"),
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
            #[cfg(feature = "web")]
            Self::Refused {
                id,
                listener,
                refusal,
                ..
            } => Event::ServerRefused {
                id: *id,
                listener: *listener,
                cause: refusal.diagnostic(),
            },
            // Reported by whatever has tried to start it, see `WeakSink::no_thread`.
            #[cfg(feature = "web")]
            Self::NoThread { kind } => Event::ThreadStartFailed {
                name: "worker",
                kind: *kind,
            },
            Self::PollWaitFailed { error, .. } => {
                Event::ServerPollWaitFailed { kind: error.kind() }
            }
            Self::PollWaitFatal { kind } => Event::ServerPollWaitFatal { kind: *kind },
            #[cfg(feature = "web")]
            Self::PollRegistrationFailed { id, error } => Event::ServerPollRegistrationFailed {
                id: *id,
                kind: error.kind(),
            },
            Self::Evicted { ids } => Event::ServerEvicted { count: ids.len() },
            Self::Stopping { forced } => Event::ServerStopping { forced: *forced },
            Self::Drained { survivors } => Event::ServerDrained {
                survivors: *survivors,
            },
            #[cfg(feature = "tokio")]
            Self::TaskPanicked => Event::ServerTaskPanicked,
        }
    }
}

/// What a server counts whether anybody hears its events or not.
#[derive(Default)]
pub(crate) struct Counts {
    pub rejected: AtomicU64,
    #[cfg(feature = "web")]
    pub refused: AtomicU64,
    pub dropped: AtomicU64,
}
/// One more of them, and how many that makes.
fn count(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

type Channel = SyncSender<ListenerEvent>;
/// A receiver that is slow or gone loses it.
fn send(channel: &Channel, counts: Option<&Counts>, event: ListenerEvent) {
    if channel.try_send(event).is_err()
        && let Some(counts) = counts
    {
        count(&counts.dropped);
    }
}
/// Where a driver of a single connection, such as
/// [`blocking::serve_connection`](crate::blocking::serve_connection), reports
/// what it has dealt with itself. What ends the connection it returns instead,
/// and never both. The default is nowhere.
///
/// Clones share the channel and the counts, one for each connection of an accept
/// loop. The channel closes with the last of them, and with the last work on
/// another thread for one of these connections. Such work may still have a panic
/// to report, until it is done and whoever waits for it has heard so or is gone.
/// An application that has started some and keeps the future of a `web::Next::run` or the
/// reader of a `web::Reply::into_reader` without polling it holds the channel open.
#[derive(Clone, Default)]
pub struct EventSink {
    channel: Option<Arc<Channel>>,
    counts: Arc<Counts>,
}
impl EventSink {
    /// A receiver that is slow or gone loses events and holds up nothing.
    pub fn new(tx: SyncSender<ListenerEvent>) -> Self {
        Self::default().with_channel(tx)
    }
    /// Without a channel. Whoever else has the counts does not keep one open.
    pub(crate) fn counting(counts: Arc<Counts>) -> Self {
        Self {
            channel: None,
            counts,
        }
    }
    pub(crate) fn with_channel(self, tx: SyncSender<ListenerEvent>) -> Self {
        Self {
            channel: Some(Arc::new(tx)),
            ..self
        }
    }
    /// The events that found no room or no receiver.
    pub fn dropped_events(&self) -> u64 {
        self.counts.dropped.load(Ordering::Relaxed)
    }
    /// The requests that there was no room for, see
    /// [`ListenerEvent::Refused`]. They are counted without a channel too.
    #[cfg(feature = "web")]
    pub fn refused(&self) -> u64 {
        self.counts.refused.load(Ordering::Relaxed)
    }
    pub(crate) fn emit(&self, event: ListenerEvent) {
        straumr_diagnostics::report!(event.diagnostic());
        if let Some(channel) = &self.channel {
            send(channel, Some(&self.counts), event);
        }
    }
    /// A peer that got no place on the server.
    pub(crate) fn reject(&self, id: u64, peer: Peer, listener: usize) {
        let total = count(&self.counts.rejected);
        self.emit(ListenerEvent::Rejected {
            id,
            peer,
            listener,
            total,
        });
    }
    /// A peer that got a place. This is for the diagnostics alone: there is one for each
    /// connection that nothing is wrong with, and in a channel with little room they would
    /// take that of the failures.
    pub(crate) fn accepted(&self, id: u64, listener: usize) {
        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerAccepted { id, listener });
    }
    /// Connections that have to make room, if there are any.
    pub(crate) fn evicted(&self, ids: Vec<u64>) {
        if !ids.is_empty() {
            self.emit(ListenerEvent::Evicted { ids });
        }
    }
    pub(crate) fn weak(&self) -> WeakSink {
        WeakSink {
            channel: self.channel.as_ref().map(Arc::downgrade),
            counts: Some(Arc::clone(&self.counts)),
        }
    }
}
impl fmt::Debug for EventSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventSink")
            .field("open", &self.channel.is_some())
            .finish_non_exhaustive()
    }
}

/// The default has neither, as for a request that no driver has made.
#[derive(Clone, Default)]
pub(crate) struct WeakSink {
    channel: Option<Weak<Channel>>,
    /// These outlive the channel.
    counts: Option<Arc<Counts>>,
}
impl WeakSink {
    fn channel(&self) -> Option<Arc<Channel>> {
        self.channel.as_ref().and_then(Weak::upgrade)
    }
    /// Keeps the channel open for as long as a report is owed.
    #[cfg(feature = "web")]
    pub fn hold(&self) -> Hold {
        Hold(self.channel())
    }
    pub fn emit(&self, event: ListenerEvent) {
        straumr_diagnostics::report!(event.diagnostic());
        self.send(event);
    }
    fn send(&self, event: ListenerEvent) {
        if let Some(channel) = self.channel() {
            send(&channel, self.counts.as_deref(), event);
        }
    }
    /// For the channel alone: the diagnostics hear of each thread that is refused, from
    /// whatever has tried to start it. This runs nobody else's code, so it can be called
    /// under a lock.
    #[cfg(feature = "web")]
    pub fn no_thread(&self, kind: io::ErrorKind) {
        self.send(ListenerEvent::NoThread { kind });
    }
}

/// See [`WeakSink::hold`]. Nothing is in it if there is no channel, or none any more.
#[cfg(feature = "web")]
pub(crate) struct Hold(#[expect(dead_code, reason = "held for its drop")] Option<Arc<Channel>>);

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
        self.events.emit(ListenerEvent::Failure {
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
    /// There was no room for this request, wherever that has come up. The first to say so
    /// is heard, and nobody is for a request that no driver has made.
    #[cfg(feature = "web")]
    pub fn refused(&self, refusal: &crate::web::Refusal) {
        if self.exchange.as_ref().is_some_and(|e| e.claim_refusal()) {
            self.turned_away(refusal.clone());
        }
    }
    /// The same before there is a request.
    #[cfg(feature = "web")]
    pub fn turned_away(&self, refusal: crate::web::Refusal) {
        let counts = self.events.counts.as_ref();
        self.events.emit(ListenerEvent::Refused {
            id: self.id,
            peer: self.peer,
            listener: self.listener,
            refusal,
            total: counts.map_or(1, |counts| count(&counts.refused)),
        });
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
        self.events.emit(ListenerEvent::Panicked {
            id: self.id,
            peer: self.peer,
            listener: self.listener,
            phase,
        });
    }
    pub fn linger_limit(&self) {
        self.events.emit(ListenerEvent::LingerLimit { id: self.id });
    }
    /// For work that may outlast the connection. Ask while that is there: a
    /// worker could find the channel closed.
    #[cfg(feature = "web")]
    pub fn owing(self) -> Owing {
        if let Some(busy) = &self.busy {
            busy.fetch_add(1, Ordering::AcqRel);
        }
        Owing {
            _open: self.events.hold(),
            whose: self,
        }
    }
}
/// Held by whoever still has to report how some work went.
#[cfg(feature = "web")]
pub(crate) struct Owing {
    whose: Whose,
    _open: Hold,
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
fn dropped_events_counts_each_send_after_receiver_drop() {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let sink = EventSink::new(tx);
    drop(rx);
    assert_eq!(sink.dropped_events(), 0);
    for id in 1..=2 {
        sink.emit(ListenerEvent::LingerLimit { id });
        assert_eq!(sink.dropped_events(), id);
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
