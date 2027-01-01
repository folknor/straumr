//! The events themselves, and what the diagnostics hear of each.
use super::{Reported, Security, Streak, WaitsFor};
use crate::{ConnectionInfo, Phase, failure::FailureCause};
#[cfg(feature = "web")]
use crate::{ConnectionKey, issues::Refusal};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};

/// Best-effort reports.
/// Only the structured local channel includes peer addresses. Debug and the
/// process-wide diagnostics omit them.
#[derive(Debug)]
#[non_exhaustive]
pub enum ListenerEvent {
    Rejected {
        reason: crate::model::AdmissionRejection,
        info: ConnectionInfo,
        total: u64,
    },
    /// This listener accepts nobody any more. The others go on, and the server
    /// ends with the last one.
    AcceptFailed {
        listener: crate::ListenerId,
        error: Reported<Arc<io::Error>>,
    },
    /// The listener tries again immediately for a failed peer, after a pause
    /// for host or unknown errors. Once per streak until a successful accept,
    /// which is told as [`Recovered`](Self::Recovered).
    AcceptRetry {
        listener: crate::ListenerId,
        error: Reported,
    },
    /// Something failed that the server has answered, or that ended the
    /// connection.
    Failure {
        stream: Option<crate::StreamId>,
        info: ConnectionInfo,
        phase: Phase,
        cause: FailureCause,
        error: Reported,
    },
    Panicked {
        stream: Option<crate::StreamId>,
        info: ConnectionInfo,
        phase: Phase,
    },
    LingerLimit {
        info: ConnectionInfo,
    },
    /// The server is ready to accept on all of its listeners, which are these. A stop can
    /// follow at once. Do not wait for this without a limit: it gets lost if the channel has no
    /// room, as any event does, and there is none if the server cannot start.
    Listening {
        listeners: Vec<ListensOn>,
    },
    /// The first success after a streak of failures. For [`HandlerSampling`](Self::HandlerSampling)
    /// this means a handler wait successfully used its wake descriptor.
    Recovered {
        from: Streak,
        /// From the first failure to this success, by the time of the system. That need not
        /// be how long nothing worked: a listener has a success to show only once somebody
        /// connects.
        since_first_failure: Duration,
    },
    /// A request was turned away since there was no room for it: a handler or a layer has
    /// come back with a [`Refusal`](crate::web::Refusal), its body has found no worker, or
    /// its HTTP/2 stream was refused. `total` counts these for the server.
    ///
    /// An upload that found no thread to wait for it counts as well, as
    /// [`Refusal::Upload`](crate::web::Refusal::Upload).
    ///
    /// This is told once for each request, for the first refusal that comes up. It does not
    /// say what the client got: a layer can put another answer in its place, and so can the
    /// time of the request. There is none for a [`NoPlace`](crate::web::NoPlace) or a
    /// [`NoWorker`](crate::web::NoWorker) that the application has dealt with itself, nor
    /// for one that got nowhere since whoever waited had given up.
    #[cfg(feature = "web")]
    Refused {
        stream: Option<crate::StreamId>,
        info: ConnectionInfo,
        refusal: Refusal,
        total: u64,
    },
    /// The system gives this server no thread for its connections and its synchronous
    /// work. Whoever needed it is refused, or waits and tries again. Once per streak,
    /// until a thread has started again, reported as Recovered.
    NoThread {
        kind: io::ErrorKind,
    },
    /// The first fallback to periodic disconnect checks in a streak.
    HandlerSampling {
        reason: crate::model::HandlerWaitFailure,
        total: u64,
    },
    /// The system could not wait for these, and the server tries again after a pause.
    /// Once per streak, until a wait has succeeded, which is told as
    /// [`Recovered`](Self::Recovered).
    PollWaitFailed {
        waits_for: WaitsFor,
        error: Reported,
    },
    /// A panic interrupted the poller. Once until a complete iteration succeeds.
    PollPanicked,
    /// The system cannot wait for the listeners, and never will. The server ends with
    /// this error.
    PollWaitFatal {
        kind: io::ErrorKind,
    },
    /// The system does not watch the sockets of parked connections. Such a connection is
    /// looked at now and then instead. Once per listener and error kind until
    /// the same listener succeeds. Recovery gives the number of failures.
    #[cfg(feature = "web")]
    PollRegistrationFailed {
        key: ConnectionKey,
        error: Reported,
    },
    /// A socket watch could not be removed.
    #[cfg(feature = "web")]
    PollRemovalFailed {
        key: ConnectionKey,
        error: Reported,
    },
    /// These connections, which had nothing to do or were slow with a request, have to
    /// close, since other peers wait for a place. That is no failure of theirs.
    Evicted {
        ids: Vec<crate::ConnectionId>,
    },
    /// The server takes nobody any more. With `forced` it cuts off whoever is left as
    /// well: it was aborted, the time for the drain is over, or whatever ran it was dropped
    /// or has panicked. A stop that is forced later is told twice, in this order.
    ///
    /// A server that was stopped before it served says so once it does. If it was aborted by
    /// then, with or without a stop before, that is all it tells, once and with `forced`.
    Stopping {
        forced: bool,
    },
    /// The server has ended its drain, with this many connections left, which it has cut off. That
    /// is how it was at that moment: some may have been about to end. The tasks of a Tokio
    /// server are over by the time this is told, while the threads of a blocking one can still run
    /// and have more to report. There is none from a server whose run was dropped or has panicked.
    Drained {
        survivors: usize,
        reason: crate::DrainReason,
    },
    /// The task of a connection has panicked outside of anything that is told as
    /// [`Panicked`](Self::Panicked), such as in the `Drop` of what it held.
    #[cfg(feature = "tokio")]
    TaskPanicked {
        info: ConnectionInfo,
    },
}
/// One listener, in [`ListenerEvent::Listening`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ListensOn {
    /// Its number, as in the other events and in `web::ContextInfo::connection`.
    pub listener: crate::ListenerId,
    pub transport: ListenerTransport,
    pub security: Security,
}
/// What a listener listens on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListenerTransport {
    Tcp {
        address: Result<SocketAddr, io::ErrorKind>,
    },
    Unix,
}
impl ListenerTransport {
    pub(crate) fn tcp(address: io::Result<SocketAddr>) -> Self {
        Self::Tcp {
            address: address.map_err(|e| e.kind()),
        }
    }
}
impl ListensOn {
    pub(super) fn diagnostic(
        &self,
        server: Option<straumr_base::ids::ServerId>,
    ) -> crate::telemetry::Event {
        use crate::model::ServerTransport;
        crate::telemetry::Event::ServerListening {
            server,
            listener: self.listener,
            transport: match self.transport {
                ListenerTransport::Tcp { address } => ServerTransport::Tcp {
                    port: address.map(|address| address.port()),
                },
                ListenerTransport::Unix => ServerTransport::Unix,
            },
            security: self.security,
        }
    }
}
impl ListenerEvent {
    /// The one event that says the same, if there is one.
    ///
    /// An event does not hold that of the diagnostics, for the two are not one to one and differ
    /// in what they may carry: one of a server that listens, or has connections make room, is
    /// one there for each listener or connection. What a connection is told of besides, such as
    /// that it was accepted, is not in the channel. This one has the address of the peer, the
    /// error itself and the whole [`Refusal`], and there they would get into every log.
    pub(super) fn diagnostic(
        &self,
        server: Option<straumr_base::ids::ServerId>,
    ) -> Option<crate::telemetry::Event> {
        use crate::telemetry::Event;
        Some(match self {
            // One for each listener, see `report`.
            Self::Listening { .. } => return None,
            // One for each connection, see `EventSink::evicted`.
            Self::Evicted { .. } => return None,
            Self::NoThread { kind } => Event::ServerNoThread {
                server,
                kind: *kind,
            },
            Self::PollPanicked => Event::ServerPollPanicked { server },
            Self::HandlerSampling { reason, total } => Event::ServerHandlerSampling {
                server,
                reason: *reason,
                total: *total,
            },
            Self::Rejected {
                reason,
                info,
                total,
                ..
            } => Event::ServerRejected {
                reason: *reason,
                connection: info.diagnostic(server),
                total: *total,
            },
            Self::AcceptFailed { listener, error } => Event::ServerAcceptFailed {
                server,
                listener: *listener,
                kind: error.kind(),
            },
            Self::AcceptRetry { listener, error } => Event::ServerAcceptRetry {
                server,
                listener: *listener,
                kind: error.kind(),
            },
            Self::Failure {
                stream,
                info,
                phase,
                cause,
                error,
                ..
            } => Event::ServerFailed {
                stream: *stream,
                connection: info.diagnostic(server),
                cause: *cause,
                phase: *phase,
                kind: error.kind(),
            },
            Self::Panicked {
                stream,
                info,
                phase,
                ..
            } => Event::ServerPanicked {
                stream: *stream,
                connection: info.diagnostic(server),
                phase: *phase,
            },
            Self::LingerLimit { info, .. } => Event::ServerLingerLimit {
                connection: info.diagnostic(server),
            },
            Self::Recovered {
                from,
                since_first_failure,
            } => Event::ServerRecovered {
                server,
                from: *from,
                since_first_failure: *since_first_failure,
            },
            #[cfg(feature = "web")]
            Self::Refused {
                stream,
                info,
                refusal,
                ..
            } => Event::ServerRefused {
                stream: *stream,
                connection: info.diagnostic(server),
                cause: refusal.diagnostic(),
            },
            Self::PollWaitFailed { waits_for, error } => Event::ServerPollWaitFailed {
                server,
                waits_for: *waits_for,
                kind: error.kind(),
            },
            Self::PollWaitFatal { kind } => Event::ServerPollWaitFatal {
                server,
                kind: *kind,
            },
            #[cfg(feature = "web")]
            Self::PollRegistrationFailed { key, error } => Event::ServerPollRegistrationFailed {
                connection: key.diagnostic(server),
                kind: error.kind(),
            },
            #[cfg(feature = "web")]
            Self::PollRemovalFailed { key, error } => Event::ServerPollRemovalFailed {
                connection: key.diagnostic(server),
                kind: error.kind(),
            },
            Self::Stopping { forced } => Event::ServerStopping {
                server,
                forced: *forced,
            },
            Self::Drained { survivors, reason } => Event::ServerDrained {
                server,
                survivors: *survivors,
                reason: *reason,
            },
            #[cfg(feature = "tokio")]
            Self::TaskPanicked { info, .. } => Event::ServerTaskPanicked {
                connection: info.diagnostic(server),
            },
        })
    }
}

#[test]
fn fatal_accept_keeps_listener_and_kind() {
    use crate::telemetry::Event;
    use straumr_diagnostics::Level;
    let event = ListenerEvent::AcceptFailed {
        listener: crate::ListenerId(3),
        error: Reported::new(Arc::new(io::ErrorKind::InvalidInput.into())),
    };
    let server = straumr_base::ids::ServerId::next();
    let told = event.diagnostic(Some(server)).unwrap();
    assert!(matches!(
        told,
        Event::ServerAcceptFailed {
            server: Some(id),
            listener: crate::ListenerId(3),
            kind: io::ErrorKind::InvalidInput,
        } if id==server
    ));
    assert_eq!(told.level(), Level::Error);
}

#[test]
fn listener_address_failure_survives_projection() {
    let kind = io::ErrorKind::NotConnected;
    let transport = ListenerTransport::tcp(Err(kind.into()));
    assert_eq!(transport, ListenerTransport::Tcp { address: Err(kind) });
    let local = ListensOn {
        listener: crate::ListenerId(1),
        transport,
        security: Security::Plain,
    };
    assert!(
        matches!(local.diagnostic(Some(straumr_base::ids::ServerId::next())), crate::telemetry::Event::ServerListening {
        transport: crate::model::ServerTransport::Tcp { port: Err(k) }, ..
    } if k == kind)
    );
}
