//! What becomes of every peer that connects, for every driver. A driver tells what its listeners
//! have given, and does what comes of that: it starts a connection, waits, or closes. It accepts,
//! waits and starts by its own means, and decides nothing.
use super::{
    AcceptBackoff, AdmissionQueue,
    hall::{Hall, Reaches, Seat},
};
use crate::model::AdmissionRejection;
use crate::{
    Admission, EventSink, ListenerError, ListenerEvent, Peer, Reported, Streak, events::Failing,
    time::Deadline,
};
use std::{io, sync::Arc, time::Instant};
use straumr_base::panics::contain;
use straumr_base::time::Reading;

/// Even a socket that never gets a place must be safe to close. A connection
/// may already have inherited linger before the server got the listener.
pub(crate) trait AcceptedSocket {
    fn no_linger(&self) -> io::Result<()>;
}

/// Where a connection came from.
pub(crate) struct Origin {
    /// Its number, which need not be its place among those of the server.
    pub key: crate::ConnectionKey,
    pub peer: Peer,
    pub start: Reading,
}

/// A peer that has connected.
pub(crate) struct Arrival<S> {
    pub socket: S,
    pub origin: Origin,
}

impl<S> Arrival<S> {
    pub fn whose(&self, sink: &EventSink) -> crate::events::Whose {
        crate::events::Whose {
            info: self.origin.key.info(self.origin.peer),
            events: sink.weak(),
            ..Default::default()
        }
    }
}

/// One that is to be served, for as long as the seat is there.
pub(crate) struct Admitted<S, D: Reaches> {
    pub arrival: Arrival<S>,
    pub seat: Seat<D>,
}

/// What a driver has to do.
pub(crate) enum Step<S, D: Reaches> {
    Admit(Admitted<S, D>),
    Wait(Wait),
    /// Nobody comes any more.
    Close,
}

/// Until one of the [listeners](Door::open) has something, there is a
/// [`Change`](super::Change), or one of these times comes. It does no harm to ask again earlier.
pub(crate) struct Wait {
    /// By the clock of the server.
    pub until: Deadline,
    /// By the time of the system: what it had run out of comes back by its own.
    pub retry: Option<Instant>,
    /// The time of the system that this was found at. The listeners that are left out of it are
    /// those that `retry` is for.
    pub now: Instant,
}

struct Listener<L> {
    socket: L,
    retry: AcceptBackoff,
    accepts: Failing,
}

/// A peer that nothing is decided of yet.
struct Fresh<S> {
    key: crate::ConnectionKey,
    socket: S,
    peer: Peer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Position(usize);
pub(crate) struct ListenerNumbers(Box<[crate::ListenerId]>);
impl ListenerNumbers {
    pub(super) fn check(
        first: crate::ListenerId,
        count: usize,
    ) -> Result<(), crate::InvalidSetting> {
        let last = count
            .checked_sub(1)
            .ok_or(crate::InvalidSetting::NoListener)?;
        first
            .0
            .checked_add(last)
            .ok_or(crate::InvalidSetting::ListenerNumbers)?;
        Ok(())
    }
    pub fn new(first: crate::ListenerId, count: usize) -> Result<Self, crate::InvalidSetting> {
        Self::check(first, count)?;
        Ok(Self(
            (0..count).map(|i| crate::ListenerId(first.0 + i)).collect(),
        ))
    }
    pub fn iter(&self) -> impl Iterator<Item = crate::ListenerId> + '_ {
        self.0.iter().copied()
    }
}
pub(crate) struct Door<L, S, D: Reaches> {
    host: crate::clock::HostTime,
    hall: Arc<Hall<D>>,
    sink: EventSink,
    limit: usize,
    accept_retry: crate::NonZeroDuration,
    numbers: ListenerNumbers,
    /// None for one that failed for good. It keeps its index.
    listeners: Vec<Option<Listener<L>>>,
    /// Whose turn it is.
    cursor: usize,
    queue: AdmissionQueue<Arrival<S>>,
    /// Here while clocks and observers run, which can panic. Every peer that passes socket setup
    /// is let in or counted as rejected.
    fresh: Option<Fresh<S>>,
    /// The last listener has failed with this.
    failed: Option<io::Error>,
    /// How a connection is reached by its socket.
    holder: fn(&S, crate::events::Whose) -> D::Holder,
}

impl<L, S, D: Reaches> Door<L, S, D> {
    pub fn new(
        (hall, sink): (Arc<Hall<D>>, EventSink),
        admission: Admission,
        connection_timeout: straumr_base::time::Timeout,
        (numbers, listeners): (ListenerNumbers, Vec<L>),
        holder: fn(&S, crate::events::Whose) -> D::Holder,
    ) -> Self {
        let listeners = listeners.into_iter().map(|socket| {
            Some(Listener {
                socket,
                retry: AcceptBackoff::default(),
                accepts: Failing::default(),
            })
        });
        Self {
            host: Default::default(),
            hall,
            sink,
            limit: admission.max_connections,
            accept_retry: admission.accept_retry,
            numbers,
            listeners: listeners.collect(),
            cursor: 0,
            queue: AdmissionQueue::new(admission, connection_timeout),
            fresh: None,
            failed: None,
            holder,
        }
    }

    /// The listeners to try, in turn behind the last one that gave something, and by what index to name them in
    /// [`accepted`](Self::accepted). `now` is that of the [`Wait`].
    pub fn open(&self, now: Instant) -> impl Iterator<Item = (Position, &L)> {
        let (before, from) = self.listeners.split_at(self.cursor);
        let from = from.iter().enumerate();
        let from = from.map(|(index, listener)| (self.cursor + index, listener));
        let in_turn = from.chain(before.iter().enumerate());
        in_turn.filter_map(move |(index, listener)| {
            let listener = listener.as_ref()?;
            let tries = listener.retry.until(now).is_none();
            tries.then_some((Position(index), &listener.socket))
        })
    }

    /// [`open`](Self::open) never has more.
    pub fn positions(&self) -> usize {
        self.listeners.len()
    }

    /// A listener has given a peer, or has failed to. Whom to let in after that, which may be
    /// one who has waited. Whoever has come is settled by then.
    pub fn accepted(
        &mut self,
        Position(index): Position,
        result: io::Result<(S, Peer)>,
    ) -> Option<Admitted<S, D>>
    where
        S: AcceptedSocket,
    {
        // One peer from each in turn, so none starves another.
        self.cursor = (index + 1) % self.listeners.len();
        let number = self.numbers.0[index];
        let Some(listener) = &mut self.listeners[index] else {
            debug_assert!(false, "it was just tried");
            return None;
        };
        let (socket, peer) = match result {
            Ok(given) => given,
            Err(error) => {
                let now = self.host.host_time();
                match accept_failure(&error) {
                    AcceptFailure::Listener => {
                        self.retire(index, error);
                        return None;
                    }
                    AcceptFailure::Host => listener.retry.fail(now, self.accept_retry),
                    AcceptFailure::Peer => {}
                }
                // Both retries belong to the same streak until an accept succeeds.
                if listener.accepts.failed_at(now) {
                    self.sink.emit(ListenerEvent::AcceptRetry {
                        listener: number,
                        error: Reported::new(error),
                    });
                }
                return None;
            }
        };
        listener.retry = AcceptBackoff::default();
        let recovered = listener
            .accepts
            .succeeded_at(Streak::Accept { listener: number }, self.host.host_time());
        let key = crate::ConnectionKey {
            id: crate::ConnectionId::next(),
            listener: number,
        };
        if let Err(error) = socket.no_linger() {
            // The accept succeeded. No listener backoff, even for a persistent option error.
            drop(socket);
            if let Some(event) = recovered {
                self.sink.emit(event);
            }
            self.sink.emit(ListenerEvent::Failure {
                info: key.info(peer),
                stream: None,
                phase: crate::Phase::Setup,
                cause: crate::FailureCause::socket_setup(&error),
                error: Reported::new(error),
            });
            return None;
        }
        self.fresh = Some(Fresh { key, socket, peer });
        // The peer has been here since before the report, however long that takes.
        let start = self.hall.now();
        if let Some(event) = recovered {
            self.sink.emit(event);
        }
        self.settle(Some(start)).0
    }

    /// One broken socket does not take down the others. The event says that it is gone.
    fn retire(&mut self, index: usize, error: io::Error) {
        let listener = self.numbers.0[index];
        let error = Arc::new(error);
        // Closed before the report. A test on Linux forces EINVAL by shutting down a clone, which
        // itself stops connects even if the server keeps its descriptor, so a refused connect
        // alone cannot test this drop.
        self.listeners[index] = None;
        if self.listeners.iter().all(Option::is_none) {
            self.failed = Some(ListenerError::wrap(
                listener,
                crate::ListenerOperation::Accept,
                Arc::clone(&error),
            ));
        }
        self.sink.emit(ListenerEvent::AcceptFailed {
            listener,
            error: Reported::new(error),
        });
    }

    /// The last listener has failed. There is nothing more to do but to [close](Self::close).
    #[cfg(all(feature = "web", feature = "tokio"))]
    pub fn has_failed(&self) -> bool {
        self.failed.is_some()
    }

    /// What to do now. The stop comes first, and then those that wait.
    pub fn next(&mut self) -> Step<S, D> {
        if self.failed.is_some() || self.hall.stopped() {
            return Step::Close;
        }
        let (admitted, now) = self.settle(None);
        if let Some(admitted) = admitted {
            return Step::Admit(admitted);
        }
        // Nobody goes for a peer whose time is up by the same clock.
        let (victims, next) = self.hall.evict(self.queue.demand(), self.limit, now);
        self.sink.evicted(&victims);
        // real-time: as `Wait::now` says.
        let now = self.host.host_time();
        let listeners = self.listeners.iter().flatten();
        Step::Wait(Wait {
            until: self
                .queue
                .next_deadline()
                .earlier(next)
                .expect("one connection clock"),
            retry: listeners.filter_map(|l| l.retry.until(now)).min(),
            now,
        })
    }

    /// The end of the wait of whoever waits longest.
    pub fn next_deadline(&self) -> Deadline {
        self.queue.next_deadline()
    }

    /// The one decision on who gets a place: whoever has waited longest, and only if nobody waits
    /// a fresh one, if there is one that came at `start`. Otherwise that one waits, or is rejected. With it the
    /// time that nobody who still waits has run out of.
    fn settle(&mut self, start: Option<Reading>) -> (Option<Admitted<S, D>>, Reading) {
        // Counted first: that may wait for a lock, and nobody whose time is up meanwhile may be
        // let in. Only this gives places away. Others only make room.
        let mut free = self.hall.free(self.limit);
        let Self {
            queue, hall, sink, ..
        } = self;
        let now = loop {
            let now = queue.expire(
                || hall.now(),
                |peer| reject(sink, &peer, AdmissionRejection::ExpiredInQueue),
            );
            if free > 0 {
                break now;
            }
            // Clocks and reports take their time, and a place may have come free meanwhile.
            free = hall.free(self.limit);
            if free == 0 {
                break now;
            }
        };
        let mut admitted = None;
        if free > 0 {
            if let Some(first) = self.queue.pop() {
                admitted = self.enter(first, now);
            } else if let Some(fresh) = self.take_fresh(start) {
                return (self.enter(fresh, now), now);
            }
        }
        if let Some(fresh) = self.take_fresh(start)
            && let Err((fresh, reason)) = self.queue.push(fresh.origin.start, now, fresh)
        {
            reject(&self.sink, &fresh, reason);
        }
        (admitted, now)
    }

    fn take_fresh(&mut self, start: Option<Reading>) -> Option<Arrival<S>> {
        let start = start?;
        self.fresh.take().map(|fresh| Arrival {
            socket: fresh.socket,
            origin: Origin {
                key: fresh.key,
                peer: fresh.peer,
                start,
            },
        })
    }

    /// None if the server has been stopped meanwhile.
    fn enter(&self, arrival: Arrival<S>, now: Reading) -> Option<Admitted<S, D>> {
        let key = arrival.origin.key;
        let holder = (self.holder)(&arrival.socket, arrival.whose(&self.sink));
        let Some(seat) = self.hall.enter(key, now, holder) else {
            reject(&self.sink, &arrival, AdmissionRejection::StoppedBeforeEntry);
            return None;
        };
        self.sink.accepted(key);
        Some(Admitted { arrival, seat })
    }

    /// Close the listeners, and turn away whoever waits. The error of the last listener if that
    /// had failed, also if a stop came before anybody has looked.
    pub(super) fn close(mut self) -> io::Result<()> {
        // Or the system goes on connecting peers for all of the drain time, whom nobody will ever
        // answer, and a successor cannot have the address.
        self.listeners.clear();
        // One at a time: if telling of one panics, the others are still there for the drop.
        while let Some(peer) = self.queue.pop() {
            reject(
                &self.sink,
                &peer,
                if self.failed.is_some() {
                    AdmissionRejection::ListenersFailed
                } else {
                    AdmissionRejection::Shutdown
                },
            );
        }
        self.failed.take().map_or(Ok(()), Err)
    }
}

/// Whoever runs the server was dropped, or has panicked.
impl<L, S, D: Reaches> Drop for Door<L, S, D> {
    fn drop(&mut self) {
        // The path of one can have something to report.
        for listener in self.listeners.drain(..) {
            contain(|| drop(listener));
        }
        while let Some(peer) = self.queue.pop() {
            contain(|| reject(&self.sink, &peer, AdmissionRejection::DriverDropped));
        }
        if let Some(fresh) = self.fresh.take() {
            contain(|| {
                self.sink.reject(
                    fresh.key.info(fresh.peer),
                    AdmissionRejection::DriverDropped,
                );
            });
        }
    }
}

fn reject<S>(sink: &EventSink, peer: &Arrival<S>, reason: AdmissionRejection) {
    sink.reject(peer.origin.key.info(peer.origin.peer), reason);
}

#[derive(Debug, PartialEq, Eq)]
enum AcceptFailure {
    Listener,
    Host,
    Peer,
}

fn accept_failure(error: &io::Error) -> AcceptFailure {
    #[cfg(unix)]
    {
        use rustix::io::Errno;
        if matches!(
            Errno::from_io_error(error),
            Some(Errno::BADF | Errno::INVAL | Errno::NOTSOCK)
        ) {
            return AcceptFailure::Listener;
        }
    }
    // WSAEINVAL (socket is not listening), WSAENOTSOCK (invalid socket).
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(10022 | 10038)) {
        return AcceptFailure::Listener;
    }
    if straumr_host::failure::exhausted(error) {
        return AcceptFailure::Host;
    }
    // Only skip the pause for a failed connection. A network outage, a policy
    // denial or an unknown error can persist even with an empty backlog.
    match error.kind() {
        io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionRefused => AcceptFailure::Peer,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        _ if rustix::io::Errno::from_io_error(error) == Some(rustix::io::Errno::PROTO) => {
            AcceptFailure::Peer
        }
        _ => AcceptFailure::Host,
    }
}

#[cfg(test)]
mod tests;
