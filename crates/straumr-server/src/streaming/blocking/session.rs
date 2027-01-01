use super::*;
/// Call a session whenever it has something to do, and park it in between.
/// It holds the stream, so the time of the connection is watched here as well.
pub(super) async fn parked(
    open: impl FnOnce() -> io::Result<Box<dyn Session>>,
    rung: Arc<AtomicBool>,
    cell: &ParkCell,
    owner: Owner,
    life: &Life,
) -> Result<(), Failed> {
    let outbox = &owner.0;
    let mut told = false;
    // What there is to tell without waiting, whatever a wake was for.
    let due = |told: &mut bool| {
        if !*told && life.stopping() {
            *told = true;
            Some(Event::Stopping)
        } else {
            rung.swap(false, Ordering::AcqRel)
                .then_some(Event::Notified)
        }
    };
    let in_time = || life.alive();
    let end = life.limits().total();
    // Everything the session has sent, also while it was opened or dropped. It
    // is not called before that is out, as if it had waited for it itself.
    let sent = async || loop {
        match outbox.rest() {
            Rest::Sent => return Ok(()),
            Rest::Queued => {
                // If the connection has to wait for a thread after that.
                let times = Times {
                    end,
                    ..Times::default()
                };
                let ask = Ask::Sent(times, Arc::clone(outbox));
                cell.park(ask).await;
            }
            Rest::Failed(error) => return Err(error.into()),
        }
    };
    // The session's own error comes first, unless it only passes on that its
    // output cannot be sent. Asked before the session is dropped, which may
    // find out just then.
    let own = |ended: io::Result<()>| match ended {
        Err(error) if outbox.is_behind(&error) => Ok(()),
        ended => ended.map_err(Failed::application),
    };
    // What a session that is done with has sent goes out as well.
    let last = async |ended: Result<(), Failed>| {
        let sent = sent().await;
        ended.and(sent)
    };
    outbox.begin()?;
    let mut session = match open() {
        Ok(session) => session,
        Err(error) => return last(own(Err(error))).await,
    };
    // For what came with the upgrade.
    let mut first = true;
    // Whether the last call was only to go on with a read.
    let mut resumed = false;
    loop {
        sent().await?;
        // The call took its time. No need to find another thread to say so.
        in_time()?;
        // A read that was refused for the sake of output goes on before
        // anything else, since the peer may have nothing more to send. Once:
        // the peer may also see to it that there is always another.
        let deferred = outbox.deferred();
        let owed = deferred == Some(Deferred::Output);
        let event = if std::mem::take(&mut first) {
            Event::Readable
        } else if owed && !resumed {
            resumed = true;
            Event::Readable
        } else if let Some(event) = due(&mut told) {
            resumed = false;
            event
        } else if owed {
            Event::Readable
        } else {
            resumed = false;
            let ask = Ask::Session {
                interest: if deferred == Some(Deferred::Interrupted) {
                    Interest::Duplex {
                        input: false,
                        room: false,
                    }
                } else {
                    Interest::Input
                },
                times: Times {
                    end,
                    // real-time: interrupted reads can need a retry even on a ready socket.
                    look: (deferred == Some(Deferred::Interrupted))
                        .then(|| SystemWake::after(endpoint::PACE)),
                    ..Times::default()
                },
                rung: Arc::clone(&rung),
                outbox: Arc::clone(outbox),
                told,
            };
            cell.park(ask).await;
            // What ended it comes before what has run out since.
            outbox.check()?;
            let event = due(&mut told).unwrap_or(Event::Readable);
            in_time()?;
            event
        };
        outbox.begin()?;
        let ended = match session.on(event) {
            Ok(Next::Wait) => continue,
            Ok(Next::Close) => Ok(()),
            Err(error) => Err(error),
        };
        let ended = own(ended);
        drop(session);
        return last(ended).await;
    }
}

/// What a parked session is called for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The peer sent something, or went away. The first call is one of
    /// these too, for what came with the upgrade. Now and then there is
    /// nothing to read after all.
    Readable,
    /// Somebody rang its [`Notify`].
    Notified,
    /// The server is stopping: say goodbye. Reads and writes work until the
    /// drain time ends. It comes once.
    Stopping,
}

/// What a parked session wants next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Wait for the next [`Event`] without a thread. Return it only once a
    /// read has said [`WouldBlock`](ErrorKind::WouldBlock), or after ringing
    /// the session's own [`Notify`]: what was read already and not handled yet
    /// waits too.
    Wait,
    /// Done. The session is dropped, and the socket closed once the system has
    /// taken all of its output, so close the protocol first.
    Close,
}

/// A connection kept by [`Reply::session`](crate::streaming::Reply::session). Each call
/// runs on a thread of the server and may block, as a handler may.
///
/// Sending does not wait for the peer, up to
/// [`session_output`](crate::web::blocking::Server::session_output) in one call. What there is no
/// room for is sent by the server, also while the call goes on, and the next
/// call comes once the system has taken all of it. A session that has more to
/// send rings its own [`Notify`] and returns [`Next::Wait`] to go on with it
/// then.
///
/// An error it returns ends the connection, and is reported as the reason. If
/// what it got from its stream is the error or among the first 64 of its causes,
/// the reason is what happened to the stream. A [`crate::Cancelled`] equal to that of
/// the stream counts as the stream's.
pub trait Session: Send + 'static {
    fn on(&mut self, event: Event) -> io::Result<Next>;
}
impl<F: FnMut(Event) -> io::Result<Next> + Send + 'static> Session for F {
    fn on(&mut self, event: Event) -> io::Result<Next> {
        self(event)
    }
}

/// Have a parked session called with [`Event::Notified`], from any thread:
/// to push it a message, say.
#[derive(Clone)]
pub struct Notify {
    pub(super) key: crate::ConnectionId,
    pub(super) rung: Arc<AtomicBool>,
    pub(super) poller: Weak<Poller>,
}
impl Notify {
    /// The call follows soon, or after the one in progress, or once the peer
    /// has taken what waits for it. Rings that come close together may be told
    /// as one.
    pub fn notify(&self) {
        self.rung.store(true, Ordering::Release);
        if let Some(poller) = self.poller.upgrade() {
            poller.notify(self.key);
        }
    }
}
