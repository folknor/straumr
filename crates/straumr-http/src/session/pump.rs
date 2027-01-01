//! Launching, driving and dropping a connection.
use super::*;
/// `slot` comes first, to be dropped last: it counts the socket, also of a
/// connection that cannot be used.
pub(crate) fn spawn(
    slot: slots::Granted,
    transport: Transport,
    preferred: HttpProtocol,
    handed_over: bool,
    cfg: Arc<SessionConfig>,
    home: &Home,
    clock: straumr_base::Shared<dyn Clock>,
) -> Result<(Entry, Reservation)> {
    let single = cfg.idle_pool.is_none().then_some(Retirement::ReuseDisabled);
    let transport = transport.into_parts();
    let laid = Laid {
        io: transport.io,
        security: transport.security,
        preferred,
        handed_over,
    };
    let forward = match transport.route {
        #[cfg(feature = "h2")]
        TransportRoute::Origin(HttpProtocol::Http2) => {
            let wire = http2::H2Engine::new(
                &cfg,
                slot.connection(),
                straumr_base::time::now(clock.as_ref()),
            );
            return launch(slot, wire, laid, cfg, home, clock, single);
        }
        TransportRoute::Origin(HttpProtocol::Http1) => None,
        TransportRoute::Forward(proxy) => Some(proxy),
        TransportRoute::Origin(_) => {
            return Err(ConnectError::new(ConnectReason::InvalidRoute).into());
        }
    };
    let wire = http1::H1Engine::new(&cfg, forward);
    launch(slot, wire, laid, cfg, home, clock, single)
}

/// The stream of a new connection and what its connector said of it.
struct Laid {
    io: Box<dyn Duplex>,
    security: Security,
    /// What it was asked for.
    preferred: HttpProtocol,
    handed_over: bool,
}

fn launch<E: Engine>(
    slot: slots::Granted,
    wire: E,
    laid: Laid,
    cfg: Arc<SessionConfig>,
    home: &Home,
    clock: straumr_base::Shared<dyn Clock>,
    single: Option<Retirement>,
) -> Result<(Entry, Reservation)> {
    let (entry, reservation, line) = Entry::opened(
        slot.connection(),
        E::PROTOCOL,
        wire.limit(),
        single,
        E::RESET,
        laid.handed_over,
    );
    let slot = slot.serve(entry.capacity());
    let session = Session::new(wire, cfg, entry.capacity(), laid.security);
    #[cfg(feature = "blocking")]
    let id = slot.connection().id;
    // The line tells the end from here on, whatever becomes of the task, and that can be
    // before this thread goes on.
    straumr_diagnostics::report!(crate::telemetry::Event::HttpConnectionOpened {
        connection: slot.connection(),
        preferred: laid.preferred,
        protocol: E::PROTOCOL,
    });
    #[cfg(feature = "blocking")]
    let line = {
        let mut line = line;
        line.starting_thread = matches!(home, Home::Thread);
        line
    };
    let work = Pump::new(line, session, laid.io, slot);
    home.spawn(
        #[cfg(feature = "blocking")]
        id,
        pump(work, clock),
    )?;
    Ok((entry, reservation))
}

/// Dropped as one when the task goes away: the line closes the connection to
/// new requests before the session gives up the exchanges under way. The socket
/// goes before the session, whose [`ForwardExchange`] lets another connection try
/// the same password: nothing of the head may go out after that. Nor may anything of
/// a request that the session then says was not sent. The slot goes back once the
/// socket is gone. What others made comes after that.
pub(super) struct Pump<E: Engine> {
    pub(super) line: Line,
    /// It can be an application's, and be dropped after a panic of its own.
    pub(super) io: Contained<Box<dyn Duplex>>,
    pub(super) session: Session<E>,
    pub(super) slot: slots::Serving,
    pub(super) bin: Arc<Bin>,
}
impl<E: Engine> Pump<E> {
    pub(super) fn new(
        line: Line,
        mut session: Session<E>,
        io: Box<dyn Duplex>,
        slot: slots::Serving,
    ) -> Self {
        let bin = line.bin();
        session.bin = Arc::clone(&bin);
        Self {
            line,
            io: Contained::new(io),
            session,
            slot,
            bin,
        }
    }
}
/// The line answers what is still queued, and a request there can have the turn with a password.
/// So that goes before, also if the task is taken down in the middle. What is of a request that
/// has begun stays for the order above.
impl<E: Engine> Drop for Pump<E> {
    fn drop(&mut self) {
        // Rust drops every field in declaration order even if this unwinds.
        self.session.forget();
    }
}

/// `clock` is that of every request it is given, whose ends it judges.
pub(super) async fn pump<E: Engine>(mut work: Pump<E>, clock: straumr_base::Shared<dyn Clock>) {
    work.line.starting_thread = false;
    let Pump {
        line,
        io,
        session: s,
        slot,
        bin,
    } = &mut work;
    let io = &mut **io;
    let mut alarm = straumr_base::time::Alarm::off(clock.clone());
    let mut buf = vec![0; READ_BLOCK];
    let time = || straumr_base::time::now(clock.as_ref());
    let result: Result<()> = std::future::poll_fn(|cx| {
        s.cap.wake.register(cx.waker());
        for _ in 0..PUMP_STEPS_PER_POLL {
            let mut action = s.start(time())?;
            loop {
                action = match action {
                    Action::Read(round, room) => {
                        let (read, lost) = (room > 0)
                            .then(|| {
                                ask_past_loss(cx, |cx| {
                                    Pin::new(&mut *io)
                                        .poll_read(cx, &mut buf[..room])
                                        .map(|r| straumr_base::Transfer::Read.count(room, r))
                                })
                            })
                            .unzip();
                        s.read_result(round, (read, lost.flatten()), &buf, time())?
                    }
                    Action::Source(round, source) => {
                        s.poll_source(round, source, cx, &clock, &time)?
                    }
                    Action::Write(round) => {
                        let bytes = s.wire.output();
                        let result = Pin::new(&mut *io)
                            .poll_write(cx, bytes)
                            .map(|r| straumr_base::Transfer::Write.count(bytes.len(), r));
                        s.write_result(round, result, time())
                    }
                    Action::Flush(round) => {
                        s.flush_result(round, Pin::new(&mut *io).poll_flush(cx), time())
                    }
                    Action::Judge(round) => s.verdict(&round, time())?,
                    Action::Again => break,
                    Action::Wait(end) => {
                        alarm.set(end);
                        std::task::ready!(alarm.poll(cx));
                        break;
                    }
                    Action::Done => return Poll::Ready(Ok(())),
                }
            }
        }
        straumr_base::time::repoll(cx.waker());
        Poll::Pending
    })
    .await;
    let close = s.finish(line, bin, &result);
    close.run(s, io, slot, &mut buf, &clock).await;
}
