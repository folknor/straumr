use super::drive::*;
use super::*;
use super::{
    ahead::Ahead,
    established::Begin,
    link::Link,
    quiet::{Patience, Wait as QuietWait},
};
use crate::{
    Cancelled, ConnectionError, Phase,
    blocking::{Stream, transport::Conn},
    failure::{Failed, departed},
    goodbye::Goodbye,
    life::Life,
    time::{Attempt, Budget, Deadline, Transfer, Wait},
    tuning::streaming as tuning,
};
use futures_lite::future::block_on;
use std::{
    any::Any,
    convert::Infallible,
    task::{self, Poll},
};
use straumr_base::time::Clock;
use straumr_host::Sleeper;
#[allow(
    clippy::needless_pass_by_value,
    reason = "every driver of a connection takes its settings so"
)]
pub(crate) fn serve_connection<S: Stream>(
    stream: S,
    app: &dyn Service,
    cfg: Config,
    mut info: ContextInfo,
    resources: Resources,
) -> Result<Option<Handoff<S>>, ConnectionError> {
    let Resources { threads, events } = resources;
    let clock = cfg
        .transport
        .clocks
        .blocking()
        .map_err(|refused| Failed::from(refused).ended(Phase::Setup))?;
    app.check(crate::streaming::Entry::BlockingStream)
        .map_err(|refused| Failed::from(refused).ended(Phase::Setup))?;
    let whose = Whose {
        events: events.weak(),
        ..info.whose()
    };
    // The stream can be anybody's, and this driver does not speak whatever it has agreed on.
    #[cfg(feature = "tls")]
    {
        use straumr_http_core::HttpProtocol;
        info.tls = stream.tls().cloned();
        let settled = info.tls.as_ref().and_then(|tls| tls.alpn);
        if settled.is_some_and(|protocol| !HttpProtocol::Http1.offer().contains(&protocol)) {
            let unoffered = super::established::OpeningError::Unoffered;
            return Err(Failed::application(unoffered.into()).ended(Phase::Setup));
        }
    }
    let mut wire = Link::new(clock, stream, &cfg, whose, info.stop.clone());
    let begin = Begin::Http1 { prior: None };
    let served = block_on(drive(&mut wire, begin, app, &cfg, &mut info, &threads));
    // Only a worker that is still busy may have something to report.
    drop(events);
    // The wire was only borrowed.
    let served = served.map(|done| done.map(|(_, leftover, state)| (leftover, state)));
    let upgrade = served.map_err(|failed| failed.ended(wire.io.current()))?;
    Ok(upgrade.map(|(leftover, state)| {
        let up = Upgraded {
            stream: wire.stream,
            leftover,
            info,
        };
        (up, state)
    }))
}
impl<S: Stream> Link<S> {
    pub(crate) fn new(
        clock: straumr_host::BlockingClock,
        stream: S,
        cfg: &Config,
        whose: Whose,
        stop: crate::StopToken,
    ) -> Self {
        Self {
            stream,
            io: Conn::standalone(
                clock,
                cfg.transport.clone(),
                cfg.transport.clocks.now(),
                whose,
                stop,
            ),
            patience: Patience::of(cfg),
            on_disconnect: cfg.on_disconnect,
            ahead: Ahead::default(),
        }
    }
}
impl<S> Link<S> {
    /// See [`Sources::patience`].
    pub(super) fn terms(&self) -> (Patience, straumr_base::Shared<dyn Clock>) {
        (self.patience, self.io.clock().clone())
    }
    /// Read from an asynchronous source on this thread, for as long as it may
    /// be silent and the connection has time. `arrived` reads the stream without
    /// a wait worth mentioning, for a look at the peer.
    pub(super) fn pull(
        &mut self,
        source: &mut Reader,
        buf: &mut [u8],
        arrived: Glance<S>,
    ) -> Result<usize, Failed> {
        let clock = self.io.clock().clone();
        let mut quiet = self.patience.read(source, &clock);
        let silence = quiet.end();
        let left = |io: &Conn| {
            io.until(Wait(silence, Budget::Source))
                .map_err(Failed::from)
        };
        let mut sleeper = Sleeper::alone(self.io.blocking.clone());
        let waker = sleeper.waker();
        let mut cx = task::Context::from_waker(&waker);
        loop {
            sleeper.begin();
            if let Poll::Ready(read) = quiet.checked(&mut cx, buf, || {
                self.io.life().alive().map_err(Gone::Cancelled)
            }) {
                return read;
            }
            // The body of the request is nobody's any more.
            let found = if self.on_disconnect.watches(super::config::WorkPhase::Source) {
                self.look(Some(0), left, arrived)?
            } else {
                Found::Quiet
            };
            let QuietWait::Until(until) = quiet.wait() else {
                continue;
            };
            if let Some(look) = self.glance_at(found) {
                let end = crate::time::first(self.io.end()?, until);
                // Whose time is up is found above.
                let _late = sleeper.sleep(end, Some(look), |()| true);
            }
        }
    }
}
impl<S> Link<S> {
    /// When a thread that waits for something else looks at the peer, or for a stop.
    fn glance_at(&self, found: Found) -> Option<straumr_host::SystemWake> {
        let delay = match found {
            Found::More => return None,
            Found::Interrupted => crate::tuning::PACE,
            Found::Quiet | Found::Full => self.io.read_slice(),
        };
        // real-time: nothing tells of either, and a clock may stand still.
        Some(straumr_host::SystemWake::after(delay))
    }
}
pub(super) use crate::exchange::Found;
impl<S> Link<S> {
    /// Fails if the peer has left, or nothing is `left`. The peer still `owes` so
    /// much of a request body, see [`Ahead::wants`].
    pub(super) fn look(
        &mut self,
        owes: Option<u64>,
        left: impl Fn(&Conn) -> Result<(straumr_base::time::Remaining, Deadline), Failed>,
        arrived: Glance<S>,
    ) -> Result<Found, Failed> {
        // A read of the request body may have found that before.
        if self.io.ended() {
            return Err(gone());
        }
        crate::exchange::probe(
            self,
            |link| link.ahead.wants(owes),
            |link, buf, reads| {
                let time = left(&link.io)?;
                let read = arrived(link, buf, time, reads);
                // A local shutdown takes precedence over what the read found.
                left(&link.io)?;
                read.map_err(departed)
            },
            |link, bytes| link.ahead.keep(bytes),
        )
    }
}
/// Reads a stream with no wait worth mentioning, past what is [`Ahead`]. It gets
/// the time that is left and when that ends, and how many reads of the socket.
type Glance<S> = fn(
    &mut Link<S>,
    &mut [u8],
    (straumr_base::time::Remaining, Deadline),
    &mut usize,
) -> Transfer<Attempt<usize>>;
/// The peer has ended its input.
pub(super) fn gone() -> Failed {
    Cancelled::InputEnded.into()
}
/// The [`Glance`] at a stream that somebody else has made.
fn glance<S: Stream>(
    socket: &mut Link<S>,
    buf: &mut [u8],
    (left, end): (straumr_base::time::Remaining, Deadline),
    _: &mut usize,
) -> Transfer<Attempt<usize>> {
    let write = left.min(socket.io.write_timeout().budget());
    let read = socket.stream.read_within(
        buf,
        left.capped(tuning::GLANCE),
        crate::blocking::Bounds::new(socket.io.clock(), end, write),
    );
    socket.io.note(&read);
    crate::time::attempt(read).map_err(|e| socket.io.resolve(e))
}
impl<S: Stream> Wire for &mut Link<S> {
    const BLOCKING: bool = true;
    type Handoff = Box<dyn Any + Send>;
    type Http2 = Infallible;
    async fn multiplex(
        self,
        never: Infallible,
        #[cfg(feature = "h2")] _: h2::Start<'_>,
    ) -> Result<(), Failed> {
        match never {}
    }
    fn takes(&self, upgrade: Upgrade) -> Result<Self::Handoff, Upgrade> {
        match upgrade {
            Upgrade::State(state) => Ok(state),
            other => Err(other),
        }
    }
    fn life(&self) -> &Life {
        self.io.life()
    }
    /// On this thread, which nobody else needs. Nothing tells of input here, so
    /// there is a look at it now and then.
    async fn handle<T>(
        &mut self,
        mut owes: impl FnMut(&task::Context<'_>) -> Option<u64>,
        work: impl Future<Output = T>,
    ) -> Result<T, Failed> {
        let mut sleeper = Sleeper::alone(self.io.blocking.clone());
        let waker = sleeper.waker();
        let mut cx = task::Context::from_waker(&waker);
        let mut work = std::pin::pin!(work);
        let ends = self
            .on_disconnect
            .watches(super::config::WorkPhase::Handler);
        let left = |io: &Conn| io.rest().map_err(Failed::from);
        loop {
            sleeper.begin();
            left(&self.io)?;
            if let Poll::Ready(done) = work.as_mut().poll(&mut cx) {
                return Ok(done);
            }
            let look = if ends {
                let found = self.look(owes(&cx), left, glance)?;
                let Some(look) = self.glance_at(found) else {
                    continue;
                };
                Some(look)
            } else {
                None
            };
            let _late = sleeper.sleep(self.io.end()?, look, |()| true);
        }
    }
    async fn read(&mut self, b: &mut [u8], d: Wait) -> Transfer<usize> {
        if let Some(n) = self.held(b, d)? {
            return Ok(n);
        }
        self.io.read(&mut self.stream, d, b)
    }
    async fn write(&mut self, b: &[u8], d: &mut crate::blocking::WriteLimit) -> Transfer<()> {
        self.io.output(&mut self.stream, d, &[b])
    }
    async fn close(&mut self, goodbye: Goodbye) -> Result<(), Failed> {
        self.io.close(&mut self.stream, goodbye)
    }
    fn ahead(&mut self) -> Option<&mut Ahead> {
        Some(&mut self.ahead)
    }
}
impl<S: Stream> Sources for &mut Link<S> {
    type Inline = Infallible;
    async fn source(&mut self, r: &mut Reader, b: &mut [u8]) -> Result<usize, Failed> {
        self.pull(r, b, glance)
    }
    fn patience(&self) -> Option<(Patience, straumr_base::Shared<dyn Clock>)> {
        Some(self.terms())
    }
}
