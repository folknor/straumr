//! The blocking stream and the lookahead of a streaming connection.
#[cfg(feature = "tls")]
use super::established::Selected;
use super::{OnDisconnect, ahead::Ahead, established::Established, quiet::Patience};
use crate::{
    Cancelled,
    blocking::{
        listener::Unopened,
        taken::ReadNow,
        transport::{Conn, Transport},
    },
    failure::Failed,
    goodbye::Goodbye,
    life::Life,
    time::{Attempt, Deadline, Halt, Transfer, Wait, attempt},
};
use std::io;
#[cfg(feature = "tls")]
use std::sync::Arc;
use straumr_base::time::Reading;

pub(crate) struct Link<S> {
    pub stream: S,
    pub(crate) io: Conn,
    /// With asynchronous response sources.
    pub(crate) patience: Patience,
    /// Whether to look at the peer while such a source, or a handler, has
    /// nothing.
    pub(crate) on_disconnect: OnDisconnect,
    /// What those looks have found. It comes before anything the stream has.
    pub(crate) ahead: Ahead,
}
impl<S> Link<S> {
    /// Read what is there already, if there is any.
    pub(crate) fn held(&mut self, buf: &mut [u8], d: Wait) -> Transfer<Option<usize>> {
        if self.ahead.rest().is_empty() || buf.is_empty() {
            return Ok(None);
        }
        self.io.left(d)?;
        Ok(Some(self.ahead.take(buf)))
    }
}
impl Link<Transport> {
    pub(crate) fn open(
        unopened: Unopened,
        admission: crate::Admission,
        life: Life,
        cfg: &super::Config,
    ) -> Result<(Self, Established), Failed> {
        let io = Conn::new(cfg.transport.clone(), life);
        let stream = Transport::open(&io, unopened, admission.handshake_timeout, cfg.best())?;
        let link = Self {
            stream,
            io,
            patience: Patience::of(cfg),
            on_disconnect: cfg.on_disconnect,
            ahead: Default::default(),
        };
        #[cfg(feature = "tls")]
        if let Some(info) = link.stream.info() {
            let selected = Selected::of(cfg, info.alpn.map(crate::HttpProtocol::alpn))
                .ok_or_else(|| Failed::wire(io::Error::other(crate::tls::SelectionFault)))?;
            let known = Established::Tls(Arc::clone(info), selected);
            return Ok((link, known));
        }
        Ok((link, Established::Cleartext))
    }

    pub fn now(&self) -> Reading {
        self.io.now()
    }
    pub fn remaining(&self) -> Result<straumr_base::time::Remaining, Cancelled> {
        self.io.remaining()
    }
    pub fn write_timeout(&self) -> straumr_base::time::Timeout {
        self.io.write_timeout()
    }
    /// Read what has arrived. TLS may have to answer it. For a parked session that
    /// has until `end` and no longer than a `write` may take, and otherwise the
    /// next output takes along what there is no room for, see
    /// [`offer`](Self::offer).
    pub fn try_read(
        &mut self,
        buf: &mut [u8],
        end: Wait,
        write: straumr_base::time::Timeout,
    ) -> Transfer<Attempt<usize>> {
        match self.held(buf, end)? {
            None => {
                let (left, end) = self.io.until(end)?;
                self.arrived(buf, (left.min(write.budget()), end), &mut {
                    crate::tuning::PROBE_READS
                })
            }
            Some(n) => Ok(Attempt::Done(n)),
        }
    }
    /// The same past what a look has found before, in as many `reads` of the
    /// socket at most. What TLS has to answer has until `end` at most.
    pub fn arrived(
        &self,
        buf: &mut [u8],
        (left, end): (straumr_base::time::Remaining, Deadline),
        reads: &mut usize,
    ) -> Transfer<Attempt<usize>> {
        let read = self.stream.try_read(
            buf,
            crate::blocking::Bounds::new(self.io.clock(), end, left),
            reads,
        );
        // Before anything else is made of it, as `note` asks.
        let read = read.transpose().inspect(|read| self.io.note(read));
        let read = match read {
            None => Attempt::Blocked,
            Some(read) => attempt(read).map_err(|e| self.io.resolve(e))?,
        };
        self.remaining()?;
        Ok(read)
    }
    /// Send what TLS owes the peer, as far as there is room. Whether to come back
    /// once there is more.
    pub fn offer(&self) -> Transfer<bool> {
        self.at_once(Transport::offer)
    }
    /// The one way from here to a call of the stream that waits for nothing, so that no error of
    /// one gets out before it is [resolved](Conn::resolve).
    fn at_once<T>(&self, op: impl FnOnce(&Transport) -> io::Result<T>) -> Transfer<T> {
        op(&self.stream).map_err(|error| self.io.resolve(Halt::Lost(error)))
    }
    /// Read without waiting, including any input held by the driver.
    #[cfg(feature = "h2")]
    pub fn read_at_once(&mut self, buf: &mut [u8]) -> Transfer<crate::time::Step<ReadNow>> {
        if !self.ahead.rest().is_empty() && !buf.is_empty() {
            self.remaining()?;
            let held = ReadNow::plain(Some(self.ahead.take(buf)));
            return Ok(crate::time::Step::Done(held));
        }
        crate::time::step(self.arrived_at_once(buf))
    }
    /// The same past what a look has found before.
    pub fn arrived_at_once(&self, buf: &mut [u8]) -> Transfer<ReadNow> {
        self.at_once(|stream| stream.read_at_once(buf))
    }
    /// Write what there is room for. `None` if there is none.
    pub fn write_at_once(&self, data: &[u8]) -> Transfer<Option<usize>> {
        self.at_once(|stream| stream.write_at_once(data))
    }
    pub fn flush_at_once(&self) -> Transfer<Option<()>> {
        self.at_once(Transport::flush_at_once)
    }
    /// End the output behind all that is owed. `None` if that takes more room, and then another
    /// call goes on.
    pub fn finish_at_once(&self) -> Transfer<Option<()>> {
        self.at_once(Transport::finish_at_once)
    }
    pub fn read(&mut self, buf: &mut [u8], d: Wait) -> Transfer<usize> {
        if let Some(n) = self.held(buf, d)? {
            return Ok(n);
        }
        self.io.read(&mut &self.stream, d, buf)
    }
    /// A read that gives up once `stop` has an error for it.
    pub fn read_unless(
        &mut self,
        buf: &mut [u8],
        d: Wait,
        stop: &dyn Fn() -> bool,
    ) -> Transfer<usize> {
        if let Some(n) = self.held(buf, d)? {
            return Ok(n);
        }
        self.io
            .read_unless(&mut &self.stream, d, Some(stop), || true, buf)
    }
    pub fn write(&self, data: &[u8], d: &mut crate::blocking::WriteLimit) -> Transfer<()> {
        self.io.output(&mut &self.stream, d, &[data])
    }
    pub fn close(&self, goodbye: Goodbye) -> Result<(), Failed> {
        self.io.close(&mut &self.stream, goodbye)
    }
}

/// Each read has its own budget, and both have that of the connection.
#[test]
fn a_standalone_connection_has_one_deadline() {
    use crate::{streaming::drive::Wire as _, time::Budget};
    use futures_lite::future::block_on;
    use std::time::Duration;
    use straumr_base::time::Timeout;
    use straumr_test_support::HandClock;

    const STEP: Duration = Duration::from_millis(6);
    /// Has one byte after each step.
    struct Late(std::sync::Arc<HandClock>);
    impl crate::blocking::Stream for Late {
        fn write_policy(&self) -> crate::blocking::WritePolicy {
            crate::blocking::WritePolicy::Whole
        }
        fn has_left(&self) -> bool {
            true
        }
        fn read_within(
            &mut self,
            buf: &mut [u8],
            _: Duration,
            _: crate::blocking::Bounds<'_>,
        ) -> io::Result<usize> {
            self.0.advance(STEP);
            buf[0] = b'G';
            Ok(1)
        }
        fn write_within(&mut self, _: &[u8], _: crate::blocking::Bounds<'_>) -> io::Result<usize> {
            unreachable!("it only reads")
        }
        fn flush_within(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
            Ok(())
        }
        fn finish_writing(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
            Ok(())
        }
    }
    let clock = HandClock::new();
    let mut cfg = super::Config::default();
    cfg.transport.connection_timeout = Timeout::After(STEP * 2);
    cfg.transport.clocks.monotonic = Some(clock.handle());
    let stream = Late(std::sync::Arc::clone(&clock));
    let mut wire = &mut Link::new(stream, &cfg, super::Whose::default(), Default::default());
    let head = Wait(Deadline::after(clock.time(), STEP * 100), Budget::Head);
    assert_eq!(block_on(wire.read(&mut [0], head)).unwrap(), 1);
    let error = block_on(wire.read(&mut [0], head)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}
