//! The blocking stream and the lookahead of a streaming connection.
use super::{
    Stream,
    listener::Slot,
    taken,
    transport::{Conn, Transport},
};
#[cfg(feature = "tls")]
use crate::streaming::established::Selected;
use crate::{
    Cancelled,
    failure::Failed,
    goodbye::Goodbye,
    life::Life,
    streaming::established::Established,
    time::{Attempt, Deadline, Halt, Transfer, Wait, attempt},
};
use std::{io, net::Shutdown, sync::Arc};
use straumr_base::time::Reading;

pub(crate) struct Link<S> {
    pub stream: S,
    pub(crate) io: Conn,
    /// With asynchronous response sources.
    pub(crate) patience: crate::streaming::quiet::Patience,
    /// Whether to look at the peer while such a source, or a handler, has
    /// nothing.
    pub(crate) on_disconnect: crate::streaming::OnDisconnect,
    /// What those looks have found. It comes before anything the stream has.
    pub(crate) ahead: crate::streaming::ahead::Ahead,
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
        slot: &Arc<Slot>,
        admission: crate::Admission,
        life: Life,
        cfg: &crate::streaming::Config,
    ) -> Result<(Self, Established), Failed> {
        let io = Conn::new(cfg.transport.clone(), life);
        let stream = Transport::open(&io, slot, admission.handshake_timeout, cfg.best())?;
        let link = Self {
            stream,
            io,
            patience: crate::streaming::quiet::Patience::of(cfg),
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
    pub fn slot(&self) -> &Slot {
        self.io.slot().expect("admitted connection")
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
        (&mut &self.stream).end_at(self.io.clock(), end);
        let read = self.stream.try_read(buf, left, reads);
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
    pub fn read_at_once(&mut self, buf: &mut [u8]) -> Transfer<crate::time::Step<taken::ReadNow>> {
        if !self.ahead.rest().is_empty() && !buf.is_empty() {
            self.remaining()?;
            return Ok(crate::time::Step::Done(taken::ReadNow::plain(Some(
                self.ahead.take(buf),
            ))));
        }
        crate::time::step(self.arrived_at_once(buf))
    }
    /// The same past what a look has found before.
    pub fn arrived_at_once(&self, buf: &mut [u8]) -> Transfer<taken::ReadNow> {
        self.at_once(|stream| match stream {
            Transport::Plain(socket) | Transport::Queued(socket, ..) => {
                Ok(taken::ReadNow::plain(socket.try_read(buf)?))
            }
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().read_at_once(buf),
        })
    }
    /// Write what there is room for. `None` if there is none.
    pub fn write_at_once(&self, data: &[u8]) -> Transfer<Option<usize>> {
        self.at_once(|stream| match stream {
            Transport::Plain(socket) | Transport::Queued(socket, ..) => socket.try_write(data),
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().write_at_once(data),
        })
    }
    pub fn flush_at_once(&self) -> Transfer<Option<()>> {
        self.at_once(|stream| match stream {
            Transport::Plain(_) | Transport::Queued(..) => Ok(Some(())),
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().flush_at_once(),
        })
    }
    /// End the output behind all that is owed. `None` if that takes more room, and then another
    /// call goes on.
    pub fn finish_at_once(&self) -> Transfer<Option<()>> {
        self.at_once(|stream| match stream {
            Transport::Plain(socket) => {
                crate::goodbye::WriteEnd::send(|| socket.shutdown(Shutdown::Write)).map(Some)
            }
            Transport::Queued(_, outbox, _) => {
                outbox.finish().map(Some).map_err(|e| outbox.reported(e))
            }
            #[cfg(feature = "tls")]
            Transport::Tls(stream, _) => stream.borrow_mut().finish_at_once(),
        })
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
