//! Blocking TLS over a socket shared with the listener's registry.
use super::Info;
use crate::{
    blocking::{self, listener::Slot},
    time::Deadline,
};
use std::{
    cell::Cell,
    io::{self, ErrorKind, Read, Write},
    net::{Shutdown, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};
use straumr_tls::{TlsStream, tls::Connection};

const LONG: Duration = crate::time::MAX_OS_TIMEOUT;
/// How often a TLS head read on Windows looks for a stop or an eviction: the
/// default of the plain head reads' `head_read_slice`.
const WOKEN_POLL: Duration = Duration::from_millis(100);

/// One TLS operation can take many socket operations, and a read can write.
/// They all share the deadline `end`, so a trickling peer gains nothing.
struct Wire {
    clock: fn() -> Instant,
    socket: Arc<TcpStream>,
    slot: Option<Arc<Slot>>,
    end: Deadline,
    /// Reads left in a probe, during which the socket does not block.
    probe: Option<usize>,
}

impl Wire {
    fn bounded<T>(
        &self,
        timeout: fn(&TcpStream, Option<Duration>) -> io::Result<()>,
        mut op: impl FnMut(&TcpStream) -> io::Result<T>,
    ) -> io::Result<T> {
        crate::time::socket_attempt(
            || self.end.left((self.clock)()),
            |budget| {
                timeout(&self.socket, Some(budget))?;
                Ok(op(&self.socket))
            },
        )
    }
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = match &mut self.probe {
            Some(0) => return Err(ErrorKind::WouldBlock.into()),
            Some(left) => {
                *left -= 1;
                #[cfg(unix)]
                let received = blocking::endpoint::recv_now(&*self.socket, buf);
                #[cfg(windows)]
                let received = blocking::endpoint::recv_now(&self.socket, buf);
                #[cfg(not(any(unix, windows)))]
                let received = (&*self.socket).read(buf);
                received?
            }
            // A stop or an eviction shuts no socket of a TLS head reader on
            // Windows (see `Entry::wake`), so the read wakes up now and then
            // to look.
            None if cfg!(windows) && self.slot.as_ref().is_some_and(|s| s.reading_head()) => {
                let slot = self.slot.as_ref();
                crate::time::socket_attempt(
                    || {
                        if slot.is_some_and(|s| s.woken()) {
                            return Err(ErrorKind::ConnectionAborted.into());
                        }
                        Ok(self.end.left((self.clock)())?.min(WOKEN_POLL))
                    },
                    |budget| {
                        self.socket.set_read_timeout(Some(budget))?;
                        Ok((&*self.socket).read(buf))
                    },
                )?
            }
            None => self.bounded(TcpStream::set_read_timeout, |mut s| s.read(buf))?,
        };
        // A stop or eviction shuts the read side to wake this thread. Reporting that as
        // EOF would fail the TLS stream, which still has to say goodbye.
        if n == 0 && self.slot.as_ref().is_some_and(|s| s.woken()) {
            return Err(ErrorKind::ConnectionAborted.into());
        }
        Ok(n)
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // The TLS stream cannot resume half a record, so even a probe waits.
        #[cfg(not(any(unix, windows)))]
        if self.probe.is_some() {
            self.socket.set_nonblocking(false)?;
        }
        let result = self.bounded(TcpStream::set_write_timeout, |mut s| s.write(buf));
        #[cfg(not(any(unix, windows)))]
        if self.probe.is_some() {
            self.socket.set_nonblocking(true)?;
        }
        result
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A blocking TLS connection. Each read, write and close is bounded as a whole
/// by the timeout last set for its direction. A peer that disappears without
/// close_notify gives [`ErrorKind::UnexpectedEof`].
///
/// Dropping it sends nothing. Call [`close`](Self::close) to end a connection
/// that you took over after an upgrade.
pub struct Stream {
    tls: TlsStream<Wire>,
    socket: Arc<TcpStream>,
    info: Arc<Info>,
    read: Duration,
    write: Duration,
    finished: bool,
}

impl Stream {
    pub(crate) fn accept(
        conn: Connection,
        socket: Arc<TcpStream>,
        slot: Option<Arc<Slot>>,
        end: Deadline,
        clock: fn() -> Instant,
    ) -> io::Result<Self> {
        let tls = TlsStream::new(
            Wire {
                clock,
                socket: std::sync::Arc::<_>::clone(&socket),
                slot,
                end,
                probe: None,
            },
            conn,
        )?;
        let info = Info::new(tls.connection());
        Ok(Self {
            tls,
            socket,
            info,
            read: LONG,
            write: LONG,
            finished: false,
        })
    }

    pub fn info(&self) -> &Arc<Info> {
        &self.info
    }

    /// The socket, for its addresses or to shut it down from another thread.
    /// Reading from it or writing to it breaks the connection.
    pub fn socket(&self) -> &TcpStream {
        &self.socket
    }

    /// Bound every later read. The default after accepting is a day.
    pub fn set_read_timeout(&mut self, timeout: Duration) {
        self.read = timeout;
    }

    /// Bound every later write and the close.
    pub fn set_write_timeout(&mut self, timeout: Duration) {
        self.write = timeout;
    }

    /// Send close_notify and shut the write side. Reading remains possible.
    pub fn close(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.start(self.write);
        self.tls.close()?;
        self.finished = true;
        self.socket.shutdown(Shutdown::Write)
    }

    fn start(&mut self, budget: Duration) {
        let wire = self.tls.get_mut();
        wire.end = Deadline::new((wire.clock)(), budget);
    }

    /// Look for a departed peer without waiting for one. Requests cannot
    /// follow in the monitoring mode, so whatever arrives is discarded.
    /// close_notify counts like a FIN does on plain TCP.
    pub(crate) fn probe(&mut self, budget: Duration, discarded: &Cell<bool>) -> io::Result<()> {
        self.start(budget);
        #[cfg(not(any(unix, windows)))]
        self.socket.set_nonblocking(true)?;
        self.tls.get_mut().probe = Some(crate::PROBE_READS);
        let mut buf = [0; crate::DISCARD_BLOCK];
        let result = loop {
            match self.tls.read(&mut buf) {
                Ok(0) => break Err(ErrorKind::ConnectionAborted.into()),
                Ok(_) => discarded.set(true),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break Ok(()),
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                    break Err(ErrorKind::ConnectionAborted.into());
                }
                Err(e) => break Err(e),
            }
        };
        self.tls.get_mut().probe = None;
        #[cfg(not(any(unix, windows)))]
        self.socket.set_nonblocking(false)?;
        result
    }
}

impl Stream {
    /// Read decrypted bytes that are there without waiting. `None` when the
    /// records that have arrived hold none. A record cut short stays where
    /// it is until the rest comes.
    #[cfg(feature = "web")]
    pub(crate) fn try_read(
        &mut self,
        buf: &mut [u8],
        write_budget: Duration,
    ) -> io::Result<Option<usize>> {
        self.start(write_budget);
        #[cfg(not(any(unix, windows)))]
        self.socket.set_nonblocking(true)?;
        self.tls.get_mut().probe = Some(crate::PROBE_READS);
        let result = self.tls.read(buf);
        self.tls.get_mut().probe = None;
        #[cfg(not(any(unix, windows)))]
        self.socket.set_nonblocking(false)?;
        match result {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.start(self.read);
        self.tls.read(buf)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.start(self.write);
        self.tls.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.start(self.write);
        self.tls.flush()
    }
}

impl blocking::Stream for Stream {
    fn read_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(timeout);
        Ok(())
    }
    fn write_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(timeout);
        Ok(())
    }
    fn finish_writing(&mut self) -> io::Result<()> {
        self.close()
    }
}
