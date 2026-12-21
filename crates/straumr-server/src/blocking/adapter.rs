//! The application layer over the transport half of the blocking driver.
use super::{endpoint::Endpoint, *};
use crate::web::drive::{Config as WebConfig, Wire};
use std::sync::Arc;

#[cfg(unix)]
impl Stream for std::os::unix::net::UnixStream {
    fn read_timeout(&mut self, d: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(d))
    }
    fn write_timeout(&mut self, d: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(d))
    }
    fn finish_writing(&mut self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

fn transport(web: &WebConfig) -> Config {
    Config {
        clock: web.clock,
        wall_time: web.wall_time,
        connection_timeout: web.connection_timeout,
        write_timeout: web.write_timeout,
        linger_timeout: web.linger_timeout,
        linger_bytes: web.linger_bytes,
        ..Config::default()
    }
}

pub(crate) struct Socket<S> {
    pub stream: S,
    driver: Driver<'static>,
}
impl<S> Socket<S> {
    pub fn new(stream: S, cfg: &WebConfig) -> Self {
        Self {
            stream,
            driver: Driver::new(transport(cfg), (cfg.clock)(), None, None),
        }
    }
}
impl<S: Stream> Wire for Socket<S> {
    async fn read(&mut self, b: &mut [u8], d: Deadline) -> io::Result<usize> {
        self.driver
            .attempt(&mut self.stream, d, true, |s| s.read(b))
    }
    async fn write(&mut self, b: &[u8], d: Deadline) -> io::Result<()> {
        self.driver.output(&mut self.stream, d, &[b])
    }
    async fn close(&mut self, unread: bool) -> io::Result<()> {
        self.driver.close(&mut self.stream, unread)
    }
}

/// What carries an admitted connection.
pub(crate) enum Transport {
    Plain(Endpoint),
    #[cfg(feature = "tls")]
    Tls(Box<crate::tls::Stream>),
}
impl Transport {
    fn stream(
        &mut self,
        op: &mut dyn FnMut(&mut dyn Stream) -> io::Result<usize>,
    ) -> io::Result<usize> {
        match self {
            Self::Plain(socket) => op(&mut &*socket),
            #[cfg(feature = "tls")]
            Self::Tls(stream) => op(&mut **stream),
        }
    }
}
impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream(&mut |s| s.read(buf))
    }
}
impl Write for Transport {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.stream(&mut |s| s.write(data))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream(&mut |s| s.flush().map(|()| 0)).map(drop)
    }
}
impl Stream for Transport {
    fn read_timeout(&mut self, d: Duration) -> io::Result<()> {
        self.stream(&mut |s| s.read_timeout(d).map(|()| 0))
            .map(drop)
    }
    fn write_timeout(&mut self, d: Duration) -> io::Result<()> {
        self.stream(&mut |s| s.write_timeout(d).map(|()| 0))
            .map(drop)
    }
    fn finish_writing(&mut self) -> io::Result<()> {
        self.stream(&mut |s| s.finish_writing().map(|()| 0))
            .map(drop)
    }
}

/// An admitted connection of the application server. Every operation ends with
/// the drain budget or a forced stop.
pub(crate) struct Link {
    pub stream: Transport,
    pub slot: Arc<Slot>,
    driver: Driver<'static>,
}
/// The driver's cancellation is `Interrupted`, which `std` retries for ever.
fn cancelled(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::Interrupted => io::ErrorKind::ConnectionAborted.into(),
        _ => error,
    }
}
impl Link {
    pub(crate) fn now(&self) -> Instant {
        self.driver.now()
    }

    pub fn plain(
        slot: &Arc<Slot>,
        web: &WebConfig,
        drain_timeout: Duration,
        start: Instant,
    ) -> Self {
        let config = Config {
            admission: crate::Admission {
                drain_timeout,
                ..crate::Admission::default()
            },
            ..transport(web)
        };
        Self {
            stream: Transport::Plain(slot.socket().clone()),
            slot: std::sync::Arc::<_>::clone(slot),
            driver: Driver::new(config, start, Some(slot), None),
        }
    }
    /// Perform the handshake within `budget` from acceptance.
    #[cfg(feature = "tls")]
    pub fn secure(mut self, acceptor: &crate::tls::Acceptor, budget: Duration) -> io::Result<Self> {
        self.slot.phase(Phase::Handshake);
        self.driver.config.admission.handshake_timeout = budget;
        let stream = self.driver.handshake(&self.slot, acceptor)?;
        self.stream = Transport::Tls(Box::new(stream));
        Ok(self)
    }
    pub fn read(&mut self, buf: &mut [u8], d: Deadline) -> io::Result<usize> {
        self.driver
            .attempt(&mut self.stream, d, true, |s| s.read(buf))
            .map_err(cancelled)
    }
    /// Read what has arrived without waiting. `None` if nothing has.
    pub fn try_read(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let remaining = self.remaining()?;
        let result = match &mut self.stream {
            Transport::Plain(socket) => socket.try_read(buf),
            #[cfg(feature = "tls")]
            Transport::Tls(stream) => {
                stream.try_read(buf, remaining.min(self.driver.config.write_timeout))
            }
        };
        #[cfg(not(feature = "tls"))]
        let _ = remaining;
        self.remaining()?;
        result.map_err(cancelled)
    }
    pub fn write(&mut self, data: &[u8], d: Deadline) -> io::Result<()> {
        self.driver
            .output(&mut self.stream, d, &[data])
            .map_err(cancelled)
    }
    pub fn close(&mut self, unread: bool) -> io::Result<()> {
        let result = self
            .driver
            .close(&mut self.stream, unread)
            .map_err(cancelled);
        // A stop or an eviction may have shut the socket already.
        if self.slot.woken() {
            return Ok(());
        }
        result
    }
    pub fn connection_end(&self) -> Option<Instant> {
        self.driver.total.end()
    }
    /// Budget left to an upgraded session while the server drains.
    pub fn remaining(&self) -> io::Result<Duration> {
        self.driver.remaining().map_err(cancelled)
    }
}
