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
        write_timeout: web.write_timeout,
        linger_timeout: web.linger_timeout,
        linger_bytes: web.linger_bytes,
        ..Config::default()
    }
}

pub(crate) struct Socket<S>(pub S, pub WebConfig);
impl<S> Socket<S> {
    fn driver(cfg: &WebConfig) -> Driver<'_> {
        Driver::new(transport(cfg), (cfg.clock)(), None, &cfg.clock)
    }
}
impl<S: Stream> Wire for Socket<S> {
    async fn read(&mut self, b: &mut [u8], d: Deadline) -> io::Result<usize> {
        Self::driver(&self.1).attempt(&mut self.0, d, true, |s| s.read(b))
    }
    async fn write(&mut self, b: &[u8], d: Deadline) -> io::Result<()> {
        Self::driver(&self.1).output(&mut self.0, d, &[b])
    }
    async fn close(&mut self, unread: bool) -> io::Result<()> {
        Self::driver(&self.1).close(&mut self.0, unread)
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
    config: Config,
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
        (self.config.clock)()
    }

    pub fn plain(slot: &Arc<Slot>, web: &WebConfig, drain_timeout: Duration) -> Self {
        Self {
            stream: Transport::Plain(slot.socket().clone()),
            slot: std::sync::Arc::<_>::clone(slot),
            config: Config {
                drain_timeout,
                ..transport(web)
            },
        }
    }
    /// Perform the handshake within `budget` from `start`.
    #[cfg(feature = "tls")]
    pub fn secure(
        mut self,
        acceptor: &crate::tls::Acceptor,
        start: Instant,
        budget: Duration,
    ) -> io::Result<Self> {
        self.slot.phase(Phase::Handshake);
        self.config.handshake_timeout = budget;
        let driver = Driver::new(self.config, start, Some(&self.slot), &self.config.clock);
        let stream = driver.handshake(&self.slot, acceptor)?;
        self.stream = Transport::Tls(Box::new(stream));
        Ok(self)
    }
    fn with<T>(
        &mut self,
        op: impl FnOnce(&Driver<'_>, &mut Transport) -> io::Result<T>,
    ) -> io::Result<T> {
        let driver = Driver::new(
            self.config,
            self.now(),
            Some(&self.slot),
            &self.config.clock,
        );
        op(&driver, &mut self.stream).map_err(cancelled)
    }
    pub fn read(&mut self, buf: &mut [u8], d: Deadline) -> io::Result<usize> {
        self.with(|driver, stream| driver.attempt(stream, d, true, |s| s.read(buf)))
    }
    /// Read what has arrived without waiting. `None` if nothing has.
    pub fn try_read(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let result = match &mut self.stream {
            Transport::Plain(socket) => socket.try_read(buf),
            #[cfg(feature = "tls")]
            Transport::Tls(stream) => stream.try_read(buf),
        };
        result.map_err(cancelled)
    }
    pub fn write(&mut self, data: &[u8], d: Deadline) -> io::Result<()> {
        self.with(|driver, stream| driver.output(stream, d, &[data]))
    }
    pub fn close(&mut self, unread: bool) -> io::Result<()> {
        let result = self.with(|driver, stream| driver.close(stream, unread));
        // A stop or an eviction may have shut the socket already.
        if self.slot.woken() {
            return Ok(());
        }
        result
    }
    /// Budget left to an upgraded session while the server drains.
    pub fn remaining(&mut self) -> io::Result<Duration> {
        self.with(|driver, _| driver.remaining())
    }
}
