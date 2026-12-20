use super::*;
use crate::web::drive::{Config as WebConfig, Wire};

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

pub(crate) struct Socket<S>(pub S, pub WebConfig);
impl<S> Socket<S> {
    fn driver(&self) -> Driver<'static> {
        let cfg = Config {
            write_timeout: self.1.write_timeout,
            linger_timeout: self.1.linger_timeout,
            linger_bytes: self.1.linger_bytes,
            ..Config::default()
        };
        Driver::new(cfg, Instant::now(), None, &Instant::now)
    }
}
impl<S: Stream> Wire for Socket<S> {
    async fn read(&mut self, b: &mut [u8], d: Deadline) -> io::Result<usize> {
        self.driver().attempt(&mut self.0, d, true, |s| s.read(b))
    }
    async fn write(&mut self, b: &[u8], d: Deadline) -> io::Result<()> {
        self.driver().output(&mut self.0, d, &[b])
    }
    async fn close(&mut self, unread: bool) -> io::Result<()> {
        self.driver().close(&mut self.0, unread)
    }
}
