//! Running the HTTP driver over TLS.
use super::*;
use crate::tls::{Acceptor, Info, Stream as TlsStream};
use std::{cell::RefCell, sync::Arc};

/// The driver reads and writes between callbacks, and a callback's context
/// probes for a departed peer in between. Both run on the connection thread,
/// so the borrows never overlap.
pub(super) struct Session(RefCell<TlsStream>, Arc<Info>);

impl Session {
    pub fn info(&self) -> &Info {
        &self.1
    }
    pub fn probe(&self, budget: Duration, discarded: &Cell<bool>) -> io::Result<()> {
        self.0.borrow_mut().probe(budget, discarded)
    }
}
impl Read for &Session {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.borrow_mut().read(buf)
    }
}
impl Write for &Session {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.borrow_mut().flush()
    }
}
impl Stream for &Session {
    fn read_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.0.borrow_mut().read_timeout(timeout)
    }
    fn write_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.0.borrow_mut().write_timeout(timeout)
    }
    fn finish_writing(&mut self) -> io::Result<()> {
        self.0.borrow_mut().finish_writing()
    }
}

impl Driver<'_> {
    pub(super) fn secure<H, F>(&self, slot: &Arc<Slot>, acceptor: &Acceptor, handler: &H)
    where
        H: Fn(&RequestHead<'_>, &Context<'_>) -> Decision<F>,
        F: FnOnce(Collected, &Context<'_>) -> Reply,
    {
        self.phase(Phase::Handshake);
        let session = match self.handshake(slot, acceptor) {
            Ok(stream) => {
                let info = std::sync::Arc::<_>::clone(stream.info());
                Session(RefCell::new(stream), info)
            }
            Err(error) => {
                if !slot.stopping() {
                    self.failure(Phase::Handshake, error);
                }
                return;
            }
        };
        let driver = Driver {
            config: self.config,
            // The head gets its full budget after the handshake. The total
            // still counts from acceptance.
            start: (self.clock)(),
            total: self.total,
            clock: self.clock,
            slot: self.slot,
            discarded: Cell::new(false),
            tls: Some(&session),
        };
        match driver.drive(&mut &session, handler) {
            // Idle expiry and a stop return without closing. After an error
            // the missing alert is what tells the client about a truncation.
            Ok(()) => {
                if let Ok(left) = driver.remaining() {
                    let mut stream = &session;
                    let budget = left.min(self.config.write_timeout);
                    drop(
                        stream
                            .write_timeout(budget)
                            .and_then(|()| stream.finish_writing()),
                    );
                }
            }
            Err(error) => driver.failure(slot.current(), error),
        }
    }

    pub(super) fn handshake(&self, slot: &Arc<Slot>, acceptor: &Acceptor) -> io::Result<TlsStream> {
        let budget = self.left(Deadline::new(self.start, self.config.handshake_timeout))?;
        TlsStream::accept(
            acceptor.connection()?,
            slot.tcp().ok_or(io::ErrorKind::Unsupported)?,
            Some(std::sync::Arc::<_>::clone(slot)),
            Deadline::new((self.clock)(), budget),
            self.config.clock,
        )
    }
}
