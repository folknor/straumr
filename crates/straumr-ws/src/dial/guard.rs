use super::*;
use straumr_base::panics::{contain, discard};

/// The stream until the connection on it is open. If the dial comes to nothing, whichever way,
/// the drop of this makes one attempt to close it: a TLS peer can tell by the `close_notify` that
/// the end was meant (RFC 8446 section 6.1).
///
/// There is no attempt while a part of the request may still wait in the stream, since a
/// close can send that, and it can hold a password. Nor is there one after a failure, also
/// where the server's refusal was found behind that. What TLS itself still owes, such as the
/// answer to a key update, may go out.
pub(super) struct DialIo {
    remaining: usize,
    connection: crate::conn::Id,
    stream: State,
    deadline: Cutoff,
}
enum State {
    Clean(Box<dyn Duplex>),
    Outstanding(Box<dyn Duplex>),
    Failed(Box<dyn Duplex>),
    Transferred,
}

impl DialIo {
    pub(super) fn new(io: Box<dyn Duplex>, deadline: Cutoff, connection: crate::conn::Id) -> Self {
        Self {
            connection,
            remaining: crate::tuning::TURN,
            stream: State::Clean(io),
            deadline,
        }
    }
    fn take(&mut self) -> State {
        std::mem::replace(&mut self.stream, State::Transferred)
    }
    pub(super) fn into_inner(mut self) -> Box<dyn Duplex> {
        match self.take() {
            State::Clean(io) => io,
            _ => unreachable!("only a flushed request can be upgraded"),
        }
    }
    fn failed(&mut self) {
        self.stream = match self.take() {
            State::Clean(io) | State::Outstanding(io) => State::Failed(io),
            other => other,
        };
    }
    fn call<T>(
        &mut self,
        poll: impl FnOnce(Pin<&mut Box<dyn Duplex>>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let io = match &mut self.stream {
            State::Clean(io) | State::Outstanding(io) | State::Failed(io) => io,
            State::Transferred => unreachable!("only a consumed stream is taken"),
        };
        let result = poll(Pin::new(io));
        if let Poll::Ready(Err(e)) = &result {
            if e.kind() != io::ErrorKind::Interrupted {
                self.failed();
            }
        }
        // What the stream calls a timeout is its end.
        result.map_err(over)
    }
}

impl Drop for DialIo {
    fn drop(&mut self) {
        let (mut io, clean) = match self.take() {
            State::Clean(io) => (io, true),
            State::Outstanding(io) | State::Failed(io) => (io, false),
            State::Transferred => return,
        };
        // It can be a stream of the caller's. If it panics, that must not take the place of the
        // error that is being returned, nor come out of the drop of a future. While this thread
        // unwinds the stream is only dropped.
        if clean && !std::thread::panicking() {
            contain(|| {
                let mut cx = Context::from_waker(Waker::noop());
                // Pending is ordinary cancellation. Only a completed failure is reported.
                if let Poll::Ready(Err(e)) = Pin::new(&mut io).poll_close(&mut cx) {
                    crate::reports::Report::Cleanup(straumr_diagnostics::WsCleanup::DialClose(
                        e.kind(),
                    ))
                    .send(self.connection.get());
                }
            });
        }
        discard(io);
    }
}

impl OpeningIo for DialIo {
    fn allowance(&mut self) -> Option<&mut usize> {
        Some(&mut self.remaining)
    }
    fn poll_read(&mut self, cx: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>> {
        self.call(|io| {
            checked_count(
                straumr_base::Transfer::Read,
                io.poll_read(cx, chunk),
                chunk.len(),
            )
        })
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        self.stream = match self.take() {
            State::Clean(io) => State::Outstanding(io),
            other => other,
        };
        self.call(|io| {
            checked_count(
                straumr_base::Transfer::Write,
                io.poll_write(cx, bytes),
                bytes.len(),
            )
        })
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = self.call(|io| io.poll_flush(cx));
        if matches!(flushed, Poll::Ready(Ok(()))) {
            self.stream = match self.take() {
                State::Outstanding(io) => State::Clean(io),
                other => other,
            };
        }
        flushed
    }

    fn cutoff(&self) -> Option<&Cutoff> {
        Some(&self.deadline)
    }

    fn lost(&mut self) {
        self.failed();
    }

    fn cap(&mut self, time: Duration) -> Option<Cutoff> {
        self.deadline = self.deadline.within(time);
        Some(self.deadline.clone())
    }
}
