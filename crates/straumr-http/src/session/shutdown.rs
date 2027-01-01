//! Closing a retired transport never changes a request result.
use super::*;
use crate::model::HttpShutdown as Outcome;

use crate::tuning::session::SHUTDOWN_STEPS;

pub(super) enum Shutdown {
    Skip,
    Close { hurry: bool },
    Farewell { bytes: usize },
}
impl Shutdown {
    pub(super) async fn run<E: Engine>(
        self,
        s: &mut Session<E>,
        io: &mut Box<dyn Duplex>,
        slot: &slots::Serving,
        buf: &mut [u8],
        clock: &straumr_base::Shared<dyn Clock>,
    ) {
        let (farewell, outcome) = match self {
            Self::Skip => return,
            Self::Close { hurry } => (false, goodbye(io, slot, &s.cap, hurry, clock).await),
            Self::Farewell { bytes } => (true, farewell(&mut *s.wire, io, buf, clock, bytes).await),
        };
        straumr_diagnostics::report!(crate::telemetry::Event::HttpTransportClosed {
            connection: slot.connection(),
            farewell,
            outcome
        });
    }
}

/// Snapshot the error before releasing it. What a connector has put into it can
/// panic when it is dropped.
fn plain<T>(result: Poll<io::Result<T>>) -> Poll<std::result::Result<T, straumr_base::IoCode>> {
    result.map_err(|error| {
        let code = straumr_host::failure::io_code(&error);
        discard(error);
        code
    })
}

fn interrupted<T>(result: &Poll<std::result::Result<T, straumr_base::IoCode>>) -> bool {
    matches!(result, Poll::Ready(Err(e)) if e.kind == io::ErrorKind::Interrupted)
}

/// Closes the transport, which over TLS tells the peer that this end was meant. A
/// transport that is dropped says nothing. What the engine still has to write stays
/// where it is: there is nobody left whom it is for. What the transport had taken
/// before can still go out.
///
/// There is one attempt in any case, which is all it takes unless the peer does not
/// read. It goes on after that only if nobody is held up: not in a `hurry`, nor when
/// a caller waits for the `slot`.
async fn goodbye(
    io: &mut Box<dyn Duplex>,
    slot: &slots::Serving,
    cap: &Capacity,
    hurry: bool,
    clock: &straumr_base::Shared<dyn Clock>,
) -> Outcome {
    let mut alarm = Cutoff::after(clock.clone(), FAREWELL_TIME).alarm();
    let mut tried = false;
    std::future::poll_fn(|cx| {
        // Before the look at the queue: who comes to wait there wakes this.
        cap.wake.register(cx.waker());
        if std::mem::replace(&mut tried, true) && (slot.wanted() || alarm.cutoff().expired()) {
            return Poll::Ready(if slot.wanted() {
                Outcome::Yielded
            } else {
                Outcome::Expired
            });
        }
        // It can fail only by not closing, which its drop does as well. An interruption is no
        // attempt.
        let mut closed = plain(Pin::new(&mut *io).poll_close(cx));
        for _ in 1..SHUTDOWN_STEPS {
            if !interrupted(&closed) || alarm.cutoff().expired() {
                break;
            }
            closed = plain(Pin::new(&mut *io).poll_close(cx));
        }
        if interrupted(&closed) {
            closed = straumr_host::stream::come_again(cx);
        }
        match closed {
            Poll::Ready(Ok(())) => Poll::Ready(Outcome::Complete),
            Poll::Ready(Err(e)) => Poll::Ready(Outcome::Failed(e)),
            Poll::Pending if hurry || slot.wanted() => Poll::Ready(Outcome::Yielded),
            Poll::Pending => alarm.poll(cx).map(|_| Outcome::Expired),
        }
    })
    .await
}

/// Writes what the engine has left to say and closes. What the peer still sends is
/// read until it ends too: a system that gets anything for a closed socket answers
/// with a reset, and the peer may lose what it has not read yet. The peer can also
/// be one that reads only once it has written.
async fn farewell<E: Engine>(
    wire: &mut E,
    io: &mut Box<dyn Duplex>,
    buf: &mut [u8],
    clock: &straumr_base::Shared<dyn Clock>,
    mut left: usize,
) -> Outcome {
    let mut alarm = Cutoff::after(clock.clone(), FAREWELL_TIME).alarm();
    let (mut writing, mut flushed, mut reading) = (true, false, true);
    std::future::poll_fn(|cx| {
        for _ in 0..SHUTDOWN_STEPS {
            if alarm.cutoff().expired() {
                return Poll::Ready(Outcome::Expired);
            }
            let mut progress = false;
            if writing {
                let mut io = Pin::new(&mut *io);
                let output = wire.output();
                let step = if !output.is_empty() {
                    match plain(
                        io.as_mut().poll_write(cx, output).map(|result| {
                            straumr_base::Transfer::Write.count(output.len(), result)
                        }),
                    ) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Outcome::Failed(io::ErrorKind::WriteZero.into()));
                        }
                        Poll::Ready(Ok(n)) => {
                            // No request counts these bytes: all were answered.
                            wire.consume(n, straumr_base::time::now(clock.as_ref()));
                            Poll::Ready(Ok(()))
                        }
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                        Poll::Pending => Poll::Pending,
                    }
                } else if !flushed {
                    let step = plain(io.as_mut().poll_flush(cx));
                    flushed = step.is_ready() && !interrupted(&step);
                    step
                } else {
                    let step = plain(io.as_mut().poll_close(cx));
                    writing = step.is_pending() || interrupted(&step);
                    step
                };
                match step {
                    Poll::Ready(Ok(())) => progress = true,
                    step if interrupted(&step) => progress = true,
                    Poll::Ready(Err(e)) => return Poll::Ready(Outcome::Failed(e)),
                    Poll::Pending => {}
                }
            }
            if reading {
                if alarm.cutoff().expired() {
                    return Poll::Ready(Outcome::Expired);
                }
                let room = left.min(buf.len());
                match plain(
                    Pin::new(&mut *io)
                        .poll_read(cx, &mut buf[..room])
                        .map(|result| straumr_base::Transfer::Read.count(room, result)),
                ) {
                    read if interrupted(&read) => progress = true,
                    Poll::Ready(Ok(n)) => {
                        reading = n > 0;
                        left = left.saturating_sub(n);
                        if left == 0 {
                            return Poll::Ready(Outcome::DrainLimit);
                        }
                        progress = true;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Outcome::Failed(e)),
                    Poll::Pending => {}
                }
            }
            if !writing && !reading {
                return Poll::Ready(Outcome::Complete);
            }
            if !progress {
                return alarm.poll(cx).map(|_| Outcome::Expired);
            }
        }
        // Whatever was ready last has left no waker behind.
        straumr_base::time::repoll(cx.waker());
        alarm.poll(cx).map(|_| Outcome::Expired)
    })
    .await
}
