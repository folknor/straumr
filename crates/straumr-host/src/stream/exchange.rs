//! Drive one exchange using the scopes of the forwarding stream.
use super::{
    bounds::{self, Mark},
    suspension::{Kind, scoped},
    transport::{Pacing, Vain, WrongClock},
    verdict::{nothing, transport},
};
use std::io::{self, ErrorKind};
use straumr_base::time::Deadline;

/// What came of one step of an [`exchange`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step<T> {
    /// The exchange is over.
    Done(T),
    /// Something moved. The next step follows at once.
    Again,
    /// The step was interrupted before it could tell whether anything moved.
    Interrupted,
    /// There is no input, and the output finds no room.
    Blocked,
}

/// What one step of an [`exchange`] is to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    /// Offer some output, and then read.
    BothWays,
    /// The time is over. Only read, so that nothing that came during a write is missed.
    ReadOnly,
}

/// How an [`exchange`] ended.
#[derive(Debug)]
pub enum Exchanged<T> {
    /// As the step said.
    Done(T),
    /// The time of the read has passed and the last look found no input, or nobody may
    /// wait here: because of a [`without_waiting`](super::without_waiting) around this, or because the
    /// transport does not say how, see [`TransportWaits::no_input`](super::transport::TransportWaits::no_input). The error is the `WouldBlock`
    /// of that read, and [`Operation::cut`](super::Operation::cut) knows it if a bound was the first to end.
    NotNow(io::Error),
    /// The error is not from a transport that can do this. No step was made.
    Unable,
    /// A whole turn was interrupted, or the last look and its retry were
    /// inconclusive. Resume on a later turn.
    Deferred,
    /// The wait itself failed, for good: this is [concluded](crate::stream::conclude).
    Failed(straumr_base::IoCause),
}

fn wrong_clock<T>() -> Exchanged<T> {
    Exchanged::Failed(crate::stream::conclude(WrongClock.into()).into())
}

pub(super) fn expired_bound() -> Option<Mark> {
    bounds::find(|bound, call| bound.cutoff.expired().then_some(Mark { call, saved: None }))
}

/// Goes on in both directions at once, with the transport that found no room and
/// said `error` of it. It is for a stream whose own output is stuck in the
/// middle of a message: a read that simply went on would not notice when there is room,
/// and the peer may say nothing until it has the rest.
///
/// Each `step` is made as in [`without_waiting`](super::without_waiting). Its [`Look`] says whether it offers some
/// output before it reads. If both directions are blocked, this waits
/// between the steps, where no stream above the transport is in the way, until there may be
/// input or room. That lasts until the first of the ends that the reads of the transport
/// had when they found nothing. For reads with one timeout it is that of the first read,
/// and nothing that moves puts it off. Then comes one more step, the last look, which is
/// [`ReadOnly`](Look::ReadOnly). If that is deferred it gets one retry before returning [`Deferred`](Exchanged::Deferred), and so does a full turn
/// of interrupted steps in a row. A wait that is interrupted goes on until the same end.
///
/// A watch on a different time base from the finite read deadline gives
/// [`Exchanged::Failed`] with [`InvalidInput`](ErrorKind::InvalidInput).
///
/// A step should do a bounded amount of work, since the time is looked at between the
/// steps. It has to leave the transport where it is.
///
/// ```
/// # #[cfg(feature = "socket")]
/// # fn main() -> std::io::Result<()> {
/// use std::{io::{self, Read, Write}, net::{TcpListener, TcpStream}, time::Duration};
/// use straumr_host::{stream::{Exchanged, Look, Step, exchange}, socket::TimedSocket};
///
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// let mut socket = TimedSocket::new(TcpStream::connect(listener.local_addr()?)?)?;
/// let mut peer = listener.accept()?.0;
/// socket.set_write_timeout(straumr_base::time::Timeout::After(Duration::from_millis(20)));
/// let no_room = io::copy(&mut io::repeat(0), &mut socket).unwrap_err();
///
/// // No read timeout is set, and the peer says nothing. But it reads.
/// std::thread::spawn(move || io::copy(&mut peer, &mut io::sink()));
/// let end = exchange(&no_room, |look| {
///     if look == Look::BothWays {
///         match socket.write(b"!") {
///             Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
///             written => return Step::Done(written),
///         }
///     }
///     match socket.read(&mut [0]) {
///         Err(error) if error.kind() == io::ErrorKind::WouldBlock => Step::Blocked,
///         read => Step::Done(read),
///     }
/// });
/// assert!(matches!(end, Exchanged::Done(Ok(1))));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "socket"))]
/// # fn main() {}
/// ```
pub fn exchange<T>(error: &io::Error, step: impl FnMut(Look) -> Step<T>) -> Exchanged<T> {
    // real-time: it is about a thread that would spin.
    exchange_measured(error, straumr_base::time::Reading::system, step)
}

/// `measure` gives the lengths of the waits beside the clock of the transport. Only a scripted test
/// has another one than the system's.
pub(super) fn exchange_measured<T>(
    error: &io::Error,
    measure: impl Fn() -> straumr_base::time::Reading,
    mut step: impl FnMut(Look) -> Step<T>,
) -> Exchanged<T> {
    let Some(waits) = transport(error) else {
        return Exchanged::Unable;
    };
    let mut last = false;
    let mut retried = false;
    let mut interruptions = crate::stream::Budget::default();
    let mut outer = None;
    let mut observed = None;
    let mut vain = Vain::new(Pacing::SOCKET.length());
    loop {
        let look = if last { Look::ReadOnly } else { Look::BothWays };
        let Some((made, silence)) = scoped(waits, Kind::Exchange(None), || step(look)) else {
            return Exchanged::Unable;
        };
        let found = silence.is_some();
        if let Some(silence) = silence {
            drop(silence.merge(&mut observed));
        }
        let watch = observed.as_ref().map(|s| &s.watch);
        let end = observed.as_ref().map_or(Deadline::Never, |s| s.end);
        let mark = outer
            .clone()
            .or_else(|| observed.as_ref().and_then(|s| s.mark.clone()));
        // Until a read actually finds nothing there may be no clock at
        // all. Even then an interrupted step cannot monopolize the thread.
        match made {
            Step::Done(done) => return Exchanged::Done(done),
            Step::Again | Step::Interrupted if last && retried => {
                return Exchanged::Deferred;
            }
            Step::Again | Step::Interrupted if last => retried = true,
            Step::Again => {
                interruptions = crate::stream::Budget::default();
                vain.moved();
            }
            Step::Interrupted => {
                if interruptions.retry().is_err() {
                    return Exchanged::Deferred;
                }
            }
            Step::Blocked if last => return Exchanged::NotNow(nothing(mark)),
            Step::Blocked if !found => return Exchanged::NotNow(nothing(None)),
            Step::Blocked => {
                // Both directions have said something, so the row of interruptions is over.
                interruptions = crate::stream::Budget::default();
                if let Some(watch) = &watch {
                    let Ok(length) = watch.left(end) else {
                        return wrong_clock();
                    };
                    if length.is_zero() {
                        last = true;
                        continue;
                    }
                    if vain.failed() {
                        if watch.pause(length.capped(Pacing::SOCKET.length())).is_err() {
                            return wrong_clock();
                        }
                        // What came meanwhile is found by a step, and not waited for.
                        let Ok(left) = watch.left(end) else {
                            return wrong_clock();
                        };
                        last = left.is_zero();
                        continue;
                    }
                    let start = watch.now();
                    let begun = measure();
                    match watch.wait(end) {
                        Ok(woke) => {
                            let Some(took) = watch.now().saturating_duration_since(start) else {
                                return wrong_clock();
                            };
                            // It has waited also if the clock of the transport stands still.
                            let real = measure().saturating_duration_since(begun);
                            vain.waited(woke, took.max(real.expect("one measure")));
                        }
                        // It has waited all the same. The end of the first read bounds this.
                        Err(error) if error.kind() == ErrorKind::Interrupted => {
                            straumr_base::panics::discard(error);
                        }
                        Err(error) => {
                            return Exchanged::Failed(crate::stream::conclude(error).into());
                        }
                    }
                }
            }
        }
        // Before the first silent read there is no transport clock. Consult
        // each enclosing bound on its own clock, outside the thread-local borrow.
        if let Some(watch) = watch {
            let Ok(left) = watch.left(end) else {
                return wrong_clock();
            };
            last |= left.is_zero();
        } else if !last {
            outer = expired_bound();
            last = outer.is_some();
        }
    }
}
