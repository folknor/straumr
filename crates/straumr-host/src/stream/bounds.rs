//! How long the calls of a driver may wait, and how one that was cut short goes on.
use super::{
    scopes::Scopes,
    transport::Way,
    verdict::{News, is, marked},
};
use std::{fmt, io, thread, time::Duration};
use straumr_base::{
    ids::TransportId,
    panics::Contained,
    time::{Cutoff, Deadline},
};

thread_local! {
    /// The bounds of the calls that are under way.
    static BOUNDS: Scopes<Active> = const { Scopes::new() };
}

/// What `own` is for a call that goes on with what an earlier one had left. That is taken by this.
pub(super) fn goes_on(transport: TransportId, way: Way, mut own: Own) -> Own {
    // Without the stack nothing is kept.
    let _gone = BOUNDS.try_with(|all| {
        all.here(|all| {
            for active in all {
                active.saved.retain(|kept| {
                    let taken = kept.way == way && kept.transport == transport;
                    if taken {
                        own = own.min(kept.own);
                    }
                    !taken
                });
            }
        });
    });
    own
}

/// Shows the bounds that hold now from the outermost in, until `look` has what it wants.
/// It can call the clock of a bound, since nothing is borrowed meanwhile.
pub(super) fn find<T>(
    mut look: impl FnMut(&Bound, straumr_base::ids::WaitId) -> Option<T>,
) -> Option<T> {
    for at in 0.. {
        // The entry keeps its own, so this copy is never the last that there is of the clock.
        let active = BOUNDS.try_with(|all| {
            all.here(|all| {
                all.get(at)
                    .map(|active| (active.bound.as_deref().cloned(), active.call))
            })
        });
        let (bound, call) = active.ok()??;
        if let Some(found) = bound.and_then(|bound| look(&bound, call)) {
            return Some(found);
        }
    }
    None
}

/// The innermost call that is under way.
pub(super) fn innermost() -> Option<straumr_base::ids::WaitId> {
    let call = BOUNDS.try_with(|all| all.here(|all| all.last().map(|active| active.call)));
    call.ok().flatten()
}

/// The exact call and transport that produced an error. A suspended read
/// inherits the write's continuation, even when returned through another layer.
#[derive(Clone, Debug)]
pub(super) struct Mark {
    pub(super) call: straumr_base::ids::WaitId,
    pub(super) saved: Option<Kept>,
}

/// The ends that a call of one transport in one direction had when it was cut.
#[derive(Clone, Debug)]
pub(super) struct Kept {
    pub(super) transport: TransportId,
    pub(super) way: Way,
    pub(super) own: Own,
}

/// Why an operation can continue with the time remaining on its original call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    BoundElapsed,
    OutputLost,
}

/// Whether a write may start at the bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WritePolicy {
    FinalAttempt,
    HardStop,
}
/// Ignore suppresses only the transport setting, including with an infinite cutoff.
/// Other bounds and explicit call deadlines still apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportTimeout {
    Keep,
    Ignore,
}

/// How long the calls of an [`Operation`] may wait.
#[derive(Clone, Debug)]
pub struct Bound {
    pub cutoff: Cutoff,
    pub write: WritePolicy,
    pub transport: TransportTimeout,
}

/// When a call ends without any bound.
#[derive(Clone, Copy, Debug)]
pub(super) struct Own {
    /// By the timeout that is set on the transport.
    pub(super) timeout: Deadline,
    /// By the deadline that the call was given.
    pub(super) given: Deadline,
}

impl Own {
    /// By the timeout that is set on the transport, and no deadline of the call.
    pub(super) fn set(timeout: Deadline) -> Self {
        Self {
            timeout,
            given: Deadline::Never,
        }
    }

    #[cfg(any(feature = "socket", test))]
    pub(super) fn given(given: Deadline) -> Self {
        Self {
            timeout: Deadline::Never,
            given,
        }
    }

    /// A call that goes on has what the one before had left.
    fn min(self, before: Self) -> Self {
        Self {
            timeout: self
                .timeout
                .earlier(before.timeout)
                .expect("one transport clock"),
            given: self
                .given
                .earlier(before.given)
                .expect("one transport clock"),
        }
    }

    pub(super) fn end(self) -> Deadline {
        self.timeout
            .earlier(self.given)
            .expect("one transport clock")
    }
}

struct Active {
    /// None if the call only goes on with what is kept. The clock of it is somebody else's, and
    /// its drop knows nothing of the calls around it.
    bound: Option<Contained<Bound>>,
    call: straumr_base::ids::WaitId,
    /// Of the call that this one goes on with, each until the transport takes it.
    saved: Vec<Kept>,
}

/// One read or one write of a driver, over as many calls of the transport as its timers
/// make of it.
///
/// A blocking call returns when the transport has waited long enough, and a driver may have
/// something to do before that, such as a Ping. It makes the call [within](Self::within)
/// a [`Bound`]. A transport that asks its [`TransportWaits`](crate::stream::transport::TransportWaits) for the end of each wait, as
/// `TimedSocket` does, then returns by the end of the bound, and [`resume`](Self::resume) tells
/// that from a timeout of its own. The driver does its work and makes the call again, which
/// has what was left of the transport's own timeout. A transport that does not ask waits as
/// long as it always does.
///
/// It works through all that lies between, if that passes a `WouldBlock` on as it is. The
/// bound is this thread's, and holds for every such transport that is used in the call, unless that
/// is done [`apart`](crate::stream::apart): a logger with a socket of its own has nothing of it.
///
/// ```
/// # #[cfg(feature = "socket")]
/// # fn main() -> std::io::Result<()> {
/// use std::{io::Read, net::{TcpListener, TcpStream}, sync::Arc, time::{Duration, Instant}};
/// use straumr_base::time::Deadline;
/// use straumr_host::{SystemClock, stream::{Bound, Operation}, socket::TimedSocket};
///
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// // No timeout is set, and the peer says nothing.
/// let mut socket = TimedSocket::new(TcpStream::connect(listener.local_addr()?)?)?;
/// let mut read = Operation::default();
/// let bound = Bound {
///     cutoff: straumr_base::time::Cutoff::after(Arc::new(SystemClock),Duration::from_millis(10)),
///     write: straumr_host::stream::WritePolicy::FinalAttempt,
///     transport: straumr_host::stream::TransportTimeout::Keep,
/// };
/// let error = read.within(Some(bound), || socket.read(&mut [0]))?.unwrap_err();
/// assert!(read.resume(&error));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "socket"))]
/// # fn main() {}
/// ```
#[derive(Default)]
pub struct Operation {
    cutoff: Option<Contained<Cutoff>>,
    call: Option<straumr_base::ids::WaitId>,
    /// For the next call. One read of TLS can be cut in both directions: it goes on with a read,
    /// and what it owes finds no room before that.
    saved: Vec<Kept>,
    /// What the latest call was given and no transport took. It counts if that call goes on.
    unused: Vec<Kept>,
}

impl fmt::Debug for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Operation").finish_non_exhaustive()
    }
}

/// The thread is at its end, in the destructor of a thread-local value, and there is nowhere left
/// to keep a [`Bound`]. The work was not done. Unlike what a transport says of itself this is
/// about the thread, and it says nothing of the stream.
///
/// As an I/O error it has this as its payload and is final to
/// [`after_read`](crate::stream::after_read) and [`after_write`](crate::stream::after_write): the
/// call cannot be made again here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NoWaitScope;

impl fmt::Display for NoWaitScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the thread ends and can bound no wait any more")
    }
}

impl std::error::Error for NoWaitScope
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for NoWaitScope {}

impl From<NoWaitScope> for io::Error {
    fn from(error: NoWaitScope) -> Self {
        Self::other(error)
    }
}

impl Operation {
    /// Does `work` within `bound`. All synchronous calls on this thread
    /// inherit enclosing bounds, but for what is done [`apart`](crate::stream::apart).
    ///
    /// # Errors
    ///
    /// Without a place for the bound, when the thread is nearly gone. `work` was not done then, and
    /// this is as it was. What `work` itself says of a stream is in the result of it.
    pub fn within<T>(
        &mut self,
        bound: Option<Bound>,
        work: impl FnOnce() -> T,
    ) -> Result<T, NoWaitScope> {
        /// Takes the bound away, after a panic too, and keeps what was not used.
        struct Ends<'a>(&'a mut Vec<Kept>);
        impl Drop for Ends<'_> {
            fn drop(&mut self) {
                let active = BOUNDS.try_with(Scopes::pop);
                if let Ok(Some(active)) = active {
                    *self.0 = active.saved;
                }
            }
        }
        let cutoff = bound.as_ref().map(|b| Contained::new(b.cutoff.clone()));
        // Distinguish calls even across nested scopes and threads without
        // allocating a fresh reference count for every successful read.
        let call = straumr_base::ids::WaitId::next();
        let bound = bound.map(Contained::new);
        // Nothing of this changes before there is a scope.
        let saved = &mut self.saved;
        let entered = BOUNDS.try_with(|all| {
            all.push(Active {
                bound,
                call,
                saved: std::mem::take(saved),
            });
        });
        entered.map_err(|_| NoWaitScope)?;
        (self.call, self.cutoff) = (None, cutoff);
        let ends = Ends(&mut self.unused);
        let done = work();
        drop(ends);
        self.call = Some(call);
        Ok(done)
    }

    /// Inspect an error of the latest attempt without changing its continuation.
    #[must_use]
    pub fn cut(&self, error: &io::Error) -> Option<Cut> {
        let mark = marked(error)?;
        if self.call? != mark.call {
            return None;
        }
        Some(if is::<News>(error) {
            Cut::OutputLost
        } else {
            Cut::BoundElapsed
        })
    }

    /// Resume a blocking operation. A projected deadline can pass on the
    /// stream clock while the caller's clock still has time left. Pause
    /// before retrying, without changing either deadline or delaying loss.
    pub fn resume_paced(&mut self, error: &io::Error) -> bool {
        // real-time: the clock that supplied the bound may stand still.
        self.resume_with(error, thread::sleep)
    }

    pub(super) fn resume_with(&mut self, error: &io::Error, pause: impl FnOnce(Duration)) -> bool {
        let Some(cut) = self.cut(error) else {
            return false;
        };
        self.select(error);
        if cut == Cut::BoundElapsed
            && let Some(end) = &self.cutoff
        {
            let left = end.left();
            if !left.is_zero() {
                pause(left.capped(super::transport::Pacing::SOCKET.length()));
            }
        }
        true
    }

    /// Select the continuation in this error once. A failed selection leaves
    /// any previously selected continuation intact.
    pub fn resume(&mut self, error: &io::Error) -> bool {
        if self.cut(error).is_none() {
            return false;
        }
        self.select(error);
        true
    }

    fn select(&mut self, error: &io::Error) {
        // Whatever the error is of took its own from there, so there is one of each.
        self.saved = std::mem::take(&mut self.unused);
        self.saved
            .extend(marked(error).and_then(|mark| mark.saved.clone()));
        self.call = None;
    }
}

/// A blocking stream that keeps to the [`Bound`]s of whoever drives it, or says that it does not
/// at the moment. A driver that could do without a read makes one only of such a stream.
///
/// While [`bounded`](Self::bounded) is true that is a promise for every read, write and flush,
/// whatever it does inside:
///
/// - It waits by [`TransportWaits::read`] and [`write`](crate::stream::transport::TransportWaits::write), or asks
///   [`TransportWaits::until`] before it waits, and returns by then, on a clock that goes on
///   together with the driver's. Interruptions do not keep it longer: it makes those calls
///   again itself, and gives up once the time is over.
/// - Want of room is [`TransportWaits::no_room`], and in [`without_waiting`] nothing waits.
///
/// A stream over another one, as TLS is, can promise that only if the one below does, whose
/// writes and flushes it may need for a read.
///
/// Nobody checks this. A stream that waits on in spite of it holds up the thread, for ever
/// if its peer is silent.
///
/// [`TransportWaits::read`]: crate::stream::transport::TransportWaits::read
/// [`TransportWaits::until`]: crate::stream::transport::TransportWaits::until
/// [`TransportWaits::no_room`]: crate::stream::transport::TransportWaits::no_room
/// [`without_waiting`]: crate::stream::without_waiting
pub trait BoundedIo: io::Read + io::Write {
    /// Whether the promise holds for the next call.
    fn bounded(&self) -> bool;
}
