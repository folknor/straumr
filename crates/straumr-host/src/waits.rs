mod exchange;
mod plan;
mod scope;
pub use exchange::{Exchanged, Step, exchange};
use scope::scoped;
use std::{
    cell::RefCell,
    fmt,
    io::{self, ErrorKind},
    sync::Arc,
    thread,
    time::Duration,
};
use straumr_base::time::{Clock, Cutoff, Deadline};

/// How long to leave a transport alone that says it is ready and is not. A wait that
/// took at least this long is one that waited.
pub const PACE: Duration = crate::tuning::PACE;

/// One turn of immediate attempts. Polling drivers charge every call.
/// Blocking drivers charge consecutive interruptions and reset on progress
/// or on an answer such as "not now". A wait is no attempt and costs nothing.
#[derive(Debug)]
pub struct Budget(usize);

impl Default for Budget {
    fn default() -> Self {
        Self(Self::LIMIT)
    }
}

impl Budget {
    /// Attempts permitted in a fresh turn.
    pub const LIMIT: usize = crate::tuning::ATTEMPTS;

    /// Reserve one attempt before polling.
    #[must_use]
    pub fn spend(&mut self) -> bool {
        if self.0 == 0 {
            return false;
        }
        self.0 -= 1;
        true
    }

    /// Charge a completed inconclusive attempt before retrying.
    pub fn retry(&mut self) -> io::Result<()> {
        if self.spend() && self.0 > 0 {
            Ok(())
        } else {
            Err(deferred())
        }
    }

    /// Pass interruptions to the driver until it must give control back.
    pub fn observe<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        if result
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::Interrupted)
        {
            self.retry()?;
        } else {
            *self = Self::default();
        }
        result
    }
}

/// Tells a transport that says it is ready and is not. One wait proves nothing, since another
/// reader can be faster. But the second in a row that ended at once and led nowhere has whoever
/// waits leave the transport alone for a while, or the thread would spin.
///
/// It only counts. Whoever has it keeps the time, and pauses for no longer than it may wait.
#[derive(Debug)]
pub struct Vain {
    /// A wait that took so long is one that waited.
    pace: Duration,
    /// The last wait said at once that the transport is ready, and no attempt has shown yet
    /// whether that is so.
    at_once: bool,
    in_a_row: u32,
}

impl Vain {
    #[must_use]
    pub const fn new(pace: Duration) -> Self {
        Self {
            pace,
            at_once: false,
            in_a_row: 0,
        }
    }

    /// A wait has ended after so long. `ready` says why: the transport said something, or it
    /// has failed in a way that the next attempt is to find out about. Otherwise nothing but time
    /// has passed, which is no lie, however short the wait was. One that was interrupted is
    /// neither, and is not told here.
    pub fn waited(&mut self, ready: bool, took: Duration) {
        self.at_once = ready && took < self.pace;
        if !self.at_once {
            self.in_a_row = 0;
        }
    }

    /// An attempt came to nothing. Whether to pause before anything else. That is asked for once
    /// at most for each wait, so whoever makes another attempt after the pause gets to wait then.
    #[must_use]
    pub fn failed(&mut self) -> bool {
        self.failed_after(u32::from(crate::tuning::MISSES - 1))
    }

    /// As [failed](Self::failed), allowing extra immediate attempts where
    /// a transport can make progress invisible to its caller.
    #[must_use]
    pub fn failed_after(&mut self, permitted: u32) -> bool {
        if !std::mem::take(&mut self.at_once) {
            return false;
        }
        self.in_a_row = self.in_a_row.saturating_add(1);
        self.in_a_row > permitted
    }

    /// Something went through.
    pub fn moved(&mut self) {
        *self = Self::new(self.pace);
    }
}

thread_local! {
    /// The transports that do not wait in this thread at the moment, one entry for
    /// each scope, the outermost first.
    static SUSPENDED: RefCell<Vec<Entry>> = const { RefCell::new(Vec::new()) };
    /// The bounds that hold in this thread at the moment, the outermost first.
    static BOUNDS: RefCell<Vec<Active>> = const { RefCell::new(Vec::new()) };
}

struct Entry {
    /// It keeps its allocation, so nobody else has the same one.
    waits: Arc<()>,
    scope: Kind,
}

enum Kind {
    /// With the mark of the error that it was begun for.
    Still(Option<Mark>),
    /// A step of an [`exchange`], and what a read without input left for it.
    Exchange(Option<Silence>),
}

struct Silence {
    end: Deadline,
    /// Of the bound whose end that is.
    mark: Option<Mark>,
    watch: Box<dyn Watch>,
}

impl Silence {
    // Keep the newest watch, with the first end and its mark even on a tie.
    fn merge(mut self, into: &mut Option<Self>) -> Option<Self> {
        if let Some(before) = into
            && before.end <= self.end
        {
            (self.end, self.mark) = (before.end, before.mark.clone());
        }
        into.replace(self)
    }
}

/// The exact call and transport that produced an error. A suspended read
/// inherits the write's continuation, even when returned through another layer.
#[derive(Clone, Debug)]
pub(crate) struct Mark {
    call: straumr_base::ids::WaitId,
    saved: Option<Kept>,
}

/// The ends that a call of one transport in one direction had when it was cut.
#[derive(Clone, Debug)]
struct Kept {
    transport: Arc<()>,
    way: Way,
    own: Own,
}

/// Why an operation can continue with the time remaining on its original call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    BoundElapsed,
    OutputLost,
}

/// The direction of a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    Read,
    /// A write or a flush.
    Write,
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
struct Own {
    /// By the timeout that is set on the transport.
    timeout: Deadline,
    /// By the deadline that the call was given.
    given: Deadline,
}

impl Own {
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

    fn end(self) -> Deadline {
        self.timeout
            .earlier(self.given)
            .expect("one transport clock")
    }
}

struct Active {
    /// None if the call only goes on with what is kept.
    bound: Option<Bound>,
    call: straumr_base::ids::WaitId,
    /// Of the call that this one goes on with, each until the transport takes it.
    saved: Vec<Kept>,
}

/// One read or one write of a driver, over as many calls of the transport as its timers
/// make of it.
///
/// A blocking call returns when the transport has waited long enough, and a driver may have
/// something to do before that, such as a Ping. It makes the call [within](Self::within)
/// a [`Bound`]. A transport that asks its [`TransportWaits`] for the end of each wait, as
/// `TimedSocket` does, then returns by the end of the bound, and [`resume`](Self::resume) tells
/// that from a timeout of its own. The driver does its work and makes the call again, which
/// has what was left of the transport's own timeout. A transport that does not ask waits as
/// long as it always does.
///
/// It works through all that lies between, if that passes a `WouldBlock` on as it is. The
/// bound is this thread's, and holds for every such transport that is used in the call.
///
/// ```
/// # #[cfg(feature = "socket")]
/// # fn main() -> std::io::Result<()> {
/// use std::{io::Read, net::{TcpListener, TcpStream}, sync::Arc, time::{Duration, Instant}};
/// use straumr_base::time::Deadline;
/// use straumr_host::{Bound, Operation, SystemClock, TimedSocket};
///
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// // No timeout is set, and the peer says nothing.
/// let mut socket = TimedSocket::new(TcpStream::connect(listener.local_addr()?)?)?;
/// let mut read = Operation::default();
/// let bound = Bound {
///     cutoff: straumr_base::time::Cutoff::after(Arc::new(SystemClock),Duration::from_millis(10)),
///     write: straumr_host::WritePolicy::FinalAttempt,
///     transport: straumr_host::TransportTimeout::Keep,
/// };
/// let error = read.within_io(Some(bound), || socket.read(&mut [0])).unwrap_err();
/// assert!(read.resume(&error));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "socket"))]
/// # fn main() {}
/// ```
#[derive(Default)]
pub struct Operation {
    cutoff: Option<Cutoff>,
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

impl Operation {
    /// As [`within`](Self::within), with an I/O result from the transport.
    pub fn within_io<T>(
        &mut self,
        bound: Option<Bound>,
        work: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        self.within(bound, work)?
    }

    /// Does `work` within `bound`. All synchronous calls on this thread
    /// inherit enclosing bounds, including those inside [`crate::apart`].
    /// During thread teardown the scope can be unavailable. Then this
    /// returns an error without invoking `work`.
    pub fn within<T>(&mut self, bound: Option<Bound>, work: impl FnOnce() -> T) -> io::Result<T> {
        /// Takes the bound away, after a panic too, and keeps what was not used.
        struct Ends<'a>(&'a mut Vec<Kept>);
        impl Drop for Ends<'_> {
            fn drop(&mut self) {
                let active = BOUNDS.try_with(|all| all.borrow_mut().pop());
                // The clock is somebody else's, and is dropped outside of the borrow.
                if let Ok(Some(mut active)) = active {
                    *self.0 = std::mem::take(&mut active.saved);
                }
            }
        }
        self.call = None;
        self.cutoff = bound.as_ref().map(|b| b.cutoff.clone());
        // Distinguish calls even across nested scopes and threads without
        // allocating a fresh reference count for every successful read.
        let call = straumr_base::ids::WaitId::next();
        let active = Active {
            bound,
            call,
            saved: std::mem::take(&mut self.saved),
        };
        if BOUNDS
            .try_with(|all| all.borrow_mut().push(active))
            .is_err()
        {
            return Err(io::Error::other("thread wait scope unavailable"));
        }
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
        Some(if crate::is_news_of_loss(error) {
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

    fn resume_with(&mut self, error: &io::Error, pause: impl FnOnce(Duration)) -> bool {
        let Some(cut) = self.cut(error) else {
            return false;
        };
        self.select(error);
        if cut == Cut::BoundElapsed
            && let Some(end) = &self.cutoff
        {
            let left = end.left();
            if !left.is_zero() {
                pause(left.capped(PACE));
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

/// What the sample immediately before an I/O attempt permits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opportunity {
    Barred,
    AttemptOnly,
    AttemptAndWait,
}

impl Opportunity {
    /// A hard barrier takes precedence over the ordinary last look.
    /// Unrelated limits cannot authorize an attempt.
    pub fn at(
        now: straumr_base::time::Reading,
        end: Deadline,
        bar: Deadline,
        may_wait: bool,
    ) -> Option<Self> {
        let (barred, expired) = (bar.passed(now)?, end.passed(now)?);
        Some(if barred {
            Self::Barred
        } else if !may_wait || expired {
            Self::AttemptOnly
        } else {
            Self::AttemptAndWait
        })
    }
}

/// The end of one wait of a transport, from [`TransportWaits::until`].
#[derive(Clone, Debug)]
pub struct Until {
    transport: Arc<()>,
    end: Deadline,
    own: Own,
    way: Way,
    bar: Deadline,
    mark: Option<Mark>,
    /// The mark is that of an earlier call, so there is no end to remember.
    inherited: bool,
}

impl Until {
    fn marked(&self, call: straumr_base::ids::WaitId) -> Mark {
        Mark {
            call,
            saved: Some(Kept {
                transport: Arc::clone(&self.transport),
                way: self.way,
                own: self.own,
            }),
        }
    }

    /// The direction for which this plan was made.
    #[must_use]
    pub fn way(&self) -> Way {
        self.way
    }

    fn check(&self, waits: &TransportWaits, way: Way) {
        assert!(
            self.way == way && Arc::ptr_eq(&self.transport, &waits.0),
            "a wait belongs to one transport and direction"
        );
    }

    /// On the clock of the transport.
    #[must_use]
    pub fn end(&self) -> Deadline {
        self.end
    }

    /// A write, a flush or the end of the output begins nothing once it has seen that this
    /// has passed, on the clock of the transport. Until then it may try once more when it has
    /// waited until [`end`](Self::end). It is the first end of the bounds without a
    /// [`WritePolicy::FinalAttempt`], and never before `end`. It can matter although
    /// something else ended the wait, if the thread was held up behind that.
    ///
    /// A read looks once more in any case. So does a call that may not wait now, see
    /// [`without_waiting`], which asks for no bounds.
    #[must_use]
    pub fn bar(&self) -> Deadline {
        self.bar
    }

    /// Whether the end is that of a [`Bound`], or the call goes on for one that a bound
    /// has ended. It says what ended the wait, and not what may have forbidden a last try.
    #[must_use]
    pub fn bounded(&self) -> bool {
        self.mark.is_some()
    }
}

/// The way to wait for a transport from outside of its calls, see
/// [`TransportWaits::no_input`]. It is used on the thread it was made on, and not kept.
pub trait Watch {
    /// The time until `end` on the clock of the transport, as [`Deadline::left`].
    fn left(&self, end: Deadline) -> straumr_base::time::Remaining {
        end.left(self.now()).expect("one timer clock")
    }

    /// Time on the transport clock. Override this and [`Self::pause`] together
    /// for virtual time, including waits without a deadline.
    fn now(&self) -> straumr_base::time::Reading {
        // real-time: for a transport that waits in the system. Any other says its own.
        straumr_base::time::Reading::system()
    }

    /// Lets time pass after repeated immediate wakeups without progress. It may take less than
    /// `length`, for a transport that has something else to look at.
    fn pause(&self, length: Duration) {
        // real-time: as `now`.
        thread::sleep(length);
    }

    /// Waits until there may be input, or room for output that found none, or until
    /// `end`. True says that there may be some, and false that nothing but time has passed. It
    /// may come back before `end` with that, after a while of its own choice, and whoever waits
    /// tries both again. False without a wait makes the thread spin. An error is final, except
    /// [`Interrupted`](ErrorKind::Interrupted), which is one more way to come back early.
    fn wait(&self, end: Deadline) -> io::Result<bool>;
}

/// The waits of one blocking transport, for whoever makes such a transport. With it a
/// driver above can look for input although its output has no room, see
/// [`without_waiting`]. `TimedSocket` has one.
///
/// Every write and flush that finds no room, and can be made again, gives
/// [`no_room`](Self::no_room), also while the waits are
/// [suspended](Self::suspended). What that promises, and what it asks of a stream on
/// the way, is said at [`without_waiting`].
#[derive(Default)]
pub struct TransportWaits(Arc<()>);

impl fmt::Debug for TransportWaits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TransportWaits(..)")
    }
}

impl TransportWaits {
    /// The [`WouldBlock`](ErrorKind::WouldBlock) of a write or a flush.
    #[must_use]
    pub fn no_room(&self) -> io::Error {
        io::Error::new(ErrorKind::WouldBlock, NoRoom(Arc::clone(&self.0), None))
    }

    /// Whether no call may wait now. One that would says `WouldBlock` at once, after a
    /// real attempt.
    #[must_use]
    pub fn suspended(&self) -> bool {
        // With the thread nearly gone nobody is inside a scope any more.
        SUSPENDED
            .try_with(|all| {
                all.borrow()
                    .iter()
                    .any(|one| Arc::ptr_eq(&one.waits, &self.0))
            })
            .unwrap_or(false)
    }

    /// Until when a call may wait whose own timeout ends at `own`. `clock` is that of
    /// the transport. Every read, and every write or flush that waits, asks this first, so
    /// that it returns in time for the driver of an [`Operation`]. If the time then runs
    /// out, the error is that of [`no_room_by`](Self::no_room_by) or
    /// [`nothing_by`](Self::nothing_by).
    #[must_use]
    pub fn until(&self, way: Way, own: Deadline, clock: &Arc<dyn Clock>) -> Until {
        let own = Own {
            timeout: own,
            given: Deadline::Never,
        };
        self.until_by(way, own, clock)
    }

    /// As [`until`](Self::until) for a call that has its deadline from whoever makes it. A
    /// write begins nothing after that.
    #[cfg(any(feature = "socket", test))]
    pub(crate) fn until_given(&self, way: Way, given: Deadline, clock: &Arc<dyn Clock>) -> Until {
        let own = Own {
            timeout: Deadline::Never,
            given,
        };
        self.until_by(way, own, clock)
    }

    fn until_by(&self, way: Way, own: Own, clock: &Arc<dyn Clock>) -> Until {
        own.end().check(clock.as_ref());
        let mut until = Until {
            transport: std::sync::Arc::clone(&self.0),
            end: own.end(),
            own,
            way,
            bar: own.given,
            mark: None,
            inherited: false,
        };
        // Only the outermost scope counts, as for a wait in an exchange.
        let still = SUSPENDED.try_with(|all| {
            let all = all.borrow();
            match &all
                .iter()
                .find(|one| Arc::ptr_eq(&one.waits, &self.0))?
                .scope
            {
                Kind::Still(mark) => Some(mark.clone()),
                Kind::Exchange(_) => None,
            }
        });
        if let Ok(Some(mark)) = still {
            until.mark = mark;
            until.inherited = true;
            return until;
        }
        let bounds = BOUNDS.try_with(|all| {
            let mut all = all.borrow_mut();
            for active in all.iter_mut() {
                active.saved.retain(|kept| {
                    let taken = kept.way == way && Arc::ptr_eq(&kept.transport, &self.0);
                    if taken {
                        until.own = until.own.min(kept.own);
                    }
                    !taken
                });
            }
            all.len()
        });
        let mut plan = plan::Plan::new(until);
        for at in 0..bounds.unwrap_or(0) {
            // Projection can call a foreign clock. No borrow spans that call.
            let active = BOUNDS.try_with(|all| {
                let all = all.borrow();
                let active = all.get(at)?;
                Some((active.bound.clone()?, active.call))
            });
            if let Ok(Some((bound, mark))) = active {
                let end = bound.cutoff.project(clock).end();
                plan.add(end, mark, bound.transport, bound.write);
            }
        }
        plan.finish()
    }

    /// [`no_room`](Self::no_room) of a write or a flush that has waited, or would have.
    ///
    /// # Panics
    /// The transport and direction of an [`Until`] are chosen at runtime.
    /// A read or another socket's wait cannot report a write failure here.
    #[must_use]
    pub fn no_room_by(&self, until: &Until) -> io::Error {
        until.check(self, Way::Write);
        io::Error::new(
            ErrorKind::WouldBlock,
            NoRoom(Arc::clone(&self.0), until.mark.clone()),
        )
    }

    /// The [`WouldBlock`](ErrorKind::WouldBlock) of a read that has found nothing.
    #[must_use]
    pub fn nothing_by(&self, until: &Until) -> io::Error {
        until.check(self, Way::Read);
        nothing(until.mark.clone())
    }

    /// [`news_of_loss`](crate::news_of_loss) for a transport whose read may have waited, with
    /// an asynchronous stream inside for one. The next call goes on with the timeout of this one.
    #[must_use]
    pub fn news_of_loss(&self, until: &Until) -> Option<io::Error> {
        until.check(self, Way::Read);
        if !crate::loss::is_news() {
            return None;
        }
        let mark = BOUNDS.try_with(|all| {
            let all = all.borrow();
            let active = all.last().filter(|_| !until.inherited)?;
            Some(until.marked(active.call))
        });
        Some(news(mark.ok().flatten()))
    }

    /// For a read that found nothing while it was [suspended](Self::suspended), and
    /// would have waited until the end it was [given](Self::until). It lets an [`exchange`]
    /// wait in its place, for input and for room. `watch` is asked for only if there is
    /// one, and not if somebody around the exchange has suspended the waits as well.
    ///
    /// A transport that never says this still works in an exchange, which then ends once
    /// neither direction can go on, whatever the timeout of the read is.
    pub fn no_input(&self, until: &Until, watch: impl FnOnce() -> Box<dyn Watch>) {
        until.check(self, Way::Read);
        // Only the outermost scope can wait: around it nobody minds.
        fn left<'a>(all: &'a mut [Entry], waits: &Arc<()>) -> Option<&'a mut Option<Silence>> {
            let entry = all.iter_mut().find(|one| Arc::ptr_eq(&one.waits, waits))?;
            match &mut entry.scope {
                Kind::Exchange(silence) => Some(silence),
                Kind::Still(_) => None,
            }
        }
        let wanted = SUSPENDED.try_with(|all| left(&mut all.borrow_mut(), &self.0).is_some());
        if !wanted.unwrap_or(false) {
            return;
        }
        let silence = Silence {
            end: until.end,
            mark: until.mark.clone(),
            watch: watch(),
        };
        // The one from before is somebody else's, and is dropped outside of the borrow.
        let before = SUSPENDED.try_with(|all| {
            let mut all = all.borrow_mut();
            let left = left(&mut all, &self.0)?;
            silence.merge(left)
        });
        drop(before);
    }
}

pub(crate) struct NoRoom(Arc<()>, Option<Mark>);

impl fmt::Display for NoRoom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("there was no room to write in time")
    }
}

impl fmt::Debug for NoRoom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoRoom")
    }
}

impl std::error::Error for NoRoom where Self: Send + Sync + 'static {}

/// The payload of a read that a bound has ended.
#[derive(Debug)]
pub(crate) struct Nothing(Mark);

impl fmt::Display for Nothing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("nothing has come in time")
    }
}

impl std::error::Error for Nothing where Self: Send + Sync + 'static {}

fn nothing(mark: Option<Mark>) -> io::Error {
    match mark {
        Some(mark) => io::Error::new(ErrorKind::WouldBlock, Nothing(mark)),
        None => ErrorKind::WouldBlock.into(),
    }
}

/// The payload of [`news_of_loss`](crate::news_of_loss).
#[derive(Debug)]
pub(crate) struct News(Option<Mark>);

impl fmt::Display for News {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the read was given up to tell that output was lost")
    }
}

impl std::error::Error for News where Self: Send + Sync + 'static {}

pub(crate) fn news(mark: Option<Mark>) -> io::Error {
    io::Error::new(ErrorKind::WouldBlock, News(mark))
}

/// A blocking stream that keeps to the [`Bound`]s of whoever drives it, or says that it does not
/// at the moment. A driver that could do without a read makes one only of such a stream.
///
/// While [`bounded`](Self::bounded) is true that is a promise for every read, write and flush,
/// whatever it does inside:
///
/// - It asks [`TransportWaits::until`] before it waits, and returns by then, on a clock that goes on
///   together with the driver's. Interruptions do not keep it longer: it makes those calls
///   again itself, and gives up once the time is over.
/// - Want of room is [`TransportWaits::no_room`], and in [`without_waiting`] nothing waits.
///
/// A stream over another one, as TLS is, can promise that only if the one below does, whose
/// writes and flushes it may need for a read.
///
/// Nobody checks this. A stream that waits on in spite of it holds up the thread, for ever
/// if its peer is silent.
pub trait BoundedIo: io::Read + io::Write {
    /// Whether the promise holds for the next call.
    fn bounded(&self) -> bool;
}

#[derive(Debug)]
pub(crate) struct Deferred;

impl fmt::Display for Deferred {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("all attempts were interrupted or deferred")
    }
}

impl std::error::Error for Deferred where Self: Send + Sync + 'static {}

/// A bounded series of attempts ended without establishing readiness.
/// Return control to the caller. It can resume the operation on a later
/// turn. Using `Other` prevents automatic retries by `read_exact` and friends.
#[must_use]
pub fn deferred() -> io::Error {
    io::Error::other(Deferred)
}

/// Whether this is the direct result of [`deferred`].
///
/// ```
/// use straumr_host::{deferred, is_deferred};
/// assert!(is_deferred(&deferred()));
/// assert!(!is_deferred(&std::io::ErrorKind::Other.into()));
/// ```
#[must_use]
pub fn is_deferred(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Deferred>)
}

/// The payload of [`recalled`].
#[derive(Debug)]
pub(crate) struct Recalled;

impl fmt::Display for Recalled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the call was ended for whoever made it to look up")
    }
}

impl std::error::Error for Recalled where Self: Send + Sync + 'static {}

/// The [`TimedOut`](ErrorKind::TimedOut) of a read that a transport ends early for a reason of
/// its own, such as a server that stops. The stream is as usable as before, and the call can be
/// made again.
///
/// Unlike a timeout it says nothing about the peer: there may be input that nobody has looked
/// for. So a driver that judges the silence of its peer must not take it for that. It returns to
/// its caller at once, out of an [`exchange`] too, whose step is then [`Done`](Step::Done). A
/// transport may say it once only, so whoever swallows it takes the news from the application.
///
/// ```
/// use std::io::ErrorKind;
///
/// let error = straumr_host::recalled();
/// assert_eq!(error.kind(), ErrorKind::TimedOut);
/// assert!(straumr_host::is_recalled(&error));
/// assert!(!straumr_host::is_recalled(&ErrorKind::TimedOut.into()));
/// ```
#[must_use]
pub fn recalled() -> io::Error {
    io::Error::new(ErrorKind::TimedOut, Recalled)
}

/// Whether `error` is a [`recalled`] one itself. One that is the cause of another error does not
/// count.
#[must_use]
pub fn is_recalled(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Recalled>)
}

fn marked(error: &io::Error) -> Option<&Mark> {
    let payload = error.get_ref()?;
    match payload.downcast_ref() {
        Some(NoRoom(_, mark)) => mark.as_ref(),
        None => match payload.downcast_ref() {
            Some(News(mark)) => mark.as_ref(),
            None => payload.downcast_ref().map(|Nothing(mark)| mark),
        },
    }
}

fn transport(error: &io::Error) -> Option<&Arc<()>> {
    let NoRoom(waits, _) = error.get_ref()?.downcast_ref()?;
    Some(waits)
}

/// Does `work` while the transport that found no room, and said `error` of it, does not
/// wait in this thread. None, with `work` not done, if the error is not from a transport
/// that can do that.
///
/// It is for a stream that sends what it owes before it reads, as TLS does. If there is
/// no room for that, a read that simply went on could wait for ever for a peer that itself
/// waits for the rest. And to return the timeout would say that nothing had come, though
/// nobody looked. In here the stream can look: what has come is read, and `WouldBlock`
/// then means that there is no more.
///
/// It works through all that lies between, such as a second TLS stream. In return, a
/// stream that passes such an error on as its own promises three things for as long as the
/// waits are suspended. Its calls wait nowhere, so whatever they wait for otherwise is that
/// transport. Its read looks for input even if it has output that finds no room, and
/// says `WouldBlock` only once it has found none. And it passes the error on from every write
/// and flush that finds no room, since a stream above looks for input only then. A stream that
/// does not do all this has to give a bare `WouldBlock` in place of the error, always.
///
/// The scope is this thread's. While the thread ends, in the destructor of a thread-local
/// value, there may be no scopes any more, and this is None then too.
///
/// ```
/// use std::io::{self, ErrorKind, Read, Write};
/// use straumr_host::{TransportWaits, without_waiting};
///
/// /// It has no room, and nothing to read.
/// #[derive(Default)]
/// struct Stuck(TransportWaits);
/// impl Write for Stuck {
///     fn write(&mut self, _: &[u8]) -> io::Result<usize> {
///         Err(self.0.no_room())
///     }
///     fn flush(&mut self) -> io::Result<()> {
///         Ok(())
///     }
/// }
/// impl Read for Stuck {
///     fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
///         if self.0.suspended() {
///             return Err(ErrorKind::WouldBlock.into());
///         }
///         panic!("this would wait")
///     }
/// }
///
/// let mut stream = Stuck::default();
/// let no_room = stream.write(b"x").unwrap_err();
/// let read = without_waiting(&no_room, || stream.read(&mut [0])).unwrap();
/// assert_eq!(read.unwrap_err().kind(), ErrorKind::WouldBlock);
/// assert!(without_waiting(&ErrorKind::WouldBlock.into(), || ()).is_none());
/// ```
pub fn without_waiting<T>(error: &io::Error, work: impl FnOnce() -> T) -> Option<T> {
    scoped(transport(error)?, Kind::Still(marked(error).cloned()), work).map(|(done, _)| done)
}

/// For a blocking stream that has [said](crate::say_loss) a loss and would now wait for input: what to
/// return in place of that, if the caller reads only [until a loss](crate::read_until_loss). It is a
/// [`WouldBlock`](io::ErrorKind::WouldBlock) that [`is_news_of_loss`] knows, so every layer in
/// between hands it on, and the read can be made again. What was read is never given up for it.
///
/// A transport that has waited gives [`TransportWaits::news_of_loss`](crate::TransportWaits::news_of_loss),
/// so that the timeout of the read goes on.
#[must_use]
pub fn news_of_loss() -> Option<io::Error> {
    crate::loss::is_news().then(|| news(None))
}

/// Whether a read was given up only to tell of a loss. It says nothing about the input, nor that
/// any time has passed.
#[must_use]
pub fn is_news_of_loss(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<crate::waits::News>)
}

#[cfg(test)]
mod tests;
