use crate::Deadline;
use std::{
    cell::RefCell,
    fmt,
    io::{self, ErrorKind},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// How long to leave a transport alone that says it is ready and is not. A wait that
/// took at least this long is one that waited.
pub const PACE: Duration = Duration::from_millis(10);

thread_local! {
    /// The transports that do not wait in this thread at the moment, one entry for
    /// each scope, the outermost first.
    static SUSPENDED: RefCell<Vec<Entry>> = const { RefCell::new(Vec::new()) };
    /// The bounds that hold in this thread at the moment, the outermost first.
    static BOUNDS: RefCell<Vec<Active>> = const { RefCell::new(Vec::new()) };
}

/// One count for all threads, since an error can get from one to another.
static LAST_MARK: AtomicU64 = AtomicU64::new(0);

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

/// Which use of a bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mark(u64);

/// The direction of a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    Read,
    /// A write or a flush.
    Write,
}

/// How long the calls of an [`Operation`] may wait, for a driver that has timers of its
/// own.
#[derive(Clone)]
pub struct Bound {
    /// The end, on `clock`. With [`Deadline::NEVER`] no call is ended, and only `alone`
    /// means something.
    pub end: Deadline,
    /// The clock of the driver. What is left is worked out when the transport is about to
    /// wait, and then counted on the transport's own clock.
    pub clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    /// Whether a write may try once more when it has waited until `end`. Without it none
    /// is begun once the transport has seen that `end` has passed.
    pub last_look: bool,
    /// Whether the timeouts of the transport itself are left out. A bound around this one
    /// still holds.
    pub alone: bool,
}

impl fmt::Debug for Bound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bound")
            .field("end", &self.end)
            .field("last_look", &self.last_look)
            .field("alone", &self.alone)
            .finish_non_exhaustive()
    }
}

/// The transport and the end that its own timeout gave a call.
type Kept = Option<(Arc<()>, Deadline)>;

struct Active {
    /// None if the call only goes on with what is kept.
    bound: Option<Bound>,
    mark: Mark,
    /// Of calls that this bound has ended, by direction.
    kept: [Kept; 2],
}

/// One read or one write of a driver, over as many calls of the transport as its timers
/// make of it.
///
/// A blocking call returns when the transport has waited long enough, and a driver may have
/// something to do before that, such as a Ping. It makes the call [within](Self::within)
/// a [`Bound`]. A transport that asks its [`Waits`] for the end of each wait, as
/// `TimedSocket` does, then returns by the end of the bound, and [`cut`](Self::cut) tells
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
/// use straumr_time::{Bound, Deadline, Operation, TimedSocket};
///
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// // No timeout is set, and the peer says nothing.
/// let mut socket = TimedSocket::new(TcpStream::connect(listener.local_addr()?)?)?;
/// let mut read = Operation::default();
/// let bound = Bound {
///     end: Deadline::after(Instant::now(), Duration::from_millis(10)),
///     clock: Arc::new(Instant::now),
///     last_look: true,
///     alone: false,
/// };
/// let error = read.within(Some(bound), || socket.read(&mut [0])).unwrap_err();
/// assert!(read.cut(&error));
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "socket"))]
/// # fn main() {}
/// ```
#[derive(Default)]
pub struct Operation {
    mark: Option<Mark>,
    kept: [Kept; 2],
    /// The last call was cut, and the next one goes on with it.
    goes_on: bool,
}

impl fmt::Debug for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Operation").finish_non_exhaustive()
    }
}

impl Operation {
    /// Does `work` within `bound`. Without one it is only done.
    pub fn within<T>(&mut self, bound: Option<Bound>, work: impl FnOnce() -> T) -> T {
        /// Takes the bound away, after a panic too.
        struct Ends;
        impl Drop for Ends {
            fn drop(&mut self) {
                let active = BOUNDS.try_with(|all| all.borrow_mut().pop());
                // The clock is somebody else's, and is dropped outside of the borrow.
                drop(active);
            }
        }
        let kept = std::mem::take(&mut self.kept);
        let goes_on = std::mem::take(&mut self.goes_on);
        self.mark = None;
        if bound.is_none() && !goes_on {
            return work();
        }
        let mark = Mark(LAST_MARK.fetch_add(1, Ordering::Relaxed));
        let active = Active {
            bound,
            mark,
            kept: if goes_on { kept } else { [None, None] },
        };
        if BOUNDS
            .try_with(|all| all.borrow_mut().push(active))
            .is_err()
        {
            // With the thread nearly gone there are no bounds any more.
            return work();
        }
        self.mark = Some(mark);
        let ends = Ends;
        let done = work();
        let kept = BOUNDS.try_with(|all| {
            let mut all = all.borrow_mut();
            all.last_mut()
                .map(|active| std::mem::take(&mut active.kept))
        });
        self.kept = kept.ok().flatten().unwrap_or_default();
        drop(ends);
        done
    }

    /// Whether the bound of the last call ended it, and not a timeout of the transport.
    /// `error` is what the call gave.
    pub fn cut(&mut self, error: &io::Error) -> bool {
        self.goes_on = self.mark.is_some() && marked(error) == self.mark;
        self.goes_on
    }
}

/// The end of one wait of a transport, from [`Waits::until`].
#[derive(Clone, Copy, Debug)]
pub struct Until {
    end: Deadline,
    own: Deadline,
    way: Way,
    last_look: bool,
    mark: Option<Mark>,
    /// The mark is that of an earlier call, so there is no end to remember.
    inherited: bool,
}

impl Until {
    /// On the clock of the transport.
    #[must_use]
    pub fn end(&self) -> Deadline {
        self.end
    }

    /// Whether a write that has waited until [`end`](Self::end) may try once more. If not,
    /// it begins nothing once it has seen that the end has passed.
    #[must_use]
    pub fn last_look(&self) -> bool {
        self.last_look
    }

    /// Whether the end is that of a [`Bound`], or the call goes on for one that a bound
    /// has ended.
    #[must_use]
    pub fn bounded(&self) -> bool {
        self.mark.is_some()
    }
}

/// The way to wait for a transport from outside of its calls, see
/// [`Waits::no_input`]. It is used on the thread it was made on, and not kept.
pub trait Watch {
    /// The time until `end` on the clock of the transport, as [`Deadline::left`].
    fn left(&self, end: Deadline) -> Duration {
        end.left(self.now())
    }

    /// Time on the transport clock. Override this and [`Self::pause`] together
    /// for virtual time, including waits without a deadline.
    fn now(&self) -> Instant {
        // real-time: for a transport that waits in the system. Any other says its own.
        Instant::now()
    }

    /// Lets time pass after repeated immediate wakeups without progress.
    fn pause(&self, length: Duration) {
        thread::sleep(length);
    }

    /// Waits until there may be input, or room for output that found none, or until
    /// `end`. It may always come back early, as after a signal: whoever waits tries both
    /// again. An error is final, except [`Interrupted`](ErrorKind::Interrupted), which is
    /// one more way to come back early.
    fn wait(&self, end: Deadline) -> io::Result<()>;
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
pub struct Waits(Arc<()>);

impl fmt::Debug for Waits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Waits(..)")
    }
}

impl Waits {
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

    /// Until when a call may wait whose own timeout ends at `own`. `now` is the clock of
    /// the transport. Every read, and every write or flush that waits, asks this first, so
    /// that it returns in time for the driver of an [`Operation`]. If the time then runs
    /// out, the error is that of [`no_room_by`](Self::no_room_by) or
    /// [`nothing_by`](Self::nothing_by).
    #[must_use]
    pub fn until(&self, way: Way, own: Deadline, now: impl Fn() -> Instant) -> Until {
        let mut until = Until {
            end: own,
            own,
            way,
            last_look: true,
            mark: None,
            inherited: false,
        };
        // Only the outermost scope counts, as for a wait in an exchange.
        let still = SUSPENDED.try_with(|all| {
            let all = all.borrow();
            match all
                .iter()
                .find(|one| Arc::ptr_eq(&one.waits, &self.0))?
                .scope
            {
                Kind::Still(mark) => Some(mark),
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
                let kept = &mut active.kept[way as usize];
                if let Some((_, own)) = kept.take_if(|(waits, _)| Arc::ptr_eq(waits, &self.0)) {
                    until.own = own;
                    until.end = own;
                }
            }
            all.len()
        });
        let mut first: Option<(Deadline, bool, Mark)> = None;
        for at in 0..bounds.unwrap_or(0) {
            // The clock is somebody else's, and is read outside of the borrow.
            let active = BOUNDS.try_with(|all| {
                let all = all.borrow();
                let active = all.get(at)?;
                Some((active.bound.clone()?, active.mark))
            });
            let Ok(Some((bound, mark))) = active else {
                continue;
            };
            if bound.alone {
                until.end = Deadline::NEVER;
            }
            // One without an end leaves no mark, since nothing can have ended by it.
            if bound.end == Deadline::NEVER {
                continue;
            }
            // In this order, so that the wait does not end before the bound does.
            let left = bound.end.left((bound.clock)());
            let end = Deadline::after(now(), left);
            if first.is_none_or(|(first, ..)| end < first) {
                first = Some((end, bound.last_look, mark));
            }
        }
        if let Some((end, last_look, mark)) = first
            && end < until.end
        {
            (until.end, until.last_look, until.mark) = (end, last_look, Some(mark));
        }
        until
    }

    /// [`no_room`](Self::no_room) of a write or a flush that has waited, or would have.
    #[must_use]
    pub fn no_room_by(&self, until: &Until) -> io::Error {
        self.keep(until);
        io::Error::new(
            ErrorKind::WouldBlock,
            NoRoom(Arc::clone(&self.0), until.mark),
        )
    }

    /// The [`WouldBlock`](ErrorKind::WouldBlock) of a read that has found nothing.
    #[must_use]
    pub fn nothing_by(&self, until: &Until) -> io::Error {
        self.keep(until);
        nothing(until.mark)
    }

    /// The next call goes on with the timeout of this one.
    fn keep(&self, until: &Until) {
        let Some(mark) = until.mark.filter(|_| !until.inherited) else {
            return;
        };
        let before = BOUNDS.try_with(|all| {
            let mut all = all.borrow_mut();
            let active = all.iter_mut().find(|active| active.mark == mark)?;
            active.kept[until.way as usize].replace((Arc::clone(&self.0), until.own))
        });
        drop(before);
    }

    /// For a read that found nothing while it was [suspended](Self::suspended), and
    /// would have waited until the end it was [given](Self::until). It lets an [`exchange`]
    /// wait in its place, for input and for room. `watch` is asked for only if there is
    /// one, and not if somebody around the exchange has suspended the waits as well.
    ///
    /// A transport that never says this still works in an exchange, which then ends once
    /// neither direction can go on, whatever the timeout of the read is.
    pub fn no_input(&self, until: &Until, watch: impl FnOnce() -> Box<dyn Watch>) {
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
        let mut silence = Silence {
            end: until.end,
            mark: until.mark,
            watch: watch(),
        };
        // The one from before is somebody else's, and is dropped outside of the borrow.
        let before = SUSPENDED.try_with(|all| {
            let mut all = all.borrow_mut();
            let left = left(&mut all, &self.0)?;
            if let Some(before) = left
                && before.end <= silence.end
            {
                (silence.end, silence.mark) = (before.end, before.mark);
            }
            left.replace(silence)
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

impl std::error::Error for NoRoom {}

/// The payload of a read that a bound has ended.
#[derive(Debug)]
pub(crate) struct Nothing(Mark);

impl fmt::Display for Nothing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("nothing has come in time")
    }
}

impl std::error::Error for Nothing {}

fn nothing(mark: Option<Mark>) -> io::Error {
    match mark {
        Some(mark) => io::Error::new(ErrorKind::WouldBlock, Nothing(mark)),
        None => ErrorKind::WouldBlock.into(),
    }
}

/// The payload of [`recalled`].
#[derive(Debug)]
pub(crate) struct Recalled;

impl fmt::Display for Recalled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the call was ended for whoever made it to look up")
    }
}

impl std::error::Error for Recalled {}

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
/// let error = straumr_time::recalled();
/// assert_eq!(error.kind(), ErrorKind::TimedOut);
/// assert!(straumr_time::is_recalled(&error));
/// assert!(!straumr_time::is_recalled(&ErrorKind::TimedOut.into()));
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

fn marked(error: &io::Error) -> Option<Mark> {
    let payload = error.get_ref()?;
    match payload.downcast_ref() {
        Some(NoRoom(_, mark)) => *mark,
        None => payload.downcast_ref().map(|Nothing(mark)| *mark),
    }
}

/// Takes the entry of its scope away, after a panic too.
struct Scope;

impl Drop for Scope {
    fn drop(&mut self) {
        // A watch is somebody else's, and is dropped outside of the borrow.
        let entry = SUSPENDED.try_with(|all| all.borrow_mut().pop());
        drop(entry);
    }
}

/// What `work` gives, and the silence that it left. None, with `work` not done, if there
/// are no scopes any more.
fn scoped<T>(
    waits: &Arc<()>,
    scope: Kind,
    work: impl FnOnce() -> T,
) -> Option<(T, Option<Silence>)> {
    let entry = Entry {
        waits: Arc::clone(waits),
        scope,
    };
    SUSPENDED
        .try_with(|all| all.borrow_mut().push(entry))
        .ok()?;
    let _scope = Scope;
    let done = work();
    let silence = SUSPENDED.try_with(|all| match all.borrow_mut().last_mut() {
        Some(Entry {
            scope: Kind::Exchange(silence),
            ..
        }) => silence.take(),
        _ => None,
    });
    Some((done, silence.ok().flatten()))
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
/// use straumr_time::{Waits, without_waiting};
///
/// /// It has no room, and nothing to read.
/// #[derive(Default)]
/// struct Stuck(Waits);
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
    scoped(transport(error)?, Kind::Still(marked(error)), work).map(|(done, _)| done)
}

/// What came of one step of an [`exchange`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step<T> {
    /// The exchange is over.
    Done(T),
    /// Something moved, or the step was cut short. The next one follows at once.
    Again,
    /// There is no input, and the output finds no room.
    Blocked,
}

/// How an [`exchange`] ended.
#[derive(Debug)]
pub enum Exchanged<T> {
    /// As the step said.
    Done(T),
    /// The time of the read has passed and the last look found no input, or nobody may
    /// wait here: because of a [`without_waiting`] around this, or because the
    /// transport does not say how, see [`Waits::no_input`]. The error is the `WouldBlock`
    /// of that read, and [`Operation::cut`] knows it if a bound was the first to end.
    NotNow(io::Error),
    /// The error is not from a transport that can do this. No step was made.
    Unable,
    /// The wait itself failed, for good.
    Failed(io::Error),
}

/// Goes on in both directions at once, with the transport that found no room and
/// said `error` of it. It is for a stream whose own output is stuck in the
/// middle of a message: a read that simply went on would not notice when there is room,
/// and the peer may say nothing until it has the rest.
///
/// Each `step` is made as in [`without_waiting`]. It offers some output, unless it is told
/// that this is the last look, and then reads. If both directions are blocked, this waits
/// between the steps, where no stream above the transport is in the way, until there may be
/// input or room. That lasts until the first of the ends that the reads of the transport
/// had when they found nothing. For reads with one timeout it is that of the first read,
/// and nothing that moves puts it off. Then comes one more step, the last look, which only
/// reads, so that nothing that came during a write is missed. It is made again if it
/// says [`Again`](Step::Again).
///
/// A step should do a bounded amount of work, since the time is looked at between the
/// steps. It has to leave the transport where it is.
///
/// ```
/// # #[cfg(feature = "socket")]
/// # fn main() -> std::io::Result<()> {
/// use std::{io::{self, Read, Write}, net::{TcpListener, TcpStream}, time::Duration};
/// use straumr_time::{Exchanged, Step, TimedSocket, exchange};
///
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// let mut socket = TimedSocket::new(TcpStream::connect(listener.local_addr()?)?)?;
/// let mut peer = listener.accept()?.0;
/// socket.set_write_timeout(Some(Duration::from_millis(20)));
/// let no_room = io::copy(&mut io::repeat(0), &mut socket).unwrap_err();
///
/// // No read timeout is set, and the peer says nothing. But it reads.
/// std::thread::spawn(move || io::copy(&mut peer, &mut io::sink()));
/// let end = exchange(&no_room, |last| {
///     if !last {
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
pub fn exchange<T>(error: &io::Error, mut step: impl FnMut(bool) -> Step<T>) -> Exchanged<T> {
    let Some(waits) = transport(error) else {
        return Exchanged::Unable;
    };
    let (mut end, mut mark) = (Deadline::NEVER, None);
    let mut last = false;
    // Also a step without a read, or whose read was cut short, is held to the end.
    let mut watch = None;
    // Waits in a row that ended at once and led nowhere.
    let mut in_vain = 0_u8;
    loop {
        let Some((made, silence)) = scoped(waits, Kind::Exchange(None), || step(last)) else {
            return Exchanged::Unable;
        };
        let found = silence.is_some();
        if let Some(silence) = silence {
            if silence.end < end {
                (end, mark) = (silence.end, silence.mark);
            }
            watch = Some(silence.watch);
        }
        match made {
            Step::Done(done) => return Exchanged::Done(done),
            Step::Again => in_vain = 0,
            Step::Blocked if last => return Exchanged::NotNow(nothing(mark)),
            Step::Blocked if !found => return Exchanged::NotNow(nothing(None)),
            Step::Blocked => {
                let left = || {
                    watch
                        .as_ref()
                        .map_or(Duration::MAX, |watch| watch.left(end))
                };
                if let Some(watch) = &watch {
                    if in_vain > 1 {
                        watch.pause(PACE.min(left()));
                    }
                    if left().is_zero() {
                        last = true;
                        continue;
                    }
                    let start = watch.now();
                    match watch.wait(end) {
                        Err(error) if error.kind() != ErrorKind::Interrupted => {
                            return Exchanged::Failed(error);
                        }
                        _ => {}
                    }
                    in_vain = if watch.now().saturating_duration_since(start) < PACE {
                        in_vain.saturating_add(1)
                    } else {
                        0
                    };
                }
            }
        }
        last |= watch
            .as_ref()
            .is_some_and(|watch| watch.left(end).is_zero());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        panic::{self, AssertUnwindSafe},
        rc::Rc,
    };

    #[test]
    fn scopes_nest_and_end_also_with_a_panic() {
        let (one, other) = (Waits::default(), Waits::default());
        let error = one.no_room();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
        assert!(!one.suspended());
        without_waiting(&error, || {
            assert!(one.suspended() && !other.suspended());
            // What is said meanwhile is good for the next one.
            without_waiting(&one.no_room(), || assert!(one.suspended())).unwrap();
            assert!(one.suspended(), "the inner scope ended the outer one");
            without_waiting(&other.no_room(), || {
                assert!(one.suspended() && other.suspended());
            })
            .unwrap();
            assert!(!other.suspended());
            let panicked = panic::catch_unwind(AssertUnwindSafe(|| {
                without_waiting(&error, || panic::resume_unwind(Box::new(()))).unwrap();
            }));
            assert!(panicked.is_err() && one.suspended());
        })
        .unwrap();
        assert!(!one.suspended());
    }

    /// An error that somebody has kept is no hold on the thread that has the stream.
    #[test]
    fn another_thread_goes_on_waiting() {
        let waits = Waits::default();
        without_waiting(&waits.no_room(), || {
            thread::scope(|scope| {
                let elsewhere = scope.spawn(|| waits.suspended());
                assert!(!elsewhere.join().unwrap());
            });
        })
        .unwrap();
    }

    #[test]
    fn only_the_error_itself_counts() {
        let error = io::Error::other(Waits::default().no_room());
        assert!(without_waiting(&error, || panic!("not done")).is_none());
    }

    /// A clock that every wait moves on by a second, and what became of the waits.
    #[derive(Default)]
    struct Fake {
        seconds: Rc<Cell<u32>>,
        fails: Option<ErrorKind>,
    }
    fn at(start: Instant, seconds: u32) -> Deadline {
        Deadline::at(start + Duration::from_secs(1) * seconds)
    }
    /// For a read without a bound.
    fn own(waits: &Waits, end: Deadline) -> Until {
        waits.until(Way::Read, end, || panic!("there is no bound"))
    }
    struct FakeWatch(Instant, Rc<Cell<u32>>, Option<ErrorKind>);
    impl Watch for FakeWatch {
        fn now(&self) -> Instant {
            self.0 + Duration::from_secs(1) * self.1.get()
        }
        fn pause(&self, _: Duration) {
            panic!("every wait took a second");
        }
        fn wait(&self, _: Deadline) -> io::Result<()> {
            self.1.set(self.1.get() + 1);
            self.2.map_or(Ok(()), |kind| Err(kind.into()))
        }
    }
    impl Fake {
        fn silent(&self, waits: &Waits, start: Instant, end: u32) {
            waits.no_input(&own(waits, at(start, end)), || {
                Box::new(FakeWatch(start, Rc::clone(&self.seconds), self.fails))
            });
        }
    }

    /// The end is that of the first read, however often the wait comes back early, and
    /// the last look comes after it. A look that was cut short is none.
    #[test]
    fn an_exchange_ends_with_the_first_read_and_a_last_look() {
        let (waits, fake, start) = (Waits::default(), Fake::default(), Instant::now());
        let mut looks = Vec::new();
        let ended = exchange(&waits.no_room(), |last| {
            assert!(waits.suspended());
            looks.push(last);
            fake.silent(&waits, start, fake.seconds.get() + 3);
            if looks.len() == 4 {
                return Step::Again;
            }
            Step::<()>::Blocked
        });
        assert!(matches!(ended, Exchanged::NotNow(_)));
        assert_eq!(looks, [false, false, false, true, true]);
        assert_eq!(fake.seconds.get(), 3);
        assert!(!waits.suspended());
    }

    /// Output that goes on byte by byte does not put the end off.
    #[test]
    fn progress_does_not_hide_the_end() {
        let (waits, fake, start) = (Waits::default(), Fake::default(), Instant::now());
        let mut steps = 0;
        let ended = exchange(&waits.no_room(), |last| {
            fake.silent(&waits, start, 2);
            if last {
                return Step::Blocked;
            }
            steps += 1;
            fake.seconds.set(steps);
            Step::<()>::Again
        });
        assert!(matches!(ended, Exchanged::NotNow(_)));
        assert_eq!(steps, 2);
    }

    #[test]
    fn nobody_waits_inside_of_a_scope_that_forbids_it() {
        let (waits, fake, start) = (Waits::default(), Fake::default(), Instant::now());
        let error = waits.no_room();
        let once = || {
            let mut steps = 0;
            let ended = exchange(&error, |last| {
                assert!(!last);
                steps += 1;
                fake.silent(&waits, start, 9);
                Step::<()>::Blocked
            });
            assert!(matches!(ended, Exchanged::NotNow(_)));
            assert_eq!((steps, fake.seconds.get()), (1, 0));
        };
        without_waiting(&error, once).unwrap();
        // The outer exchange waits for the inner one.
        let mut outer = 0;
        let ended = exchange(&error, |_| {
            outer += 1;
            if outer == 2 {
                return Step::Done(());
            }
            once();
            Step::Blocked
        });
        assert!(matches!(ended, Exchanged::Done(())));
        assert_eq!(fake.seconds.get(), 1);
        // A stream in between that suspends the waits, as TLS does, is no such scope.
        fake.seconds.set(0);
        let ended = exchange(&error, |last| {
            without_waiting(&error, || fake.silent(&waits, start, 2)).unwrap();
            if last { Step::Done(()) } else { Step::Blocked }
        });
        assert!(matches!(ended, Exchanged::Done(())));
        assert_eq!(fake.seconds.get(), 2);
    }

    #[test]
    fn an_exchange_needs_a_transport_that_takes_part() {
        let bare = ErrorKind::WouldBlock.into();
        let ended = exchange(&bare, |_| -> Step<()> { panic!("not done") });
        assert!(matches!(ended, Exchanged::Unable));
        // It can be suspended and does not say how to wait.
        let waits = Waits::default();
        let ended = exchange(&waits.no_room(), |_| Step::<()>::Blocked);
        assert!(matches!(ended, Exchanged::NotNow(_)));
        // A wait that fails is the end, and one that was interrupted is not.
        let start = Instant::now();
        for (kind, waited) in [(ErrorKind::OutOfMemory, 1), (ErrorKind::Interrupted, 3)] {
            let fake = Fake {
                fails: Some(kind),
                ..Fake::default()
            };
            let ended = exchange(&waits.no_room(), |_| {
                fake.silent(&waits, start, 3);
                Step::<()>::Blocked
            });
            match ended {
                Exchanged::Failed(error) => assert_eq!(error.kind(), ErrorKind::OutOfMemory),
                Exchanged::NotNow(_) => assert_eq!(kind, ErrorKind::Interrupted),
                ended => panic!("{ended:?}"),
            }
            assert_eq!(fake.seconds.get(), waited);
        }
    }

    #[test]
    fn waits_that_lead_nowhere_are_spaced_out() {
        let (waits, start) = (Waits::default(), Instant::now());
        struct Immediate(Rc<Cell<Instant>>);
        impl Watch for Immediate {
            fn now(&self) -> Instant {
                self.0.get()
            }
            fn pause(&self, length: Duration) {
                self.0.set(self.now() + length);
            }
            fn wait(&self, _: Deadline) -> io::Result<()> {
                Ok(())
            }
        }
        let now = Rc::new(Cell::new(start));
        let end = start + PACE * 3 + PACE / 2;
        let ended = exchange(&waits.no_room(), |_| {
            waits.no_input(&own(&waits, Deadline::at(end)), || {
                Box::new(Immediate(Rc::clone(&now)))
            });
            Step::<()>::Blocked
        });
        assert!(matches!(ended, Exchanged::NotNow(_)));
        assert_eq!(now.get(), end);
    }

    /// The end holds although no read of the later steps has said it.
    #[test]
    fn a_step_that_was_cut_short_is_held_to_the_end() {
        let (waits, fake, start) = (Waits::default(), Fake::default(), Instant::now());
        let mut steps = 0;
        let ended = exchange(&waits.no_room(), |last| {
            steps += 1;
            if last {
                return Step::Done(steps);
            }
            if steps == 1 {
                fake.silent(&waits, start, 2);
            }
            assert!(steps < 4, "the end is forgotten");
            fake.seconds.set(steps - 1);
            Step::Again
        });
        assert!(matches!(ended, Exchanged::Done(4)), "{ended:?}");
    }

    /// A transport on a clock of its own, whose every wait takes all of its time.
    struct Timed {
        waits: Waits,
        now: Rc<Cell<Instant>>,
        own: Duration,
    }
    impl Timed {
        fn read(&self) -> io::Error {
            let own = Deadline::after(self.now.get(), self.own);
            let until = self.waits.until(Way::Read, own, || self.now.get());
            self.now.set(until.end().instant().unwrap());
            self.waits.nothing_by(&until)
        }
    }
    fn bound(end: Instant) -> Bound {
        let begun = Instant::now();
        Bound {
            end: Deadline::at(end),
            clock: Arc::new(move || begun),
            last_look: true,
            alone: false,
        }
    }

    /// However often a bound cuts a read short, its own timeout is there once. After a
    /// call that was not cut it begins anew.
    #[test]
    fn a_read_that_is_cut_keeps_its_own_end() {
        let start = Instant::now();
        let timed = Timed {
            waits: Waits::default(),
            now: Rc::new(Cell::new(start)),
            own: PACE * 5,
        };
        let mut read = Operation::default();
        for _ in 0..2 {
            let begun = timed.now.get();
            for passed in [2, 4] {
                let error = read.within(Some(bound(Instant::now() + PACE * 2)), || timed.read());
                assert_eq!(error.kind(), ErrorKind::WouldBlock);
                assert!(read.cut(&error));
                assert!(timed.now.get() - begun >= PACE * passed - PACE / 2);
            }
            // Also if there is no bound any more.
            let error = read.within(None, || timed.read());
            assert!(!read.cut(&error));
            assert_eq!(timed.now.get(), begun + PACE * 5);
        }
        // An error of an earlier use is not this one's.
        let old = read.within(Some(bound(start)), || timed.read());
        let new = read.within(Some(bound(start)), || timed.read());
        assert!(!read.cut(&old) && read.cut(&new));
    }

    #[test]
    fn a_bound_can_leave_the_own_timeout_out() {
        let timed = Timed {
            waits: Waits::default(),
            now: Rc::new(Cell::new(Instant::now())),
            own: Duration::ZERO,
        };
        let begun = timed.now.get();
        let mut read = Operation::default();
        let mut alone = bound(Instant::now() + PACE);
        alone.alone = true;
        let error = read.within(Some(alone), || timed.read());
        assert!(read.cut(&error));
        assert!(timed.now.get() > begun);
        // Not that of a driver around it.
        let mut outer = Operation::default();
        let begun = timed.now.get();
        let error = outer.within(Some(bound(Instant::now())), || {
            let mut alone = bound(Instant::now() + PACE);
            alone.alone = true;
            let error = read.within(Some(alone), || timed.read());
            assert!(!read.cut(&error));
            error
        });
        assert!(outer.cut(&error));
        assert_eq!(timed.now.get(), begun);
    }

    /// It leaves the timeout of the transport out and ends nothing itself, so its driver is
    /// told of no end, whatever bound is around it or in it.
    #[test]
    fn a_bound_without_an_end_has_no_mark() {
        let (waits, start) = (Waits::default(), Instant::now());
        let own = Deadline::at(start + PACE * 5);
        let finite = |length: u32| Bound {
            end: Deadline::at(start + PACE * length),
            clock: Arc::new(move || start),
            last_look: true,
            alone: false,
        };
        let never = |alone| Bound {
            end: Deadline::NEVER,
            clock: Arc::new(|| panic!("there is nothing to ask it for")),
            last_look: false,
            alone,
        };
        let until = || waits.until(Way::Read, own, || start);
        let (mut outer, mut inner) = (Operation::default(), Operation::default());

        let alone = inner.within(Some(never(true)), until);
        assert_eq!(alone.end(), Deadline::NEVER);
        assert!(!alone.bounded() && alone.last_look());
        let ordinary = inner.within(Some(never(false)), until);
        assert_eq!(ordinary.end(), own);
        assert!(!ordinary.bounded());

        // One that ends counts, though the transport would have ended before it.
        let (around, error) = outer.within(Some(finite(9)), || {
            inner.within(Some(never(true)), || {
                let until = until();
                (until, waits.nothing_by(&until))
            })
        });
        assert!(around.bounded() && around.end() > own);
        assert!(outer.cut(&error) && !inner.cut(&error));
        let (mut outer, mut inner) = (Operation::default(), Operation::default());
        let (inside, error) = outer.within(Some(never(true)), || {
            inner.within(Some(finite(9)), || {
                let until = until();
                (until, waits.nothing_by(&until))
            })
        });
        assert!(inside.bounded() && inside.end() > own);
        assert!(!outer.cut(&error) && inner.cut(&error));
    }

    /// The driver of the inner one has a later end than the outer one's, and hears of a
    /// timeout. The outer one knows its own.
    #[test]
    fn the_bound_that_ends_first_is_told() {
        let timed = Timed {
            waits: Waits::default(),
            now: Rc::new(Cell::new(Instant::now())),
            own: PACE * 9,
        };
        let (mut outer, mut inner) = (Operation::default(), Operation::default());
        let now = Instant::now();
        let error = outer.within(Some(bound(now + PACE)), || {
            let error = inner.within(Some(bound(now + PACE * 5)), || timed.read());
            assert!(!inner.cut(&error));
            error
        });
        assert!(outer.cut(&error));
    }

    /// TLS finds no room in time, and looks for input because of that. What that read
    /// says is the doing of the same bound.
    #[test]
    fn a_read_for_want_of_room_has_the_mark_of_the_write() {
        let (waits, start) = (Waits::default(), Instant::now());
        let mut write = Operation::default();
        let read = |waits: &Waits| waits.until(Way::Read, Deadline::NEVER, || start);
        let error = write.within(Some(bound(start)), || {
            let until = waits.until(Way::Write, Deadline::NEVER, || start);
            let no_room = waits.no_room_by(&until);
            without_waiting(&no_room, || waits.nothing_by(&read(&waits))).unwrap()
        });
        assert!(write.cut(&error));
        // A write that ran into its own timeout leaves none.
        let mut write = Operation::default();
        let error = write.within(Some(bound(start + PACE * 9)), || {
            let until = waits.until(Way::Write, Deadline::at(start), || start);
            without_waiting(&waits.no_room_by(&until), || {
                waits.nothing_by(&read(&waits))
            })
            .unwrap()
        });
        assert!(!write.cut(&error));
    }

    /// The last step need not get as far as the transport.
    #[test]
    fn an_exchange_tells_which_end_it_was() {
        let (waits, fake, start) = (Waits::default(), Fake::default(), Instant::now());
        for (own, cut) in [(1, false), (3, true)] {
            fake.seconds.set(0);
            let mut read = Operation::default();
            let seconds = Rc::clone(&fake.seconds);
            let bound = bound(Instant::now() + Duration::from_secs(2));
            let ended = read.within(Some(bound), || {
                exchange(&waits.no_room(), |last| {
                    if !last {
                        let now = || start + Duration::from_secs(1) * seconds.get();
                        let until = waits.until(Way::Read, at(start, own), now);
                        waits.no_input(&until, || {
                            Box::new(FakeWatch(start, Rc::clone(&fake.seconds), None))
                        });
                        drop(waits.nothing_by(&until));
                    }
                    Step::<()>::Blocked
                })
            });
            let Exchanged::NotNow(error) = ended else {
                panic!("{ended:?}")
            };
            assert_eq!(read.cut(&error), cut);
        }
    }
}
