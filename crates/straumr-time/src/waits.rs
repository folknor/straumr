use crate::Deadline;
use std::{
    cell::RefCell,
    fmt,
    io::{self, ErrorKind},
    sync::Arc,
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
}

struct Entry {
    /// It keeps its allocation, so nobody else has the same one.
    waits: Arc<()>,
    scope: Kind,
}

enum Kind {
    Still,
    /// A step of an [`exchange`], and what a read without input left for it.
    Exchange(Option<Silence>),
}

struct Silence {
    end: Deadline,
    watch: Box<dyn Watch>,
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
        io::Error::new(ErrorKind::WouldBlock, NoRoom(Arc::clone(&self.0)))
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

    /// For a read that found nothing while it was [suspended](Self::suspended), and
    /// would have waited until `end`. It lets an [`exchange`] wait in its place, for
    /// input and for room. `watch` is asked for only if there is one, and not if
    /// somebody around the exchange has suspended the waits as well.
    ///
    /// A transport that never says this still works in an exchange, which then ends once
    /// neither direction can go on, whatever the timeout of the read is.
    pub fn no_input(&self, end: Deadline, watch: impl FnOnce() -> Box<dyn Watch>) {
        // Only the outermost scope can wait: around it nobody minds.
        fn left<'a>(all: &'a mut [Entry], waits: &Arc<()>) -> Option<&'a mut Option<Silence>> {
            let entry = all.iter_mut().find(|one| Arc::ptr_eq(&one.waits, waits))?;
            match &mut entry.scope {
                Kind::Exchange(silence) => Some(silence),
                Kind::Still => None,
            }
        }
        let wanted = SUSPENDED.try_with(|all| left(&mut all.borrow_mut(), &self.0).is_some());
        if !wanted.unwrap_or(false) {
            return;
        }
        let mut silence = Silence {
            end,
            watch: watch(),
        };
        // The one from before is somebody else's, and is dropped outside of the borrow.
        let before = SUSPENDED.try_with(|all| {
            let mut all = all.borrow_mut();
            let left = left(&mut all, &self.0)?;
            if let Some(before) = left {
                silence.end = end.min(before.end);
            }
            left.replace(silence)
        });
        drop(before);
    }
}

struct NoRoom(Arc<()>);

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

fn mark(error: &io::Error) -> Option<&Arc<()>> {
    let NoRoom(waits) = error.get_ref()?.downcast_ref()?;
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
    scoped(mark(error)?, Kind::Still, work).map(|(done, _)| done)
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
    /// transport does not say how, see [`Waits::no_input`].
    NotNow,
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
    let Some(waits) = mark(error) else {
        return Exchanged::Unable;
    };
    let mut end = Deadline::NEVER;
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
            end = end.min(silence.end);
            watch = Some(silence.watch);
        }
        match made {
            Step::Done(done) => return Exchanged::Done(done),
            Step::Again => in_vain = 0,
            Step::Blocked if last || !found => return Exchanged::NotNow,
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
            waits.no_input(at(start, end), || {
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
        assert!(matches!(ended, Exchanged::NotNow));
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
        assert!(matches!(ended, Exchanged::NotNow));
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
            assert!(matches!(ended, Exchanged::NotNow));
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
        assert!(matches!(ended, Exchanged::NotNow));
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
                Exchanged::NotNow => assert_eq!(kind, ErrorKind::Interrupted),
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
            waits.no_input(Deadline::at(end), || Box::new(Immediate(Rc::clone(&now))));
            Step::<()>::Blocked
        });
        assert!(matches!(ended, Exchanged::NotNow));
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
}
