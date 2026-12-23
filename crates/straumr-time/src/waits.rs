use std::{
    cell::RefCell,
    fmt,
    io::{self, ErrorKind},
    sync::Arc,
};

thread_local! {
    /// The transports that do not wait in this thread at the moment, one entry for
    /// each scope. An entry keeps its allocation, so nobody else has the same one.
    static SUSPENDED: RefCell<Vec<Arc<()>>> = const { RefCell::new(Vec::new()) };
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
            .try_with(|all| all.borrow().iter().any(|one| Arc::ptr_eq(one, &self.0)))
            .unwrap_or(false)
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
        SUSPENDED.try_with(|all| drop(all.borrow_mut().pop())).ok();
    }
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
    let NoRoom(waits) = error.get_ref()?.downcast_ref::<NoRoom>()?;
    SUSPENDED
        .try_with(|all| all.borrow_mut().push(Arc::clone(waits)))
        .ok()?;
    let _scope = Scope;
    Some(work())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        panic::{self, AssertUnwindSafe},
        thread,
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
}
