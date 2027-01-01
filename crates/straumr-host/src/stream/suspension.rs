//! The transports that do not wait in this thread for the length of a call.
use super::{
    bounds::Mark,
    scopes::Scopes,
    transport::Watch,
    verdict::{marked, transport},
};
use std::{io, sync::Arc};
use straumr_base::{panics::Contained, time::Deadline};

thread_local! {
    /// One entry for each call that has suspended a transport.
    static SUSPENDED: Scopes<Entry> = const { Scopes::new() };
}

struct Entry {
    /// It keeps its allocation, so nobody else has the same one.
    waits: Arc<()>,
    scope: Kind,
}

pub(super) enum Kind {
    /// With the mark of the error that it was begun for.
    Still(Option<Mark>),
    /// A step of an [exchange](super::exchange), and what a read without input left for it.
    Exchange(Option<Silence>),
}

pub(super) struct Silence {
    pub(super) end: Deadline,
    /// Of the bound whose end that is.
    pub(super) mark: Option<Mark>,
    /// Somebody else's. It can be dropped in the middle of an exchange, which its drop knows
    /// nothing of.
    pub(super) watch: Contained<Box<dyn Watch>>,
}

impl Silence {
    // Keep the newest watch, with the first end and its mark even on a tie.
    pub(super) fn merge(mut self, into: &mut Option<Self>) -> Option<Self> {
        if let Some(before) = into
            && before.end <= self.end
        {
            (self.end, self.mark) = (before.end, before.mark.clone());
        }
        into.replace(self)
    }
}

/// Whether a call around this one has suspended the transport.
pub(super) fn suspended(waits: &Arc<()>) -> bool {
    // With the thread nearly gone nobody is inside a scope any more.
    SUSPENDED
        .try_with(|all| all.here(|all| all.iter().any(|one| Arc::ptr_eq(&one.waits, waits))))
        .unwrap_or(false)
}

/// The mark of the error that the transport was suspended for, if nobody waits for it in an
/// [exchange](super::exchange). Only the outermost scope counts, as for a wait in an exchange.
pub(super) fn inherited(waits: &Arc<()>) -> Option<Option<Mark>> {
    let still = SUSPENDED.try_with(|all| {
        all.here(
            |all| match &all.iter().find(|one| Arc::ptr_eq(&one.waits, waits))?.scope {
                Kind::Still(mark) => Some(mark.clone()),
                Kind::Exchange(_) => None,
            },
        )
    });
    still.ok().flatten()
}

/// Leaves the silence of a read to the exchange that can wait for it. It is asked for only if
/// there is one.
pub(super) fn leave(waits: &Arc<()>, silence: impl FnOnce() -> Silence) {
    // Only the outermost scope can wait: around it nobody minds.
    let into = |look: &mut dyn FnMut(&mut Option<Silence>)| {
        let found = SUSPENDED.try_with(|all| {
            all.here(|all| {
                let entry = all.iter_mut().find(|one| Arc::ptr_eq(&one.waits, waits));
                match entry.map(|entry| &mut entry.scope) {
                    Some(Kind::Exchange(silence)) => {
                        look(silence);
                        true
                    }
                    Some(Kind::Still(_)) | None => false,
                }
            })
        });
        found.unwrap_or(false)
    };
    if !into(&mut |_| {}) {
        return;
    }
    // Both are dropped outside of the look: what was left before, and this if it is not taken.
    let mut silence = Some(silence());
    let mut before = None;
    into(&mut |left| before = silence.take().and_then(|silence| silence.merge(left)));
    drop(before);
    drop(silence);
}

/// Takes the entry of its scope away, after a panic too.
struct Scope;

impl Drop for Scope {
    fn drop(&mut self) {
        // A watch is somebody else's, and is dropped outside of the borrow.
        let entry = SUSPENDED.try_with(Scopes::pop);
        drop(entry);
    }
}

/// What `work` gives, and the silence that it left. None, with `work` not done, if there
/// are no scopes any more.
pub(super) fn scoped<T>(
    waits: &Arc<()>,
    scope: Kind,
    work: impl FnOnce() -> T,
) -> Option<(T, Option<Silence>)> {
    let entry = Entry {
        waits: Arc::clone(waits),
        scope,
    };
    SUSPENDED.try_with(|all| all.push(entry)).ok()?;
    let _scope = Scope;
    let done = work();
    let silence = SUSPENDED.try_with(|all| {
        all.here(|all| match all.last_mut().map(|entry| &mut entry.scope) {
            Some(Kind::Exchange(silence)) => silence.take(),
            _ => None,
        })
    });
    Some((done, silence.ok().flatten()))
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
/// use straumr_host::stream::{without_waiting, transport::TransportWaits};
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
