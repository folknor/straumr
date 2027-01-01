//! Marks passed through transparent stream adapters on this thread. Only scoped calls
//! can install them, so restoration cannot migrate to another thread or escape on unwind.
use std::{cell::Cell, io};

struct Listener {
    known: bool,
    heard: Option<io::Error>,
}

thread_local! {
    static PUT_OFF: Cell<bool> = const { Cell::new(false) };
    static LOSS: Cell<Option<Listener>> = const { Cell::new(None) };
    /// How deep this thread is in work that is apart from what surrounds it.
    static DEPTH: Cell<u32> = const { Cell::new(0) };
}

/// The work that runs in this thread. What somebody keeps for the length of a call, beside the
/// marks in here, holds only within the work that it was kept in: compare. It says nothing once
/// that call has returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Within(u32);

pub fn within() -> Within {
    Within(DEPTH.get())
}

struct Depth(u32);
impl Drop for Depth {
    fn drop(&mut self) {
        DEPTH.set(self.0);
    }
}

struct Mark(bool);
impl Drop for Mark {
    fn drop(&mut self) {
        PUT_OFF.set(self.0);
    }
}

pub fn put_off() {
    PUT_OFF.set(true);
}

/// A nested poll still belongs to the surrounding read.
pub fn poll<T>(work: impl FnOnce() -> T) -> (T, bool) {
    let _mark = Mark(PUT_OFF.replace(false));
    (work(), PUT_OFF.get())
}

// No listener during thread-local destruction.
fn replace(next: Option<Listener>) -> Option<Listener> {
    LOSS.try_with(|slot| slot.replace(next)).ok().flatten()
}

struct Restore(Option<Listener>);
impl Drop for Restore {
    fn drop(&mut self) {
        if let Some(Listener {
            heard: Some(error), ..
        }) = replace(self.0.take())
        {
            // A panic interrupted the read. The error belongs to the transport.
            crate::panics::discard(error);
        }
    }
}

pub fn listen<T>(known: bool, read: impl FnOnce() -> T) -> (T, Option<io::Error>) {
    let _around = Restore(replace(Some(Listener { known, heard: None })));
    let done = read();
    (done, replace(None).and_then(|listener| listener.heard))
}

/// Whether the caller already knew of a loss and whether one has been reported.
pub fn listener() -> Option<(bool, bool)> {
    let around = Restore(replace(None));
    around.0.as_ref().map(|l| (l.known, l.heard.is_some()))
}

pub fn say_loss(error: impl FnOnce() -> io::Error) {
    let mut around = Restore(replace(None));
    if let Some(listener) = &mut around.0
        && listener.heard.is_none()
    {
        listener.heard = Some(apart(error));
    } else {
        // Even the unused closure can own values with destructors.
        apart(|| drop(error));
    }
}

/// Run unrelated work. It hears and leaves no marks, and is not [`within`] what surrounds it.
pub fn apart<T>(work: impl FnOnce() -> T) -> T {
    let depth = DEPTH.get();
    let _depth = Depth(depth);
    DEPTH.set(depth.checked_add(1).expect("nested without end"));
    let _mark = Mark(PUT_OFF.replace(false));
    let _scope = Restore(replace(None));
    work()
}

/// Enter unrelated application code with no ranked lock held. A panic propagates.
#[track_caller]
pub fn foreign<T>(work: impl FnOnce() -> T) -> T {
    crate::nothing_locked();
    apart(work)
}

#[test]
fn work_apart_is_within_nothing_else_and_ends_with_a_panic() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let around = within();
    apart(|| {
        let inner = within();
        assert_ne!(inner, around);
        // A poll and a read are parts of the work that makes them.
        assert_eq!(poll(within).0, inner);
        assert_eq!(listen(true, within).0, inner);
        let panic = || foreign(|| panic!("on purpose"));
        assert!(catch_unwind(AssertUnwindSafe(panic)).is_err());
        assert_eq!(within(), inner);
    });
    assert_eq!(within(), around);
}
