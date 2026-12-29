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

/// Suspend both marks for unrelated work. Blocking bounds remain active.
pub fn apart<T>(work: impl FnOnce() -> T) -> T {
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
