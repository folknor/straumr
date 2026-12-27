//! How the family starts its threads: named alike, and with one event for a thread
//! that the system refuses, but for the one that would tell of it. It is here since every crate with threads depends on this
//! one, which has the event.
use std::{fmt::Write, io, thread};

const PREFIX: &str = "straumr-";

/// Linux keeps this many bytes of a name, and `ps`, `top` and debuggers show no more.
const SHOWN: usize = 15;

/// A thread of the family, to be started under the name `straumr-<name>`.
#[derive(Clone, Copy, Debug)]
#[must_use]
pub struct NamedThread {
    name: &'static str,
    id: Option<u64>,
    stack: Option<usize>,
}

impl NamedThread {
    /// The name is without the prefix, and no other thread of the family has it. With
    /// more than seven bytes, two threads could look the same to the system.
    pub const fn new(name: &'static str) -> Self {
        debug_assert!(PREFIX.len() + name.len() <= SHOWN);
        Self {
            name,
            id: None,
            stack: None,
        }
    }

    /// Tells threads of one kind apart. It follows the name, so a panic and
    /// [`thread::current`] show all of it, and the system perhaps only its start.
    pub const fn with_id(mut self, id: u64) -> Self {
        self.id = Some(id);
        self
    }

    pub const fn with_stack_size(mut self, bytes: usize) -> Self {
        self.stack = Some(bytes);
        self
    }

    /// Start it. A refusal is reported here, and returned for the caller to act on.
    pub fn spawn<T: Send + 'static>(
        self,
        run: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<thread::JoinHandle<T>> {
        self.spawn_untold(run)
            .inspect_err(|error| self.report_refusal(error))
    }

    pub(crate) fn report_refusal(self, error: &io::Error) {
        crate::report!(crate::Event::ThreadStartFailed {
            name: self.name,
            kind: error.kind(),
        });
    }

    /// The same without a report, for who holds a lock.
    pub(crate) fn spawn_untold<T: Send + 'static>(
        self,
        run: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<thread::JoinHandle<T>> {
        let mut name = format!("{PREFIX}{}", self.name);
        if let Some(id) = self.id {
            let _infallible = write!(name, "-{id}");
        }
        let mut builder = thread::Builder::new().name(name);
        if let Some(bytes) = self.stack {
            builder = builder.stack_size(bytes);
        }
        builder.spawn(run)
    }
}

#[cfg(test)]
#[test]
fn a_thread_has_its_whole_name() {
    let name = || thread::current().name().map(str::to_owned);
    let plain = NamedThread::new("read").spawn(name).unwrap();
    assert_eq!(plain.join().unwrap().as_deref(), Some("straumr-read"));
    let numbered = NamedThread::new("http").with_id(1234).spawn(name).unwrap();
    assert_eq!(
        numbered.join().unwrap().as_deref(),
        Some("straumr-http-1234")
    );
}
