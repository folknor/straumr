use super::LocalPath;
use crate::locks::GatesLock;
use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Weak};
use std::task::{Context, Wake, Waker};
use std::thread::Thread;

use ::tokio::sync::Notify;

#[cfg(test)]
std::thread_local! {
    pub(super) static WAITING: std::cell::Cell<Option<std::sync::mpsc::Sender<()>>> = const {std::cell::Cell::new(None)};
}

pub(super) struct Gate {
    name: PathBuf,
    held: AtomicBool,
    released: Notify,
}

pub(super) struct Held<'a>(&'a Gate);

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.held.store(false, Ordering::Release);
        self.0.released.notify_waiters();
    }
}

impl Gate {
    /// The gate of a path. The key compares by components, so that `/file` and `//file`
    /// share one. That costs a wait for a step at most, while two gates for what the system
    /// opens as one file would lose the order.
    pub(super) fn of(path: &LocalPath) -> Arc<Self> {
        let name = path.as_ref().to_owned();
        let mut gates = GATES.lock();
        let known = gates.get(&name).and_then(Weak::upgrade);
        known.unwrap_or_else(|| {
            let gate = Arc::new(Self {
                name: name.clone(),
                held: AtomicBool::new(false),
                released: Notify::new(),
            });
            gates.insert(name, Arc::downgrade(&gate));
            gate
        })
    }

    pub(super) fn try_hold(&self) -> Option<Held<'_>> {
        self.held
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
            // Made only then: dropping one opens the gate.
            .then(|| Held(self))
    }

    /// Take the gate and let go of it, which orders all that was done before
    /// this ahead of whoever takes it next. Looking whether it is free would
    /// not. The gate is never handed to somebody who waits: a future that
    /// nobody polls would keep it.
    pub(super) async fn pass(&self) {
        loop {
            // It counts from here on, not from its first poll.
            let released = self.released.notified();
            if self.try_hold().is_some() {
                return;
            }
            released.await;
        }
    }

    /// The step that is waited for is on a thread of its own already, so this
    /// may even block the thread of a runtime.
    pub(super) fn pass_blocking(&self) {
        struct Unpark(Thread);
        impl Wake for Unpark {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
        // The budget of a task that this may be in is not renewed in here.
        let mut passed = pin!(::tokio::task::unconstrained(self.pass()));
        while passed
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
        {
            #[cfg(test)]
            if let Some(sender) = WAITING.take() {
                sender.send(()).unwrap();
            }
            std::thread::park();
        }
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        // Another lookup can replace a dead weak pointer before Drop gets the lock.
        let mut gates = GATES.lock();
        if gates
            .get(&self.name)
            .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), self))
        {
            gates.remove(&self.name);
        }
    }
}

/// Gates that somebody has. Two of them for one path cannot be: they are only
/// looked up and made under this lock.
static GATES: LazyLock<GatesLock<BTreeMap<PathBuf, Weak<Gate>>>> =
    LazyLock::new(GatesLock::default);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn releasing_an_old_gate_preserves_its_replacement() {
        let path = LocalPath::resolve("gate-replacement").unwrap();
        let name = path.as_ref();
        let old = Gate::of(&path);
        GATES.lock().remove(name);
        let new = Gate::of(&path);
        drop(old);
        assert!(Arc::ptr_eq(&new, &Gate::of(&path)));
        drop(new);
        assert!(!GATES.lock().contains_key(name));
    }
}
