//! Code of an application that panics wherever it can.
use crate::{Cutoff, ForwardProxy, ForwardRequest, OriginHost};
use std::{
    panic::panic_any,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Wake, Waker},
};

/// Panics when it is dropped, and so does what it panics with. It is an error too.
#[derive(Debug)]
pub(crate) struct Bomb {
    dropped: Arc<AtomicUsize>,
    first: bool,
}
impl Bomb {
    pub(crate) fn new() -> Self {
        Self::counted().0
    }
    /// With the number of those that were dropped, of this one and those of `another`.
    pub(crate) fn counted() -> (Self, Dropped) {
        let dropped = Arc::default();
        let bomb = Self {
            dropped: Arc::clone(&dropped),
            first: true,
        };
        (bomb, Dropped(dropped))
    }
    #[cfg(feature = "blocking")]
    pub(crate) fn another(&self) -> Self {
        Self {
            dropped: Arc::clone(&self.dropped),
            first: true,
        }
    }
}
impl Drop for Bomb {
    fn drop(&mut self) {
        if self.first {
            self.dropped.fetch_add(1, SeqCst);
            panic_any(Self {
                dropped: Arc::clone(&self.dropped),
                first: false,
            });
        }
        panic!("a payload that panics when it is dropped");
    }
}
impl std::fmt::Display for Bomb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("bomb")
    }
}
impl std::error::Error for Bomb {}

pub(crate) struct Dropped(Arc<AtomicUsize>);
impl Dropped {
    pub(crate) fn count(&self) -> usize {
        self.0.load(SeqCst)
    }
}

/// A task whose waker panics when it is woken and when it is dropped.
pub(crate) struct Worst {
    woken: Arc<AtomicUsize>,
    dropped: Dropped,
}
impl Worst {
    pub(crate) fn new() -> (Waker, Self) {
        struct Task {
            woken: Arc<AtomicUsize>,
            _bomb: Bomb,
        }
        impl Wake for Task {
            fn wake(self: Arc<Self>) {
                self.woken.fetch_add(1, SeqCst);
                panic_any(Bomb::new());
            }
        }
        let woken = Arc::default();
        let (bomb, dropped) = Bomb::counted();
        let task = Task {
            woken: Arc::clone(&woken),
            _bomb: bomb,
        };
        (Arc::new(task).into(), Self { woken, dropped })
    }
    /// How often it was woken, and whether it is gone.
    pub(crate) fn counts(&self) -> (usize, usize) {
        (self.woken.load(SeqCst), self.dropped.count())
    }
}

/// A proxy that forwards, with what `make` gives for each request.
pub(crate) fn forwards(
    make: impl FnMut() -> Box<dyn ForwardRequest> + Send + 'static,
) -> Box<dyn ForwardProxy> {
    struct Forwards<F>(F);
    impl<F: FnMut() -> Box<dyn ForwardRequest> + Send> ForwardProxy for Forwards<F> {
        fn request(&mut self, _: &OriginHost, _: &Cutoff) -> Box<dyn ForwardRequest> {
            (self.0)()
        }
    }
    Box::new(Forwards(make))
}
/// The same for a single request.
pub(crate) fn forwards_one(request: Box<dyn ForwardRequest>) -> Box<dyn ForwardProxy> {
    let mut request = Some(request);
    forwards(move || request.take().expect("one request"))
}
