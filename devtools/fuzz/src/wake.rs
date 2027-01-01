//! A wake belongs to one poll or one task, as its executor decides.
//! A fresh flag per poll keeps a stale waker from satisfying a later poll.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Wake,
};

#[derive(Default)]
pub struct Flag(AtomicBool);

impl Flag {
    pub fn ready() -> Self {
        Self(AtomicBool::new(true))
    }
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
    pub fn take(&self) -> bool {
        self.0.swap(false, Ordering::Relaxed)
    }
}
impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}
