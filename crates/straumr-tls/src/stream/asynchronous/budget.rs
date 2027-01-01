//! A poll may run out of one kind of work and still owe another.
//! Only handshake counters cross a future boundary.
use super::{AtomicUsize, Ordering, PhantomData};
use crate::stream::limits as scheduling;

pub(in crate::stream) trait Work {
    fn limit() -> usize;
}
macro_rules! work {
    ($name:ident,$limit:ident) => {
        pub(in crate::stream) enum $name {}
        impl Work for $name {
            fn limit() -> usize {
                scheduling::$limit
            }
        }
    };
}
work!(Reads, READS);
work!(Writes, WRITES);
work!(Retries, RETRIES);
work!(Steps, STEPS);
work!(Loss, LOSS_POLLS);

pub(in crate::stream) struct Budget<K>(usize, PhantomData<K>);
impl<K> Default for Budget<K> {
    fn default() -> Self {
        Self(0, PhantomData)
    }
}
impl<K: Work> Budget<K> {
    pub(super) fn available(&self) -> bool {
        self.0 < K::limit()
    }
    pub(super) fn take(&mut self) -> bool {
        if !self.available() {
            return false;
        }
        self.0 += 1;
        true
    }
}

pub(super) struct Shared<K>(AtomicUsize, PhantomData<K>);
impl<K> Default for Shared<K> {
    fn default() -> Self {
        Self(AtomicUsize::new(0), PhantomData)
    }
}
impl<K> Shared<K> {
    pub(super) fn load(&self) -> Budget<K> {
        Budget(self.0.load(Ordering::Relaxed), PhantomData)
    }
    pub(super) fn save(&self, budget: &Budget<K>) {
        self.0.store(budget.0, Ordering::Relaxed);
    }
}
