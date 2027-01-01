//! That the application said the network is another one, and what follows for all that is kept.
//!
//! Whatever depends on the network is kept with the count of the changes there had been when it
//! was begun, and is of use only while that is still the count. So a change does not wait for
//! work under way: that ends for those who have it, and what comes of it
//! cannot take the place of anything newer.
//!
//! The holder of such a thing reads the count with its own lock held. One that comes late can
//! then not put something older in the place of what is there.
use crate::locks::PerNetworkLock;
use straumr_dial::RouteChanges;

/// How many changes there had been. A later one is greater.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct NetworkCount(u64);

/// Of one resolver, and of all that is made from it. HTTP clients go by the same count for the
/// routes that they remember.
#[derive(Clone, Default)]
pub(crate) struct NetworkChanges(RouteChanges);
impl NetworkChanges {
    pub(crate) fn count(&self) -> NetworkCount {
        NetworkCount(self.0.count())
    }
    pub(crate) fn advance(&self) {
        self.0.advance();
    }
    #[cfg(feature = "http-connector")]
    pub(crate) fn of_routes(&self) -> &RouteChanges {
        &self.0
    }
}

/// One thing for each network. Whoever has that of an earlier one can go on with it.
pub(crate) struct PerNetwork<T> {
    changes: NetworkChanges,
    kept: PerNetworkLock<Option<(NetworkCount, T)>>,
}
impl<T: Clone> PerNetwork<T> {
    pub(crate) fn new(changes: NetworkChanges) -> Self {
        Self {
            changes,
            kept: PerNetworkLock::default(),
        }
    }

    /// `make` runs with the lock held, so that everybody has the same one. It must not run
    /// code of others.
    pub(crate) fn get(&self, make: impl FnOnce() -> T) -> T {
        let mut kept = self.kept.lock();
        let count = self.changes.count();
        if let Some((of, value)) = &*kept
            && *of == count
        {
            return value.clone();
        }
        let value = make();
        let old = kept.replace((count, value.clone()));
        drop(kept);
        drop(old);
        value
    }

    /// `open` runs without the lock. Of several that open at once the first is kept, and one
    /// that a change has overtaken is for its caller alone. A failure is not kept.
    #[cfg(any(windows, test))]
    pub(crate) fn open<E>(&self, open: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
        let begun = {
            let kept = self.kept.lock();
            let count = self.changes.count();
            if let Some((of, value)) = &*kept
                && *of == count
            {
                return Ok(value.clone());
            }
            count
        };
        let value = open()?;
        let mut kept = self.kept.lock();
        let count = self.changes.count();
        if let Some((of, there)) = &*kept
            && *of == count
        {
            let there = there.clone();
            drop(kept);
            return Ok(there);
        }
        if begun != count {
            drop(kept);
            return Ok(value);
        }
        let old = kept.replace((count, value.clone()));
        drop(kept);
        drop(old);
        Ok(value)
    }

    /// Lets go of what is of an earlier network, without waiting for somebody to ask.
    #[cfg(any(windows, test))]
    pub(crate) fn retire(&self) {
        let mut kept = self.kept.lock();
        let count = self.changes.count();
        let old = kept.take_if(|(of, _)| *of != count);
        drop(kept);
        drop(old);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{convert::Infallible, sync::Arc};

    fn opened(slot: &PerNetwork<Arc<u8>>, value: u8) -> Arc<u8> {
        slot.open(|| Ok::<_, Infallible>(Arc::new(value))).unwrap()
    }

    #[test]
    fn each_network_has_one_and_a_failure_is_not_kept() {
        let changes = NetworkChanges::default();
        let slot = PerNetwork::new(changes.clone());
        assert_eq!(slot.open(|| Err::<Arc<u8>, _>("no")), Err("no"));
        let first = opened(&slot, 1);
        assert!(Arc::ptr_eq(&first, &opened(&slot, 2)));
        slot.retire();
        assert!(Arc::ptr_eq(&first, &slot.get(|| Arc::new(3))));
        changes.advance();
        assert_eq!(*slot.get(|| Arc::new(4)), 4);
        assert_eq!(*opened(&slot, 5), 4);
        changes.advance();
        assert_eq!(*opened(&slot, 6), 6);
        assert_eq!(*first, 1);
    }

    #[test]
    fn a_change_lets_go_of_what_nobody_asks_for_again() {
        let changes = NetworkChanges::default();
        let slot = PerNetwork::new(changes.clone());
        let old = Arc::downgrade(&opened(&slot, 1));
        assert!(old.upgrade().is_some());
        changes.advance();
        slot.retire();
        assert!(old.upgrade().is_none());
    }

    /// The change comes while it is opened, with and without another one that is there by then.
    #[test]
    fn what_a_change_has_overtaken_is_not_kept() {
        for another in [false, true] {
            let changes = NetworkChanges::default();
            let slot = PerNetwork::new(changes.clone());
            let late = slot
                .open(|| {
                    changes.advance();
                    if another {
                        opened(&slot, 2);
                    }
                    Ok::<_, Infallible>(Arc::new(1))
                })
                .unwrap();
            // The newer one will do for whoever was late.
            assert_eq!(*late, if another { 2 } else { 1 });
            assert_eq!(*opened(&slot, 3), if another { 2 } else { 3 });
        }
    }

    #[test]
    fn of_two_that_open_at_once_one_is_kept() {
        let slot = PerNetwork::new(NetworkChanges::default());
        let outer = slot.open(|| {
            opened(&slot, 2);
            Ok::<_, Infallible>(Arc::new(1))
        });
        assert_eq!(*outer.unwrap(), 2);
    }
}
