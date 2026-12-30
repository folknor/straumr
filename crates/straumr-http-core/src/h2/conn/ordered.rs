//! Streams that can leave by ID or in position order. A peer reset removes
//! both entries immediately, so there are no stale positions to accumulate
//! behind a long-lived stream.
use super::{ClientId, StreamId};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

/// Empty trees have no portable capacity query. Release their roots when
/// asked to retain nothing and otherwise reuse them between streams.
pub(super) const fn release_roots(retained_bytes: usize) -> bool {
    retained_bytes == 0
}

#[test]
fn idle_index_retention() {
    assert!(release_roots(0));
    assert!(!release_roots(usize::MAX));
}

pub(super) struct Ordered<T, K> {
    streams: BTreeMap<ClientId, (K, T)>,
    positions: BTreeSet<(K, ClientId)>,
}

impl<T, K: Copy + Ord> Ordered<T, K> {
    pub(super) fn new() -> Self {
        Self {
            streams: BTreeMap::new(),
            positions: BTreeSet::new(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.streams.len()
    }

    pub(super) fn contains(&self, id: StreamId) -> bool {
        self.streams.contains_key(&id)
    }

    pub(super) fn get_mut(&mut self, id: StreamId) -> Option<&mut T> {
        self.streams.get_mut(&id).map(|(_, value)| value)
    }

    pub(super) fn insert(&mut self, id: ClientId, at: K, value: T) {
        let Entry::Vacant(entry) = self.streams.entry(id) else {
            debug_assert!(false, "stream retired twice");
            return;
        };
        entry.insert((at, value));
        let _ = self.positions.insert((at, id));
    }

    pub(super) fn remove(&mut self, id: StreamId) -> Option<K> {
        let (key, (at, _)) = self.streams.remove_entry(&id)?;
        let removed = self.positions.remove(&(at, key));
        debug_assert!(removed);
        Some(at)
    }

    // Reuse the roots between replies, if they may stay. A serial connection empties the
    // index every time it drains its output.
    pub(super) fn shrink_idle_above(&mut self, retained_bytes: usize) {
        if self.streams.is_empty() && release_roots(retained_bytes) {
            *self = Self::new();
        }
    }

    pub(super) fn pop_through(&mut self, limit: K) -> Option<ClientId> {
        let &(at, id) = self.positions.first()?;
        if at > limit {
            return None;
        }
        self.remove(id.wire())?;
        Some(id)
    }
}
