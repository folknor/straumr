//! Streams that can leave by ID or in position order. A peer reset removes
//! both entries immediately, so there are no stale positions to accumulate
//! behind a long-lived stream.
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

/// About how much an empty tree of these entries keeps. The standard library makes nodes for
/// eleven, and leaves the last of them there.
pub(super) const fn root<T>() -> usize {
    11 * size_of::<T>()
}

pub(super) struct Ordered<T> {
    streams: BTreeMap<u32, (u64, T)>,
    positions: BTreeSet<(u64, u32)>,
}

impl<T> Ordered<T> {
    pub(super) fn new() -> Self {
        Self {
            streams: BTreeMap::new(),
            positions: BTreeSet::new(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.streams.len()
    }

    pub(super) fn contains(&self, id: u32) -> bool {
        self.streams.contains_key(&id)
    }

    pub(super) fn get_mut(&mut self, id: u32) -> Option<&mut T> {
        self.streams.get_mut(&id).map(|(_, value)| value)
    }

    pub(super) fn insert(&mut self, id: u32, at: u64, value: T) {
        let Entry::Vacant(entry) = self.streams.entry(id) else {
            debug_assert!(false, "stream retired twice");
            return;
        };
        entry.insert((at, value));
        let _ = self.positions.insert((at, id));
    }

    pub(super) fn remove(&mut self, id: u32) -> Option<u64> {
        let (at, _) = self.streams.remove(&id)?;
        let removed = self.positions.remove(&(at, id));
        debug_assert!(removed);
        Some(at)
    }

    // Reuse the roots between replies, if they may stay. A serial connection empties the
    // index every time it drains its output.
    pub(super) fn shrink_idle_above(&mut self, retained_bytes: usize) {
        if self.streams.is_empty() && root::<(u32, (u64, T))>() > retained_bytes {
            *self = Self::new();
        }
    }

    pub(super) fn pop_through(&mut self, limit: u64) -> Option<u32> {
        let &(at, id) = self.positions.first()?;
        if at > limit {
            return None;
        }
        self.remove(id)?;
        Some(id)
    }
}
