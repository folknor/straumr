//! Wiped storage shared by openings and frame processing. Mutable access stops at the slice so
//! no caller can accidentally reallocate a buffer with live bytes.

use crate::AllocationFailed;
use core::ops::{Deref, DerefMut};
use straumr_crypto::Zeroizing;

#[derive(Clone, Default)]
pub(crate) struct WipedVec(Zeroizing<Vec<u8>>);

impl From<Vec<u8>> for WipedVec {
    fn from(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

/// For the handshakes, which can be compared. Neither side is a stranger's guess.
impl PartialEq for WipedVec {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}
impl Eq for WipedVec {}

impl Deref for WipedVec {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl DerefMut for WipedVec {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl WipedVec {
    /// Keep an opening buffer bounded by the direction's cumulative head
    /// allowance, including at most one trailing server read.
    pub(crate) fn append_head(
        &mut self,
        bytes: &[u8],
        limit: usize,
    ) -> Result<(), AllocationFailed> {
        let need = self
            .len()
            .checked_add(bytes.len())
            .filter(|&n| n <= limit)
            .ok_or(AllocationFailed)?;
        if need > self.capacity() {
            let target = self.capacity().saturating_mul(2).clamp(need, limit);
            self.move_to(replacement(need, target)?);
        }
        // budget: max_head
        self.extend_from_slice(bytes);
        Ok(())
    }

    pub(crate) fn capacity(&self) -> usize {
        self.0.capacity()
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }

    pub(crate) fn discard_prefix(&mut self, n: usize) {
        self.0.drain(..n);
    }

    pub(crate) fn extend_from_slice(&mut self, bytes: &[u8]) {
        assert!(bytes.len() <= self.capacity() - self.len());
        // budget: capacity: checked above, never reallocate in place
        self.0.extend_from_slice(bytes);
    }

    /// Install a fresh allocation, wiping the old one on replacement.
    pub(crate) fn replace(&mut self, fresh: Vec<u8>) {
        *self = fresh.into();
    }

    pub(crate) fn move_to(&mut self, fresh: Vec<u8>) {
        let mut next = Self::from(fresh);
        // budget: capacity: the caller supplies room for all live bytes
        next.extend_from_slice(self);
        *self = next;
    }

    pub(crate) fn fill_to(&mut self, len: usize) {
        assert!(len <= self.capacity());
        // budget: capacity: checked above
        self.0.resize(len, 0);
    }

    /// Transfer ownership to a delivered message or to the text buffer.
    pub(crate) fn take(&mut self) -> Vec<u8> {
        core::mem::take(&mut *self.0)
    }

    pub(crate) fn swap(&mut self, into: &mut Vec<u8>) {
        core::mem::swap(&mut *self.0, into);
    }
}

/// Like WipedVec, preserving the UTF-8 invariant during reassembly.
#[derive(Clone, Default)]
pub(crate) struct WipedText(Zeroizing<String>);

/// As for `WipedVec`.
impl PartialEq for WipedText {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}
impl Eq for WipedText {}

impl Deref for WipedText {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl WipedText {
    pub(crate) fn with_room(capacity: usize) -> Result<Self, AllocationFailed> {
        // budget: caller
        let mut text = String::new();
        text.try_reserve_exact(capacity)
            .map_err(|_| AllocationFailed)?;
        Ok(Self(Zeroizing::new(text)))
    }

    pub(crate) fn capacity(&self) -> usize {
        self.0.capacity()
    }

    pub(crate) fn take(&mut self) -> String {
        core::mem::take(&mut *self.0)
    }

    pub(crate) fn reuse(&mut self, mut bytes: Vec<u8>) {
        bytes.clear();
        let text = String::from_utf8(bytes).expect("empty buffer");
        *self = Self(Zeroizing::new(text));
    }

    pub(crate) fn reclaim_into(&mut self, msg: &mut WipedVec) {
        if self.capacity() > msg.capacity() {
            msg.replace(self.take().into_bytes());
            msg.clear();
        } else {
            *self = Self::default();
        }
    }

    pub(crate) fn push_str(&mut self, text: &str) {
        assert!(text.len() <= self.capacity() - self.len());
        // budget: capacity: checked above
        self.0.push_str(text);
    }
}

/// A speculative growth policy must never decide whether the required bytes fit.
pub(crate) fn replacement(wanted: usize, target: usize) -> Result<Vec<u8>, AllocationFailed> {
    debug_assert!(wanted <= target);
    let mut fresh = Vec::new();
    // budget: caller: bounded by the respective queue, window or message limit
    if fresh.try_reserve_exact(target).is_err() {
        fresh
            // budget: caller
            .try_reserve_exact(wanted)
            .map_err(|_| AllocationFailed)?;
    }
    Ok(fresh)
}
