//! Connection-owned allocations. Mutable access stops at the slice so
//! no caller can accidentally reallocate a buffer with live bytes.

use crate::{WsError, tuning::AHEAD_FACTOR};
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
    pub(crate) fn append_head(&mut self, bytes: &[u8], limit: usize) -> Result<(), WsError> {
        let need = self
            .len()
            .checked_add(bytes.len())
            .filter(|&n| n <= limit)
            .ok_or(WsError::AllocationFailed)?;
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

    pub(super) fn clear(&mut self) {
        self.0.clear();
    }

    pub(super) fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }

    pub(super) fn discard_prefix(&mut self, n: usize) {
        self.0.drain(..n);
    }

    pub(crate) fn extend_from_slice(&mut self, bytes: &[u8]) {
        assert!(bytes.len() <= self.capacity() - self.len());
        // budget: capacity: checked above, never reallocate in place
        self.0.extend_from_slice(bytes);
    }

    /// Install a fresh allocation, wiping the old one on replacement.
    pub(super) fn replace(&mut self, fresh: Vec<u8>) {
        *self = fresh.into();
    }

    pub(crate) fn move_to(&mut self, fresh: Vec<u8>) {
        let mut next = Self::from(fresh);
        // budget: capacity: the caller supplies room for all live bytes
        next.extend_from_slice(self);
        *self = next;
    }

    pub(super) fn fill_to(&mut self, len: usize) {
        assert!(len <= self.capacity());
        // budget: capacity: checked above
        self.0.resize(len, 0);
    }

    /// Transfer ownership to a delivered message or to the text buffer.
    pub(super) fn take(&mut self) -> Vec<u8> {
        core::mem::take(&mut *self.0)
    }

    pub(super) fn swap(&mut self, into: &mut Vec<u8>) {
        core::mem::swap(&mut *self.0, into);
    }

    pub(super) fn grow(
        &mut self,
        need: usize,
        max_message: u64,
        claim: Claim,
    ) -> Result<(), WsError> {
        if self.capacity() - self.len() < need {
            self.move_to(room(self.capacity(), self.len(), need, max_message, claim)?);
        }
        Ok(())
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
    pub(crate) fn with_room(capacity: usize) -> Result<Self, WsError> {
        // budget: caller
        let mut text = String::new();
        text.try_reserve_exact(capacity)
            .map_err(|_| WsError::AllocationFailed)?;
        Ok(Self(Zeroizing::new(text)))
    }

    pub(super) fn capacity(&self) -> usize {
        self.0.capacity()
    }

    pub(super) fn take(&mut self) -> String {
        core::mem::take(&mut *self.0)
    }

    pub(super) fn reuse(&mut self, mut bytes: Vec<u8>) {
        bytes.clear();
        let text = String::from_utf8(bytes).expect("empty buffer");
        *self = Self(Zeroizing::new(text));
    }

    pub(super) fn reclaim_into(&mut self, msg: &mut WipedVec) {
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

    pub(super) fn grow(
        &mut self,
        need: usize,
        max_message: u64,
        claim: Claim,
    ) -> Result<(), WsError> {
        if self.capacity() - self.len() < need {
            let bytes = room(self.capacity(), self.len(), need, max_message, claim)?;
            let mut next = Self::default();
            next.reuse(bytes);
            // budget: capacity: room includes the current text
            next.push_str(self);
            *self = next;
        }
        Ok(())
    }
}

/// What a frame still claims after the bytes being added: `ahead` more
/// payload bytes, and whether it is the message's final frame; `floor` is
/// the input buffer's size, room a claim may take before more has arrived.
#[derive(Clone, Copy)]
pub(super) struct Claim {
    pub(super) ahead: usize,
    pub(super) last: bool,
    pub(super) floor: usize,
    /// Capacity worth keeping for repeated delivery into caller buffers.
    pub(super) reuse: usize,
}

/// Reassembly grows only on payload, never on a header alone. Look ahead
/// within the current frame by up to AHEAD_FACTOR times the bytes received
/// (at least the input window). For a final frame, aim to reach its end
/// on the next growth without paying for a larger intermediate copy and
/// wipe. Reusable buffers may double beyond that end up to the retention
/// limit. All requests stay within the message budget.
///
/// While replacing a buffer at most half the budget, the two allocations
/// together cost at most 1.5 budgets. A larger buffer inherited from a
/// previous delivery or an exact fallback need not meet that peak bound.
fn room(
    capacity: usize,
    len: usize,
    need: usize,
    max_message: u64,
    claim: Claim,
) -> Result<Vec<u8>, WsError> {
    let budget = usize::try_from(max_message).unwrap_or(usize::MAX);
    let wanted = len.saturating_add(need);
    let claimed = wanted.saturating_add(claim.ahead);
    let ahead = wanted.saturating_mul(AHEAD_FACTOR).max(claim.floor);
    let doubled = capacity.saturating_mul(2);
    let target = if claim.last {
        let end = if claimed <= ahead {
            claimed
        } else {
            // When this much fills, the next growth can afford the rest.
            let next = claimed.div_ceil(AHEAD_FACTOR);
            let step = if next <= ahead {
                next.max(claim.floor)
            } else {
                ahead
            };
            doubled.max(step).min(budget / 2)
        };
        end.max(doubled.min(claim.reuse)).min(budget)
    } else {
        let target = doubled.max(ahead.min(claimed));
        if target > budget / 2 { budget } else { target }
    }
    .max(wanted);
    replacement(wanted, target)
}

/// A speculative growth policy must never decide whether the required bytes fit.
pub(crate) fn replacement(wanted: usize, target: usize) -> Result<Vec<u8>, WsError> {
    debug_assert!(wanted <= target);
    let mut fresh = Vec::new();
    // budget: caller: bounded by the respective queue, window or message limit
    if fresh.try_reserve_exact(target).is_err() {
        fresh
            .try_reserve_exact(wanted)
            .map_err(|_| WsError::AllocationFailed)?;
    }
    Ok(fresh)
}
