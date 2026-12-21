//! Connection-owned allocations. Mutable access stops at the slice so
//! no caller can accidentally reallocate a buffer with live bytes.

use crate::WsError;
use core::{
    hint::black_box,
    ops::{Deref, DerefMut},
};

#[derive(Default)]
pub(super) struct WipedVec(Vec<u8>);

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

impl Drop for WipedVec {
    fn drop(&mut self) {
        wipe_vec(&mut self.0);
    }
}

impl WipedVec {
    pub(super) fn capacity(&self) -> usize {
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

    pub(super) fn extend_from_slice(&mut self, bytes: &[u8]) {
        assert!(bytes.len() <= self.capacity() - self.len());
        // budget: capacity: checked above, never reallocate in place
        self.0.extend_from_slice(bytes);
    }

    /// Install a fresh allocation, wiping the old one on replacement.
    pub(super) fn replace(&mut self, fresh: Vec<u8>) {
        *self = Self(fresh);
    }

    pub(super) fn move_to(&mut self, fresh: Vec<u8>) {
        let mut next = Self(fresh);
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
        core::mem::take(&mut self.0)
    }

    pub(super) fn swap(&mut self, into: &mut Vec<u8>) {
        core::mem::swap(&mut self.0, into);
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
#[derive(Default)]
pub(super) struct WipedText(String);

impl Deref for WipedText {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for WipedText {
    fn drop(&mut self) {
        wipe_vec(&mut self.take().into_bytes());
    }
}

impl WipedText {
    pub(super) fn capacity(&self) -> usize {
        self.0.capacity()
    }

    pub(super) fn take(&mut self) -> String {
        core::mem::take(&mut self.0)
    }

    pub(super) fn reuse(&mut self, mut bytes: Vec<u8>) {
        bytes.clear();
        *self = Self(String::from_utf8(bytes).expect("empty buffer"));
    }

    pub(super) fn reclaim_into(&mut self, msg: &mut WipedVec) {
        if self.capacity() > msg.capacity() {
            msg.replace(self.take().into_bytes());
            msg.clear();
        } else {
            *self = Self::default();
        }
    }

    pub(super) fn push_str(&mut self, text: &str) {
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

/// Zeroes all of `v`'s allocation, spare capacity included (bytes a
/// compaction or a `clear` left behind), then empties it.
fn wipe_vec(v: &mut Vec<u8>) {
    // Both writes compile to `memset`: this runs on every free of a buffer
    // that held message bytes, so a byte loop would cost as much as the
    // message's copy.
    v.fill(0);
    let cap = v.capacity();
    // budget: capacity: zeroes the spare capacity, never grows
    v.resize(cap, 0);
    let _ = black_box(&mut *v);
    v.clear();
}

/// What a frame still claims after the bytes being added: `ahead` more
/// payload bytes, and whether it is the message's final frame; `floor` is
/// the input buffer's size, room a claim may take before more has arrived.
#[derive(Clone, Copy)]
pub(super) struct Claim {
    pub(super) ahead: usize,
    pub(super) last: bool,
    pub(super) floor: usize,
}

/// How far ahead of the bytes that arrived a claim may reserve: eight
/// times them (or the input buffer, when more). A 1 MiB frame then regrows
/// once, from 64 KiB, instead of doubling up from the first read.
const AHEAD_FACTOR: usize = 8;

/// A new, empty reassembly allocation for a buffer of `capacity` holding
/// `len` bytes that needs `need` more. It doubles, and toward what the
/// frame claims it grows to [`AHEAD_FACTOR`] times what will have arrived,
/// or the input buffer's size when that is more: the buffer stays a
/// multiple of the bytes the peer sent, never the claim alone (a header
/// with no payload reserves nothing). It never passes the end
/// of a final frame, nor the message budget (the budget was checked against
/// the header, so `len + need` fits it), so a message's buffer holds at
/// most `max_message` bytes. Once the next doubling would pass the budget
/// it goes straight there, so the old buffer, held until it is copied and
/// zeroed, is at most half the budget. Allocation failure fails the
/// connection (1011) instead of aborting the process; the exact size is
/// tried before giving up.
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
    let ahead = wanted
        .saturating_mul(AHEAD_FACTOR)
        .max(claim.floor)
        .min(claimed);
    let mut target = capacity.saturating_mul(2).max(ahead);
    if target.saturating_mul(2) > budget {
        target = budget;
    }
    if claim.last {
        target = target.min(claimed);
    }
    let target = target.max(wanted);
    let mut fresh = Vec::new();
    // budget: max_message
    if fresh.try_reserve_exact(target).is_err() {
        fresh
            .try_reserve_exact(wanted)
            .map_err(|_| WsError::AllocationFailed)?;
    }
    Ok(fresh)
}
