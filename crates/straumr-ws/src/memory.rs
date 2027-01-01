//! Everything here that grows by what a peer sends or a caller hands over, and the one place
//! where such a buffer is allocated. Engine and openings have no growth of their own: an
//! append takes an [`Allowance`], which says how many bytes were authorized, and gets a writer
//! that refuses one more. That a buffer has room, from an earlier use or a caller, allows nothing.
//!
//! A buffer that grows moves, and the old one is wiped. So mutable access stops at the slice.
//! Running out of memory is an error here and not an abort.

use core::ops::{Deref, DerefMut, Range};
use straumr_base::wipe::Zeroizing;

/// The allocation for a copy of an already validated value failed.
/// The original value and connection are unchanged.
///
/// ```compile_fail
/// fn copy(event: straumr_ws::Event<'_>) {
///     if let Err(error) = event.to_message() {
///         error.close_code();
///     }
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AllocationFailed;

impl core::fmt::Display for AllocationFailed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("no memory for the WebSocket value")
    }
}
impl std::error::Error for AllocationFailed
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for AllocationFailed {}

/// Permission to append so many bytes, once.
#[must_use]
pub(crate) struct Allowance(usize);

impl Allowance {
    /// For `more` bytes behind `used`, if both together are within `limit`.
    pub(crate) fn within(used: usize, more: usize, limit: usize) -> Option<Self> {
        (used.checked_add(more)? <= limit).then_some(Self(more))
    }

    /// For bytes that have no limit here because something else bounds them: a frame of the
    /// engine's own, a value that is validated already, or what the caller itself holds.
    pub(crate) fn exactly(bytes: usize) -> Self {
        Self(bytes)
    }
}

/// Appends to a buffer what an [`Allowance`] allows.
pub(crate) struct Grant<'a> {
    bytes: &'a mut Vec<u8>,
    left: usize,
}

impl Grant<'_> {
    /// Returns what was appended, to be masked in its place.
    pub(crate) fn add(&mut self, bytes: &[u8]) -> &mut [u8] {
        self.left = self
            .left
            .checked_sub(bytes.len())
            .expect("no more than was allowed");
        let start = self.bytes.len();
        self.bytes.extend_from_slice(bytes);
        &mut self.bytes[start..]
    }
}

/// For the heads that HTTP core serializes. Their size is known before the grant.
impl straumr_http_core::Output for Grant<'_> {
    fn remaining_capacity(&self) -> usize {
        self.left
    }
    fn put(&mut self, bytes: &[u8]) {
        self.add(bytes);
    }
}

/// The [`Grant`] of a text.
pub(crate) struct TextGrant<'a> {
    text: &'a mut String,
    left: usize,
}

impl TextGrant<'_> {
    pub(crate) fn add(&mut self, text: &str) {
        self.left = self
            .left
            .checked_sub(text.len())
            .expect("no more than was allowed");
        self.text.push_str(text);
    }
}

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
    /// Opens the buffer for an append. Only if it has to grow is `target` asked how large it
    /// should be: from its capacity, and from the length that it needs at least, which it gets
    /// anyway.
    pub(crate) fn grant(
        &mut self,
        Allowance(bytes): Allowance,
        target: impl FnOnce(usize, usize) -> usize,
    ) -> Result<Grant<'_>, AllocationFailed> {
        if self.capacity() - self.len() < bytes {
            let wanted = self.len().checked_add(bytes).ok_or(AllocationFailed)?;
            self.relocate(0..self.len(), wanted, target(self.capacity(), wanted))?;
        }
        Ok(Grant {
            bytes: &mut self.0,
            left: bytes,
        })
    }

    /// Moves what is at `keep` to the front of a new allocation of `target` bytes, or of
    /// `wanted` if there is no room for so many, and wipes the old one.
    pub(crate) fn relocate(
        &mut self,
        keep: Range<usize>,
        wanted: usize,
        target: usize,
    ) -> Result<(), AllocationFailed> {
        assert!(keep.len() <= wanted, "room for what is kept");
        let mut fresh = reserve(wanted, target)?;
        fresh.extend_from_slice(&self[keep]);
        *self = fresh.into();
        Ok(())
    }

    /// Fills with zeros up to `len`, or up to the end of the allocation: an input window.
    pub(crate) fn open_to(&mut self, len: usize) {
        let len = len.min(self.capacity());
        self.0.resize(len, 0);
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
    /// As [`WipedVec::grant`].
    pub(crate) fn grant(
        &mut self,
        Allowance(bytes): Allowance,
        target: impl FnOnce(usize, usize) -> usize,
    ) -> Result<TextGrant<'_>, AllocationFailed> {
        if self.capacity() - self.len() < bytes {
            let wanted = self.len().checked_add(bytes).ok_or(AllocationFailed)?;
            let mut next = Self::default();
            next.reuse(reserve(wanted, target(self.capacity(), wanted))?);
            next.0.push_str(self);
            *self = next;
        }
        Ok(TextGrant {
            text: &mut self.0,
            left: bytes,
        })
    }

    pub(crate) fn capacity(&self) -> usize {
        self.0.capacity()
    }

    pub(crate) fn take(&mut self) -> String {
        core::mem::take(&mut *self.0)
    }

    /// Goes on with the allocation of `bytes`, without what is in it.
    pub(crate) fn reuse(&mut self, mut bytes: Vec<u8>) {
        bytes.clear();
        let text = String::from_utf8(bytes).expect("empty buffer");
        *self = Self(Zeroizing::new(text));
    }
}

/// The target of a buffer that is made once, in the size that it needs.
pub(crate) fn no_more(_capacity: usize, wanted: usize) -> usize {
    wanted
}

/// A copy of validated bytes, to be given away.
pub(crate) fn copy(bytes: &[u8]) -> Result<Vec<u8>, AllocationFailed> {
    let mut own = reserve(bytes.len(), bytes.len())?;
    own.extend_from_slice(bytes);
    Ok(own)
}

/// As [`copy`], of text.
pub(crate) fn copy_text(text: &str) -> Result<String, AllocationFailed> {
    let mut own = String::new();
    own.try_reserve_exact(text.len())
        .map_err(|_| AllocationFailed)?;
    own.push_str(text);
    Ok(own)
}

/// Lets `write` append `bytes` bytes to a buffer of somebody else, which it grows by no more.
pub(crate) fn try_append(
    out: &mut Vec<u8>,
    bytes: usize,
    write: impl FnOnce(&mut Grant<'_>),
) -> Result<(), AllocationFailed> {
    out.try_reserve_exact(bytes).map_err(|_| AllocationFailed)?;
    write(&mut Grant {
        bytes: out,
        left: bytes,
    });
    Ok(())
}

/// As [`try_append`], for a caller's own head. Without memory for it this aborts, as the `Vec` would.
pub(crate) fn append(out: &mut Vec<u8>, bytes: usize, write: impl FnOnce(&mut Grant<'_>)) {
    out.reserve_exact(bytes);
    write(&mut Grant {
        bytes: out,
        left: bytes,
    });
}

/// The first `entries` of `items`.
pub(crate) fn list<T>(
    entries: usize,
    items: impl Iterator<Item = T>,
) -> Result<Vec<T>, AllocationFailed> {
    let mut list = Vec::new();
    list.try_reserve_exact(entries)
        .map_err(|_| AllocationFailed)?;
    list.extend(items.take(entries));
    Ok(list)
}

/// Replaces what is in a buffer of the caller with `bytes`, which were delivered. It grows
/// for later messages too, to twice its size, but never past `most` for them.
pub(crate) fn lend(bytes: &[u8], into: &mut Vec<u8>, most: usize) -> Result<(), AllocationFailed> {
    into.clear();
    if bytes.len() > into.capacity() {
        let target = into.capacity().saturating_mul(2).min(most);
        if target <= bytes.len() || into.try_reserve_exact(target).is_err() {
            into.try_reserve_exact(bytes.len())
                .map_err(|_| AllocationFailed)?;
        }
    }
    into.extend_from_slice(bytes);
    Ok(())
}

/// A speculative growth policy must never decide whether the required bytes fit.
fn reserve(wanted: usize, target: usize) -> Result<Vec<u8>, AllocationFailed> {
    let mut fresh = Vec::new();
    if target <= wanted || fresh.try_reserve_exact(target).is_err() {
        fresh
            .try_reserve_exact(wanted)
            .map_err(|_| AllocationFailed)?;
    }
    Ok(fresh)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_allowance_ends_at_its_limit() {
        assert!(Allowance::within(3, 5, 8).is_some());
        assert!(Allowance::within(3, 6, 8).is_none());
        assert!(Allowance::within(usize::MAX, 1, usize::MAX).is_none());
    }

    /// A buffer that was larger once has room for more than is allowed now.
    #[test]
    fn room_is_no_permission() {
        let over = |write: fn(&mut WipedVec, Allowance)| {
            let mut buffer = WipedVec::from(Vec::with_capacity(64));
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                write(&mut buffer, Allowance::within(0, 4, 4).unwrap());
            }));
            (result.is_err(), buffer.len())
        };
        let exact = over(|buffer, allowed| {
            buffer.grant(allowed, no_more).unwrap().add(b"1234");
        });
        assert_eq!(exact, (false, 4));
        let once = over(|buffer, allowed| {
            buffer.grant(allowed, no_more).unwrap().add(b"12345");
        });
        assert_eq!(once, (true, 0));
        let twice = over(|buffer, allowed| {
            let mut grant = buffer.grant(allowed, no_more).unwrap();
            grant.add(b"1234");
            grant.add(b"5");
        });
        assert_eq!(twice, (true, 4));
    }

    #[test]
    fn growth_falls_back_to_what_is_needed() {
        let mut bytes = WipedVec::from(b"abc".to_vec());
        let mut grant = bytes
            .grant(Allowance::exactly(2), |_, _| usize::MAX)
            .unwrap();
        grant.add(b"de");
        assert_eq!(&*bytes, b"abcde");
        let mut text = WipedText::default();
        for part in ["ab", "", "cd"] {
            text.grant(Allowance::exactly(part.len()), |_, _| usize::MAX)
                .unwrap()
                .add(part);
        }
        assert_eq!(&*text, "abcd");
        // A target that is too small is raised.
        bytes
            .grant(Allowance::exactly(9), |_, _| 0)
            .unwrap()
            .add(b"123456789");
        assert_eq!(bytes.len(), 14);
        let none = bytes.grant(Allowance::exactly(usize::MAX), no_more);
        assert!(none.is_err());
        assert_eq!(bytes.len(), 14);
    }

    #[test]
    fn a_buffer_of_the_caller_grows_for_later_messages_up_to_the_limit() {
        let mut into = Vec::with_capacity(8);
        lend(&[1; 9], &mut into, 64).unwrap();
        assert!(into.capacity() >= 16);
        // The message was delivered under a larger limit than the one of now.
        let mut into = Vec::with_capacity(8);
        lend(&[1; 9], &mut into, 4).unwrap();
        assert_eq!(into, [1; 9]);
    }
}
