//! The bounded input buffer shared by the server and client connections.
//!
//! Layout: `data[pin_start..pin_end]` is the pinned head of the message in
//! progress (kept so the caller can still read it while the body streams),
//! `data[pos..filled]` is unread input, `data[filled..]` is spare space, and
//! everything else (earlier messages, consumed body bytes) is reclaimable.
//! Compaction moves the pinned head to the front and the unread input right
//! after it. It only runs when the spare space is exhausted, or nearly so in a
//! body, and total copying
//! stays linear in the input however the caller interleaves reading and
//! parsing:
//!
//! - An ordinary compaction runs only when it frees at least as many bytes as
//!   it moves, so every byte moved is paid for by a byte already consumed.
//!   When it would not, a full buffer stays full and [`Buffer::spare`] is
//!   empty: the caller has to parse before it reads again. (Reclaiming a few
//!   bytes at a time would move the whole window once per consumed byte.)
//! - A parser that is waiting for input must get space, so
//!   [`Buffer::await_input`] permits one compaction that frees less than it
//!   moves. Everything complete has been consumed by then: what moves is the
//!   pinned head, which relocates at most once per message because it is at
//!   the front afterwards and is not copied again, and one partial chunk line
//!   or trailer section, which cannot fill the buffer a second time because
//!   the capacity covers a head, such a unit, and a window
//!   ([`Limits::buffer_capacity`](crate::Limits::buffer_capacity)).
//! - Growth doubles.
//! - Body bytes are consumed as they come, so a small buffer would always have
//!   room again, and a large body be read a few KiB at a time for ever. A parser
//!   that waits for them says so with [`Buffer::await_body`]. Then a peer that has
//!   filled a buffer whose window is less than [`BODY_WINDOW`] gets a larger one,
//!   and the room is made before only a short piece of it is left at the end.

use crate::tuning::{BODY_WINDOW, MIN_ALLOC};
use std::ops::Range;

/// What the parser waits for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Awaits {
    Nothing,
    Input,
    /// As [`Input`](Self::Input), with a window that suits the bytes of a body.
    Body,
}

pub(crate) struct Buffer {
    data: Vec<u8>,
    filled: usize,
    pos: usize,
    pin: Option<(usize, usize)>,
    cap: usize,
    eof: bool,
    /// Not nothing until input has come.
    awaits: Awaits,
    /// One compaction may free less than it moves.
    urgent: bool,
    /// Bytes compaction has copied.
    #[cfg(test)]
    pub(crate) compacted: usize,
    /// Bytes carried into larger allocations.
    #[cfg(test)]
    pub(crate) regrown: usize,
}

impl Buffer {
    pub(crate) const fn new(cap: usize) -> Self {
        Self {
            data: Vec::new(),
            filled: 0,
            pos: 0,
            pin: None,
            cap,
            eof: false,
            awaits: Awaits::Nothing,
            urgent: false,
            #[cfg(test)]
            compacted: 0,
            #[cfg(test)]
            regrown: 0,
        }
    }

    /// A buffer that adopts `storage` (its contents are ignored); its
    /// capacity is used up to `cap`.
    pub(crate) fn with_storage(mut storage: Vec<u8>, cap: usize) -> Self {
        storage.clear();
        let usable = storage.capacity().min(cap);
        storage.resize(usable, 0);
        Self {
            data: storage,
            ..Self::new(cap)
        }
    }

    /// Gives the storage back with its old bytes, leaving this buffer empty.
    pub(crate) fn take_storage(&mut self) -> Vec<u8> {
        self.filled = 0;
        self.pos = 0;
        self.pin = None;
        self.await_nothing();
        std::mem::take(&mut self.data)
    }

    /// Back to the initial state for a new peer, keeping the allocation and
    /// the old bytes in it.
    pub(crate) fn reset(&mut self) {
        self.filled = 0;
        self.pos = 0;
        self.pin = None;
        self.eof = false;
        self.await_nothing();
    }

    pub(crate) fn storage_capacity(&self) -> usize {
        self.data.capacity()
    }

    /// Frees the allocation when nothing is pinned, but for an exact one of
    /// the unread bytes if there are any; returns whether memory was released.
    /// Those bytes are copied, so the caller sees to it that they are few.
    pub(crate) fn shrink(&mut self) -> bool {
        let pinned = self.pin.is_some_and(|(start, end)| end > start);
        if pinned || self.data.capacity() <= self.unread().len() {
            return false;
        }
        let unread = self.unread().to_vec();
        drop(self.take_storage());
        self.filled = unread.len();
        self.data = unread;
        true
    }

    /// Unread input.
    #[inline]
    pub(crate) fn unread(&self) -> &[u8] {
        self.data.get(self.pos..self.filled).unwrap_or(&[])
    }

    /// Absolute offset of the read cursor.
    #[inline]
    pub(crate) const fn pos(&self) -> usize {
        self.pos
    }

    /// Bytes from absolute `start` to the end of input.
    #[inline]
    pub(crate) fn from(&self, start: usize) -> &[u8] {
        self.data.get(start..self.filled).unwrap_or(&[])
    }

    /// Bytes from absolute `start` to the end of input, writable: the
    /// client's obs-fold leniency rewrites folds in place.
    #[cfg(feature = "client")]
    #[inline]
    pub(crate) fn tail_mut(&mut self, start: usize) -> &mut [u8] {
        let filled = self.filled;
        self.data.get_mut(start..filled).unwrap_or(&mut [])
    }

    /// Bytes in the absolute range `start..end`.
    #[inline]
    pub(crate) fn range(&self, start: usize, end: usize) -> &[u8] {
        self.data.get(start..end).unwrap_or(&[])
    }

    /// Marks `n` unread bytes as consumed.
    #[inline]
    pub(crate) fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.filled);
    }

    /// Pins the bytes from the read cursor on (the start of a message head).
    #[inline]
    pub(crate) fn pin_at_pos(&mut self) {
        self.pin = Some((self.pos, self.pos));
    }

    /// Ends the pinned region at the read cursor (after the head is consumed).
    #[inline]
    pub(crate) fn extend_pin_to_pos(&mut self) {
        if let Some((start, _)) = self.pin {
            self.pin = Some((start, self.pos));
        }
    }

    /// Releases the pin: the previous message's head may be reclaimed.
    #[inline]
    pub(crate) fn unpin(&mut self) {
        self.pin = None;
    }

    /// Absolute offset of the pinned message start.
    #[inline]
    pub(crate) fn pin(&self) -> usize {
        self.pin.map_or(self.pos, |(start, _)| start)
    }

    /// Bytes compaction would free.
    fn reclaimable(&self) -> usize {
        match self.pin {
            Some((start, end)) => start + (self.pos - end),
            None => self.pos,
        }
    }

    /// Bytes compaction would copy, when it has anything to free: the unread
    /// input, and the pinned head unless it is at the front already.
    fn movable(&self) -> usize {
        let head = match self.pin {
            Some((start, end)) if start > 0 => end - start,
            _ => 0,
        };
        head + (self.filled - self.pos)
    }

    /// The parser has consumed all it can and needs more input: the next
    /// [`spare`](Self::spare) must not be empty.
    #[inline]
    pub(crate) fn await_input(&mut self) {
        (self.awaits, self.urgent) = (Awaits::Input, true);
    }

    /// The same for more of a body, of which much may come.
    #[inline]
    pub(crate) fn await_body(&mut self) {
        (self.awaits, self.urgent) = (Awaits::Body, true);
    }

    fn await_nothing(&mut self) {
        (self.awaits, self.urgent) = (Awaits::Nothing, false);
    }

    #[inline]
    pub(crate) const fn is_eof(&self) -> bool {
        self.eof
    }

    #[inline]
    pub(crate) fn set_eof(&mut self) {
        self.eof = true;
    }

    /// Writable space after the input. Empty when the buffer is at capacity
    /// and making room would cost more copying than it frees (see the module
    /// comment): parse first. Never empty after
    /// [`await_input`](Self::await_input) or [`await_body`](Self::await_body).
    pub(crate) fn spare(&mut self) -> &mut [u8] {
        let len = self.data.len();
        let body = self.awaits == Awaits::Body;
        let reclaimable = self.reclaimable();
        let pays = reclaimable > 0 && reclaimable >= self.movable();
        let half = reclaimable >= len / 2;
        if self.filled < len {
            if body && len - self.filled < BODY_WINDOW && pays && half {
                self.compact();
            }
        } else {
            // The peer has filled it, so it may have more than that at once.
            let small = body && reclaimable < BODY_WINDOW;
            if pays && (len == self.cap || (half && !small)) {
                self.compact();
            } else if len < self.cap {
                if small && pays {
                    // Or the consumed bytes would be carried along, and be in the way.
                    self.compact();
                }
                #[cfg(test)]
                {
                    self.regrown += self.filled;
                }
                let grown = len.saturating_mul(2).max(MIN_ALLOC).min(self.cap);
                // We already chose the growth factor. Letting Vec double
                // again on the final step can overshoot a non-power-of-two cap.
                self.data.reserve_exact(grown - len);
                self.data.resize(grown, 0);
            } else if reclaimable > 0 && self.urgent {
                self.compact();
            }
        }
        let filled = self.filled;
        self.data.get_mut(filled..).unwrap_or(&mut [])
    }

    /// Records that `n` bytes were written into [`spare`](Self::spare),
    /// rejecting counts beyond its length.
    #[inline]
    pub(crate) fn commit(&mut self, n: usize) -> Result<(), straumr_base::BadCount> {
        straumr_base::Transfer::Read.check(self.data.len() - self.filled, n)?;
        self.filled += n;
        // A read that brought nothing leaves the parser waiting.
        if n > 0 {
            self.await_nothing();
        }
        Ok(())
    }

    /// Copies as much of `bytes` as fits; returns how many were taken.
    pub(crate) fn feed(&mut self, mut bytes: &[u8]) -> usize {
        let mut taken = 0;
        while !bytes.is_empty() {
            let spare = self.spare();
            if spare.is_empty() {
                break;
            }
            let n = spare.len().min(bytes.len());
            spare[..n].copy_from_slice(&bytes[..n]);
            self.commit(n).unwrap();
            taken += n;
            bytes = &bytes[n..];
        }
        taken
    }

    fn move_to(&mut self, from: Range<usize>, to: usize) {
        #[cfg(test)]
        {
            self.compacted += from.len();
        }
        self.data.copy_within(from, to);
    }

    fn compact(&mut self) {
        self.urgent = false;
        let kept = match self.pin {
            Some((start, end)) => {
                if start > 0 {
                    self.move_to(start..end, 0);
                }
                self.pin = Some((0, end - start));
                end - start
            }
            None => 0,
        };
        let live = self.filled - self.pos;
        self.move_to(self.pos..self.filled, kept);
        self.pos = kept;
        self.filled = kept + live;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_buffer_never_exceeds_cap() {
        let mut b = Buffer::new(10_000);
        let big = vec![7u8; 50_000];
        assert_eq!(b.feed(&big), 10_000);
        assert!(b.spare().is_empty());
        assert_eq!(b.unread().len(), 10_000);
        assert_eq!(b.storage_capacity(), 10_000);
    }

    #[test]
    fn test_buffer_compaction_keeps_pinned_head() {
        let mut b = Buffer::new(8192);
        assert_eq!(b.feed(b"HEAD"), 4);
        b.pin_at_pos();
        b.consume(4);
        b.extend_pin_to_pos();
        let fill = vec![1u8; 8188];
        assert_eq!(b.feed(&fill), 8188);
        b.consume(8188);
        // Full: the next spare() must compact everything but the pin.
        assert_eq!(b.spare().len(), 8188);
        assert_eq!(b.pos(), 4);
        assert_eq!(b.range(b.pin(), b.pin() + 4), b"HEAD");
        assert_eq!(b.pin(), 0);
        b.unpin();
        assert_eq!(b.pin(), b.pos());
    }

    #[test]
    fn test_commit_rejects_excess_without_changing_input() {
        let mut b = Buffer::new(8192);
        assert_eq!(b.feed(b"G"), 1);
        assert_eq!(b.spare().len(), 4095);
        assert!(b.commit(usize::MAX).is_err());
        assert_eq!(b.unread(), b"G");
        b.commit(4095).unwrap();
        assert!(b.commit(usize::MAX).is_err());
        assert_eq!(b.unread().len(), 4096);
        // Without an allocation there is nothing to commit into.
        let mut b = Buffer::new(8192);
        assert!(b.commit(usize::MAX).is_err());
        assert!(b.unread().is_empty());
    }

    /// At capacity, room is made only when it frees what it moves; a waiting
    /// parser gets one exception, used up by a compaction or a commit.
    #[test]
    fn test_full_buffer_compacts_when_it_pays_or_once_for_a_waiting_parser() {
        let full = || {
            let mut b = Buffer::new(4096);
            assert_eq!(b.feed(&[7; 4096]), 4096);
            b.consume(1000);
            b
        };
        let mut b = full();
        assert!(b.spare().is_empty());
        assert_eq!(b.compacted, 0);
        b.consume(1048);
        assert_eq!(b.spare().len(), 2048);
        assert_eq!(b.compacted, 2048);

        let mut b = full();
        b.await_input();
        assert_eq!(b.spare().len(), 1000);
        assert_eq!(b.spare().len(), 1000);
        b.commit(1000).unwrap();
        b.consume(10);
        assert!(b.spare().is_empty());

        // An empty read keeps the permit; input uses it up.
        let mut b = full();
        b.await_input();
        b.commit(0).unwrap();
        assert_eq!(b.spare().len(), 1000);
        b.await_input();
        b.commit(1000).unwrap();
        b.consume(10);
        assert!(b.spare().is_empty());

        let mut b = full();
        b.await_input();
        b.reset();
        assert!(b.awaits == Awaits::Nothing && !b.urgent);
    }

    /// The pinned head moves to the front once and stays there.
    #[test]
    fn test_pinned_head_is_copied_once() {
        let mut b = Buffer::new(4096);
        assert_eq!(b.feed(&[1; 3000]), 3000);
        b.consume(3000);
        b.pin_at_pos();
        assert_eq!(b.feed(&[2; 1096]), 1096);
        b.consume(100);
        b.extend_pin_to_pos();
        b.consume(996);
        assert_eq!(b.spare().len(), 3996);
        assert_eq!(b.compacted, 100);
        b.commit(3996).unwrap();
        b.consume(3990);
        assert_eq!(b.spare().len(), 3990);
        assert_eq!(b.compacted, 106);
        assert_eq!(b.range(0, 100), [2; 100]);
    }

    /// A peer that fills what it is given gets a window worth a read, and
    /// asking again without input changes nothing.
    #[test]
    fn test_a_body_that_fills_the_buffer_gets_a_larger_window() {
        for head in [0, 100, 4094, 4095] {
            let mut b = Buffer::new(64 * 1024);
            b.pin_at_pos();
            assert_eq!(b.feed(&vec![1; head]), head);
            b.consume(head);
            b.extend_pin_to_pos();
            let mut windows = Vec::new();
            for _ in 0..12 {
                b.await_body();
                let window = b.spare().len();
                assert_eq!(b.spare().len(), window);
                windows.push(window);
                b.commit(window).unwrap();
                b.consume(window);
            }
            let large = windows.iter().filter(|n| **n >= BODY_WINDOW).count();
            assert!(large >= 8, "head of {head}: {windows:?}");
            assert!(b.storage_capacity() <= 32 * 1024, "head of {head}");
            assert_eq!(b.range(b.pin(), b.pin() + head), vec![1; head]);
        }
    }

    /// One that sends less keeps the smallest buffer, and never gets less than half of it.
    #[test]
    fn test_a_body_in_small_pieces_keeps_a_small_buffer() {
        let mut b = Buffer::new(64 * 1024);
        assert_eq!(b.feed(&[1; 100]), 100);
        b.pin_at_pos();
        b.consume(100);
        b.extend_pin_to_pos();
        for _ in 0..1000 {
            b.await_body();
            assert!(b.spare().len() > 1900);
            b.commit(1000).unwrap();
            b.consume(1000);
        }
        assert_eq!(b.storage_capacity(), 4096);
        // The end of a chunk line that is cut off goes along.
        b.await_body();
        b.spare()[..2].copy_from_slice(b"1f");
        b.commit(2).unwrap();
        for _ in 0..2 {
            b.await_body();
            assert!(!b.spare().is_empty());
            assert_eq!(b.unread(), b"1f");
        }
    }

    #[test]
    fn test_buffer_eof_flag() {
        let mut b = Buffer::new(64);
        assert!(!b.is_eof());
        b.set_eof();
        assert!(b.is_eof());
    }
}
