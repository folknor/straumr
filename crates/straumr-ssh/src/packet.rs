//! Evidence at the boundary of a single authenticated packet.
use crate::limits;
use std::num::NonZeroUsize;

/// One raw read or one piece of channel data. A packet spanning reads inherits
/// the mark of its first wire byte. Copy that mark before buffering the header.
pub struct Marked<'a, M> {
    bytes: &'a [u8],
    mark: M,
}

impl<'a, M: Clone> Marked<'a, M> {
    pub fn new(bytes: &'a [u8], mark: M) -> Option<Self> {
        (!bytes.is_empty()).then_some(Self { bytes, mark })
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub fn mark(&self) -> &M {
        &self.mark
    }

    /// The returned prefix and the retained suffix share the original evidence.
    /// For channel data restore credit only for the returned bytes.
    pub fn take(&mut self, count: NonZeroUsize) -> Option<Self> {
        let (bytes, rest) = self.bytes.split_at_checked(count.get())?;
        let mark = self.mark.clone();
        self.bytes = rest;
        Some(Self { bytes, mark })
    }
}

/// Owned alongside the incomplete wire packet. Subsequent reads cannot
/// change its evidence. Authentication consumes it once, even for a control.
pub struct PacketMark<M>(M);

impl<M: Clone> PacketMark<M> {
    pub fn first(read: &Marked<'_, M>) -> Option<Self> {
        (!read.bytes.is_empty()).then(|| Self(read.mark.clone()))
    }

    pub fn data(self, bytes: &[u8]) -> Option<Marked<'_, M>> {
        Marked::new(bytes, self.0)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Accepted {
    Queued(NonZeroUsize),
    Blocked,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WriteError {
    Empty,
    TooLarge,
    Lost,
    ImpossibleCount,
    Complete,
}

/// A sealed packet. Only a successful settlement releases the next prefix.
pub struct Outgoing {
    wire: Vec<u8>,
    offset: Option<usize>,
    data: usize,
}

impl Outgoing {
    /// Control and identification have zero channel bytes.
    pub fn new(wire: Vec<u8>, data: usize) -> Result<Self, WriteError> {
        if wire.is_empty() {
            return Err(WriteError::Empty);
        }
        if wire.len() > limits::WIRE
            || data > limits::CHANNEL_DATA
            || (data > 0 && data + limits::TAG >= wire.len())
        {
            return Err(WriteError::TooLarge);
        }
        Ok(Self {
            wire,
            offset: Some(0),
            data,
        })
    }

    pub fn remaining(&self) -> Result<&[u8], WriteError> {
        Ok(&self.wire[self.offset.ok_or(WriteError::Lost)?..])
    }

    /// Use the same offer for accounting and for the socket call.
    /// Abandoning it seals output even on unwind.
    pub fn offer(&mut self, cap: NonZeroUsize) -> Result<Offer<'_>, WriteError> {
        let rest = self.remaining()?;
        if rest.is_empty() {
            return Err(WriteError::Complete);
        }
        let len = cap.get().min(rest.len());
        let offset = self.offset.take().ok_or(WriteError::Lost)?;
        Ok(Offer {
            packet: self,
            offset,
            len,
        })
    }
}

#[must_use]
pub struct Offer<'p> {
    packet: &'p mut Outgoing,
    offset: usize,
    len: usize,
}

impl Offer<'_> {
    /// Whether the entire offer would finish this packet (including control packets).
    pub fn finishes(&self) -> bool {
        self.offset + self.len == self.packet.wire.len()
    }
    pub fn wire(&self) -> &[u8] {
        &self.packet.wire[self.offset..][..self.len]
    }

    /// Publish before the write, even if it might never return.
    pub fn possible(&self) -> usize {
        self.completed(self.len)
    }

    fn completed(&self, count: usize) -> usize {
        if self.offset + count == self.packet.wire.len() {
            self.packet.data
        } else {
            0
        }
    }

    /// Returns confirmed channel bytes. Settle zero on known non-delivery
    /// (including a pending poll). On unknown delivery abandon this offer.
    pub fn settle(self, count: usize) -> Result<usize, WriteError> {
        if count > self.len {
            return Err(WriteError::ImpossibleCount);
        }
        self.packet.offset = Some(self.offset + count);
        Ok(self.completed(count))
    }
}

/// Driver callbacks. Publish before every offer, including retries.
/// Pending settles zero. An error or unwind without settlement calls
/// `lose` while the published bound still includes the outstanding offer.
pub trait Ledger {
    type Mark: Clone;
    /// One identification or packet completed in either direction.
    fn packet(&mut self) {}
    fn arrival(&mut self) -> Self::Mark;
    fn offer(&mut self, possible: usize);
    fn settle(&mut self, complete: usize);
    /// Delivery is unknown. Resolve any racing reads without confirming the
    /// offer. Also called during unwinding, so this must never panic.
    fn lose(&mut self);
}
impl Ledger for () {
    type Mark = ();
    fn arrival(&mut self) {}
    fn offer(&mut self, _: usize) {}
    fn settle(&mut self, _: usize) {}
    fn lose(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, OnceLock};

    fn size(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).unwrap()
    }

    #[test]
    fn every_tag_cut_and_retry_keeps_the_first_offer() {
        let wire = [1; 64];
        for cut in wire.len() - limits::TAG..wire.len() {
            let mut packet = Outgoing::new(wire.to_vec(), 7).unwrap();
            let first = packet.offer(size(64)).unwrap();
            assert_eq!(first.possible(), 7);
            let result = Arc::new(OnceLock::new());
            let read = Marked::new(b"r", Arc::clone(&result)).unwrap();
            let mark = PacketMark::first(&read).unwrap();
            result.set(first.settle(cut).unwrap()).unwrap();
            let retry = packet.offer(size(64)).unwrap();
            assert_eq!(retry.wire(), &wire[cut..]);
            assert_eq!(retry.settle(64 - cut), Ok(7));
            let mut arrival = mark.data(b"reply").unwrap();
            assert_eq!(arrival.take(size(1)).unwrap().mark().get(), Some(&0));
            assert!(arrival.take(size(5)).is_none());
            assert_eq!(arrival.bytes(), b"eply");
            assert_eq!(arrival.mark().get(), Some(&0));
            assert!(matches!(packet.offer(size(1)), Err(WriteError::Complete)));
        }
    }

    #[test]
    fn only_the_offered_end_counts_and_loss_is_final() {
        for data in [0, 7] {
            let mut packet = Outgoing::new(vec![0; 64], data).unwrap();
            let prefix = packet.offer(size(63)).unwrap();
            assert_eq!(prefix.possible(), 0);
            assert_eq!(prefix.settle(63), Ok(0));
            let last = packet.offer(size(1)).unwrap();
            assert_eq!(last.possible(), data);
            assert_eq!(last.settle(0), Ok(0));
            assert_eq!(packet.offer(size(1)).unwrap().possible(), data);
            assert_eq!(packet.remaining(), Err(WriteError::Lost));
        }
        let mut packet = Outgoing::new(vec![0; 64], 7).unwrap();
        assert_eq!(
            packet.offer(size(1)).unwrap().settle(2),
            Err(WriteError::ImpossibleCount)
        );
        assert!(matches!(packet.offer(size(1)), Err(WriteError::Lost)));
    }
}
