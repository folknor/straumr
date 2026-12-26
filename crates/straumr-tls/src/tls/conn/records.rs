//! Shared record buffers, receive budgets and handshake framing.
use crate::tls::{
    Error,
    codec::{handshake_len, hs_type},
    limits::{
        MAX_EMPTY_RECORDS, MAX_HANDSHAKE_REASSEMBLY, MAX_PENDING_OUTPUT, MAX_PENDING_PLAINTEXT,
        MAX_QUIET_MESSAGES,
    },
};
use alloc::vec::Vec;
/// Bound consecutive empty records separately from the bytes awaiting
/// collection by the application. Reading must not reset the empty count.
/// The other quiet-peer bounds, and how they relate, are in `tls::limits`.
#[derive(Default)]
pub(crate) struct ReceiveBudget {
    empty: u8,
    quiet: u16,
}

impl ReceiveBudget {
    // Count messages, not fragments, so a fragmented certificate counts once.
    pub(crate) fn control(&mut self) -> Result<(), Error> {
        if self.quiet >= MAX_QUIET_MESSAGES {
            return Err(Error::PeerFlood);
        }
        self.quiet += 1;
        Ok(())
    }
    pub(super) fn handshake_fragment(&mut self) {
        self.empty = 0;
    }

    pub(super) fn account(&mut self, pending: usize, incoming: usize) -> Result<(), Error> {
        if incoming == 0 {
            self.control()?;
            if self.empty >= MAX_EMPTY_RECORDS {
                return Err(Error::PeerFlood);
            }
            self.empty += 1;
        } else {
            self.empty = 0;
            self.quiet = 0;
        }
        if pending.saturating_add(incoming) > MAX_PENDING_PLAINTEXT {
            return Err(Error::PlaintextBufferFull);
        }
        Ok(())
    }
}

/// Moves every byte of `from` to the end of `out` and returns how many.
/// Both keep their allocations: into an empty `out` the two buffers trade
/// places, so the engine's buffer and the caller's alternate and neither is
/// freed or allocated again; otherwise the bytes are copied.
pub(crate) fn drain_into(from: &mut Vec<u8>, out: &mut Vec<u8>) -> usize {
    let n = from.len();
    if out.is_empty() {
        core::mem::swap(from, out);
    } else {
        out.extend_from_slice(from);
    }
    from.clear();
    n
}

/// The byte side of the record layer, the same for every engine: received
/// bytes not yet parsed, bytes queued for the wire, handshake bytes waiting
/// for the rest of their message, decrypted application data waiting for the
/// application, and the quiet-peer budget. `ConnectionCore` (TLS 1.3) and
/// `Records12` (TLS 1.2) each own one and differ only in how a record is
/// protected and what a record type means.
#[derive(Default)]
pub(crate) struct RecordBuffers {
    pub(super) inbuf: Vec<u8>,
    /// Read cursor into `inbuf`: the bytes before it are consumed records.
    /// Records are parsed (and decrypted in place) at the cursor and the
    /// consumed prefix is dropped by [`Self::compact`], so a burst of
    /// records costs one memmove rather than one per record.
    pub(super) in_off: usize,
    pub(super) outbuf: Vec<u8>,
    /// Reassembly buffer for handshake-message bytes spanning records.
    pub(super) hs_pending: HandshakeReassembly,
    /// Decrypted application data awaiting the application.
    pub(super) app_in: Vec<u8>,
    pub(super) budget: ReceiveBudget,
}

impl RecordBuffers {
    /// Even a partial record belongs to the current exchange for a transport
    /// that requires an empty connection before reuse.
    #[cfg(feature = "ureq")]
    pub(super) fn input_drained(&self) -> bool {
        self.in_off == self.inbuf.len() && self.hs_pending.is_empty() && self.app_in.is_empty()
    }

    /// Appends received bytes behind the unread ones.
    pub(super) fn feed(&mut self, bytes: &[u8]) {
        self.inbuf.extend_from_slice(bytes);
    }

    /// Drops the consumed prefix of `inbuf`.
    pub(super) fn compact(&mut self) {
        if self.in_off > 0 {
            self.inbuf.drain(..self.in_off);
            self.in_off = 0;
        }
    }

    /// Drops every received byte not yet handed to the state machine.
    pub(super) fn discard_input(&mut self) {
        self.inbuf.clear();
        self.in_off = 0;
        self.hs_pending.clear();
    }

    #[cfg(test)]
    pub(super) fn write_tls(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.outbuf)
    }

    pub(super) fn write_tls_into(&mut self, out: &mut Vec<u8>) -> usize {
        drain_into(&mut self.outbuf, out)
    }

    pub(super) fn wants_write(&self) -> bool {
        !self.outbuf.is_empty()
    }

    pub(super) fn pending_output(&self) -> usize {
        self.outbuf.len()
    }

    /// An empty queue takes one write of any size so draining always
    /// makes a retry possible. Otherwise count the entire wire image
    /// before sealing anything or advancing a sequence number.
    pub(super) fn check_output(&self, wire_bytes: usize) -> Result<(), Error> {
        if !self.outbuf.is_empty()
            && self.outbuf.len().saturating_add(wire_bytes) > MAX_PENDING_OUTPUT
        {
            return Err(Error::OutputBufferFull);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn take_received(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.app_in)
    }

    pub(super) fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        drain_into(&mut self.app_in, out)
    }
}

/// Handshake-message bytes waiting, across records, for the rest of their
/// message. Every engine reassembles through this one type, TLS 1.2 and
/// TLS 1.3 alike, so the bound and the framing rule exist once.
#[derive(Default)]
pub(crate) struct HandshakeReassembly(Vec<u8>);

impl HandshakeReassembly {
    /// Appends handshake-message bytes, enforcing
    /// [`MAX_HANDSHAKE_REASSEMBLY`]. A peer that streams a giant length-claim
    /// or fragments without ever completing a message would otherwise grow
    /// the buffer without bound (up to ~16 MiB per connection before
    /// authentication); refuse with `RecordOverflow` instead.
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.0.len().saturating_add(bytes.len()) > MAX_HANDSHAKE_REASSEMBLY {
            return Err(Error::RecordOverflow);
        }
        let start = self.0.len();
        self.0.extend_from_slice(bytes);
        // A header may straddle records or follow another buffered message.
        let mut rest = &self.0[..];
        loop {
            match handshake_len(rest) {
                Ok(Some(len)) if len < rest.len() => rest = &rest[len..],
                Ok(_) => break,
                Err(error) => {
                    self.0.truncate(start);
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// Appends as much of `bytes` as belongs to a ClientHello that is the first message, and
    /// returns the rest, which nothing here has looked at. The message is refused once its
    /// header is there, if it is too long or another one.
    ///
    /// Only for a buffer that has at most the front of that message.
    pub(super) fn push_client_hello<'a>(&mut self, mut bytes: &'a [u8]) -> Result<&'a [u8], Error> {
        loop {
            let end = match handshake_len(&self.0)? {
                None => 4,
                Some(_) if self.0[0] != hs_type::CLIENT_HELLO => {
                    return Err(Error::UnexpectedMessage);
                }
                Some(total) => total,
            };
            debug_assert!(self.0.len() <= end, "more than the first message");
            let missing = end.saturating_sub(self.0.len()).min(bytes.len());
            if missing == 0 {
                return Ok(bytes);
            }
            let (part, rest) = bytes.split_at(missing);
            self.0.extend_from_slice(part);
            bytes = rest;
        }
    }

    /// The first handshake message (`4 + u24` length), if it is complete. A
    /// length-claim beyond the cap is still read here, but it never
    /// completes: [`push`](Self::push) refuses the bytes first.
    pub(super) fn first(&self) -> Option<&[u8]> {
        // Every available header was validated when it was appended.
        self.0.get(..handshake_len(&self.0).ok()??)
    }

    /// Removes the [`first`](Self::first) message.
    pub(crate) fn pop(&mut self) -> Option<Vec<u8>> {
        let total = self.first()?.len();
        Some(self.0.drain(..total).collect())
    }

    /// Whether part of a message is waiting. Records of another content
    /// type, and a key change, must not interleave with one (RFC 8446
    /// §5.1, RFC 5246 §6.2.1).
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
}
