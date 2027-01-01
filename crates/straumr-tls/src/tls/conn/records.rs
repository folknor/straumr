//! Shared record buffers, receive budgets and handshake framing.
use crate::tls::{
    Alert, CertificateMessageLimit, Error, HandshakeMessage,
    codec::{AlertAction, InboundAlertPolicy, handshake_header},
    limits::{
        MAX_CLIENT_HELLO, MAX_EMPTY_RECORDS, MAX_HANDSHAKE_MESSAGE, MAX_PENDING_OUTPUT,
        MAX_PENDING_PLAINTEXT, MAX_QUIET_MESSAGES,
    },
};
use alloc::vec::Vec;
use straumr_base::wipe::Bytes;

mod layer;
pub(crate) use layer::RecordLayer;
pub(super) use layer::{Incoming, KeyUpdates, send};

/// Bound consecutive empty records separately from the bytes awaiting
/// collection by the application. Reading must not reset the empty count.
/// The other quiet-peer bounds, and how they relate, are in `tls::limits`.
#[derive(Default)]
pub(crate) struct ReceiveBudget {
    empty: u8,
    quiet: u16,
}

impl ReceiveBudget {
    // TLS 1.2 charges each assembled alert before acting on it. In the
    // opening and TLS 1.3 a terminal alert wins even at the quiet limit.
    pub(super) fn alert(
        &mut self,
        policy: InboundAlertPolicy,
        alert: Alert,
        phase: crate::tls::codec::ReceivePhase,
    ) -> Result<AlertAction, Error> {
        let action = policy.classify(alert, phase);
        if policy == InboundAlertPolicy::Tls12 || action == AlertAction::Continue {
            self.control()?;
        }
        Ok(action)
    }

    // Count messages, not fragments, so a fragmented certificate counts once.
    pub(crate) fn control(&mut self) -> Result<(), Error> {
        MAX_QUIET_MESSAGES.check_next(self.quiet)?;
        self.quiet += 1;
        Ok(())
    }
    pub(super) fn handshake_fragment(&mut self) {
        self.empty = 0;
    }

    pub(super) fn account(&mut self, pending: usize, incoming: usize) -> Result<(), Error> {
        if incoming == 0 {
            self.control()?;
            MAX_EMPTY_RECORDS.check_next(self.empty)?;
            self.empty += 1;
        } else {
            self.empty = 0;
            self.quiet = 0;
        }
        MAX_PENDING_PLAINTEXT.check_add(pending, incoming)
    }
}

/// Drops the first `at` bytes of `buf`, which were read, and starts at its front again. If that
/// is all of it, its room goes too: a connection can be idle for hours, and keeps none for what
/// may come then.
pub(super) fn drop_read(buf: &mut Vec<u8>, at: &mut usize) {
    if *at == buf.len() {
        drop(core::mem::take(buf));
    } else {
        buf.drain(..*at);
    }
    *at = 0;
}

/// Moves every byte of `from` to the end of `out` and returns how many.
/// Into an empty `out` the two buffers trade places, also if there is nothing in either. So the
/// caller decides whether there is an allocation for the next bytes: the engine goes on with the
/// room that `out` had, and with none if it had none. Otherwise the bytes are copied, and `from`
/// keeps its room.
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
    pub(super) inbuf: Bytes,
    /// Read cursor into `inbuf`: the bytes before it are consumed records.
    /// Records are parsed (and decrypted in place) at the cursor and the
    /// consumed prefix is dropped by [`Self::compact`], so a burst of
    /// records costs one memmove rather than one per record. No room is kept
    /// once all is consumed.
    pub(super) in_off: usize,
    pub(super) output: Output,
    /// Reassembly buffer for handshake-message bytes spanning records.
    pub(super) hs_pending: HandshakeReassembly,
    /// Decrypted application data awaiting the application.
    pub(super) app_in: Bytes,
    pub(super) budget: ReceiveBudget,
    /// The peer's `close_notify` was processed: nothing it sends afterwards
    /// is read (RFC 8446 §6.1). Lets callers tell a graceful shutdown from
    /// an abrupt transport close (truncation), which the engine's closed
    /// state alone cannot. One before the handshake completes ends it with an error instead.
    pub(super) received_close_notify: bool,
}

/// Which goodbyes there were.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CloseState {
    /// Ours is queued.
    pub(crate) sent: bool,
    /// The peer's was read.
    pub(crate) received: bool,
    /// The one calls for the other.
    mutual: bool,
}

impl CloseState {
    /// Before the hello of the peer, in whose place a `close_notify` is an error.
    pub(crate) fn opening(sent: bool) -> Self {
        Self {
            sent,
            ..Self::default()
        }
    }
    /// The peer has closed, and this protocol requires our write side to close too. That stays so
    /// once it has.
    pub(crate) fn reply_required(self) -> bool {
        self.received && self.mutual
    }
}

/// The queued prefix remains readable after a gap. No subsequent flight
/// can extend it, even under a fresh write key.
#[derive(Default)]
pub(crate) struct Output {
    bytes: Vec<u8>,
    first: Option<Error>,
    closed: bool,
    fatal: crate::tls::AlertOutcome,
}

use crate::tls::{AlertDescription, AlertOutcome, ContentType, ProtocolVersion};

/// Protection differs by epoch. The lifetime of the write side does not.
pub(crate) trait Writer {
    fn output(&self) -> &Output;
    fn output_mut(&mut self) -> &mut Output;
    fn write_alert(&mut self, alert: Alert) -> Result<(), Error>;
    fn closed(&mut self) {}

    fn sent_close_notify(&self) -> bool {
        self.output().closed
    }
    fn fatal_alert_outcome(&self) -> AlertOutcome {
        self.output().fatal
    }

    fn send_close_notify(&mut self) -> Result<(), Error> {
        self.output().check()?;
        if !self.sent_close_notify() {
            self.write_alert(Alert::warning(AlertDescription::CloseNotify))
                .inspect_err(|error| self.output_mut().fail(error.clone()))?;
            self.output_mut().closed = true;
            self.closed();
        }
        Ok(())
    }

    fn send_alert(&mut self, description: AlertDescription) {
        if self.output().fatal == AlertOutcome::None {
            let result = if self.sent_close_notify() {
                AlertOutcome::Suppressed(description)
            } else if self.write_alert(Alert::fatal(description)).is_ok() {
                AlertOutcome::Queued(description)
            } else {
                AlertOutcome::Failed(description)
            };
            self.output_mut().fatal = result;
        }
    }
}

impl Writer for RecordBuffers {
    fn output(&self) -> &Output {
        &self.output
    }
    fn output_mut(&mut self) -> &mut Output {
        &mut self.output
    }
    fn write_alert(&mut self, alert: Alert) -> Result<(), Error> {
        self.output.plain(ContentType::Alert, &alert.encode())
    }
}

impl Output {
    pub(super) fn plain(&mut self, kind: ContentType, bytes: &[u8]) -> Result<(), Error> {
        use crate::tls::codec::{MAX_PLAINTEXT_FRAGMENT, fragments};
        for fragment in fragments(bytes, MAX_PLAINTEXT_FRAGMENT) {
            self.plain_fragment(kind, fragment)?;
        }
        self.check()
    }

    pub(super) fn plain_fragment(
        &mut self,
        kind: ContentType,
        fragment: &[u8],
    ) -> Result<(), Error> {
        self.append(|out| {
            crate::tls::codec::write_record(out, kind, ProtocolVersion::TLSv1_2, fragment)
        })
        .inspect_err(|e| self.fail(e.clone()))
    }

    pub(super) fn check(&self) -> Result<(), Error> {
        self.first
            .as_ref()
            .map_or(Ok(()), |error| Err(error.clone()))
    }

    pub(super) fn fail(&mut self, error: Error) {
        self.first.get_or_insert(error);
    }

    pub(super) fn append(
        &mut self,
        write: impl FnOnce(&mut Vec<u8>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.check()?;
        self.writable()?;
        // An unwind during a write invalidates the current epoch. Keep
        // the latch armed unless the writer returns normally.
        self.first = Some(Error::Internal(crate::tls::InternalFault::RecordEpoch));
        let result = write(&mut self.bytes);
        self.first = match &result {
            Err(error @ Error::Internal(crate::tls::InternalFault::RecordSeal(_))) => {
                Some(error.clone())
            }
            _ => None,
        };
        result
    }

    /// Whether the write side is still open. A previous write error
    /// is checked separately, after the KeyUpdate count for a rekey.
    pub(super) fn writable(&self) -> Result<(), Error> {
        if self.closed || self.fatal != AlertOutcome::None {
            return Err(Error::InappropriateState);
        }
        Ok(())
    }
}

impl RecordBuffers {
    /// Even a partial record belongs to the current exchange for a transport
    /// that requires an empty connection before reuse.
    pub(crate) fn input_drained(&self) -> bool {
        self.in_off == self.inbuf.len() && self.hs_pending.is_empty() && self.app_in.is_empty()
    }

    /// Appends received bytes behind the unread ones.
    pub(super) fn feed(&mut self, bytes: &[u8]) {
        self.inbuf.extend_from_slice(bytes);
    }

    /// Drops the consumed prefix of `inbuf`.
    pub(super) fn compact(&mut self) {
        self.inbuf.consume(core::mem::take(&mut self.in_off));
    }

    /// Drops every received byte not yet handed to the state machine.
    pub(super) fn discard_input(&mut self) {
        self.inbuf = Bytes::default();
        self.in_off = 0;
        self.hs_pending.clear();
    }

    pub(crate) fn write_tls_into(&mut self, out: &mut Vec<u8>) -> usize {
        drain_into(&mut self.output.bytes, out)
    }

    pub(crate) fn pending_output(&self) -> usize {
        self.output.bytes.len()
    }

    /// An empty queue takes one write of any size so draining always
    /// makes a retry possible. Otherwise count the entire wire image
    /// before sealing anything or advancing a sequence number.
    pub(super) fn check_output(&self, wire_bytes: usize) -> Result<(), Error> {
        if !self.output.bytes.is_empty()
            && self.output.bytes.len().saturating_add(wire_bytes) > MAX_PENDING_OUTPUT
        {
            return Err(Error::OutputBufferFull);
        }
        Ok(())
    }

    pub(super) fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.app_in.drain_into(out)
    }
}

/// Handshake-message bytes waiting, across records, for the rest of their
/// message. Every engine reassembles through this one type, TLS 1.2 and
/// TLS 1.3 alike, so the bounds and the framing rule exist once.
///
/// A message is judged when it is asked for and not when its bytes come, so by the state that is
/// going to handle it: the one in front of it in the same record can change that, and even the
/// engine.
///
/// It lives as long as the connection, and a message can be long, so it keeps no room for the
/// next one: the last complete message takes the allocation with it, and an incomplete one
/// behind it gets its own. Until then a cursor passes over the messages already popped, so the
/// work is linear in what the peer sends, also where many messages share a record.
#[derive(Default)]
pub(crate) struct HandshakeReassembly {
    bytes: Vec<u8>,
    /// Read cursor: the bytes before it were popped. It is only ahead of a complete message,
    /// which is popped next.
    start: usize,
}

impl HandshakeReassembly {
    /// Once all complete messages have been removed, only a handshake
    /// fragment may continue an unfinished message.
    pub(super) fn allow_record(&self, kind: ContentType) -> Result<(), Error> {
        if kind != ContentType::Handshake && !self.is_empty() {
            return Err(crate::tls::RecordRule::HandshakeInterrupted.into());
        }
        Ok(())
    }

    fn waiting(&self) -> &[u8] {
        &self.bytes[self.start..]
    }

    /// Appends what one record has, and judges none of it.
    ///
    /// Before another record is appended, [`pop`](Self::pop) has to have found nothing more. So
    /// whatever the peer sends, this holds at most one message whose length was accepted and is
    /// not all there, and one record.
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        debug_assert_eq!(self.start, 0, "a complete message is waiting");
        self.bytes.extend_from_slice(bytes);
    }

    pub(super) fn header(&self) -> Option<(HandshakeMessage, usize)> {
        handshake_header(self.waiting())
    }

    /// Only the first message, even if its last record began another.
    pub(super) fn first(&self) -> Option<&[u8]> {
        let waiting = self.waiting();
        waiting.get(..self.header()?.1)
    }

    /// Removes the first message, if it is complete. One that says it is longer than accepted is
    /// refused as soon as its header is there.
    ///
    /// `certificate` is the limit for a Certificate message where one is due. Anywhere else it is
    /// a message like any other, which the engine is going to refuse. The state can change while
    /// a message is incomplete, so its header is judged each time.
    pub(crate) fn pop(
        &mut self,
        certificate: Option<CertificateMessageLimit>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let Some(len) = self.complete_len(certificate)? else {
            return Ok(None);
        };
        let end = self.start + len;
        Ok(Some(self.remove(end)))
    }

    pub(super) fn complete_len(
        &self,
        certificate: Option<CertificateMessageLimit>,
    ) -> Result<Option<usize>, Error> {
        let waiting = self.waiting();
        let Some((kind, len)) = handshake_header(waiting) else {
            return Ok(None);
        };
        let bound = match (kind, certificate) {
            (HandshakeMessage::ClientHello, _) => MAX_CLIENT_HELLO,
            (HandshakeMessage::Certificate, Some(limit)) => limit.bound(),
            _ => MAX_HANDSHAKE_MESSAGE,
        };
        bound.check(len)?;
        if waiting.len() < len {
            return Ok(None);
        }
        Ok(Some(len))
    }

    fn remove(&mut self, end: usize) -> Vec<u8> {
        let behind = &self.bytes[end..];
        // Only whether it is all there. It is judged when it is asked for.
        if handshake_header(behind).is_some_and(|(_, next)| next <= behind.len()) {
            let message = self.bytes[self.start..end].to_vec();
            self.start = end;
            return message;
        }
        let behind = self.bytes.split_off(end);
        let mut message = core::mem::replace(&mut self.bytes, behind);
        message.drain(..core::mem::take(&mut self.start));
        message
    }

    /// Whether part of a message is waiting. Records of another content
    /// type, and a key change, must not interleave with one (RFC 8446
    /// §5.1, RFC 5246 §6.2.1).
    pub(crate) fn is_empty(&self) -> bool {
        self.waiting().is_empty()
    }

    /// The type of the message that waits, complete or not.
    pub(super) fn first_kind(&self) -> Option<HandshakeMessage> {
        self.waiting().first().copied().map(HandshakeMessage::of)
    }

    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}

/// What is queued, also to fill it, and what has come, each in a buffer of its own.
#[cfg(test)]
impl Output {
    pub(super) fn buffer(&mut self) -> &mut Vec<u8> {
        &mut self.bytes
    }
}
#[cfg(test)]
impl RecordBuffers {
    pub(super) fn write_tls(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output.bytes)
    }
    pub(super) fn take_received(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.app_in).into_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::TlsLimit;
    use crate::tls::codec::hs_type;

    #[test]
    fn handshake_fragment_resets_only_the_empty_run() {
        let mut budget = ReceiveBudget::default();
        budget.account(0, 0).unwrap();
        budget.handshake_fragment();
        assert_eq!((budget.empty, budget.quiet), (0, 1));
    }

    #[test]
    fn receive_limits_and_progress() {
        use crate::tls::TlsLimit as L;
        use crate::tls::limits::{MAX_EMPTY_RECORDS, MAX_QUIET_MESSAGES};
        let empty = u16::from(MAX_EMPTY_RECORDS.max());
        let quiet = MAX_QUIET_MESSAGES.max();
        assert_eq!((empty, quiet), (32, 1024));
        let mut budget = ReceiveBudget::default();
        for _ in 0..empty {
            budget.account(0, 0).unwrap();
        }
        let over = |limit| Err(Error::Limit(limit));
        assert_eq!(budget.account(0, 0), over(L::EmptyApplicationRecords));
        budget.account(0, 1).unwrap();
        for _ in 0..quiet {
            budget.control().unwrap();
        }
        assert_eq!(budget.control(), over(L::QuietMessages));
        // An empty record that is one too many for both is charged as a message first.
        budget.account(0, 1).unwrap();
        for _ in 0..quiet - empty {
            budget.control().unwrap();
        }
        for _ in 0..empty {
            budget.account(0, 0).unwrap();
        }
        assert_eq!(budget.account(0, 0), over(L::QuietMessages));
        let limit = crate::tls::limits::MAX_PENDING_PLAINTEXT.max();
        budget.account(limit - 1, 1).unwrap();
        budget.account(limit, 0).unwrap();
        assert_eq!(budget.account(limit, 1), over(L::UnreadPlaintext));
    }

    #[test]
    fn compaction_and_collection_keep_only_the_unread_bytes() {
        let mut records = RecordBuffers::default();
        records.feed(b"plaintextpartial");
        records.in_off = 9;
        records.compact();
        assert_eq!(&*records.inbuf, b"partial");
        assert_eq!(records.in_off, 0);
        records.app_in.extend_from_slice(b"second");
        let mut out = b"first".to_vec();
        assert_eq!(records.take_received_into(&mut out), 6);
        assert_eq!(out, b"firstsecond");
        assert!(records.app_in.is_empty());
        records.discard_input();
        assert!(records.inbuf.is_empty());
    }

    /// A handshake message of `len` bytes, of a type without a limit of its own.
    fn message(len: usize, fill: u8) -> Vec<u8> {
        let [_, high, mid, low] = u32::try_from(len - 4).unwrap().to_be_bytes();
        let mut message = alloc::vec![hs_type::CERTIFICATE, high, mid, low];
        message.resize(len, fill);
        message
    }

    fn pop(buffer: &mut HandshakeReassembly) -> Option<Vec<u8>> {
        buffer.pop(None).unwrap()
    }

    /// Whatever went through, what is kept is of the size of what waits.
    #[test]
    fn a_popped_message_leaves_no_room_behind() {
        let long = message(100_000, 1);
        let next = message(300, 2);
        // A part of the next message, with and without its whole header.
        for part in [0, 1, 3, 4, 100, 299] {
            // Messages between the long one and that part.
            for between in [0, 1, 5] {
                let mut wire = long.clone();
                let mut expected = alloc::vec![long.clone()];
                for n in 0..between {
                    expected.push(message(4 + n, 3));
                    wire.extend(message(4 + n, 3));
                }
                wire.extend(&next[..part]);

                let mut buffer = HandshakeReassembly::default();
                for record in wire.chunks(16 * 1024) {
                    buffer.push(record);
                }
                for message in &expected {
                    assert_eq!(buffer.first(), Some(&message[..]));
                    assert!(!buffer.is_empty());
                    assert_eq!(pop(&mut buffer).as_ref(), Some(message));
                }
                assert_eq!(pop(&mut buffer), None);
                assert_eq!(buffer.is_empty(), part == 0);
                assert_eq!(buffer.waiting(), &next[..part]);
                let kept = buffer.bytes.capacity();
                assert!(kept < 2 * part.max(1), "{kept} for {part}, {between}");

                buffer.push(&next[part..]);
                assert_eq!(pop(&mut buffer).as_ref(), Some(&next));
                assert_eq!(buffer.bytes.capacity(), 0);
            }
        }
    }

    #[test]
    fn a_cleared_buffer_has_no_room() {
        let mut buffer = HandshakeReassembly::default();
        buffer.push(&message(100_000, 1)[..99_999]);
        buffer.clear();
        assert!(buffer.is_empty());
        assert_eq!(buffer.bytes.capacity(), 0);
        // Also between two messages.
        let two = [message(5, 1), message(5, 2)].concat();
        buffer.push(&two);
        pop(&mut buffer).unwrap();
        buffer.clear();
        assert_eq!(pop(&mut buffer), None);
        buffer.push(&two);
        assert_eq!(pop(&mut buffer), Some(message(5, 1)));
    }

    /// The bytes behind a message are not moved for each message in front of them.
    #[test]
    fn messages_in_one_record_are_popped_in_place() {
        let mut buffer = HandshakeReassembly::default();
        buffer.push(&message(4, 0).repeat(1000));
        let at = buffer.bytes.as_ptr();
        for left in (1..1000).rev() {
            assert_eq!(pop(&mut buffer), Some(message(4, 0)));
            assert_eq!(buffer.waiting().len(), 4 * left);
            let passed = 4 * (1000 - left);
            assert_eq!(buffer.waiting().as_ptr(), at.wrapping_add(passed));
        }
        assert_eq!(pop(&mut buffer), Some(message(4, 0)));
        assert_eq!(buffer.bytes.capacity(), 0);
    }

    /// The header alone says whether a message is too long. Its bytes and those of the next one
    /// do not count, and a header is judged wherever a record ends in it.
    #[test]
    fn a_message_is_judged_by_its_own_length() {
        let limit = |bytes| Some(CertificateMessageLimit::new(bytes).unwrap());
        let general = MAX_HANDSHAKE_MESSAGE.max();
        let (certificate, status) = (hs_type::CERTIFICATE, hs_type::CERTIFICATE_STATUS);
        for (kind, due, most, name) in [
            (
                hs_type::CLIENT_HELLO,
                None,
                MAX_CLIENT_HELLO.max(),
                TlsLimit::ClientHello,
            ),
            (status, None, general, TlsLimit::HandshakeMessage),
            (
                status,
                limit(4 * general),
                general,
                TlsLimit::HandshakeMessage,
            ),
            (certificate, None, general, TlsLimit::HandshakeMessage),
            (
                certificate,
                limit(1024),
                1024,
                TlsLimit::CertificateMessage(1024),
            ),
            (
                certificate,
                limit(4 * general),
                4 * general,
                TlsLimit::CertificateMessage(4 * general),
            ),
        ] {
            let mut whole = message(most, 7);
            whole[0] = kind;
            let mut over = message(most + 1, 7);
            over[0] = kind;
            for cut in 1..=4 {
                let mut buffer = HandshakeReassembly::default();
                // The next one begins in the same record, and is too long itself.
                buffer.push(&whole[..cut]);
                assert_eq!(buffer.pop(due), Ok(None));
                buffer.push(&[&whole[cut..], &over[..cut]].concat());
                assert_eq!(buffer.pop(due).unwrap().as_ref(), Some(&whole));
                if cut < 4 {
                    assert_eq!(buffer.pop(due), Ok(None));
                    buffer.push(&over[cut..4]);
                }
                let refused = Err(Error::Limit(name));
                assert_eq!(buffer.pop(due), refused, "{name:?} {cut}");
                assert_eq!(buffer.pop(due), refused);
            }
        }
    }

    /// One that was not due when its first bytes came can be by the time it is complete, and the
    /// other way round.
    #[test]
    fn what_is_due_can_change_within_a_message() {
        let limit = Some(CertificateMessageLimit::new(1024).unwrap());
        let mut buffer = HandshakeReassembly::default();
        buffer.push(&message(1025, 1)[..1000]);
        assert_eq!(buffer.pop(None), Ok(None));
        let over = Err(Error::Limit(TlsLimit::CertificateMessage(1024)));
        assert_eq!(buffer.pop(limit), over);
        // A complete one is no exception.
        buffer.push(&[1; 25]);
        assert_eq!(buffer.pop(limit), over);
        assert_eq!(buffer.pop(None), Ok(Some(message(1025, 1))));
    }
}
