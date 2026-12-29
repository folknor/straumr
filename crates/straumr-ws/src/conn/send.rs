//! Output admission, frame encoding, automatic replies and split sends.

use super::{
    Connection, Endpoint, Role,
    lifecycle::{ClosedBy, InputEnd, Phase},
};
use crate::{
    CallRefusal, CloseCode, Limits, Message, MessageKind, PreparedMessage, WsError,
    frame::{
        Control, ControlRef, Fragments, MAX_CONTROL_PAYLOAD, MAX_HEADER_LEN, Piece, apply_mask,
        header_len, masks,
    },
    memory::WipedVec,
    tuning::OUT_COMPACT,
};
use core::{fmt, num::NonZeroUsize};
use straumr_crypto::Zeroize;

/// The largest control frame: 2 header bytes, a 4-byte mask for a client, 125
/// bytes of payload.
pub(super) const CONTROL_MAX: usize =
    header_len(MAX_CONTROL_PAYLOAD as u64, true) + MAX_CONTROL_PAYLOAD;
/// The most bytes of automatic frames that may follow the last frame the
/// caller queued: a Pong partly written, a keepalive Ping, and the latest
/// Pong. They are not counted against the caller's budget, so an item that
/// fits an empty queue fits whatever the connection queued by itself since.
pub(crate) const AUTOMATIC: usize = CONTROL_MAX + KEEPALIVE_FRAME + CONTROL_MAX;
const PING_BYTES: usize = size_of::<u64>();
const KEEPALIVE_FRAME: usize = header_len(PING_BYTES as u64, true) + PING_BYTES;
/// Output allowed above `max_output`: the automatic frames, then a Close, so
/// a full queue can still answer and close.
pub(crate) const CONTROL_HEADROOM: u64 = (AUTOMATIC + CONTROL_MAX) as u64;

#[derive(Clone, Copy)]
enum Data<'a> {
    Text(&'a str),
    Binary(&'a [u8]),
}
impl<'a> Data<'a> {
    fn kind(self) -> MessageKind {
        match self {
            Self::Text(_) => MessageKind::Text,
            Self::Binary(_) => MessageKind::Binary,
        }
    }
    fn bytes(self) -> &'a [u8] {
        match self {
            Self::Text(text) => text.as_bytes(),
            Self::Binary(data) => data,
        }
    }
}

/// A send that finds no memory leaves the connection as it was. For a reply
/// that the connection owes, the same failure is the end of it.
fn unsent(error: WsError) -> WsError {
    match error {
        WsError::AllocationFailed => WsError::Refused(CallRefusal::AllocationFailed),
        other => other,
    }
}

/// The endpoint determines the masking cost and supplies the keys.
/// All positions are offsets into this queue, adjusted together on advance.
pub(super) struct OutputQueue {
    out: WipedVec,
    out_pos: usize,
    tail: Tail,
    bytes_out: u64,
}

#[derive(Default)]
struct Tail {
    /// Where the last automatic Pong starts in `out`, while it is the last
    /// frame queued and none of it has been written. Stores the offset plus one.
    pong_at: Option<NonZeroUsize>,
    deferred: Option<Box<DeferredPong>>,
    /// Where the last frame the caller queued ends in `out`: what follows is
    /// automatic (Pongs, keepalive Pings).
    data_end: usize,
}

impl Tail {
    fn commit(&mut self, end: usize) {
        self.pong_at = None;
        self.data_end = end;
    }
    fn replaceable(&mut self) -> Option<usize> {
        self.pong_at.take().map(|p| p.get() - 1)
    }
    fn advance(&mut self, consumed: usize, rebase: usize) {
        self.pong_at = self
            .pong_at
            .filter(|offset| offset.get() > consumed)
            .and_then(|offset| NonZeroUsize::new(offset.get() - rebase));
        self.data_end = self.data_end.saturating_sub(rebase);
    }
}

/// The output capability borrows the session for masks and limits.
/// The byte queue owns only bytes and their accounting.
struct Encoding<'a> {
    queue: &'a mut OutputQueue,
    session: &'a mut Session,
}

/// When the control reserve is occupied, retain just the latest Ping
/// and a fresh mask for its reply until a write makes room.
struct DeferredPong {
    mask: Option<[u8; 4]>,
    body: ReplyBody,
}
struct ReplyBody {
    bytes: [u8; MAX_CONTROL_PAYLOAD],
    used: u8,
}
impl ReplyBody {
    fn replace(&mut self, payload: ControlRef<'_>) {
        self.bytes.zeroize();
        self.bytes[..payload.len()].copy_from_slice(&payload);
        self.used = u8::try_from(payload.len()).expect("control payload fits in seven bits");
    }
    fn view(&self) -> ControlRef<'_> {
        ControlRef::new(&self.bytes[..usize::from(self.used)]).expect("bounded at replacement")
    }
}
impl Drop for DeferredPong {
    fn drop(&mut self) {
        self.mask.zeroize();
        self.body.bytes.zeroize();
    }
}

impl OutputQueue {
    /// Bytes waiting for the transport, a pending automatic Pong included.
    fn pending(&self) -> usize {
        self.out.len() - self.out_pos
    }

    fn withdraw_pong(&mut self) {
        self.tail.deferred = None;
        if let Some(start) = self.tail.replaceable() {
            self.out.truncate(start);
        }
    }

    fn reset(&mut self, retain: usize) {
        if self.out.capacity() > retain {
            self.out = WipedVec::default();
        } else {
            self.out.clear();
        }
        self.out_pos = 0;
        self.tail.commit(0);
    }
}
impl Encoding<'_> {
    /// Unwritten bytes of automatic frames behind the caller's last one, in
    /// the first `len` bytes of `out`.
    fn automatic(&self, len: usize) -> usize {
        len.saturating_sub(self.queue.tail.data_end.max(self.queue.out_pos))
    }

    fn frame_size(&self, len: usize) -> usize {
        len + header_len(len as u64, masks(self.session.endpoint.role()))
    }

    fn check_data_room(&self, extra: usize) -> Result<(), WsError> {
        let counted = self.queue.pending() - self.automatic(self.queue.out.len());
        if self
            .session
            .limits
            .accepts_output((counted as u64).saturating_add(extra as u64))
        {
            Ok(())
        } else {
            Err(WsError::OutputFull)
        }
    }

    /// Writes `data` as one or more frames of at most `send_frame` bytes;
    /// the first uses `first`, the rest are continuations; `fin` marks the
    /// last. Refused whole, with nothing written, if it does not fit.
    fn write_fragments(
        &mut self,
        first: Option<MessageKind>,
        data: &[u8],
        fin: bool,
    ) -> Result<(), WsError> {
        let fragments = Fragments::new(first, fin, data, &self.session.limits);
        let encoded = fragments.encoded_len(masks(self.session.endpoint.role()));
        self.check_data_room(encoded)?;
        self.make_room(encoded)?;
        let before = self.queue.out.len();
        for piece in fragments {
            if let Err(e) = self.raw_frame(piece) {
                // A key refill failed. Keep the previous Pong replaceable
                // and roll back every frame of this send.
                self.queue.out.truncate(before);
                return Err(e);
            }
        }
        self.commit_data();
        Ok(())
    }

    fn commit_data(&mut self) {
        self.queue.tail.commit(self.queue.out.len());
    }

    fn prepared(&mut self, frames: &[u8]) -> Result<(), WsError> {
        self.check_data_room(frames.len())?;
        self.make_room(frames.len())?;
        // budget: max_output: `check_data_room` above
        self.queue.out.extend_from_slice(frames);
        self.commit_data();
        Ok(())
    }

    /// Queues the keepalive's Ping, if there is room for it in the budget and
    /// among the automatic frames.
    fn queue_ping(&mut self, payload: &[u8]) -> Result<bool, WsError> {
        let size = self.frame_size(payload.len());
        let total = (self.queue.pending() as u64).saturating_add(size as u64);
        if !self.session.limits.accepts_output(total)
            || self.automatic(self.queue.out.len()) + size > AUTOMATIC
        {
            return Ok(false);
        }
        self.raw_control(Control::Ping, ControlRef::new(payload)?)?;
        self.queue.tail.pong_at = None;
        Ok(true)
    }

    fn control(&mut self, opcode: Control, payload: ControlRef<'_>) -> Result<(), WsError> {
        self.raw_control(opcode, payload)?;
        self.commit_data();
        Ok(())
    }

    fn raw_control(&mut self, opcode: Control, payload: ControlRef<'_>) -> Result<(), WsError> {
        self.make_room(self.frame_size(payload.len()))?;
        self.raw_frame(Piece::control(opcode, payload))
    }

    fn next_mask(&mut self) -> Result<Option<[u8; 4]>, WsError> {
        // A client whose key source fails does not send: an unmasked client
        // frame is a protocol error, and a predictable key defeats masking.
        match &mut self.session.endpoint {
            Endpoint::Client(m) => m
                .next_key()
                .inspect_err(|_| {
                    crate::reports::Report::EntropyUnavailable.send(self.session.connection.get());
                })
                .map(Some)
                .map_err(WsError::RandomUnavailable),
            Endpoint::Server => Ok(None),
        }
    }

    fn raw_frame(&mut self, piece: Piece<'_>) -> Result<(), WsError> {
        let mask = self.next_mask()?;
        self.append_frame(piece, mask);
        Ok(())
    }

    /// The caller reserved the whole send, including every header and mask.
    fn append_frame(&mut self, piece: Piece<'_>, mask: Option<[u8; 4]>) {
        let frame = piece.header(mask);
        let payload = piece.body;
        let mut header = [0u8; MAX_HEADER_LEN];
        let n = frame.encode_header_into(&mut header);
        // budget: max_output: every caller checked the frame against it,
        // plus `CONTROL_HEADROOM` for the automatic Pong and Close.
        self.queue
            .out
            .extend_from_slice(header.get(..n).unwrap_or(&[]));
        let start = self.queue.out.len();
        // budget: capacity
        self.queue.out.extend_from_slice(payload);
        if let (Some(k), Some(body)) = (frame.mask, self.queue.out.get_mut(start..)) {
            apply_mask(body, k, 0);
        }
    }

    /// Makes room for `n` more output bytes, doubling as `Vec` does, through
    /// [`WipedVec::move_to`] so the old allocation is zeroed before it is freed. Once
    /// the next doubling would pass the budget (with the headroom and the
    /// bytes already written) it goes straight there, so the old buffer,
    /// held until it is copied and zeroed, is at most half of it.
    fn make_room(&mut self, n: usize) -> Result<(), WsError> {
        if self.queue.out.capacity() - self.queue.out.len() < n {
            let wanted = self.queue.out.len().saturating_add(n);
            let limit = usize::try_from(
                self.session
                    .limits
                    .max_output()
                    .saturating_add(CONTROL_HEADROOM),
            )
            .unwrap_or(usize::MAX)
            .saturating_add(self.queue.out_pos);
            let mut target = self.queue.out.capacity().saturating_mul(2).max(wanted);
            if target.saturating_mul(2) > limit {
                target = limit;
            }
            let target = target.max(wanted);
            // budget: max_output: every caller checked what it adds against
            // it, plus `CONTROL_HEADROOM` for the automatic Pong and Close.
            self.queue
                .out
                .move_to(crate::memory::replacement(wanted, target)?);
        }
        Ok(())
    }

    /// Queues the automatic Pong for a received Ping.
    fn queue_pong(&mut self, payload: ControlRef<'_>) -> Result<(), WsError> {
        let mask = self.next_mask()?;
        // An earlier automatic Pong that is still last in the queue and
        // unwritten is replaced, not followed. RFC 6455 section 5.5.3
        // allows answering only the latest Ping, and it keeps a peer that
        // pings but never reads from growing the queue without bound.
        let start = self
            .queue
            .tail
            .replaceable()
            .unwrap_or(self.queue.out.len());
        self.queue.out.truncate(start);
        if self.queue.tail.deferred.is_some() {
            crate::reports::Report::PongSuppressed.send(self.session.connection.get());
        }
        if self.pong_fits(payload.len()) {
            self.queue.tail.deferred = None;
            self.append_pong(payload, mask)?;
        } else {
            // budget: fixed: one control payload regardless of Ping count
            let reply = self.queue.tail.deferred.get_or_insert_with(|| {
                Box::new(DeferredPong {
                    mask: None,
                    body: ReplyBody {
                        bytes: [0; MAX_CONTROL_PAYLOAD],
                        used: 0,
                    },
                })
            });
            reply.body.replace(payload);
            reply.mask = mask;
        }
        Ok(())
    }

    fn pong_fits(&self, len: usize) -> bool {
        let size = self.frame_size(len);
        self.automatic(self.queue.out.len()) + size <= AUTOMATIC
            && (self.queue.pending() + size) as u64
                <= self
                    .session
                    .limits
                    .max_output()
                    .saturating_add(AUTOMATIC as u64)
    }

    fn append_pong(
        &mut self,
        payload: ControlRef<'_>,
        mask: Option<[u8; 4]>,
    ) -> Result<(), WsError> {
        let start = self.queue.out.len();
        self.make_room(self.frame_size(payload.len()))?;
        self.append_frame(Piece::control(Control::Pong, payload), mask);
        self.queue.tail.pong_at = NonZeroUsize::new(start + 1);
        Ok(())
    }

    /// Takes back the automatic Pong that is still owed, if none of it was
    /// written. `advance` forgets where it starts once a byte of it was.
    fn advance(&mut self, n: usize) -> Result<(), WsError> {
        let before = self.queue.out_pos;
        self.queue.out_pos += n;
        self.queue.bytes_out = self
            .queue
            .bytes_out
            .saturating_add((self.queue.out_pos - before) as u64);
        let compact =
            self.queue.out_pos > OUT_COMPACT && self.queue.out_pos > self.queue.out.len() / 2;
        let rebase = if compact { self.queue.out_pos } else { 0 };
        self.queue.tail.advance(self.queue.out_pos, rebase);
        if self.queue.out_pos == self.queue.out.len() {
            self.queue.reset(self.session.limits.retain());
        } else if compact {
            self.queue.out.discard_prefix(rebase);
            self.queue.out_pos = 0;
        }
        if self
            .queue
            .tail
            .deferred
            .as_ref()
            .is_some_and(|reply| self.pong_fits(reply.body.view().len()))
            && let Some(reply) = self.queue.tail.deferred.take()
        {
            self.append_pong(reply.body.view(), reply.mask)?;
        }
        Ok(())
    }
}

/// Output side and connection phase, shared with a split sender so it can
/// queue a Close while the reader lends an event.
pub(super) struct Session {
    pub(super) phase: Phase,
    pub(super) limits: Limits,
    pub(super) allocation_failed: bool,
    pub(super) close_timeout_reported: bool,
    endpoint: Endpoint,
    connection: super::Id,
}
pub(super) struct Writer {
    pub(super) session: Session,
    pub(super) queue: OutputQueue,
    pub(super) sending: Option<MessageKind>,
    pub(super) messages_out: u64,
}

impl Writer {
    fn encoding(&mut self) -> Encoding<'_> {
        Encoding {
            queue: &mut self.queue,
            session: &mut self.session,
        }
    }

    pub(super) fn new(endpoint: Endpoint, connection: super::Id) -> Self {
        Self {
            session: Session {
                phase: Phase::Open(InputEnd::Reading),
                limits: Limits::new(),
                endpoint,
                connection,
                allocation_failed: false,
                close_timeout_reported: false,
            },
            sending: None,
            messages_out: 0,
            queue: OutputQueue {
                out: WipedVec::default(),
                out_pos: 0,
                tail: Tail::default(),
                bytes_out: 0,
            },
        }
    }

    pub(super) fn connection(&self) -> u64 {
        self.session.connection.get()
    }

    pub(super) fn role(&self) -> Role {
        self.session.endpoint.role()
    }

    pub(super) fn bytes_out(&self) -> u64 {
        self.queue.bytes_out
    }

    pub(super) fn memory_in_use(&self) -> usize {
        self.queue.out.capacity()
            + self
                .queue
                .tail
                .deferred
                .as_deref()
                .map_or(0, core::mem::size_of_val)
            + match &self.session.endpoint {
                Endpoint::Client(masks) => masks.heap(),
                _ => 0,
            }
    }

    pub(super) fn release_idle(&mut self) {
        if self.queue.pending() == 0 {
            self.queue.reset(0);
        }
    }

    pub(super) fn release_masks(&mut self) {
        if let Endpoint::Client(masks) = &mut self.session.endpoint {
            masks.release();
        }
    }

    pub(super) fn queue_ping(&mut self, payload: &[u8]) -> Result<bool, WsError> {
        self.check_can_send()?;
        self.encoding().queue_ping(payload)
    }

    pub(super) fn queue_pong(&mut self, payload: ControlRef<'_>) -> Result<(), WsError> {
        self.encoding()
            .queue_pong(payload)
            .map_err(|error| self.reply_mask_failed(error))
    }

    pub(super) fn reply_mask_failed(&mut self, error: WsError) -> WsError {
        match error {
            WsError::RandomUnavailable(cause) => {
                self.on_error(WsError::ReplyMaskUnavailable(cause))
            }
            other => self.on_error(other),
        }
    }

    /// Ends the protocol. A Pong still waiting to be written goes no further:
    /// none is owed once the peer's Close is here (RFC 6455 section 5.5.2),
    /// a peer that has closed its end may refuse the write, and nothing may
    /// follow the Close that tells of a failure.
    pub(super) fn end(&mut self, by: ClosedBy) {
        self.queue.withdraw_pong();
        self.session.phase.close(by);
    }

    pub(super) fn check_whole(&self) -> Result<(), WsError> {
        self.check_can_send()?;
        if let Some(kind) = self.sending {
            return Err(WsError::Refused(CallRefusal::FragmentInProgress { kind }));
        }
        Ok(())
    }

    fn send_message(&mut self, data: Data<'_>) -> Result<(), WsError> {
        self.check_whole()?;
        self.encoding()
            .write_fragments(Some(data.kind()), data.bytes(), true)
            .map_err(unsent)?;
        self.messages_out = self.messages_out.saturating_add(1);
        Ok(())
    }

    fn send_fragment(&mut self, data: Data<'_>, fin: bool) -> Result<(), WsError> {
        self.check_can_send()?;
        let kind = data.kind();
        let opcode = match self.sending {
            None => Some(kind),
            Some(k) if k == kind => None,
            Some(_) => {
                return Err(WsError::Refused(CallRefusal::OtherKindInProgress));
            }
        };
        self.encoding()
            .write_fragments(opcode, data.bytes(), fin)
            .map_err(unsent)?;
        self.sending = if fin { None } else { Some(kind) };
        if fin {
            self.messages_out = self.messages_out.saturating_add(1);
        }
        Ok(())
    }

    fn send_control(&mut self, opcode: Control, payload: &[u8]) -> Result<(), WsError> {
        self.check_can_send()?;
        let payload = ControlRef::new(payload)?;
        let encoding = self.encoding();
        encoding.check_data_room(encoding.frame_size(payload.len()))?;
        self.encoding().control(opcode, payload).map_err(unsent)
    }

    fn close(&mut self, frame: Option<(CloseCode, &str)>) -> Result<(), WsError> {
        self.check_can_send()?;
        // Use the same validation order as OwnedCloseFrame before the
        // role check. A peer's echo bypasses initiation via queue_close.
        let frame = frame
            .map(|(code, reason)| crate::CloseFrame::new(code, reason)?.initiate(self.role()))
            .transpose()?;
        self.queue_close(frame).map_err(unsent)?;
        self.session.phase.sent_close();
        Ok(())
    }

    fn send_prepared(&mut self, message: &PreparedMessage) -> Result<(), WsError> {
        if masks(self.session.endpoint.role()) {
            return Err(WsError::Refused(CallRefusal::ClientCannotSendPrepared));
        }
        self.check_whole()?;
        if !self
            .session
            .limits
            .accepts_fragment(message.largest_frame())
        {
            return Err(WsError::Refused(CallRefusal::PreparedFrameTooLarge));
        }
        self.encoding()
            .prepared(message.as_bytes())
            .map_err(unsent)?;
        self.messages_out = self.messages_out.saturating_add(1);
        Ok(())
    }

    /// Discards bytes that can no longer be written to this transport.
    pub(super) fn abandon_output(&mut self) {
        self.queue.tail.deferred = None;
        self.queue.reset(0);
    }

    pub(super) fn wipe(&mut self) {
        self.abandon_output();
        self.session.allocation_failed = false;
        if let Endpoint::Client(masks) = &mut self.session.endpoint {
            masks.wipe();
        }
        self.session.phase.close(ClosedBy::Wiped);
    }

    pub(super) fn queue_close(
        &mut self,
        frame: Option<crate::CloseFrame<'_>>,
    ) -> Result<(), WsError> {
        let mut payload = [0u8; MAX_CONTROL_PAYLOAD];
        let len = match frame {
            Some(crate::CloseFrame { code: c, reason }) => {
                payload[..2].copy_from_slice(&c.as_u16().to_be_bytes());
                let n = reason.len();
                assert!(n <= crate::frame::MAX_CLOSE_REASON);
                payload[2..2 + n].copy_from_slice(reason.as_bytes());
                2 + n
            }
            None => 0,
        };
        self.encoding()
            .control(Control::Close, ControlRef::new(&payload[..len])?)
    }

    /// Fails the connection (RFC 6455 section 7.1.7): queue a Close with the
    /// error's code unless one was sent or the transport is already gone.
    pub(super) fn on_error(&mut self, e: WsError) -> WsError {
        match e.engine_failure() {
            Some(failure) => self.fail(&failure),
            None => e,
        }
    }
    fn fail(&mut self, failure: &crate::error::EngineFailure) -> WsError {
        let e = failure.error;
        // A terminal transition must only report the first failure.
        if matches!(self.session.phase, Phase::Closed { .. }) {
            return e;
        }
        if let Some(code) = failure.reply()
            && matches!(self.session.phase, Phase::Open(_))
        {
            // A client may fail to obtain a mask for this Close, and then
            // ends without one. The original failure stands, and what was
            // accepted before it still goes out: its sender was told so.
            let queued = self.queue_close(Some(crate::CloseFrame { code, reason: "" }));
            // A mask failure already emits the connection's entropy event.
            if matches!(queued, Err(WsError::AllocationFailed)) {
                crate::reports::Report::Cleanup(straumr_diagnostics::WsCleanup::CloseAllocation)
                    .send(self.connection());
            }
        }
        self.end(ClosedBy::Failed);
        crate::reports::Report::failed(self.connection(), self.role(), failure.cause);
        e
    }

    fn check_can_send(&self) -> Result<(), WsError> {
        self.session.phase.check_can_send()
    }
}

impl Connection {
    /// Sends a text message (split into frames of at most
    /// [`Limits::send_frame`] bytes when larger).
    ///
    /// # Errors
    ///
    /// [`WsError::Refused`] after a Close frame was sent, or while a
    /// fragmented message is being sent.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_text("hi").unwrap();
    /// assert_eq!(conn.output(), [0x81, 0x02, b'h', b'i']);
    /// ```
    pub fn send_text(&mut self, text: &str) -> Result<(), WsError> {
        self.writer.send_message(Data::Text(text))
    }

    /// Sends a binary message (split like [`send_text`](Self::send_text)).
    ///
    /// # Errors
    ///
    /// As [`send_text`](Self::send_text).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_binary(&[1, 2, 3]).unwrap();
    /// assert_eq!(conn.output(), [0x82, 0x03, 1, 2, 3]);
    /// ```
    pub fn send_binary(&mut self, data: &[u8]) -> Result<(), WsError> {
        self.writer.send_message(Data::Binary(data))
    }

    /// Sends one fragment of a text message; `fin` ends the message. Each
    /// fragment is a `&str`, so the message is valid UTF-8 whole. Control
    /// frames may be sent between fragments; other messages may not.
    ///
    /// # Errors
    ///
    /// [`WsError::Refused`] after a Close frame was sent, or while a
    /// fragmented binary message is being sent.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_text_fragment("Hel", false).unwrap();
    /// conn.send_text_fragment("lo", true).unwrap();
    /// // RFC 6455 section 5.7: a fragmented unmasked "Hello".
    /// assert_eq!(conn.output(), [0x01, 0x03, b'H', b'e', b'l', 0x80, 0x02, b'l', b'o']);
    /// ```
    pub fn send_text_fragment(&mut self, text: &str, fin: bool) -> Result<(), WsError> {
        self.writer.send_fragment(Data::Text(text), fin)
    }

    /// Sends one fragment of a binary message; `fin` ends the message.
    ///
    /// # Errors
    ///
    /// As [`send_text_fragment`](Self::send_text_fragment).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_binary_fragment(&[1], false).unwrap();
    /// conn.send_ping(b"").unwrap();
    /// conn.send_binary_fragment(&[2], true).unwrap();
    /// assert_eq!(conn.output(), [0x02, 0x01, 1, 0x89, 0x00, 0x80, 0x01, 2]);
    /// ```
    pub fn send_binary_fragment(&mut self, data: &[u8], fin: bool) -> Result<(), WsError> {
        self.writer.send_fragment(Data::Binary(data), fin)
    }

    /// Sends a Ping (payload at most 125 bytes).
    ///
    /// # Errors
    ///
    /// [`WsError::Refused`] for a payload over 125 bytes;
    /// [`WsError::Refused`] after a Close frame was sent.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_ping(b"t=1").unwrap();
    /// assert_eq!(conn.output(), [0x89, 0x03, b't', b'=', b'1']);
    /// assert!(conn.send_ping(&[0; 126]).is_err());
    /// ```
    pub fn send_ping(&mut self, payload: &[u8]) -> Result<(), WsError> {
        self.writer.send_control(Control::Ping, payload)
    }

    /// Sends an unsolicited Pong (a one-way heartbeat). Replies to Pings
    /// are automatic.
    ///
    /// # Errors
    ///
    /// As [`send_ping`](Self::send_ping).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_pong(b"").unwrap();
    /// assert_eq!(conn.output(), [0x8A, 0x00]);
    /// ```
    pub fn send_pong(&mut self, payload: &[u8]) -> Result<(), WsError> {
        self.writer.send_control(Control::Pong, payload)
    }

    /// Starts the closing handshake with `code` and `reason` (at most 123
    /// bytes of UTF-8). Keep polling: the peer's Close completes the
    /// handshake ([`crate::Event::Close`], then [`crate::State::Closed`]).
    ///
    /// # Errors
    ///
    /// [`WsError::Refused`] for a code that may not be sent (1005,
    /// 1006, 1015, unassigned codes, or 1010 on a server) or a
    /// reason over 123 bytes; [`WsError::Refused`] if a Close frame was
    /// already sent. A refused call sends nothing.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{CloseCode, Connection};
    ///
    /// let mut conn = Connection::server();
    /// conn.close(CloseCode::NORMAL, "done").unwrap();
    /// assert_eq!(conn.output(), [0x88, 0x06, 0x03, 0xE8, b'd', b'o', b'n', b'e']);
    /// assert!(conn.send_text("late").is_err());
    /// ```
    pub fn close(&mut self, code: CloseCode, reason: &str) -> Result<(), WsError> {
        self.writer.close(Some((code, reason)))
    }

    /// The bytes waiting to be written to the transport (including queued
    /// Pong and Close replies).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// assert!(conn.output().is_empty());
    /// conn.send_text("x").unwrap();
    /// assert_eq!(conn.output().len(), 3);
    /// ```
    pub fn output(&self) -> &[u8] {
        let queue = &self.writer.queue;
        &queue.out[queue.out_pos..]
    }

    /// Marks `n` bytes of [`output`](Self::output) as written.
    ///
    /// # Errors
    ///
    /// Excess counts leave the queue and stall clock unchanged.
    /// The bytes remain written if appending an owed Pong fails. The
    /// connection ends and reports that failure here exactly once.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_text("abc").unwrap(); // 2 header bytes + "abc"
    /// conn.advance_output(3).unwrap();
    /// assert_eq!(conn.output(), b"bc");
    /// ```
    pub fn advance_output(&mut self, n: usize) -> Result<(), WsError> {
        let offered = self.output().len();
        if n > offered {
            return Err(WsError::Refused(CallRefusal::OutputCount {
                offered,
                reported: n,
            }));
        }
        if n > 0 {
            self.output_moved();
        }
        self.writer
            .encoding()
            .advance(n)
            .map_err(|e| self.writer.on_error(e))
    }

    /// For a driver past the close deadline, which writes nothing more: a
    /// Pong that nobody will get is no output left behind.
    pub(crate) fn withdraw_pong(&mut self) {
        self.writer.queue.withdraw_pong();
    }

    /// Bytes waiting for the transport.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_text("abc")?;
    /// assert_eq!(conn.buffered_output(), 5);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    #[must_use]
    pub fn buffered_output(&self) -> usize {
        self.writer.queue.pending()
    }

    /// Sends an owned [`Message`]: text, binary, Ping, Pong, or Close (a
    /// `Close(None)` sends a Close with no status code).
    ///
    /// # Errors
    ///
    /// As the matching call ([`send_text`](Self::send_text),
    /// [`send_ping`](Self::send_ping), [`close`](Self::close), ...).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Message};
    ///
    /// let mut conn = Connection::server();
    /// conn.send(&Message::from("hi"))?;
    /// conn.send(&Message::Close(None))?;
    /// assert_eq!(conn.output(), [0x81, 0x02, b'h', b'i', 0x88, 0x00]);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn send(&mut self, message: &Message) -> Result<(), WsError> {
        match message {
            Message::Text(text) => self.send_text(text),
            Message::Binary(data) => self.send_binary(data),
            Message::Ping(payload) => self.send_ping(payload.as_ref()),
            Message::Pong(payload) => self.send_pong(payload.as_ref()),
            Message::Close(Some(frame)) => self.close(frame.code, &frame.reason),
            Message::Close(None) => self.writer.close(None),
        }
    }

    /// Appends a [`PreparedMessage`]: one copy of frames encoded once, for
    /// broadcast.
    ///
    /// # Errors
    ///
    /// [`WsError::Refused`] for the client role (a client masks each
    /// frame with a fresh key), for a frame exceeding [`Limits::send_frame`],
    /// after a Close was sent, or while a
    /// fragmented message is being sent; [`WsError::OutputFull`].
    ///
    /// # Examples
    ///
    /// See [`PreparedMessage`].
    pub fn send_prepared(&mut self, message: &PreparedMessage) -> Result<(), WsError> {
        self.writer.send_prepared(message)
    }
}

/// The output side of a [`Connection`], from
/// [`poll_split`](Connection::poll_split): the same send rules and the same
/// output budget, while the event still borrows the input side.
///
/// # Examples
///
/// See [`Connection::poll_split`].
pub struct Sender<'a> {
    pub(super) writer: &'a mut Writer,
}

impl fmt::Debug for Sender<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sender")
            .field("pending_output", &self.writer.queue.pending())
            .finish()
    }
}

impl Sender<'_> {
    /// As [`Connection::send_text`].
    ///
    /// # Errors
    ///
    /// As [`Connection::send_text`].
    ///
    /// # Examples
    ///
    /// See [`Connection::poll_split`].
    pub fn send_text(&mut self, text: &str) -> Result<(), WsError> {
        self.writer.send_message(Data::Text(text))
    }

    /// As [`Connection::send_binary`].
    ///
    /// # Errors
    ///
    /// As [`Connection::send_binary`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Event};
    ///
    /// let mut conn = Connection::server();
    /// assert_eq!(conn.feed(&[0x82, 0x81, 0, 0, 0, 0, 9]), 7); // masked binary [9]
    /// let (event, mut sender) = conn.poll_split()?;
    /// if let Event::Binary(data) = event {
    ///     sender.send_binary(data)?;
    /// }
    /// assert_eq!(conn.output(), [0x82, 0x01, 9]);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn send_binary(&mut self, data: &[u8]) -> Result<(), WsError> {
        self.writer.send_message(Data::Binary(data))
    }

    /// As [`Connection::send_ping`].
    ///
    /// # Errors
    ///
    /// As [`Connection::send_ping`].
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// let (_, mut sender) = conn.poll_split()?;
    /// sender.send_ping(b"t")?;
    /// assert_eq!(conn.output(), [0x89, 0x01, b't']);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn send_ping(&mut self, payload: &[u8]) -> Result<(), WsError> {
        self.writer.send_control(Control::Ping, payload)
    }

    /// As [`Connection::send_pong`].
    ///
    /// # Errors
    ///
    /// As [`Connection::send_pong`].
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// let (_, mut sender) = conn.poll_split()?;
    /// sender.send_pong(b"")?;
    /// assert_eq!(conn.output(), [0x8A, 0x00]);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn send_pong(&mut self, payload: &[u8]) -> Result<(), WsError> {
        self.writer.send_control(Control::Pong, payload)
    }

    /// As [`Connection::close`].
    ///
    /// # Errors
    ///
    /// As [`Connection::close`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::CloseCode;
    ///
    /// let mut conn = straumr_ws::Connection::server();
    /// let (_, mut sender) = conn.poll_split()?;
    /// sender.close(CloseCode::POLICY_VIOLATION, "session ended")?;
    /// assert_eq!(conn.state(), straumr_ws::State::Closing);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn close(&mut self, code: CloseCode, reason: &str) -> Result<(), WsError> {
        self.writer.close(Some((code, reason)))
    }

    /// As [`Connection::send_prepared`].
    ///
    /// # Errors
    ///
    /// As [`Connection::send_prepared`].
    ///
    /// # Examples
    ///
    /// ```
    /// let update = straumr_ws::PreparedMessage::text("tick");
    /// let mut conn = straumr_ws::Connection::server();
    /// let (_, mut sender) = conn.poll_split()?;
    /// sender.send_prepared(&update)?;
    /// assert_eq!(conn.output(), update.as_bytes());
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn send_prepared(&mut self, message: &PreparedMessage) -> Result<(), WsError> {
        self.writer.send_prepared(message)
    }
}
