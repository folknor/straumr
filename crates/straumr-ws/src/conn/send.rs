//! Output admission, frame encoding, automatic replies and split sends.

use super::{
    Connection, Endpoint, Role,
    lifecycle::{ClosedBy, InputEnd, Phase},
};
use crate::{
    AdvanceError, CloseCode, CloseFrame, Limits, Message, MessageKind, PreparedMessage,
    SendRefusal, WsError,
    frame::{
        Control, ControlRef, Fragments, MAX_CONTROL_PAYLOAD, MAX_HEADER_LEN, Piece, apply_mask,
        header_len, masks,
    },
    memory::WipedVec,
    tuning::OUT_COMPACT,
};
use core::{fmt, num::NonZeroUsize};
use straumr_base::wipe::Zeroize;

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

/// A single admission to the output queue, shared by both drivers.
pub enum Outgoing<'a> {
    /// An ordinary message.
    Message(&'a Message),
    /// A message moved into a pending send.
    Owned(Message),
    /// Text fragment and whether it ends the message.
    TextFragment(&'a str, bool),
    /// Binary fragment and whether it ends the message.
    BinaryFragment(&'a [u8], bool),
    /// A pre-encoded broadcast.
    Prepared(&'a PreparedMessage),
}

impl<'a> From<&'a Message> for Outgoing<'a> {
    fn from(value: &'a Message) -> Self {
        Self::Message(value)
    }
}
impl<'a> From<&'a PreparedMessage> for Outgoing<'a> {
    fn from(value: &'a PreparedMessage) -> Self {
        Self::Prepared(value)
    }
}
impl<T: Into<Message>> From<T> for Outgoing<'_> {
    fn from(value: T) -> Self {
        Self::Owned(value.into())
    }
}

#[derive(Clone, Copy)]
enum Budget {
    Queue,
    Ahead,
}

#[derive(Clone, Copy)]
enum Class {
    Caller(Budget),
    Ping,
    Pong,
}

fn control_size(role: Role, len: usize) -> usize {
    len + header_len(len as u64, masks(role))
}

impl Limits {
    /// Check the space a split sender may reserve while the connection is
    /// borrowed. Initiation rules and live queue state are checked on send.
    /// # Errors
    /// A message which can never fit returns [`SendRefusal::TooLarge`].
    pub fn check_reservation(&self, role: Role, message: &Message) -> Result<(), SendRefusal> {
        let data = match message {
            Message::Text(text) => Data::Text(text),
            Message::Binary(bytes) => Data::Binary(bytes),
            Message::Ping(payload) | Message::Pong(payload) => {
                return self.check_send_size(control_size(role, payload.as_ref().len()));
            }
            Message::Close(_) => return Ok(()),
        };
        self.check_send_size(
            Fragments::new(Some(data.kind()), true, data.bytes(), self).encoded_len(masks(role)),
        )
    }
}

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

// Only these two errors can occur after validation and admission.
// A mandatory reply and a voluntary send have different consequences.
#[derive(Clone, Copy)]
pub(super) enum QueueError {
    Mask(straumr_base::entropy::EntropyError),
    Allocation,
}
impl From<crate::AllocationFailed> for QueueError {
    fn from(_: crate::AllocationFailed) -> Self {
        Self::Allocation
    }
}
impl From<QueueError> for SendRefusal {
    fn from(error: QueueError) -> Self {
        match error {
            QueueError::Mask(e) => Self::RandomUnavailable(e),
            QueueError::Allocation => Self::AllocationFailed,
        }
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

    // A local Close commits the caller prefix. Only automatic replies
    // can follow, so this stays true once that Close has been accepted.
    pub(super) fn prefix_written(&self) -> bool {
        self.tail.data_end <= self.out_pos
    }

    pub(super) fn withdraw_pong(&mut self) {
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
struct Reservation(usize);

impl Writer {
    /// Unwritten bytes of automatic frames behind the caller's last one, in
    /// the first `len` bytes of `out`.
    fn automatic(&self, len: usize) -> usize {
        len.saturating_sub(self.queue.tail.data_end.max(self.queue.out_pos))
    }

    fn frame_size(&self, len: usize) -> usize {
        control_size(self.session.endpoint.role(), len)
    }

    fn admit(&self, class: Class, extra: usize) -> Result<Reservation, SendRefusal> {
        let limits = &self.session.limits;
        let automatic = self.automatic(self.queue.out.len());
        let pending = self.queue.pending();
        let fits = match class {
            Class::Caller(budget) => {
                limits.check_send_size(extra)?;
                let counted = pending - automatic;
                let total = counted.saturating_add(extra);
                limits.accepts_output(total as u64)
                    && (matches!(budget, Budget::Queue)
                        || counted == 0
                        || total <= limits.send_ahead())
            }
            Class::Ping | Class::Pong => {
                // A keepalive can wait. Only a mandatory reply can use the
                // extra space above max_output. Both share the automatic tail.
                let reserve = if matches!(class, Class::Pong) {
                    AUTOMATIC as u64
                } else {
                    0
                };
                automatic.saturating_add(extra) <= AUTOMATIC
                    && pending.saturating_add(extra) as u64
                        <= limits.max_output().saturating_add(reserve)
            }
        };
        if fits {
            Ok(Reservation(extra))
        } else {
            Err(SendRefusal::Busy)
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
        budget: Budget,
    ) -> Result<(), SendRefusal> {
        let fragments = Fragments::new(first, fin, data, &self.session.limits);
        let encoded = fragments.encoded_len(masks(self.session.endpoint.role()));
        let room = self.admit(Class::Caller(budget), encoded)?;
        // budget: max_output: all fragments, including their headers and masks
        let mut encoding = self.try_reserve(room)?;
        let before = encoding.queue.out.len();
        for piece in fragments {
            if let Err(e) = encoding.raw_frame(piece) {
                // A key refill failed. Keep the previous Pong replaceable
                // and roll back every frame of this send.
                encoding.queue.out.truncate(before);
                return Err(e.into());
            }
        }
        self.commit_data();
        Ok(())
    }

    fn commit_data(&mut self) {
        self.queue.tail.commit(self.queue.out.len());
    }

    fn prepared(&mut self, frames: &[u8], budget: Budget) -> Result<(), SendRefusal> {
        let room = self.admit(Class::Caller(budget), frames.len())?;
        // budget: max_output: the entire prepared message
        let encoding = self.try_reserve(room)?;
        // budget: max_output: `admit` above
        encoding.queue.out.extend_from_slice(frames);
        self.commit_data();
        Ok(())
    }

    /// Queues the keepalive's Ping, if there is room for it in the budget and
    /// among the automatic frames.
    fn keepalive_ping(&mut self, payload: &[u8]) -> Result<bool, SendRefusal> {
        let size = self.frame_size(payload.len());
        let Ok(room) = self.admit(Class::Ping, size) else {
            return Ok(false);
        };
        // budget: max_output: keepalive fits both limits
        self.try_reserve(room)?
            .raw_frame(Piece::control(Control::Ping, ControlRef::new(payload)?))?;
        self.queue.tail.pong_at = None;
        Ok(true)
    }

    fn control(
        &mut self,
        room: Reservation,
        opcode: Control,
        payload: ControlRef<'_>,
    ) -> Result<(), QueueError> {
        // budget: max_output: caller control or sole Close slot
        self.try_reserve(room)?
            .raw_frame(Piece::control(opcode, payload))?;
        self.commit_data();
        Ok(())
    }
}

impl Session {
    fn next_mask(&mut self) -> Result<Option<[u8; 4]>, QueueError> {
        // A client whose key source fails does not send: an unmasked client
        // frame is a protocol error, and a predictable key defeats masking.
        match &mut self.endpoint {
            Endpoint::Client(m) => m
                .next_key()
                .inspect_err(|_| {
                    crate::reports::Report::EntropyUnavailable.send(self.connection);
                })
                .map(Some)
                .map_err(QueueError::Mask),
            Endpoint::Server => Ok(None),
        }
    }
}

impl Encoding<'_> {
    fn raw_frame(&mut self, piece: Piece<'_>) -> Result<(), QueueError> {
        let mask = self.session.next_mask()?;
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
}

impl Writer {
    /// Makes room for `n` more output bytes, doubling as `Vec` does, through
    /// [`WipedVec::move_to`] so the old allocation is zeroed before it is freed. Once
    /// the next doubling would pass the budget (with the headroom and the
    /// bytes already written) it goes straight there, so the old buffer,
    /// held until it is copied and zeroed, is at most half of it.
    fn try_reserve(&mut self, Reservation(n): Reservation) -> Result<Encoding<'_>, QueueError> {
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
        Ok(Encoding {
            queue: &mut self.queue,
            session: &mut self.session,
        })
    }

    /// Queues the automatic Pong for a received Ping.
    fn reply_pong(&mut self, payload: ControlRef<'_>) -> Result<(), QueueError> {
        let mask = self.session.next_mask()?;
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
            crate::reports::Report::PongSuppressed.send(self.session.connection);
        }
        if let Ok(room) = self.admit(Class::Pong, self.frame_size(payload.len())) {
            self.queue.tail.deferred = None;
            self.append_pong(room, payload, mask)?;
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

    fn append_pong(
        &mut self,
        room: Reservation,
        payload: ControlRef<'_>,
        mask: Option<[u8; 4]>,
    ) -> Result<(), QueueError> {
        let start = self.queue.out.len();
        // budget: max_output: bounded automatic tail
        self.try_reserve(room)?
            .append_frame(Piece::control(Control::Pong, payload), mask);
        self.queue.tail.pong_at = NonZeroUsize::new(start + 1);
        Ok(())
    }

    /// Takes back the automatic Pong that is still owed, if none of it was
    /// written. `advance` forgets where it starts once a byte of it was.
    fn advance(&mut self, n: usize) -> Result<(), QueueError> {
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
        if let Some(reply) = self.queue.tail.deferred.as_ref()
            && let Ok(room) = self.admit(Class::Pong, self.frame_size(reply.body.view().len()))
            && let Some(reply) = self.queue.tail.deferred.take()
        {
            self.append_pong(room, reply.body.view(), reply.mask)?;
        }
        Ok(())
    }
}

/// Output side and connection phase, shared with a split sender so it can
/// queue a Close while the reader lends an event.
pub(super) struct Session {
    pub(super) phase: Phase,
    pub(super) limits: Limits,

    pub(super) close_timeout_reported: bool,
    endpoint: Endpoint,
    connection: super::Id,
}
pub(super) struct Writer {
    pub(super) clock: super::Clock,
    pub(super) transport: super::lifecycle::Transport,
    pub(super) session: Session,
    pub(super) queue: OutputQueue,
    pub(super) sending: Option<MessageKind>,
    pub(super) messages_out: u64,
}

impl Writer {
    pub(super) fn new(endpoint: Endpoint, connection: super::Id) -> Self {
        Self {
            clock: super::Clock::default(),
            transport: Default::default(),
            session: Session {
                phase: Phase::Open(InputEnd::Reading),
                limits: Limits::new(),
                endpoint,
                connection,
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

    pub(super) fn connection(&self) -> super::Id {
        self.session.connection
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

    pub(super) fn queue_ping(&mut self, payload: &[u8]) -> Result<bool, SendRefusal> {
        self.check_can_send()?;
        self.keepalive_ping(payload)
    }

    pub(super) fn queue_pong(&mut self, payload: ControlRef<'_>) -> Result<(), WsError> {
        if self.transport.loss.is_some() || self.clock.expired() {
            return Ok(());
        }
        self.reply_pong(payload)
            .map_err(|error| self.reply_failed(error))
    }

    pub(super) fn reply_failed(&mut self, error: QueueError) -> WsError {
        self.fail(match error {
            QueueError::Mask(cause) => WsError::ReplyMaskUnavailable(cause),
            QueueError::Allocation => WsError::AllocationFailed,
        })
    }

    /// Ends the protocol. A Pong still waiting to be written goes no further:
    /// none is owed once the peer's Close is here (RFC 6455 section 5.5.2),
    /// a peer that has closed its end may refuse the write, and nothing may
    /// follow the Close that tells of a failure.
    pub(super) fn end(&mut self, by: ClosedBy) {
        self.transition(super::lifecycle::Transition::End(by));
    }

    pub(super) fn check_whole(&self) -> Result<(), SendRefusal> {
        self.check_can_send()?;
        if let Some(kind) = self.sending {
            return Err(SendRefusal::FragmentInProgress { kind });
        }
        Ok(())
    }

    fn send_message(&mut self, data: Data<'_>, budget: Budget) -> Result<(), SendRefusal> {
        self.check_whole()?;
        self.write_fragments(Some(data.kind()), data.bytes(), true, budget)?;
        self.messages_out = self.messages_out.saturating_add(1);
        Ok(())
    }

    fn send_fragment(
        &mut self,
        data: Data<'_>,
        fin: bool,
        budget: Budget,
    ) -> Result<(), SendRefusal> {
        self.check_can_send()?;
        let kind = data.kind();
        let opcode = match self.sending {
            None => Some(kind),
            Some(k) if k == kind => None,
            Some(_) => {
                return Err(SendRefusal::OtherKindInProgress);
            }
        };
        self.write_fragments(opcode, data.bytes(), fin, budget)?;
        self.sending = if fin { None } else { Some(kind) };
        if fin {
            self.messages_out = self.messages_out.saturating_add(1);
        }
        Ok(())
    }

    fn send_control(
        &mut self,
        opcode: Control,
        payload: &[u8],
        budget: Budget,
    ) -> Result<(), SendRefusal> {
        self.check_can_send()?;
        let payload = ControlRef::new(payload)?;
        let room = self.admit(Class::Caller(budget), self.frame_size(payload.len()))?;
        self.control(room, opcode, payload).map_err(Into::into)
    }

    /// Starts a Close, one without a status for `None`.
    fn close(&mut self, frame: Option<CloseFrame<'_>>) -> Result<(), SendRefusal> {
        self.check_can_send()?;
        // Only of a Close that this end starts. The echo of a peer's goes
        // through queue_close.
        if self.role() == Role::Server
            && frame.is_some_and(|frame| frame.code() == CloseCode::MANDATORY_EXTENSION)
        {
            return Err(SendRefusal::ServerCannotInitiateMandatoryExtension);
        }
        self.queue_close(frame)?;
        self.transition(super::lifecycle::Transition::SentClose);
        Ok(())
    }

    fn send_prepared(
        &mut self,
        message: &PreparedMessage,
        budget: Budget,
    ) -> Result<(), SendRefusal> {
        if masks(self.session.endpoint.role()) {
            return Err(SendRefusal::ClientCannotSendPrepared);
        }
        self.check_whole()?;
        if !self
            .session
            .limits
            .accepts_fragment(message.largest_frame())
        {
            return Err(SendRefusal::PreparedFrameTooLarge);
        }
        self.prepared(message.as_bytes(), budget)?;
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

        if let Endpoint::Client(masks) = &mut self.session.endpoint {
            masks.wipe();
        }
        self.end(ClosedBy::Wiped);
    }

    /// `None` queues a Close without a status, not nothing.
    pub(super) fn queue_close(&mut self, frame: Option<CloseFrame<'_>>) -> Result<(), QueueError> {
        let mut payload = [0u8; MAX_CONTROL_PAYLOAD];
        let payload = ControlRef::close(frame, &mut payload);
        // The sole Close has a dedicated CONTROL_MAX slot. ControlRef
        // bounds its payload even if limits were lowered after admission.
        let room = Reservation(self.frame_size(payload.len()));
        self.control(room, Control::Close, payload)
    }

    /// Fails the connection (RFC 6455 section 7.1.7): queue the
    /// Close that the error calls for, unless one was sent or the transport
    /// is already gone.
    pub(super) fn fail(&mut self, e: WsError) -> WsError {
        let crate::error::Disposition { close, cause } = e.disposition();
        // A terminal transition must only report the first failure.
        if matches!(self.session.phase, Phase::Closed { .. }) {
            return e;
        }
        if let Some(code) = close
            && self.transport.loss.is_none()
            && matches!(self.session.phase, Phase::Open(_))
        {
            // A client may fail to obtain a mask for this Close, and then
            // ends without one. The original failure stands, and what was
            // accepted before it still goes out: its sender was told so.
            let queued = self.queue_close(Some(code.into()));
            // A mask failure already emits the connection's entropy event.
            if matches!(queued, Err(QueueError::Allocation)) {
                crate::reports::Report::Cleanup(crate::model::WsCleanup::CloseAllocation)
                    .send(self.connection());
            }
        }
        self.end(ClosedBy::Failed);
        if let Some(cause) = cause {
            crate::reports::Report::failed(self.connection(), self.role(), cause);
        }
        e
    }

    fn check_can_send(&self) -> Result<(), SendRefusal> {
        if self.transport.loss.is_some() {
            return Err(SendRefusal::ConnectionFailed);
        }
        self.session.phase.check_can_send()
    }
}

impl Connection {
    /// Sends a text message (split into frames of at most
    /// [`Limits::send_frame`] bytes when larger).
    ///
    /// # Errors
    ///
    /// [`SendRefusal`] after a Close frame was sent, or while a
    /// fragmented message is being sent.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_text("hi").unwrap();
    /// assert_eq!(conn.output(), [0x81, 0x02, b'h', b'i']);
    /// ```
    pub fn send_text(&mut self, text: &str) -> Result<(), SendRefusal> {
        self.writer.send_message(Data::Text(text), Budget::Queue)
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
    pub fn send_binary(&mut self, data: &[u8]) -> Result<(), SendRefusal> {
        self.writer.send_message(Data::Binary(data), Budget::Queue)
    }

    /// Sends one fragment of a text message; `fin` ends the message. Each
    /// fragment is a `&str`, so the message is valid UTF-8 whole. Control
    /// frames may be sent between fragments; other messages may not.
    ///
    /// # Errors
    ///
    /// [`SendRefusal`] after a Close frame was sent, or while a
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
    pub fn send_text_fragment(&mut self, text: &str, fin: bool) -> Result<(), SendRefusal> {
        self.writer
            .send_fragment(Data::Text(text), fin, Budget::Queue)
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
    pub fn send_binary_fragment(&mut self, data: &[u8], fin: bool) -> Result<(), SendRefusal> {
        self.writer
            .send_fragment(Data::Binary(data), fin, Budget::Queue)
    }

    /// Sends a Ping (payload at most 125 bytes).
    ///
    /// # Errors
    ///
    /// [`SendRefusal`] for a payload over 125 bytes;
    /// [`SendRefusal`] after a Close frame was sent.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_ping(b"t=1").unwrap();
    /// assert_eq!(conn.output(), [0x89, 0x03, b't', b'=', b'1']);
    /// assert!(conn.send_ping(&[0; 126]).is_err());
    /// ```
    pub fn send_ping(&mut self, payload: &[u8]) -> Result<(), SendRefusal> {
        self.writer
            .send_control(Control::Ping, payload, Budget::Queue)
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
    pub fn send_pong(&mut self, payload: &[u8]) -> Result<(), SendRefusal> {
        self.writer
            .send_control(Control::Pong, payload, Budget::Queue)
    }

    /// Starts the closing handshake with a [`CloseCode`], or with a
    /// [`CloseFrame`] to give a reason as well. Keep polling: the peer's Close completes the
    /// handshake ([`crate::Event::Close`], then [`crate::State::Closed`]).
    ///
    /// # Errors
    ///
    /// [`SendRefusal::ServerCannotInitiateMandatoryExtension`] for code 1010
    /// on a server; [`SendRefusal`] if a Close frame was already sent. A
    /// refused call sends nothing.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{CloseCode, CloseFrame, Connection};
    ///
    /// let mut conn = Connection::server();
    /// conn.close(CloseFrame::new(CloseCode::NORMAL, "done")?)?;
    /// assert_eq!(conn.output(), [0x88, 0x06, 0x03, 0xE8, b'd', b'o', b'n', b'e']);
    /// assert!(conn.send_text("late").is_err());
    /// # Ok::<(), straumr_ws::SendRefusal>(())
    /// ```
    pub fn close<'a>(&mut self, frame: impl Into<CloseFrame<'a>>) -> Result<(), SendRefusal> {
        self.writer.close(Some(frame.into()))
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

    /// Marks `n` bytes of [`output`](Self::output) as accepted by the transport.
    /// Call [`Self::output_flushed`] when they have also been flushed.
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
    pub fn advance_output(&mut self, n: usize) -> Result<(), AdvanceError> {
        straumr_base::Transfer::Write
            .check(self.output().len(), n)
            .map_err(AdvanceError::Count)?;
        if n > 0 {
            self.writer.transport.dirty = true;
            self.output_moved();
        }
        self.writer
            .advance(n)
            .map_err(|e| AdvanceError::Failed(self.writer.reply_failed(e)))
    }

    /// Bytes waiting for the transport.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.send_text("abc")?;
    /// assert_eq!(conn.buffered_output(), 5);
    /// # Ok::<(), straumr_ws::SendRefusal>(())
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
    /// # Ok::<(), straumr_ws::SendRefusal>(())
    /// ```
    pub fn send(&mut self, message: &Message) -> Result<(), SendRefusal> {
        self.queue(&Outgoing::Message(message))
    }

    pub(crate) fn queue(&mut self, item: &Outgoing<'_>) -> Result<(), SendRefusal> {
        self.enqueue(item, Budget::Queue)
    }

    /// Queue one item under the send-ahead limit. Automatic frames
    /// do not consume that allowance. One item may start an empty caller queue.
    /// # Errors
    /// [`SendRefusal::Busy`] means drain and retry. Other refusals are final.
    pub fn send_ahead(&mut self, item: &Outgoing<'_>) -> Result<(), SendRefusal> {
        self.enqueue(item, Budget::Ahead)
    }

    fn enqueue(&mut self, item: &Outgoing<'_>, budget: Budget) -> Result<(), SendRefusal> {
        let message = match item {
            Outgoing::Prepared(message) => return self.writer.send_prepared(message, budget),
            Outgoing::Message(message) => *message,
            Outgoing::Owned(message) => message,
            Outgoing::TextFragment(text, fin) => {
                return self.writer.send_fragment(Data::Text(text), *fin, budget);
            }
            Outgoing::BinaryFragment(bytes, fin) => {
                return self.writer.send_fragment(Data::Binary(bytes), *fin, budget);
            }
        };
        match message {
            Message::Text(text) => self.writer.send_message(Data::Text(text), budget),
            Message::Binary(data) => self.writer.send_message(Data::Binary(data), budget),
            Message::Ping(payload) => {
                self.writer
                    .send_control(Control::Ping, payload.as_ref(), budget)
            }
            Message::Pong(payload) => {
                self.writer
                    .send_control(Control::Pong, payload.as_ref(), budget)
            }
            Message::Close(frame) => self.writer.close(frame.as_ref().map(CloseFrame::from)),
        }
    }

    /// Appends a [`PreparedMessage`]: one copy of frames encoded once, for
    /// broadcast.
    ///
    /// # Errors
    ///
    /// [`SendRefusal`] for the client role (a client masks each
    /// frame with a fresh key), for a frame exceeding [`Limits::send_frame`],
    /// after a Close was sent, or while a
    /// fragmented message is being sent; [`SendRefusal::Busy`] or [`SendRefusal::TooLarge`].
    ///
    /// # Examples
    ///
    /// See [`PreparedMessage`].
    pub fn send_prepared(&mut self, message: &PreparedMessage) -> Result<(), SendRefusal> {
        self.writer.send_prepared(message, Budget::Queue)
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
    pub fn send_text(&mut self, text: &str) -> Result<(), SendRefusal> {
        self.writer.send_message(Data::Text(text), Budget::Queue)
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
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn send_binary(&mut self, data: &[u8]) -> Result<(), SendRefusal> {
        self.writer.send_message(Data::Binary(data), Budget::Queue)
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
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn send_ping(&mut self, payload: &[u8]) -> Result<(), SendRefusal> {
        self.writer
            .send_control(Control::Ping, payload, Budget::Queue)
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
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn send_pong(&mut self, payload: &[u8]) -> Result<(), SendRefusal> {
        self.writer
            .send_control(Control::Pong, payload, Budget::Queue)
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
    /// use straumr_ws::{CloseCode, CloseFrame};
    ///
    /// let mut conn = straumr_ws::Connection::server();
    /// let (_, mut sender) = conn.poll_split()?;
    /// sender.close(CloseFrame::new(CloseCode::POLICY_VIOLATION, "session ended")?)?;
    /// assert_eq!(conn.state(), straumr_ws::State::Closing);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn close<'a>(&mut self, frame: impl Into<CloseFrame<'a>>) -> Result<(), SendRefusal> {
        self.writer.close(Some(frame.into()))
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
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn send_prepared(&mut self, message: &PreparedMessage) -> Result<(), SendRefusal> {
        self.writer.send_prepared(message, Budget::Queue)
    }
}
