//! Input, incremental UTF-8 validation, borrowed and owned delivery.

use super::{
    Connection, Event, Polled, Sender, State,
    growth::{Claim, payload, room},
    owned_close,
    send::{CONTROL_MAX, Writer},
};
use crate::engine::frame::Finality;
use crate::engine::frame::{
    CheckedHeader, Control, ControlPayload, ControlRef, FrameHeader, Kind, MAX_HEADER_LEN,
    apply_mask,
};
use crate::engine::{
    CloseCode, CloseFrame, Data, Limits, Message, MessageKind, Moment, Received, WsError,
};
use crate::memory::{AllocationFailed, Allowance, TextGrant, WipedText, WipedVec};
use crate::tuning::{INPUT_MIN, MOVE_MIN};
use straumr_base::wipe::Zeroize;

/// A data frame whose payload is being read.
#[derive(Clone, Copy, Debug)]
struct Streaming {
    fin: Finality,
    remaining: u64,
    mask: Option<crate::engine::masks::MaskKey>,
    /// Original frame size, also used to recover the masking offset.
    payload_len: u64,
}

/// Where the last data event's bytes are, for `detach_message`.
#[derive(Clone, Copy, Debug)]
enum Lent {
    /// In the reassembly buffer.
    Reassembled,
    /// In the input buffer, from this offset to the current cursor. Moving the cursor revokes the loan.
    Input(MessageKind, usize),
}

/// A single reusable allocation. Text stays validated as it grows.
pub(super) enum Reassembly {
    Binary(WipedVec),
    Text(Utf8Stream, WipedText),
}
impl Default for Reassembly {
    fn default() -> Self {
        Self::Binary(WipedVec::default())
    }
}
impl Reassembly {
    fn kind(&self) -> MessageKind {
        match self {
            Self::Binary(_) => MessageKind::Binary,
            Self::Text(..) => MessageKind::Text,
        }
    }

    pub(super) fn capacity(&self) -> usize {
        match self {
            Self::Binary(bytes) => bytes.capacity(),
            Self::Text(_, text) => text.capacity(),
        }
    }

    fn recycle(&mut self, retain: usize) {
        if self.capacity() > retain {
            *self = Self::default();
            return;
        }
        if let Self::Text(_, text) = self {
            *self = Self::Binary(text.take().into_bytes().into());
        }
        if let Self::Binary(bytes) = self {
            bytes.clear();
        }
    }

    fn start(&mut self, kind: MessageKind) {
        if kind == MessageKind::Text
            && let Self::Binary(bytes) = self
        {
            let mut text = WipedText::default();
            text.reuse(bytes.take());
            *self = Self::Text(Utf8Stream::default(), text);
        }
    }
}

/// Input side: buffer, frame in progress, message reassembly.
#[derive(Default)]
pub(super) struct Reader {
    window: InputWindow,
    pub(super) data: DataReceiver,

    pub(super) bytes_in: u64,
    pub(super) frames_in: u64,
    pub(super) messages_in: u64,
    pub(super) controls: Controls,
}
#[derive(Default)]
pub(super) struct Controls {
    pub(super) pings_in: u64,
    pub(super) pongs_in: u64,
    pub(super) closes_in: u64,
}

#[derive(Default)]
struct InputWindow {
    input: WipedVec,
    pos: usize,
    filled: usize,
    /// A single read filled a whole window. Polling may drain it before
    /// the transport asks for space again.
    promote: bool,
    lent: Option<Lent>,
}
#[derive(Default)]
pub(super) struct DataReceiver {
    frame: Option<Streaming>,
    pub(super) message: Reassembly,
    pub(super) allocation_failed: bool,
    message_since: Option<crate::engine::Moment>,
    partial_since: Option<crate::engine::Moment>,
    end_buffered: bool,
    // Bytes from the first incomplete frame to the end of the window.
    // A suffix length survives compaction and delivery of earlier events.
    unscanned: usize,
}
impl InputWindow {
    fn unread(&self) -> &[u8] {
        &self.input[self.pos..self.filled]
    }

    fn release_input(&mut self) {
        self.promote = false;
        self.input = WipedVec::default();
        self.pos = 0;
        self.filled = 0;
        if matches!(self.lent, Some(Lent::Input(..))) {
            self.lent = None;
        }
    }

    fn spare<'a>(&'a mut self, cap: usize, failed: &mut bool) -> &'a mut [u8] {
        if *failed {
            return &mut [];
        }
        let len = self.input.len();
        let promote = core::mem::take(&mut self.promote);
        if len > cap || (promote && len < cap) {
            // Shrink after feed_all, or double after a full read. Move
            // only the unread suffix and wipe the old allocation.
            let target = len.saturating_mul(2).min(cap);
            let unread = self.filled - self.pos;
            if unread > target {
                return &mut [];
            }
            let minimum = unread.saturating_add(1).min(target);
            if self
                .input
                .relocate(self.pos..self.filled, minimum, target)
                .is_err()
            {
                *failed = true;
                return &mut [];
            }
            self.input.open_to(target);
            self.filled = unread;
            self.pos = 0;
            self.lent = None;
        }
        if self.filled == self.input.len() {
            let len = self.input.len();
            // Compacting copies the unread bytes, so it waits until half
            // the buffer is read, or until a full buffer holds too little
            // to parse: then input is needed and must fit. A full buffer
            // with more unread is parsed first, never copied per event.
            let unread = self.filled - self.pos;
            if self.pos > 0
                && (self.pos >= len / 2
                    || (len >= cap && unread <= CONTROL_MAX.max(MAX_HEADER_LEN)))
            {
                self.input.copy_within(self.pos..self.filled, 0);
                self.filled -= self.pos;
                self.pos = 0;
                // Bytes lent by the last event have moved.
                self.lent = None;
            } else if len < cap {
                let grown = len.saturating_mul(2).clamp(INPUT_MIN.min(cap), cap);
                if self.input.relocate(0..len, len + 1, grown).is_err() {
                    *failed = true;
                    return &mut [];
                }
                self.input.open_to(grown);
            }
        }
        &mut self.input[self.filled..]
    }

    /// Bulk input may outgrow the read window. Keep spare capacity private
    /// to bulk appends and compact only when at least half has been read.
    fn hold(&mut self, rest: &[u8], failed: &mut bool) {
        if *failed {
            return;
        }
        let unread = self.filled - self.pos;
        let size = unread.saturating_add(rest.len());
        let cap = self.input.capacity();
        if size <= cap && self.pos >= cap / 2 && rest.len() > cap - self.filled {
            self.input.copy_within(self.pos..self.filled, 0);
            self.pos = 0;
            self.filled = unread;
        } else if rest.len() > cap - self.filled {
            // Amortize consecutive calls, with an exact retry.
            if self
                .input
                .relocate(self.pos..self.filled, size, cap.saturating_mul(2))
                .is_err()
            {
                *failed = true;
                return;
            }
            self.pos = 0;
            self.filled = unread;
            self.promote = false;
        }
        self.input.truncate(self.filled);
        // The caller holds these bytes itself, and there is room for them now.
        let held = Allowance::exactly(rest.len());
        let Ok(mut room) = self.input.grant(held, crate::memory::no_more) else {
            unreachable!("room was made above")
        };
        room.add(rest);
        self.filled += rest.len();
    }
}
impl Reader {
    /// Counts a frame, once: a data frame when its header is accepted, a control frame when
    /// all of it is here, or when what is here of a Close is refused.
    fn record_frame(&mut self, kind: Kind) {
        self.data.partial_since = None;
        self.frames_in = self.frames_in.saturating_add(1);
        let of_kind = match kind {
            Kind::Control(Control::Ping) => &mut self.controls.pings_in,
            Kind::Control(Control::Pong) => &mut self.controls.pongs_in,
            Kind::Control(Control::Close) => &mut self.controls.closes_in,
            Kind::Start(_) | Kind::Continue => return,
        };
        *of_kind = of_kind.saturating_add(1);
    }

    fn appended(&mut self, n: usize) {
        if n == 0 {
            return;
        }

        self.bytes_in = self.bytes_in.saturating_add(n as u64);
        self.window.lent = None;
    }

    /// Bytes of the message in progress.
    fn message_len(&self) -> usize {
        match &self.data.message {
            Reassembly::Text(carry, text) => text.len() + carry.held().len(),
            Reassembly::Binary(bytes) => bytes.len(),
        }
    }

    pub(super) fn in_message(&self) -> bool {
        self.data.message_since.is_some()
    }

    // Scan each complete frame once, even if a caller appends behind a
    // backlog of controls one byte at a time. Poll still validates each
    // frame in order. Revisit an incomplete header or payload on append.
    fn scan_end(&mut self, appended: usize) {
        if !self.in_message() || self.data.end_buffered {
            return;
        }
        let tail = self
            .data
            .unscanned
            .saturating_add(appended)
            .min(self.buffered());
        let mut unread = &self.window.input[self.window.filled - tail..self.window.filled];
        self.data.unscanned = tail;
        if tail == self.buffered()
            && let Some(frame) = self.data.frame
        {
            let Some(rest) = usize::try_from(frame.remaining)
                .ok()
                .and_then(|len| unread.get(len..))
            else {
                return;
            };
            if frame.fin == Finality::Last {
                self.data.end_buffered = true;
                return;
            }
            unread = rest;
        }
        while let Ok(Some((header, len))) = FrameHeader::decode(unread) {
            let Some(rest) = usize::try_from(header.payload_len())
                .ok()
                .and_then(|size| unread[len..].get(size..))
            else {
                break;
            };
            match header.opcode().kind() {
                Kind::Continue if header.is_final() => {
                    self.data.end_buffered = true;
                    return;
                }
                Kind::Control(Control::Close) => {
                    self.data.end_buffered = true;
                    return;
                }
                Kind::Continue | Kind::Control(Control::Ping | Control::Pong) => unread = rest,
                Kind::Start(_) => break,
            }
        }
        self.data.unscanned = unread.len();
    }

    fn note_partial(&mut self, now: crate::engine::Moment) {
        if self.in_partial() {
            self.data.partial_since.get_or_insert(now);
        } else {
            self.data.partial_since = None;
        }
    }

    pub(super) fn restart(&mut self, now: crate::engine::Moment) {
        self.data.message_since = self.in_message().then_some(now);
        self.data.partial_since = self.in_partial().then_some(now);
    }

    pub(super) fn has_ready_input(&self) -> bool {
        self.buffered() != 0 && self.data.partial_since.is_none()
    }

    pub(super) fn waiting_since(&self) -> Option<crate::engine::Moment> {
        [
            self.data.message_since.filter(|_| !self.data.end_buffered),
            self.data.partial_since,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Whether input is held that is not yet a whole frame header or control
    /// frame (once everything parseable was polled).
    pub(super) fn in_partial(&self) -> bool {
        // A driver can check progress after delivering just one event.
        // Complete frames waiting for the application have no deadline.
        if self.data.frame.is_some() || self.window.pos == self.window.filled {
            return false;
        }
        let unread = self.window.unread();
        match FrameHeader::decode(unread) {
            Ok(None) => true,
            Ok(Some((header, len))) => header.payload_len() > (unread.len() - len) as u64,
            Err(_) => false,
        }
    }

    pub(super) fn buffered(&self) -> usize {
        self.window.filled - self.window.pos
    }

    /// Frees an input buffer over `retain` that was used and is read to its end. Not
    /// within a message: that would undo the growth of the buffer at every read of a large
    /// one. Nor one that is still unused, since the caller may have written into it and be
    /// about to say so.
    fn settle_input(&mut self, retain: usize) {
        if self.window.filled > 0
            && self.window.pos == self.window.filled
            && !self.in_message()
            && self.window.input.capacity() > retain
        {
            self.window.release_input();
        }
    }

    fn release_message(&mut self) {
        self.data.message = Reassembly::default();
        self.data.message_since = None;
        self.window.lent = None;
    }

    pub(super) fn release_idle(&mut self) {
        if self.window.pos == self.window.filled {
            self.window.release_input();
        }
        if !self.in_message() {
            self.release_message();
        }
    }

    pub(super) fn memory_in_use(&self) -> usize {
        self.window.input.capacity() + self.data.message.capacity()
    }

    pub(super) fn wipe(&mut self) {
        self.release_all();
    }

    /// Lets go of all input. A failure that the next poll has to tell stays.
    pub(super) fn release_all(&mut self) {
        self.data.frame = None;
        self.window.release_input();
        self.release_message();
    }
}

#[derive(Default)]
pub(super) struct Utf8Stream {
    carry: [u8; 4],
    /// Fewer than the sequence in `carry` needs, so at most three.
    len: u8,
}

impl Drop for Utf8Stream {
    fn drop(&mut self) {
        self.carry.zeroize();
    }
}

impl Utf8Stream {
    fn held(&self) -> &[u8] {
        &self.carry[..usize::from(self.len)]
    }

    fn hold(&mut self, len: usize) {
        self.len = u8::try_from(len).expect("less than a sequence");
    }

    /// Appends the unmasked bytes of a text message, which are not looked at
    /// again once they are text. A sequence cut at the end of `chunk` waits in
    /// `carry` for the next chunk; it is checked as a prefix right away, so an
    /// invalid byte fails the moment it arrives. At most `to_come` bytes of the message
    /// follow, and a sequence that needs more fails now as well.
    fn push_text(
        &mut self,
        text: &mut TextGrant<'_>,
        chunk: &[u8],
        to_come: u64,
    ) -> Result<(), WsError> {
        let mut rest = chunk;
        if self.len > 0 {
            let have = self.held().len();
            let width = utf8_width(self.carry[0]);
            let (head, tail) = rest.split_at((width - have).min(rest.len()));
            let end = have + head.len();
            self.carry[have..end].copy_from_slice(head);
            rest = tail;
            if end < width {
                self.hold(end);
                return self.check_carry(to_come);
            }
            let c = core::str::from_utf8(&self.carry[..end]).map_err(|_| WsError::InvalidUtf8)?;
            text.add(c);
            self.len = 0;
        }
        let (whole, cut) = whole_sequences(rest, to_come)?;
        text.add(whole);
        self.carry[..cut.len()].copy_from_slice(cut);
        self.hold(cut.len());
        Ok(())
    }

    /// Whether what is carried can still become a character, with at most `to_come` bytes
    /// of the message to follow.
    fn check_carry(&self, to_come: u64) -> Result<(), WsError> {
        check_cut(self.held(), to_come)
    }
}

/// Divides `bytes` into text and the sequence that is cut at their end, if one is. Fails if
/// nothing of at most `to_come` bytes behind them could make all of it valid.
fn whole_sequences(bytes: &[u8], to_come: u64) -> Result<(&str, &[u8]), WsError> {
    let (whole, cut) = bytes.split_at(bytes.len() - incomplete_tail(bytes));
    let whole = core::str::from_utf8(whole).map_err(|_| WsError::InvalidUtf8)?;
    check_cut(cut, to_come)?;
    Ok((whole, cut))
}

/// The one rule for a sequence that has only partly arrived: its bytes have to begin a valid
/// one, and the missing ones have to fit into what still comes. Nothing else can go wrong
/// for certain, since any bytes behind the sequence can be ASCII.
/// `cut` begins with the lead byte and is shorter than its sequence, or is empty.
fn check_cut(cut: &[u8], to_come: u64) -> Result<(), WsError> {
    let Some(&lead) = cut.first() else {
        return Ok(());
    };
    let missing = utf8_width(lead) - cut.len();
    match core::str::from_utf8(cut) {
        Err(e) if e.error_len().is_none() && missing as u64 <= to_come => Ok(()),
        _ => Err(WsError::InvalidUtf8),
    }
}

/// The length of the UTF-8 sequence that `lead` starts, or 0 when `lead`
/// cannot start one.
const fn utf8_width(lead: u8) -> usize {
    match lead {
        0x00..=0x7F => 1,
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 0,
    }
}

/// How many bytes at the end of `bytes` begin a sequence that needs more
/// bytes than are there (0 to 3). Only the last three bytes are looked at,
/// so the cost is constant; whether they are valid is checked separately.
fn incomplete_tail(bytes: &[u8]) -> usize {
    let len = bytes.len();
    for back in 1..=len.min(3) {
        let b = bytes[len - back];
        if b & 0xC0 != 0x80 {
            return if utf8_width(b) > back { back } else { 0 };
        }
    }
    0
}

impl Connection {
    /// Whether an input buffer is allocated, or will be needed for the rest
    /// of a message.
    #[must_use]
    pub fn holds_input(&self) -> bool {
        self.reader.in_message() || !self.reader.window.input.is_empty()
    }

    /// Copies as much of `bytes` into the input buffer as fits (at most
    /// [`Limits::input_buffer`](crate::Limits::input_buffer) bytes are buffered) and returns how many
    /// were taken. Poll, then feed the rest: bytes past the count are not
    /// buffered, and dropping them loses them. Returns zero after EOF,
    /// a peer Close or failure. A short feed can also signal an allocation
    /// failure, reported on the next poll. To hand over a whole slice
    /// at once, use [`feed_all`](Self::feed_all).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// assert_eq!(conn.feed(&[0x81]), 1);
    /// ```
    ///
    /// A read of any size, fed in a loop with polls between:
    ///
    /// ```
    /// use straumr_ws::{Connection, Event};
    ///
    /// // Two masked messages, 70 KiB in one read: more than the input
    /// // buffer (64 KiB) takes at once.
    /// let mut read = vec![0x82, 0xFF, 0, 0, 0, 0, 0, 1, 0x18, 0, 0, 0, 0, 0];
    /// read.resize(read.len() + 70 * 1024, 7); // 70 KiB of payload
    /// read.extend_from_slice(&[0x81, 0x82, 0, 0, 0, 0, b'h', b'i']);
    ///
    /// let mut conn = Connection::server();
    /// let mut messages = 0;
    /// let mut rest = &read[..];
    /// 'read: while !rest.is_empty() {
    ///     let n = conn.feed(rest);
    ///     rest = &rest[n..];
    ///     loop {
    ///         match conn.poll()? {
    ///             Event::Text(_) | Event::Binary(_) => messages += 1,
    ///             Event::NeedInput => break,
    ///             Event::Closed => break 'read, // no more is taken
    ///             _ => {}
    ///         }
    ///     }
    /// }
    /// assert_eq!(messages, 2);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    #[must_use = "bytes beyond the returned count were not taken"]
    pub fn feed(&mut self, mut bytes: &[u8]) -> usize {
        if !self.writer.send_state.phase.accepts_input() {
            return 0;
        }
        if bytes.is_empty() {
            return 0;
        }
        let mut taken = 0;
        self.reader.settle_input(self.limits().retain());
        let cap = self.limits().input_buffer();
        let window = self.reader.window.input.len().max(INPUT_MIN.min(cap));
        while !bytes.is_empty() {
            let spare = self
                .reader
                .window
                .spare(cap, &mut self.reader.data.allocation_failed);
            if spare.is_empty() {
                break;
            }
            let n = spare.len().min(bytes.len());
            spare[..n].copy_from_slice(&bytes[..n]);
            self.reader.window.filled += n;
            taken += n;
            bytes = &bytes[n..];
        }
        // A feed can grow through several sizes on its own. Only earn
        // another doubling if this call did not already grow the window.
        if taken >= window && self.reader.window.input.len() == window {
            self.reader.window.promote = true;
        }
        self.appended(taken);
        taken
    }

    /// Takes all of `bytes`, however many: the simple way to hand over a
    /// read. What does not fit the input buffer is held in a buffer grown
    /// to fit it, which goes back to [`Limits::input_buffer`](crate::Limits::input_buffer) once it is
    /// read. Poll until [`Event::NeedInput`] before the next read, or until
    /// [`Event::Closed`], after which nothing is read.
    ///
    /// The growth is what the caller hands over, never what the peer
    /// claims; for a hard bound on input memory, read at most
    /// `input_buffer` bytes per read, or use [`feed`](Self::feed), which
    /// takes only what fits. After EOF, a peer Close or connection
    /// failure, nothing more is read, and the bytes are dropped.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Event};
    ///
    /// // Two masked messages in one 70 KiB read: more than the input
    /// // buffer (64 KiB).
    /// let mut read = vec![0x82, 0xFF, 0, 0, 0, 0, 0, 1, 0x18, 0, 0, 0, 0, 0];
    /// read.resize(read.len() + 70 * 1024, 7); // 70 KiB of payload
    /// read.extend_from_slice(&[0x81, 0x82, 0, 0, 0, 0, b'h', b'i']);
    ///
    /// let mut conn = Connection::server();
    /// conn.feed_all(&read);
    /// let mut messages = 0;
    /// loop {
    ///     match conn.poll()? {
    ///         Event::Text(_) | Event::Binary(_) => messages += 1,
    ///         Event::NeedInput | Event::Closed => break,
    ///         _ => {}
    ///     }
    /// }
    /// assert_eq!(messages, 2);
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn feed_all(&mut self, bytes: &[u8]) {
        if !self.writer.send_state.phase.accepts_input() {
            return;
        }
        let taken = self.feed(bytes);
        let rest = &bytes[taken..];
        if !rest.is_empty() {
            self.reader
                .window
                .hold(rest, &mut self.reader.data.allocation_failed);
            if !self.reader.data.allocation_failed {
                self.appended(rest.len());
            }
        }
    }

    /// Spare space at the end of the input buffer, for reading from a
    /// socket without an intermediate copy; follow with
    /// [`commit`](Self::commit). If growth fails, this returns an empty
    /// slice and the next poll reports [`WsError::AllocationFailed`].
    ///
    /// Empty after EOF, a peer Close or failure. A read into an empty buffer
    /// returns zero, which looks like the end of the stream: a client that
    /// waits for the server to close the transport after the closing
    /// handshake reads into a buffer of its own.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// let frame = [0x89, 0x80, 0, 0, 0, 0]; // masked empty Ping
    /// conn.read_buf()[..6].copy_from_slice(&frame);
    /// conn.commit(6).unwrap();
    /// assert!(matches!(conn.poll().unwrap(), straumr_ws::Event::Ping(bytes) if bytes.as_ref()==b""));
    /// ```
    pub fn read_buf(&mut self) -> &mut [u8] {
        if !self.writer.send_state.phase.accepts_input() {
            return &mut [];
        }
        let limits = &self.writer.send_state.limits;
        self.reader.settle_input(limits.retain());
        self.reader.window.spare(
            limits.input_buffer(),
            &mut self.reader.data.allocation_failed,
        )
    }

    /// Records input from [`read_buf`](Self::read_buf). Excess counts leave the buffer unchanged.
    ///
    /// # Examples
    ///
    /// See [`read_buf`](Self::read_buf).
    pub fn commit(&mut self, n: usize) -> Result<(), straumr_base::BadCount> {
        if !self.writer.send_state.phase.accepts_input() {
            return straumr_base::Transfer::Read.check(0, n).map(drop);
        }
        let written = straumr_base::Transfer::Read.check(
            self.reader.window.input.len() - self.reader.window.filled,
            n,
        )?;
        self.reader.window.filled += written;
        // Filling a short tail over several reads is not a full read.
        self.reader.window.promote = written != 0 && written == self.reader.window.input.len();
        self.appended(written);
        Ok(())
    }

    /// Records that the transport closed. Before the closing handshake
    /// completed this is [`WsError::UnexpectedEof`] (which calls for no Close).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.feed_eof();
    /// assert_eq!(conn.poll().unwrap_err(), straumr_ws::WsError::UnexpectedEof);
    /// ```
    pub fn feed_eof(&mut self) {
        self.writer.send_state.phase.feed_eof();
    }

    /// Advances the parser and reports the next message, control frame, or
    /// what it needs.
    ///
    /// # Errors
    ///
    /// A protocol violation fails the connection: a Close frame with the
    /// error's [`close_code`](WsError::close_code), if it has one, is queued in the output,
    /// the error is returned once, and later polls report
    /// [`Event::Closed`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{CloseCode, Connection, WsError};
    ///
    /// let mut conn = Connection::server();
    /// // Masked text frame whose payload is the invalid byte 0xFF.
    /// assert_eq!(conn.feed(&[0x81, 0x81, 0, 0, 0, 0, 0xFF]), 7);
    /// assert_eq!(conn.poll().unwrap_err(), WsError::InvalidUtf8);
    /// // The Close frame with code 1007 is ready to send.
    /// assert_eq!(conn.output(), [0x88, 0x02, 0x03, 0xEF]);
    /// ```
    pub fn poll(&mut self) -> Result<Event<'_>, WsError> {
        poll_inner(&mut self.reader, &mut self.writer, Borrow)
    }

    /// As [`poll`](Self::poll), also returning a [`Sender`] that borrows
    /// only the output side, so a handler can reply while it still holds
    /// the message.
    ///
    /// # Errors
    ///
    /// As [`poll`](Self::poll).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Event};
    ///
    /// let mut conn = Connection::server();
    /// assert_eq!(conn.feed(&[0x81, 0x82, 0, 0, 0, 0, b'h', b'i']), 8); // masked "hi"
    /// let (event, mut sender) = conn.poll_split()?;
    /// if let Event::Text(text) = event {
    ///     sender.send_text(text)?; // no copy of the message needed
    /// }
    /// assert_eq!(conn.output(), [0x81, 0x02, b'h', b'i']);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn poll_split(&mut self) -> Result<(Event<'_>, Sender<'_>), WsError> {
        let event = poll_inner(&mut self.reader, &mut self.writer, Borrow)?;
        let writer = &mut self.writer;
        Ok((event, Sender { writer }))
    }
}

// The parser can reply or fail, but cannot admit caller data or manipulate
// the output queue. A failure needs the phase, timer and Close encoder together.
trait Replies {
    fn limits(&self) -> Limits;
    fn phase(&self) -> super::lifecycle::Phase;
    fn role(&self) -> crate::model::Role;
    fn last_sample(&self) -> Moment;
    fn fail(&mut self, error: WsError) -> WsError;
    fn receive<'a>(&mut self, control: Control, payload: &'a [u8]) -> Result<Signal<'a>, WsError>;
}

enum Signal<'a> {
    Ping(ControlRef<'a>),
    Pong(ControlRef<'a>),
    Close(Option<CloseFrame<'a>>),
    NeedInput,
    Closed,
}

trait EventForm<'a> {
    type Output;
    fn reuse(&self, _: &Limits) -> usize {
        0
    }
    fn signal(self, signal: Signal<'a>) -> Result<Self::Output, AllocationFailed>;
    fn input(
        self,
        data: Data<'a>,
        start: usize,
        loan: &mut Option<Lent>,
    ) -> Result<Self::Output, AllocationFailed>;
    fn assembled(
        self,
        message: &'a mut Reassembly,
        loan: &mut Option<Lent>,
    ) -> Result<Self::Output, AllocationFailed>;
}

struct Borrow;
struct Own;
struct Reuse<'a> {
    into: &'a mut Vec<u8>,
    budget: usize,
}

// A borrowed event alone leaves a loan. The caller may lower limits or use
// the split sender before detaching. A failed detach must fail the connection
// immediately, which a handle borrowing only the reader cannot do.
impl<'a> EventForm<'a> for Borrow {
    type Output = Event<'a>;
    fn signal(self, signal: Signal<'a>) -> Result<Self::Output, AllocationFailed> {
        Ok(match signal {
            Signal::NeedInput => Event::NeedInput,
            Signal::Closed => Event::Closed,
            Signal::Ping(data) => Event::Ping(data),
            Signal::Pong(data) => Event::Pong(data),
            Signal::Close(frame) => Event::Close(frame),
        })
    }
    fn input(
        self,
        data: Data<'a>,
        start: usize,
        loan: &mut Option<Lent>,
    ) -> Result<Self::Output, AllocationFailed> {
        *loan = Some(Lent::Input(data.kind(), start));
        Ok(match data {
            Data::Text(text) => Event::Text(text),
            Data::Binary(bytes) => Event::Binary(bytes),
        })
    }
    fn assembled(
        self,
        message: &'a mut Reassembly,
        loan: &mut Option<Lent>,
    ) -> Result<Self::Output, AllocationFailed> {
        *loan = Some(Lent::Reassembled);
        Ok(match message {
            Reassembly::Text(_, text) => Event::Text(text),
            Reassembly::Binary(bytes) => Event::Binary(bytes),
        })
    }
}

impl EventForm<'_> for Own {
    type Output = Polled<Message>;
    fn signal(self, signal: Signal<'_>) -> Result<Self::Output, AllocationFailed> {
        signal.owned(Message::Ping, Message::Pong)
    }
    fn input(
        self,
        data: Data<'_>,
        _: usize,
        _: &mut Option<Lent>,
    ) -> Result<Self::Output, AllocationFailed> {
        Ok(Polled::Message(match data {
            Data::Text(text) => Message::Text(crate::memory::copy_text(text)?),
            Data::Binary(bytes) => Message::Binary(crate::memory::copy(bytes)?),
        }))
    }
    fn assembled(
        self,
        message: &mut Reassembly,
        _: &mut Option<Lent>,
    ) -> Result<Self::Output, AllocationFailed> {
        // Avoid charging a caller for capacity reserved on the peer's claim alone.
        let tight = |len: usize, capacity: usize| len >= MOVE_MIN && capacity / 2 <= len;
        Ok(Polled::Message(match message {
            Reassembly::Text(_, text) => Message::Text(if tight(text.len(), text.capacity()) {
                text.take()
            } else {
                crate::memory::copy_text(text)?
            }),
            Reassembly::Binary(bytes) => Message::Binary(if tight(bytes.len(), bytes.capacity()) {
                bytes.take()
            } else {
                crate::memory::copy(bytes)?
            }),
        }))
    }
}

impl Signal<'_> {
    fn owned<T>(
        self,
        ping: fn(ControlPayload) -> T,
        pong: fn(ControlPayload) -> T,
    ) -> Result<Polled<T>, AllocationFailed> {
        Ok(match self {
            Self::NeedInput => Polled::NeedInput,
            Self::Closed => Polled::Closed,
            Self::Close(frame) => Polled::Close(owned_close(frame)?),
            Self::Ping(data) => Polled::Message(ping(ControlPayload::try_from(data)?)),
            Self::Pong(data) => Polled::Message(pong(ControlPayload::try_from(data)?)),
        })
    }
}

impl EventForm<'_> for Reuse<'_> {
    type Output = Polled<Received>;
    fn reuse(&self, limits: &Limits) -> usize {
        limits.retain()
    }
    fn signal(self, signal: Signal<'_>) -> Result<Self::Output, AllocationFailed> {
        signal.owned(Received::Ping, Received::Pong)
    }
    fn input(
        self,
        data: Data<'_>,
        _: usize,
        _: &mut Option<Lent>,
    ) -> Result<Self::Output, AllocationFailed> {
        crate::memory::lend(data.bytes(), self.into, self.budget)?;
        Ok(Polled::Message(Received::Data(data.kind())))
    }
    fn assembled(
        self,
        message: &mut Reassembly,
        _: &mut Option<Lent>,
    ) -> Result<Self::Output, AllocationFailed> {
        Ok(Polled::Message(Received::Data(
            message.swap_into(self.into),
        )))
    }
}

impl Reassembly {
    fn swap_into(&mut self, into: &mut Vec<u8>) -> MessageKind {
        match self {
            Self::Text(_, storage) => {
                let text = storage.take().into_bytes();
                storage.reuse(core::mem::replace(into, text));
                MessageKind::Text
            }
            Self::Binary(bytes) => {
                into.clear();
                bytes.swap(into);
                MessageKind::Binary
            }
        }
    }
}

/// The receive state machine, over the two halves so that a [`Sender`] can
/// borrow the writer while the event borrows the reader.
fn poll_inner<'r, D: EventForm<'r>>(
    reader: &'r mut Reader,
    writer: &mut impl Replies,
    delivery: D,
) -> Result<D::Output, WsError> {
    reader.window.lent = None;
    if core::mem::take(&mut reader.data.allocation_failed) {
        return Err(writer.fail(WsError::AllocationFailed));
    }
    let limits = writer.limits();
    if !reader.in_message() {
        reader.data.message.recycle(limits.retain());
    }
    reader.settle_input(limits.retain());
    if reader.window.pos == reader.window.filled {
        // Nothing buffered: start the next read at the front, so the buffer
        // never needs compacting.
        reader.window.pos = 0;
        reader.window.filled = 0;
    }
    if writer.phase().state() == State::Closed {
        return delivery
            .signal(Signal::Closed)
            .map_err(|_| writer.fail(WsError::AllocationFailed));
    }
    // Limits can change between polls, after the header was consumed.
    if reader.in_message() {
        let remaining = if let Some(frame) = reader.data.frame {
            if !limits.accepts_frame(frame.payload_len) {
                return Err(writer.fail(WsError::FrameTooLarge));
            }
            frame.remaining
        } else {
            0
        };
        if !limits.accepts_message((reader.message_len() as u64).saturating_add(remaining)) {
            return Err(writer.fail(WsError::MessageTooLarge));
        }
    }
    {
        loop {
            if let Some(mut f) = reader.data.frame.take() {
                let avail = reader.window.filled - reader.window.pos;
                if f.remaining > 0 && avail == 0 {
                    reader.data.frame = Some(f);
                    if writer.phase().eof() {
                        return Err(writer.fail(WsError::UnexpectedEof));
                    }
                    return delivery
                        .signal(Signal::NeedInput)
                        .map_err(|_| writer.fail(WsError::AllocationFailed));
                }
                let n = usize::try_from(f.remaining)
                    .unwrap_or(usize::MAX)
                    .min(avail);
                let start = reader.window.pos;
                let offset = f.payload_len - f.remaining;
                f.remaining -= n as u64;
                // An empty fragment adds nothing. What is carried was held against its
                // length when its header was read.
                if n > 0 {
                    let filled = &mut reader.window.input[..reader.window.filled];
                    let chunk = unmasked(&mut filled[start..start + n], f.mask, offset);
                    let claim = Claim {
                        ahead: usize::try_from(f.remaining).unwrap_or(usize::MAX),
                        last: f.fin,
                        floor: limits.input_buffer(),
                        reuse: delivery.reuse(&limits),
                    };
                    let max = limits.message_capacity();
                    match &mut reader.data.message {
                        Reassembly::Binary(bytes) => {
                            bytes
                                .grant(payload(bytes.len(), n, max), |capacity, wanted| {
                                    room(capacity, wanted, max, claim)
                                })
                                .map_err(|_| writer.fail(WsError::AllocationFailed))?
                                .add(chunk);
                        }
                        Reassembly::Text(carry, text) => {
                            let need = chunk.len() + carry.held().len();
                            let mut text = text
                                .grant(payload(text.len(), need, max), |capacity, wanted| {
                                    room(capacity, wanted, max, claim)
                                })
                                .map_err(|_| writer.fail(WsError::AllocationFailed))?;
                            carry
                                .push_text(&mut text, chunk, to_come(f.fin, f.remaining))
                                .map_err(|e| writer.fail(e))?;
                        }
                    }
                }
                reader.window.pos += n;
                if f.remaining > 0 {
                    reader.data.frame = Some(f);
                    continue;
                }
                if f.fin == Finality::More {
                    continue;
                }

                reader.data.message_since = None;
                reader.messages_in = reader.messages_in.saturating_add(1);
                return delivery
                    .assembled(&mut reader.data.message, &mut reader.window.lent)
                    .map_err(|_| writer.fail(WsError::AllocationFailed));
            }

            let unread = reader.window.unread();
            let (header, header_len) = match CheckedHeader::decode(unread, writer.role(), &limits) {
                Ok(Some(h)) => h,
                Ok(None) if writer.phase().eof() => {
                    return Err(writer.fail(WsError::UnexpectedEof));
                }
                Ok(None) => {
                    reader.note_partial(writer.last_sample());
                    return delivery
                        .signal(Signal::NeedInput)
                        .map_err(|_| writer.fail(WsError::AllocationFailed));
                }
                Err(e) => return Err(writer.fail(e)),
            };
            let available = unread.len() - header_len;

            if let Kind::Control(control) = header.kind {
                // At most 125 bytes: wait until the whole frame is here.
                let len = usize::try_from(header.payload_len)
                    .map_err(|_| writer.fail(WsError::FrameTooLarge))?;
                if available < len {
                    if control == Control::Close {
                        // Leave the buffered wire image untouched for the next poll.
                        let mut scratch = [0; crate::engine::frame::MAX_CONTROL_PAYLOAD];
                        let prefix = &mut scratch[..available];
                        prefix.copy_from_slice(&unread[header_len..]);
                        if let Err(e) = close_so_far(unmasked(prefix, header.mask, 0), len) {
                            // Terminal, so this header cannot be counted again.
                            // Count the same as a malformed Close read in one go.
                            reader.record_frame(header.kind);
                            return Err(writer.fail(e));
                        }
                    }
                    if writer.phase().eof() {
                        return Err(writer.fail(WsError::UnexpectedEof));
                    }
                    reader.note_partial(writer.last_sample());
                    return delivery
                        .signal(Signal::NeedInput)
                        .map_err(|_| writer.fail(WsError::AllocationFailed));
                }
                // Counted once whole: the header is decoded again on every
                // poll until the payload is here.
                reader.record_frame(header.kind);
                let start = reader.window.pos + header_len;
                reader.window.pos = start + len;
                reader.note_partial(writer.last_sample());
                let filled = &mut reader.window.input[..reader.window.filled];
                let payload = unmasked(&mut filled[start..start + len], header.mask, 0);
                return delivery
                    .signal(writer.receive(control, payload)?)
                    .map_err(|_| writer.fail(WsError::AllocationFailed));
            }

            reader.record_frame(header.kind);
            let kind = match (
                header.kind,
                reader.in_message().then(|| reader.data.message.kind()),
            ) {
                (Kind::Continue, Some(kind)) => kind,
                (Kind::Continue, None) => {
                    return Err(writer.fail(WsError::UnexpectedContinuation));
                }
                (Kind::Start(_), Some(_)) => {
                    return Err(writer.fail(WsError::ExpectedContinuation));
                }
                (Kind::Start(kind), None) => kind,
                (Kind::Control(_), _) => unreachable!("control frames returned above"),
            };
            let total = (reader.message_len() as u64).saturating_add(header.payload_len);
            if !limits.accepts_message(total) {
                return Err(writer.fail(WsError::MessageTooLarge));
            }
            // The header alone can say that a sequence cut in an earlier fragment stays cut.
            if let Reassembly::Text(carry, _) = &reader.data.message {
                carry
                    .check_carry(to_come(header.fin, header.payload_len))
                    .map_err(|e| writer.fail(e))?;
            }

            if matches!(header.kind, Kind::Start(_))
                && header.fin == Finality::Last
                && available as u64 >= header.payload_len
            {
                // The whole single-frame message is buffered: unmask it in
                // place and hand out a slice of the input, no copy.
                let start = reader.window.pos + header_len;
                let len = usize::try_from(header.payload_len)
                    .map_err(|_| writer.fail(WsError::FrameTooLarge))?;
                let end = start + len;
                reader.window.pos = end;
                reader.note_partial(writer.last_sample());
                let filled = &mut reader.window.input[..reader.window.filled];
                let payload = unmasked(&mut filled[start..end], header.mask, 0);
                // Validated once; counted and lent (for `detach_message`)
                // only once it is valid.
                let event = match kind {
                    MessageKind::Text => match core::str::from_utf8(payload) {
                        Ok(text) => Data::Text(text),
                        Err(_) => return Err(writer.fail(WsError::InvalidUtf8)),
                    },
                    MessageKind::Binary => Data::Binary(payload),
                };
                reader.data.message_since = None;
                reader.messages_in = reader.messages_in.saturating_add(1);
                return delivery
                    .input(event, start, &mut reader.window.lent)
                    .map_err(|_| writer.fail(WsError::AllocationFailed));
            }

            reader.window.pos += header_len;
            if !reader.in_message() {
                reader.data.message.start(kind);
                reader.data.message_since = Some(writer.last_sample());
            }
            // Nothing is reserved for the announced length: it is the
            // peer's claim, so 14 bytes of header could hold a frame budget
            // of memory. Only arriving payload can trigger growth (see `room`).
            let streaming = Streaming {
                fin: header.fin,
                remaining: header.payload_len,
                mask: header.mask,
                payload_len: header.payload_len,
            };
            // The streaming step at the top of the loop reads the payload
            // (an empty fragment completes at once there, and may end the
            // message).
            reader.data.frame = Some(streaming);
            if matches!(header.kind, Kind::Start(_)) {
                reader.data.end_buffered = false;
                reader.data.unscanned = 0;
                reader.scan_end(reader.buffered());
            }
        }
    }
}

/// The most bytes of a message that can follow, where its frame still brings `remaining`.
/// Behind a frame that is not the last there can be any number. The message limit does not
/// count: it has an error of its own, and the caller can raise it in between.
const fn to_come(fin: Finality, remaining: u64) -> u64 {
    if matches!(fin, Finality::Last) {
        remaining
    } else {
        u64::MAX
    }
}

/// Takes the mask off a payload, or a piece of it that begins `offset` bytes into it.
fn unmasked(payload: &mut [u8], mask: Option<crate::engine::masks::MaskKey>, offset: u64) -> &[u8] {
    if let Some(key) = mask {
        // The key repeats every four bytes, so the low byte suffices.
        apply_mask(payload, key.0, usize::from(offset.to_le_bytes()[0]));
    }
    payload
}

/// The status and the whole characters of the reason of a Close, as far as they are in
/// `arrived`, the first bytes of a payload of `declared`. `None` while there is no status.
/// Fails as soon as nothing that could follow would make the payload valid. The status is
/// judged first, so that the error does not depend on how the input was cut.
fn close_so_far(arrived: &[u8], declared: usize) -> Result<Option<(CloseCode, &str)>, WsError> {
    if declared == 1 {
        return Err(WsError::InvalidClosePayload);
    }
    let status = |hi, lo| CloseCode::new(u16::from_be_bytes([hi, lo]));
    match *arrived {
        [] => Ok(None),
        [hi] => (0..=u8::MAX)
            .any(|lo| status(hi, lo).is_some())
            .then_some(None)
            .ok_or(WsError::InvalidCloseCode),
        [hi, lo, ref reason @ ..] => {
            let code = status(hi, lo).ok_or(WsError::InvalidCloseCode)?;
            let (reason, _) = whole_sequences(reason, (declared - arrived.len()) as u64)?;
            Ok(Some((code, reason)))
        }
    }
}

/// A whole Close payload. With nothing to follow no part of the reason is left out, and only
/// an empty payload has no status.
fn parse_close(payload: &[u8]) -> Result<Option<CloseFrame<'_>>, WsError> {
    close_so_far(payload, payload.len())?
        .map(|(code, reason)| CloseFrame::new(code, reason).map_err(|_| WsError::ControlTooLong))
        .transpose()
}

impl Replies for Writer {
    fn phase(&self) -> super::lifecycle::Phase {
        self.send_state.phase
    }
    fn role(&self) -> crate::model::Role {
        self.role()
    }
    fn limits(&self) -> Limits {
        self.send_state.limits
    }
    fn last_sample(&self) -> Moment {
        self.clock.last_sample()
    }
    fn fail(&mut self, error: WsError) -> WsError {
        self.fail(error)
    }

    /// Acts on a whole control frame.
    fn receive<'a>(&mut self, control: Control, payload: &'a [u8]) -> Result<Signal<'a>, WsError> {
        let bytes = ControlRef::new(payload).map_err(|_| self.fail(WsError::ControlTooLong))?;
        match control {
            Control::Ping => {
                // RFC 6455 section 5.5.2 ends this duty on receipt
                // of the peer's Close, even if we sent ours first.
                self.queue_pong(bytes)?;
                Ok(Signal::Ping(bytes))
            }
            Control::Pong => Ok(Signal::Pong(bytes)),
            Control::Close => {
                let frame = parse_close(payload).map_err(|e| self.fail(e))?;
                self.peer_close(frame.map(|f| f.code()))?;
                Ok(Signal::Close(frame))
            }
        }
    }
}
impl Writer {
    // An owned receive has consumed the event. Losing its copy would
    // silently skip a message, so only this path makes the failure terminal.
    fn deliver<T>(
        &mut self,
        copy: Result<T, crate::memory::AllocationFailed>,
    ) -> Result<T, WsError> {
        copy.map_err(|_| self.fail(WsError::AllocationFailed))
    }
}

impl Connection {
    /// Polls for a message, moving large allocations out of the reader.
    pub fn poll_message(&mut self) -> Result<Polled<Message>, WsError> {
        poll_inner(&mut self.reader, &mut self.writer, Own)
    }

    /// Poll with reusable caller storage for data messages.
    pub fn poll_into(&mut self, into: &mut Vec<u8>) -> Result<Polled<Received>, WsError> {
        let budget = self.limits().message_capacity();
        poll_inner(&mut self.reader, &mut self.writer, Reuse { into, budget })
    }

    /// Parse one event, retaining only a Close or an error.
    pub fn poll_close_search<T>(&mut self) -> Result<Polled<T>, WsError> {
        Ok(match self.poll()? {
            Event::Close(frame) => {
                let copy = owned_close(frame);
                Polled::Close(self.writer.deliver(copy)?)
            }
            Event::NeedInput => Polled::NeedInput,
            Event::Closed => Polled::Closed,
            _ => Polled::Discarded,
        })
    }

    /// Moves the message the last [`poll`](Self::poll) returned
    /// ([`Event::Text`] or [`Event::Binary`]) into `into`, clearing `into`
    /// first, and returns its kind. A reassembled message is moved by
    /// swapping buffers, with no copy (the connection keeps `into`'s old
    /// allocation for the next message); a single-frame message lent from
    /// the input buffer is copied. The copy grows the caller's buffer
    /// geometrically up to the message limit for use on later calls.
    ///
    /// Returns `None`, changing nothing, when the last poll returned no data
    /// message, or when input was fed since. [`read_buf`](Self::read_buf) can
    /// end the loan as well, so take the message before it.
    ///
    /// # Errors
    ///
    /// A failed copy ends the connection and returns [`WsError::AllocationFailed`]. Limits that
    /// were lowered since do not count: the message was delivered under those of then.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Event, MessageKind};
    ///
    /// let mut conn = Connection::server();
    /// assert_eq!(conn.feed(&[0x81, 0x82, 0, 0, 0, 0, b'h', b'i']), 8); // masked "hi"
    /// assert!(matches!(conn.poll()?, Event::Text(_)));
    /// let mut owned = Vec::new();
    /// assert_eq!(conn.detach_message(&mut owned).unwrap(), Some(MessageKind::Text));
    /// assert_eq!(owned, b"hi");
    /// assert_eq!(conn.detach_message(&mut owned).unwrap(), None); // already taken
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn detach_message(&mut self, into: &mut Vec<u8>) -> Result<Option<MessageKind>, WsError> {
        let Some(lent) = self.reader.window.lent.take() else {
            return Ok(None);
        };
        self.detach(lent, into)
            .map(Some)
            .map_err(|e| self.writer.fail(e))
    }

    fn detach(&mut self, lent: Lent, into: &mut Vec<u8>) -> Result<MessageKind, WsError> {
        let budget = self.limits().message_capacity();
        let r = &mut self.reader;
        match lent {
            Lent::Reassembled => Ok(r.data.message.swap_into(into)),
            Lent::Input(kind, start) => {
                let data = &r.window.input[start..r.window.pos];
                crate::memory::lend(data, into, budget).map_err(|_| WsError::AllocationFailed)?;
                Ok(kind)
            }
        }
    }
}

impl Connection {
    fn appended(&mut self, n: usize) {
        if n != 0 {
            self.writer.clock.input();
            self.reader.appended(n);
            self.reader.scan_end(n);
            self.reader.note_partial(self.writer.clock.last_sample());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn many_completions_between_samples_cannot_reuse_a_deadline() {
        let mut c = Connection::try_client().unwrap();
        c.feed_all(&[0x89]);
        let first = c.next_deadline();
        c.at(crate::engine::Moment::from_millis(1000))
            .feed_all(&[0]);
        for _ in 0..512 {
            c.feed_all(&[0x89, 0]);
            assert!(matches!(c.poll(), Ok(Event::Ping(_))));
        }
        c.feed_all(&[0x89]);
        assert!(matches!(c.poll(), Ok(Event::Ping(_))));
        assert_eq!(
            c.next_deadline(),
            first.map(|at| at + core::time::Duration::from_secs(1))
        );
    }

    /// Held against the standard library's verdict on every way to go on. The bytes after the
    /// first are those at which a second byte of a sequence becomes valid or stops being so, and
    /// the endings need no others: each sequence that can be completed can be with one of these.
    #[test]
    fn a_cut_sequence_is_refused_exactly_when_nothing_can_complete_it() {
        const BYTES: [u8; 13] = [
            0x61, 0x80, 0x90, 0xa0, 0xc1, 0xc3, 0xe0, 0xe1, 0xed, 0xf0, 0xf1, 0xf4, 0xff,
        ];
        fn all(alphabet: &[u8], len: usize) -> Vec<Vec<u8>> {
            (0..len).fold(vec![Vec::new()], |begun, _| {
                begun
                    .iter()
                    .flat_map(|b| alphabet.iter().map(move |&next| [&b[..], &[next]].concat()))
                    .collect()
            })
        }
        let endings: Vec<_> = (0..=3)
            .map(|len| all(&[0x61, 0x80, 0x90, 0xa0], len))
            .collect();
        for len in 0..=4 {
            for bytes in all(&BYTES, len) {
                for (endings, to_come) in endings.iter().zip(0..) {
                    let possible = endings
                        .iter()
                        .any(|end| core::str::from_utf8(&[&bytes[..], end].concat()).is_ok());
                    let whole = whole_sequences(&bytes, to_come);
                    assert_eq!(whole.is_ok(), possible, "{bytes:x?} and {to_come} more");
                    // The same in two pieces, wherever they are cut.
                    for cut in 0..=len {
                        let (first, second) = bytes.split_at(cut);
                        let mut storage = WipedText::default();
                        let mut text = storage
                            .grant(Allowance::exactly(len), crate::memory::no_more)
                            .unwrap();
                        let mut carry = Utf8Stream::default();
                        let pushed = carry
                            .push_text(&mut text, first, to_come + second.len() as u64)
                            .and_then(|()| carry.check_carry(to_come + second.len() as u64))
                            .and_then(|()| carry.push_text(&mut text, second, to_come));
                        assert_eq!(pushed.is_ok(), possible, "{bytes:x?} cut at {cut}");
                        if let Ok((whole, cut)) = whole {
                            assert_eq!((&*storage, carry.held()), (whole, cut));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_first_status_byte_is_refused_if_no_code_begins_with_it() {
        for hi in 0..=u8::MAX {
            let possible = matches!(hi, 0x03 | 0x0b..=0x13);
            assert_eq!(close_so_far(&[hi], 2).is_ok(), possible, "{hi:#x}");
        }
    }
}
