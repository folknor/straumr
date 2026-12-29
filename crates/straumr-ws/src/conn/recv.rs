//! Input, incremental UTF-8 validation, borrowed and owned delivery.

use super::{
    Connection, Event, Polled, Sender, State,
    growth::Claim,
    owned_close,
    send::{CONTROL_MAX, Writer},
};
use crate::{
    CloseCode, CloseFrame, Message, MessageKind, Received, WsError,
    frame::{
        CheckedHeader, Control, ControlPayload, ControlRef, FrameHeader, Kind, MAX_HEADER_LEN,
        apply_mask,
    },
    memory::{WipedText, WipedVec},
    tuning::{INPUT_MIN, MOVE_MIN},
};
use straumr_crypto::Zeroize;

/// A data frame whose payload is being read.
#[derive(Clone, Copy, Debug)]
struct Streaming {
    kind: MessageKind,
    fin: bool,
    remaining: u64,
    mask: Option<[u8; 4]>,
    /// Original frame size, also used to recover the masking offset.
    payload_len: u64,
}

/// Where the last data event's bytes are, for `detach_message`.
#[derive(Clone, Copy, Debug)]
enum Lent {
    /// In the reassembly buffer.
    Reassembled(MessageKind),
    /// In the input buffer, from this offset to the current cursor. Moving the cursor revokes the loan.
    Input(MessageKind, usize),
}

/// Control frames interrupt delivery, so remember whether the rest of the
/// message is buffered. The timer scans each batch once, even if it holds
/// many Pings. Delivered bytes remain available until the next poll.
#[derive(Default)]
enum Reassembly {
    #[default]
    Idle,
    Binary,
    Text(Utf8Stream),
    Delivered,
}

impl Reassembly {
    fn kind(&self) -> Option<MessageKind> {
        match self {
            Self::Idle | Self::Delivered => None,
            Self::Text(_) => Some(MessageKind::Text),
            Self::Binary => Some(MessageKind::Binary),
        }
    }
}

/// Toggle once between observations. Even arbitrarily many completions
/// cannot wrap back to the last sampled generation.
#[derive(Default)]
struct Generation {
    value: u8,
    changed: bool,
}
impl Generation {
    fn complete(&mut self) {
        if !self.changed {
            self.value ^= 1;
            self.changed = true;
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Activity {
    Idle,
    Buffered,
    Waiting,
}
#[derive(Clone, Copy)]
pub(super) struct Progress {
    pub message: Activity,
    pub message_generation: u8,
    pub frame: Activity,
    pub frame_generation: u8,
}

/// Only shared deadline queries race. They see identical input and
/// compute the same answer, so the cache publishes no other memory.
#[derive(Default)]
struct Lookahead(std::sync::atomic::AtomicU8);
impl Lookahead {
    const UNKNOWN: u8 = Activity::Idle as u8;
    const WAITING: u8 = Activity::Waiting as u8;
    const BUFFERED: u8 = Activity::Buffered as u8;
    fn appended(&mut self) {
        if *self.0.get_mut() == Self::WAITING {
            *self.0.get_mut() = Self::UNKNOWN;
        }
    }
    fn check(&self, scan: impl FnOnce() -> bool) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        match self.0.load(Relaxed) {
            Self::WAITING => false,
            Self::BUFFERED => true,
            _ => {
                let end = scan();
                self.0
                    .store(if end { Self::BUFFERED } else { Self::WAITING }, Relaxed);
                end
            }
        }
    }
}
/// Input side: buffer, frame in progress, message reassembly.
#[derive(Default)]
pub(super) struct Reader {
    window: InputWindow,
    pub(super) data: DataReceiver,
    /// Input arrived that the clock has not noted yet.
    pub(super) arrived: bool,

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
    message: Reassembly,
    message_generation: Generation,
    frame_generation: Generation,
    end_buffered: Lookahead,
    pub(super) msg: WipedVec,
    /// A text message being reassembled: every byte in it was validated
    /// once, as it arrived, so delivering it needs no second pass.
    text: WipedText,
}
impl Controls {
    fn receive<'a>(
        &mut self,
        writer: &mut Writer,
        control: Control,
        payload: &'a [u8],
    ) -> Result<Event<'a>, WsError> {
        let bytes = ControlRef::new(payload).map_err(|e| writer.on_error(e))?;
        match control {
            Control::Ping => {
                self.pings_in = self.pings_in.saturating_add(1);
                // RFC 6455 section 5.5.2 ends this duty on receipt
                // of the peer's Close, even if we sent ours first.
                writer.queue_pong(bytes)?;
                Ok(Event::Ping(bytes))
            }
            Control::Pong => {
                self.pongs_in = self.pongs_in.saturating_add(1);
                Ok(Event::Pong(bytes))
            }
            Control::Close => {
                self.closes_in = self.closes_in.saturating_add(1);
                let frame = match parse_close(payload) {
                    Ok(frame) => frame,
                    Err(e) => return Err(writer.on_error(e)),
                };
                writer.peer_close(frame.map(|f| f.code))?;
                Ok(Event::Close(frame))
            }
        }
    }
}
impl InputWindow {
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
            // budget: input_buffer
            let minimum = unread.saturating_add(1).min(target);
            let Ok(mut fresh) = crate::memory::replacement(minimum, target) else {
                *failed = true;
                return &mut [];
            };
            let target = target.min(fresh.capacity());
            fresh.extend_from_slice(self.input.get(self.pos..self.filled).unwrap_or(&[]));
            // budget: input_buffer: within the capacity just allocated
            fresh.resize(target, 0);
            self.input.replace(fresh);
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
                // budget: input_buffer
                let Ok(fresh) = crate::memory::replacement(len + 1, grown) else {
                    *failed = true;
                    return &mut [];
                };
                let grown = fresh.capacity().min(grown);
                self.input.move_to(fresh);
                // budget: input_buffer: within the capacity just allocated
                self.input.fill_to(grown);
            }
        }
        let filled = self.filled;
        self.input.get_mut(filled..).unwrap_or(&mut [])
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
        if rest.len() <= cap - self.filled || (size <= cap && self.pos >= cap / 2) {
            if rest.len() > cap - self.filled {
                self.input.copy_within(self.pos..self.filled, 0);
                self.pos = 0;
                self.filled = unread;
            }
            self.input.truncate(self.filled);
            // budget: capacity
            self.input.extend_from_slice(rest);
            self.filled += rest.len();

            return;
        }
        // budget: caller: amortize consecutive feed_all calls, with an exact retry
        let Ok(mut fresh) = crate::memory::replacement(size, size.max(cap.saturating_mul(2)))
        else {
            *failed = true;
            return;
        };
        fresh.extend_from_slice(&self.input[self.pos..self.filled]);
        // budget: capacity
        fresh.extend_from_slice(rest);
        self.input.replace(fresh);
        self.filled = size;
        self.pos = 0;
        self.promote = false;
    }
}
impl Reader {
    fn appended(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        self.data.end_buffered.appended();
        self.arrived = true;
        self.bytes_in = self.bytes_in.saturating_add(n as u64);
        self.window.lent = None;
    }

    /// Bytes of the message in progress.
    fn message_len(&self) -> usize {
        self.data.msg.len()
            + self.data.text.len()
            + match &self.data.message {
                Reassembly::Text(carry) => usize::from(carry.len),
                _ => 0,
            }
    }

    /// Ends a text message's reassembly: its allocation goes back to `msg`
    /// for reuse (the smaller of the two is zeroed and freed).
    fn reclaim_text(&mut self) {
        self.data.text.reclaim_into(&mut self.data.msg);
    }
    /// Whether a data message is partly received.
    pub(super) fn in_message(&self) -> bool {
        self.data.message.kind().is_some()
    }

    /// Whether the message waits for nothing more from the peer: its last
    /// frame is buffered, or a Close that ends it unfinished.
    ///
    /// Look only at frame boundaries. Normal polling still validates every
    /// header and payload, unmasks, and delivers events in wire order.
    fn has_message_end(&self) -> bool {
        let mut unread = &self.window.input[self.window.pos..self.window.filled];
        if let Some(frame) = self.data.frame {
            let Some(rest) = usize::try_from(frame.remaining)
                .ok()
                .and_then(|len| unread.get(len..))
            else {
                return false;
            };
            unread = rest;
            if frame.fin {
                return true;
            }
        }
        while let Ok(Some((header, len))) = FrameHeader::decode(unread) {
            let Ok(size) = usize::try_from(header.payload_len) else {
                return false;
            };
            let Some(rest) = unread[len..].get(size..) else {
                return false;
            };
            match header.opcode.kind() {
                Kind::Continue if header.fin => return true,
                Kind::Control(Control::Close) => return true,
                Kind::Continue | Kind::Control(Control::Ping | Control::Pong) => unread = rest,
                Kind::Start(_) => return false,
            }
        }
        false
    }

    /// While consuming one message, advancing the cursor across a
    /// complete control or fragment cannot change whether its end is
    /// buffered. Only new input or a different message requires a scan.
    pub(super) fn progress(&self) -> Progress {
        let message = if !self.in_message() {
            Activity::Idle
        } else if self.data.end_buffered.check(|| self.has_message_end()) {
            Activity::Buffered
        } else {
            Activity::Waiting
        };
        let frame = if self.in_partial() {
            Activity::Waiting
        } else if self.window.pos != self.window.filled {
            Activity::Buffered
        } else {
            Activity::Idle
        };
        Progress {
            message,
            frame,
            message_generation: self.data.message_generation.value,
            frame_generation: self.data.frame_generation.value,
        }
    }
    pub(super) fn observe_progress(&mut self) -> Progress {
        self.data.message_generation.changed = false;
        self.data.frame_generation.changed = false;
        self.progress()
    }

    /// Whether input is held that is not yet a whole frame header or control
    /// frame (once everything parseable was polled).
    pub(super) fn in_partial(&self) -> bool {
        // A driver can check progress after delivering just one event.
        // Complete frames waiting for the application have no deadline.
        if self.data.frame.is_some() || self.window.pos == self.window.filled {
            return false;
        }
        let unread = &self.window.input[self.window.pos..self.window.filled];
        match FrameHeader::decode(unread) {
            Ok(None) => true,
            Ok(Some((header, len))) => header.payload_len > (unread.len() - len) as u64,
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
        self.data.msg = WipedVec::default();
        self.data.text = WipedText::default();

        self.data.message = Reassembly::Idle;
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
        self.window.input.capacity() + self.data.msg.capacity() + self.data.text.capacity()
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
struct Utf8Stream {
    carry: [u8; 4],
    len: u8,
}

impl Drop for Utf8Stream {
    fn drop(&mut self) {
        self.carry.zeroize();
    }
}

impl Utf8Stream {
    /// Appends the unmasked bytes of a text message, validating each byte
    /// once. A sequence cut at the end of `chunk` waits in `carry` for the
    /// next chunk; it is checked as a prefix right away, so an invalid byte
    /// fails the moment it arrives. With `complete`, nothing follows, so a
    /// cut sequence is an error too.
    fn push_text(
        &mut self,
        text: &mut WipedText,
        chunk: &[u8],
        complete: bool,
    ) -> Result<(), WsError> {
        let mut rest = chunk;
        if self.len > 0 {
            let have = usize::from(self.len);
            let width = utf8_width(self.carry[0]);
            let take = width.saturating_sub(have).min(rest.len());
            let (head, tail) = rest.split_at(take);
            if let Some(dst) = self.carry.get_mut(have..have + take) {
                dst.copy_from_slice(head);
            }
            rest = tail;
            let have = have + take;
            let seq = self.carry.get(..have).unwrap_or(&[]);
            if have < width {
                self.len = u8::try_from(have).map_err(|_| WsError::InvalidUtf8)?;
                return match core::str::from_utf8(seq) {
                    Err(e) if e.error_len().is_none() && !complete => Ok(()),
                    _ => Err(WsError::InvalidUtf8),
                };
            }
            let c = core::str::from_utf8(seq).map_err(|_| WsError::InvalidUtf8)?;
            // budget: max_message: `WipedText::grow` made the room first
            text.push_str(c);
            self.len = 0;
        }
        let cut = incomplete_tail(rest);
        let (body, tail) = rest.split_at(rest.len() - cut);
        let valid = core::str::from_utf8(body).map_err(|_| WsError::InvalidUtf8)?;
        // budget: capacity
        text.push_str(valid);
        if cut > 0 {
            match core::str::from_utf8(tail) {
                Err(e) if e.error_len().is_none() && !complete => {}
                _ => return Err(WsError::InvalidUtf8),
            }
            if let Some(dst) = self.carry.get_mut(..cut) {
                dst.copy_from_slice(tail);
            }
            self.len = u8::try_from(cut).map_err(|_| WsError::InvalidUtf8)?;
        } else if complete && self.len > 0 {
            return Err(WsError::InvalidUtf8);
        }
        Ok(())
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
        let b = bytes.get(len - back).copied().unwrap_or(0);
        if b & 0xC0 != 0x80 {
            return if utf8_width(b) > back { back } else { 0 };
        }
    }
    0
}

impl Connection {
    /// Whether an input buffer is allocated, or will be needed for the rest
    /// of a message.
    #[cfg(feature = "tokio")]
    pub(crate) fn holds_input(&self) -> bool {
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
        if !self.writer.session.phase.accepts_input() {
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
                .spare(cap, &mut self.writer.session.allocation_failed);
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
        self.reader.appended(taken);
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
        if !self.writer.session.phase.accepts_input() {
            return;
        }
        let taken = self.feed(bytes);
        if let Some(rest) = bytes.get(taken..).filter(|r| !r.is_empty()) {
            self.reader
                .window
                .hold(rest, &mut self.writer.session.allocation_failed);
            if !self.writer.session.allocation_failed {
                self.reader.appended(rest.len());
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
        if !self.writer.session.phase.accepts_input() {
            return &mut [];
        }
        let limits = &self.writer.session.limits;
        self.reader.settle_input(limits.retain());
        self.reader.window.spare(
            limits.input_buffer(),
            &mut self.writer.session.allocation_failed,
        )
    }

    /// Records input from [`read_buf`](Self::read_buf). Excess counts leave the buffer unchanged.
    ///
    /// # Examples
    ///
    /// See [`read_buf`](Self::read_buf).
    pub fn commit(&mut self, n: usize) -> Result<(), straumr_base::BadCount> {
        if !self.writer.session.phase.accepts_input() {
            return straumr_base::Transfer::Read.check(0, n).map(drop);
        }
        let written = straumr_base::Transfer::Read.check(
            self.reader.window.input.len() - self.reader.window.filled,
            n,
        )?;
        self.reader.window.filled += written;
        // Filling a short tail over several reads is not a full read.
        self.reader.window.promote = written != 0 && written == self.reader.window.input.len();
        self.reader.appended(written);
        Ok(())
    }

    /// Records that the transport closed. Before the closing handshake
    /// completed this is [`WsError::UnexpectedEof`] (close code 1006).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// conn.feed_eof();
    /// assert_eq!(conn.poll().unwrap_err(), straumr_ws::WsError::UnexpectedEof);
    /// ```
    pub fn feed_eof(&mut self) {
        self.writer.session.phase.feed_eof();
    }

    /// Advances the parser and reports the next message, control frame, or
    /// what it needs.
    ///
    /// # Errors
    ///
    /// A protocol violation fails the connection: a Close frame with the
    /// error's [`close_code`](WsError::close_code) is queued in the output,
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
        Ok(poll_inner(&mut self.reader, &mut self.writer, Delivery::Borrow)?.event())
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
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn poll_split(&mut self) -> Result<(Event<'_>, Sender<'_>), WsError> {
        let event = poll_inner(&mut self.reader, &mut self.writer, Delivery::Borrow)?.event();
        let writer = &mut self.writer;
        Ok((event, Sender { writer }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Delivery {
    Borrow,
    Own,
    Reuse,
}

/// A complete reassembly can move into an owned message. Input slices
/// already carry validation, including the UTF-8 proof for text.
enum Parsed<'a> {
    Loan(Lent),
    Event(Event<'a>),
    Text(&'a mut WipedText),
    Binary(&'a mut WipedVec),
}

impl<'a> Parsed<'a> {
    fn event(self) -> Event<'a> {
        match self {
            Self::Event(event) => event,
            Self::Loan(_) => unreachable!("a reusable loan must be detached before conversion"),
            Self::Text(text) => Event::Text(text),
            Self::Binary(bytes) => Event::Binary(bytes),
        }
    }
}

/// The receive state machine, over the two halves so that a [`Sender`] can
/// borrow the writer while the event borrows the reader.
fn poll_inner<'r>(
    reader: &'r mut Reader,
    writer: &mut Writer,
    delivery: Delivery,
) -> Result<Parsed<'r>, WsError> {
    reader.window.lent = None;
    if core::mem::take(&mut writer.session.allocation_failed) {
        return Err(writer.on_error(WsError::AllocationFailed));
    }
    let limits = writer.session.limits;
    if matches!(reader.data.message, Reassembly::Delivered) {
        reader.data.message = Reassembly::Idle;
        reader.reclaim_text();
        if reader.data.msg.capacity() > limits.retain() {
            reader.data.msg = WipedVec::default();
        } else {
            reader.data.msg.clear();
        }
    }
    reader.settle_input(limits.retain());
    if reader.window.pos == reader.window.filled {
        // Nothing buffered: start the next read at the front, so the buffer
        // never needs compacting.
        reader.window.pos = 0;
        reader.window.filled = 0;
    }
    if writer.session.phase.state() == State::Closed {
        return Ok(Parsed::Event(Event::Closed));
    }
    // Limits can change between polls, after the header was consumed.
    if reader.in_message() {
        let remaining = if let Some(frame) = reader.data.frame {
            if !limits.accepts_frame(frame.payload_len) {
                return Err(writer.on_error(WsError::FrameTooLarge));
            }
            frame.remaining
        } else {
            0
        };
        if !limits.accepts_message((reader.message_len() as u64).saturating_add(remaining)) {
            return Err(writer.on_error(WsError::MessageTooLarge));
        }
    }
    {
        loop {
            if let Some(mut f) = reader.data.frame.take() {
                let avail = reader.window.filled - reader.window.pos;
                if f.remaining > 0 && avail == 0 {
                    reader.data.frame = Some(f);
                    if writer.session.phase.eof() {
                        return Err(writer.on_error(WsError::UnexpectedEof));
                    }
                    return Ok(Parsed::Event(Event::NeedInput));
                }
                let n = usize::try_from(f.remaining)
                    .unwrap_or(usize::MAX)
                    .min(avail);
                let start = reader.window.pos;
                let offset = f.payload_len - f.remaining;
                f.remaining -= n as u64;
                let complete = f.remaining == 0 && f.fin;
                if let Some(chunk) = reader.window.input.get_mut(start..start + n) {
                    if let Some(key) = f.mask {
                        // The key repeats every four bytes, so the low byte suffices.
                        apply_mask(chunk, key, usize::from(offset.to_le_bytes()[0]));
                    }
                    let claim = Claim {
                        ahead: usize::try_from(f.remaining).unwrap_or(usize::MAX),
                        last: f.fin,
                        floor: limits.input_buffer(),
                        reuse: if delivery == Delivery::Reuse {
                            limits.retain()
                        } else {
                            0
                        },
                    };
                    let max = limits.max_message();
                    match f.kind {
                        MessageKind::Binary => {
                            reader
                                .data
                                .msg
                                .grow(chunk.len(), max, claim)
                                .map_err(|e| writer.on_error(e))?;
                            // budget: max_message: grow made room first
                            reader.data.msg.extend_from_slice(chunk);
                        }
                        MessageKind::Text => {
                            let Reassembly::Text(carry) = &mut reader.data.message else {
                                unreachable!("text cursor requires text reassembly")
                            };
                            let need = chunk.len() + usize::from(carry.len);
                            reader
                                .data
                                .text
                                .grow(need, max, claim)
                                .map_err(|e| writer.on_error(e))?;
                            carry
                                .push_text(&mut reader.data.text, chunk, complete)
                                .map_err(|e| writer.on_error(e))?;
                        }
                    }
                }
                reader.window.pos += n;
                if f.remaining > 0 {
                    reader.data.frame = Some(f);
                    continue;
                }
                if !f.fin {
                    continue;
                }
                reader.data.message = Reassembly::Delivered;
                reader.data.message_generation.complete();
                reader.messages_in = reader.messages_in.saturating_add(1);
                if delivery == Delivery::Reuse {
                    return Ok(Parsed::Loan(Lent::Reassembled(f.kind)));
                }
                if delivery == Delivery::Borrow {
                    reader.window.lent = Some(Lent::Reassembled(f.kind));
                }
                return Ok(match f.kind {
                    MessageKind::Text => Parsed::Text(&mut reader.data.text),
                    MessageKind::Binary => Parsed::Binary(&mut reader.data.msg),
                });
            }

            let unread = reader
                .window
                .input
                .get(reader.window.pos..reader.window.filled)
                .unwrap_or(&[]);
            let (header, header_len) = match CheckedHeader::decode(unread, writer.role(), &limits) {
                Ok(Some(h)) => h,
                Ok(None) if writer.session.phase.eof() => {
                    return Err(writer.on_error(WsError::UnexpectedEof));
                }
                Ok(None) => return Ok(Parsed::Event(Event::NeedInput)),
                Err(e) => return Err(writer.on_error(e)),
            };
            let available = unread.len() - header_len;

            if let Kind::Control(control) = header.kind {
                // At most 125 bytes: wait until the whole frame is here.
                let len = usize::try_from(header.payload_len)
                    .map_err(|_| writer.on_error(WsError::FrameTooLarge))?;
                if available < len {
                    if control == Control::Close {
                        // Leave the buffered wire image untouched for the next poll.
                        let mut scratch = [0; crate::frame::MAX_CONTROL_PAYLOAD];
                        let prefix = &mut scratch[..available];
                        prefix.copy_from_slice(&unread[header_len..]);
                        if let Some(key) = header.mask {
                            apply_mask(prefix, key, 0);
                        }
                        if let Err(e) = check_close_prefix(prefix, len) {
                            // Terminal, so this header cannot be counted again.
                            // Count the same as a malformed Close read in one go.
                            reader.data.frame_generation.complete();
                            reader.frames_in = reader.frames_in.saturating_add(1);
                            reader.controls.closes_in = reader.controls.closes_in.saturating_add(1);
                            return Err(writer.on_error(e));
                        }
                    }
                    if writer.session.phase.eof() {
                        return Err(writer.on_error(WsError::UnexpectedEof));
                    }
                    return Ok(Parsed::Event(Event::NeedInput));
                }
                // Counted once whole: the header is decoded again on every
                // poll until the payload is here.
                reader.data.frame_generation.complete();
                reader.frames_in = reader.frames_in.saturating_add(1);
                let start = reader.window.pos + header_len;
                reader.window.pos = start + len;
                let payload = reader
                    .window
                    .input
                    .get_mut(start..start + len)
                    .unwrap_or(&mut []);
                if let Some(key) = header.mask {
                    apply_mask(payload, key, 0);
                }
                let payload = reader.window.input.get(start..start + len).unwrap_or(&[]);
                return reader
                    .controls
                    .receive(writer, control, payload)
                    .map(Parsed::Event);
            }

            reader.data.frame_generation.complete();
            reader.frames_in = reader.frames_in.saturating_add(1);
            let kind = match (header.kind, reader.data.message.kind()) {
                (Kind::Continue, Some(kind)) => kind,
                (Kind::Continue, None) => {
                    return Err(writer.on_error(WsError::UnexpectedContinuation));
                }
                (Kind::Start(_), Some(_)) => {
                    return Err(writer.on_error(WsError::ExpectedContinuation));
                }
                (Kind::Start(kind), None) => kind,
                (Kind::Control(_), _) => unreachable!("control frames returned above"),
            };
            let total = (reader.message_len() as u64).saturating_add(header.payload_len);
            if !limits.accepts_message(total) {
                return Err(writer.on_error(WsError::MessageTooLarge));
            }

            if matches!(header.kind, Kind::Start(_))
                && header.fin
                && available as u64 >= header.payload_len
            {
                // The whole single-frame message is buffered: unmask it in
                // place and hand out a slice of the input, no copy.
                let start = reader.window.pos + header_len;
                let len = usize::try_from(header.payload_len)
                    .map_err(|_| writer.on_error(WsError::FrameTooLarge))?;
                let end = start + len;
                reader.window.pos = end;
                let payload = reader.window.input.get_mut(start..end).unwrap_or(&mut []);
                if let Some(key) = header.mask {
                    apply_mask(payload, key, 0);
                }
                let payload = reader.window.input.get(start..end).unwrap_or(&[]);
                // Validated once; counted and lent (for `detach_message`)
                // only once it is valid.
                let event = match kind {
                    MessageKind::Text => match core::str::from_utf8(payload) {
                        Ok(text) => Event::Text(text),
                        Err(_) => return Err(writer.on_error(WsError::InvalidUtf8)),
                    },
                    MessageKind::Binary => Event::Binary(payload),
                };
                reader.data.message_generation.complete();
                reader.messages_in = reader.messages_in.saturating_add(1);
                if delivery == Delivery::Reuse {
                    return Ok(Parsed::Loan(Lent::Input(kind, start)));
                }
                if delivery == Delivery::Borrow {
                    reader.window.lent = Some(Lent::Input(kind, start));
                }
                return Ok(Parsed::Event(event));
            }

            reader.window.pos += header_len;
            if !reader.in_message() {
                if kind == MessageKind::Text {
                    // Reuse the empty binary buffer without revalidating it.
                    reader.data.text.reuse(reader.data.msg.take());
                }
                reader.data.end_buffered = Lookahead::default();
                reader.data.message = match kind {
                    MessageKind::Text => Reassembly::Text(Utf8Stream::default()),
                    MessageKind::Binary => Reassembly::Binary,
                };
            }
            // Nothing is reserved for the announced length: it is the
            // peer's claim, so 14 bytes of header could hold a frame budget
            // of memory. Only arriving payload can trigger growth (see `room`).
            let streaming = Streaming {
                kind,
                fin: header.fin,
                remaining: header.payload_len,
                mask: header.mask,
                payload_len: header.payload_len,
            };
            // The streaming step at the top of the loop reads the payload
            // (an empty fragment completes at once there, and may end the
            // message).
            reader.data.frame = Some(streaming);
        }
    }
}

fn close_status(hi: u8, lo: u8) -> Result<CloseCode, WsError> {
    let code = CloseCode::new(u16::from_be_bytes([hi, lo]));
    code.is_sendable()
        .then_some(code)
        .ok_or(WsError::InvalidCloseCode)
}
/// Reject a known-invalid prefix immediately. A split UTF-8 scalar may still complete.
fn check_close_prefix(prefix: &[u8], declared: usize) -> Result<(), WsError> {
    if declared == 1 {
        return Err(WsError::InvalidClosePayload);
    }
    if let [hi, lo, reason @ ..] = prefix {
        close_status(*hi, *lo)?;
        if core::str::from_utf8(reason).is_err_and(|e| e.error_len().is_some()) {
            return Err(WsError::InvalidUtf8);
        }
    }
    Ok(())
}
fn parse_close(payload: &[u8]) -> Result<Option<CloseFrame<'_>>, WsError> {
    match payload {
        [] => Ok(None),
        [_] => Err(WsError::InvalidClosePayload),
        [hi, lo, reason @ ..] => Ok(Some(CloseFrame {
            code: close_status(*hi, *lo)?,
            reason: core::str::from_utf8(reason).map_err(|_| WsError::InvalidUtf8)?,
        })),
    }
}

impl Connection {
    /// Polls for a message, moving large allocations out of the reader.
    pub(crate) fn poll_message(&mut self) -> Result<Polled<Message>, WsError> {
        let parsed = poll_inner(&mut self.reader, &mut self.writer, Delivery::Own)?;
        // Moving a mostly empty buffer would charge the caller for the
        // peer's claim. Copy only the validated live data in that case.
        let tight = |len: usize, capacity: usize| len >= MOVE_MIN && capacity / 2 <= len;
        let message = match parsed {
            Parsed::Text(text) if tight(text.len(), text.capacity()) => Message::Text(text.take()),
            Parsed::Binary(bytes) if tight(bytes.len(), bytes.capacity()) => {
                Message::Binary(bytes.take())
            }
            other => match other.event() {
                Event::NeedInput => return Ok(Polled::NeedInput),
                Event::Close(frame) => {
                    return Ok(Polled::Close(
                        owned_close(frame).map_err(|e| self.writer.on_error(e))?,
                    ));
                }
                Event::Closed => return Ok(Polled::Closed),
                Event::Ping(data) => Message::Ping(
                    ControlPayload::new(data.as_ref()).map_err(|e| self.writer.on_error(e))?,
                ),
                Event::Pong(data) => Message::Pong(
                    ControlPayload::new(data.as_ref()).map_err(|e| self.writer.on_error(e))?,
                ),
                data @ (Event::Text(_) | Event::Binary(_)) => data
                    .to_message()
                    .map_err(|e| self.writer.on_error(e))?
                    .expect("data event"),
            },
        };
        Ok(Polled::Message(message))
    }

    pub(crate) fn poll_into(&mut self, into: &mut Vec<u8>) -> Result<Polled<Received>, WsError> {
        let parsed = poll_inner(&mut self.reader, &mut self.writer, Delivery::Reuse)?;
        if let Parsed::Loan(lent) = parsed {
            let kind = self
                .detach(lent, into)
                .map_err(|e| self.writer.on_error(e))?;
            return Ok(Polled::Message(Received::Data(kind)));
        }
        Ok(match parsed.event() {
            Event::Text(_) | Event::Binary(_) => unreachable!("data was detached above"),
            Event::Close(frame) => {
                Polled::Close(owned_close(frame).map_err(|e| self.writer.on_error(e))?)
            }
            Event::NeedInput => Polled::NeedInput,
            Event::Closed => Polled::Closed,
            Event::Ping(data) => Polled::Message(Received::Ping(
                ControlPayload::new(data.as_ref()).map_err(|e| self.writer.on_error(e))?,
            )),
            Event::Pong(data) => Polled::Message(Received::Pong(
                ControlPayload::new(data.as_ref()).map_err(|e| self.writer.on_error(e))?,
            )),
        })
    }

    pub(crate) fn poll_close_search<T>(&mut self) -> Result<Polled<T>, WsError> {
        Ok(match self.poll()? {
            Event::Close(frame) => {
                Polled::Close(owned_close(frame).map_err(|e| self.writer.on_error(e))?)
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
    /// A failed copy ends the connection and returns [`WsError::AllocationFailed`].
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
            .map_err(|e| self.writer.on_error(e))
    }

    fn detach(&mut self, lent: Lent, into: &mut Vec<u8>) -> Result<MessageKind, WsError> {
        let budget = usize::try_from(self.limits().max_message()).unwrap_or(usize::MAX);
        let r = &mut self.reader;
        into.clear();
        match lent {
            Lent::Reassembled(MessageKind::Text) => {
                let text = r.data.text.take().into_bytes();
                // The cleared caller buffer is valid UTF-8.
                r.data.text.reuse(core::mem::replace(into, text));
                Ok(MessageKind::Text)
            }
            Lent::Reassembled(kind) => {
                r.data.msg.swap(into);
                Ok(kind)
            }
            Lent::Input(kind, start) => {
                // budget: max_message: double only when more room is needed
                let data = &r.window.input[start..r.window.pos];
                if data.len() > into.capacity() {
                    let target = into
                        .capacity()
                        .saturating_mul(2)
                        .min(budget)
                        .max(data.len());
                    if into.try_reserve_exact(target).is_err() {
                        // budget: max_message
                        into.try_reserve_exact(data.len())
                            .map_err(|_| WsError::AllocationFailed)?;
                    }
                }
                // budget: capacity
                into.extend_from_slice(data);
                Ok(kind)
            }
        }
    }
}

#[test]
fn test_progress_generation_survives_many_unobserved_completions() {
    let mut reader = Reader::default();
    let first = reader.observe_progress();
    for _ in 0..512 {
        reader.data.frame_generation.complete();
    }
    let next = reader.progress();
    assert_ne!(first.frame_generation, next.frame_generation);
    assert_eq!(first.message_generation, next.message_generation);
    assert_eq!(
        next.frame_generation,
        reader.observe_progress().frame_generation
    );
    reader.data.frame_generation.complete();
    assert_ne!(next.frame_generation, reader.progress().frame_generation);
}
