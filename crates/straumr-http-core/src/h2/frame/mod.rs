//! HTTP/2 frames (RFC 9113 section 4 and 6, and `PRIORITY_UPDATE` from
//! RFC 9218): the 9-byte header, every frame type, and the checks RFC 9113
//! puts on each one.
//!
//! [`decode`] reads one frame from the front of a buffer as a borrowed view;
//! [`encode`] writes one. The encoder refuses every frame the decoder would
//! refuse, so `decode(encode(f)) == f` for every frame `encode` accepts.
//!
//! The frame layer checks what a frame says about itself: its length, its
//! stream identifier, its padding, its setting values. Whether a frame is
//! allowed in the connection's current state (a `CONTINUATION` without a
//! `HEADERS` before it, `DATA` on a closed stream) is the connection's job.
//!
//! # Examples
//!
//! ```
//! use straumr_http_core::h2::frame::{self, Decoded, Frame, StreamId};
//!
//! let stream = StreamId::new(1).unwrap();
//! let mut wire = Vec::new();
//! let data = Frame::Data { stream, end_stream: true, data: b"hello", padding: None };
//! frame::encode(&data, frame::DEFAULT_MAX_FRAME_SIZE, &mut wire)?;
//! assert_eq!(wire.len(), 9 + 5);
//!
//! match frame::decode(&wire, frame::DEFAULT_MAX_FRAME_SIZE)? {
//!     Decoded::Frame { frame, len } => {
//!         assert_eq!(frame, data);
//!         assert_eq!(len, wire.len());
//!     }
//!     other => panic!("{other:?}"),
//! }
//! # Ok::<(), straumr_http_core::h2::FrameError>(())
//! ```

mod settings;

use std::fmt;

pub use settings::{
    FrameSize, Parameter, SettingId, SettingValues, Settings, SettingsIter, UnknownSetting,
    WindowSize, settings_frame,
};

use crate::h2::error::{ErrorCode, FrameError};
use crate::redact::Hidden;

/// The length of a frame header.
pub const HEADER_LEN: usize = 9;

/// The initial `SETTINGS_MAX_FRAME_SIZE` of every connection, and the
/// smallest value the setting may take.
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;

/// The largest value `SETTINGS_MAX_FRAME_SIZE` may take, 2^24 - 1.
pub const MAX_FRAME_SIZE_LIMIT: u32 = 16_777_215;

/// The largest flow-control window and window increment, 2^31 - 1.
pub const MAX_WINDOW: u32 = 0x7fff_ffff;

/// Initial stream and connection window in bytes (RFC 9113 section 6.9.2).
pub const INITIAL_WINDOW_SIZE: u32 = 65_535;

/// Initial HPACK dynamic table limit in bytes (RFC 9113 section 6.5.2).
pub const INITIAL_HEADER_TABLE_SIZE: u32 = 4096;

/// Frame flags (RFC 9113 section 6). A flag a frame type does not define is
/// ignored when read and never written.
pub mod flags {
    /// `END_STREAM` on `DATA` and `HEADERS`.
    pub const END_STREAM: u8 = 0x1;
    /// `ACK` on `SETTINGS` and `PING`.
    pub const ACK: u8 = 0x1;
    /// `END_HEADERS` on `HEADERS`, `PUSH_PROMISE`, and `CONTINUATION`.
    pub const END_HEADERS: u8 = 0x4;
    /// `PADDED` on `DATA`, `HEADERS`, and `PUSH_PROMISE`.
    pub const PADDED: u8 = 0x8;
    /// `PRIORITY` on `HEADERS`.
    pub const PRIORITY: u8 = 0x20;
}

/// A frame type. Types RFC 9113 and RFC 9218 do not define are kept as
/// they arrived and read as [`Frame::Unknown`].
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::frame::FrameType;
///
/// assert_eq!(FrameType::HEADERS.value(), 0x1);
/// assert_eq!(FrameType::new(0x1).to_string(), "HEADERS");
/// assert_eq!(FrameType::new(0xfa).to_string(), "frame type 0xfa");
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameType(u8);

macro_rules! frames {
    ($( $(#[$meta:meta])* $constant:ident = $number:literal => $variant:ident, $target:ident; )*) => {
        codepoints! { FrameType { $( $(#[$meta])* $constant = $number, )* } }
        #[derive(Clone,Copy)]
        enum KnownFrame { $($variant,)* }
        impl FrameType {
            #[deny(unreachable_patterns)]
            fn known(self) -> Option<KnownFrame> {
                match self.0 { $($number => Some(KnownFrame::$variant),)* _ => None }
            }
        }
        impl KnownFrame {
            fn target(self) -> Target {
                match self { $(Self::$variant => Target::$target,)* }
            }
        }
        impl Frame<'_> {
            /// The frame's type.
            #[must_use]
            pub const fn kind(&self) -> FrameType {
                match self { $(Self::$variant {..} => FrameType::$constant,)* Self::Unknown {kind,..} => *kind }
            }
        }
    }
}

enum Target {
    Connection,
    Stream,
    Either,
}

frames! {
        /// `DATA`.
        DATA = 0x0 => Data, Stream;
        /// `HEADERS`.
        HEADERS = 0x1 => Headers, Stream;
        /// `PRIORITY` (its signal is deprecated; the frame is still read).
        PRIORITY = 0x2 => Priority, Stream;
        /// `RST_STREAM`.
        RST_STREAM = 0x3 => RstStream, Stream;
        /// `SETTINGS`.
        SETTINGS = 0x4 => Settings, Connection;
        /// `PUSH_PROMISE`.
        PUSH_PROMISE = 0x5 => PushPromise, Stream;
        /// `PING`.
        PING = 0x6 => Ping, Connection;
        /// `GOAWAY`.
        GOAWAY = 0x7 => GoAway, Connection;
        /// `WINDOW_UPDATE`.
        WINDOW_UPDATE = 0x8 => WindowUpdate, Either;
        /// `CONTINUATION`.
        CONTINUATION = 0x9 => Continuation, Stream;
        /// `PRIORITY_UPDATE` (RFC 9218).
        PRIORITY_UPDATE = 0x10 => PriorityUpdate, Connection;
}

impl FrameType {
    /// The type with this value.
    #[must_use]
    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    /// The type's value on the wire.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }
}

impl fmt::Debug for FrameType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "frame type {:#x}", self.0),
        }
    }
}

impl fmt::Display for FrameType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// A stream identifier: a nonzero 31-bit number.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::frame::StreamId;
///
/// let s = StreamId::new(3).unwrap();
/// assert!(s.is_client_initiated());
/// assert!(StreamId::new(1 << 31).is_none());
/// assert!(StreamId::new(0).is_none());
/// ```
///
/// DATA requires an actual stream.
///
/// ```compile_fail
/// use straumr_http_core::h2::frame::{FlowTarget, Frame};
/// let _ = Frame::Data {
///     stream: FlowTarget::Connection,
///     end_stream: true,
///     data: b"",
///     padding: None,
/// };
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(std::num::NonZeroU32);
impl StreamId {
    pub const MAX: Self = Self::new(MAX_WINDOW).unwrap();
    #[must_use]
    pub const fn new(value: u32) -> Option<Self> {
        match std::num::NonZeroU32::new(value) {
            Some(n) if value <= MAX_WINDOW => Some(Self(n)),
            _ => None,
        }
    }
    const fn masked(value: u32) -> Option<Self> {
        Self::new(value & MAX_WINDOW)
    }
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0.get()
    }
    #[must_use]
    pub const fn is_client_initiated(self) -> bool {
        self.value() % 2 == 1
    }
}

/// The destination in a frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowTarget {
    Connection,
    Stream(StreamId),
}
impl FlowTarget {
    #[must_use]
    pub const fn stream(self) -> Option<StreamId> {
        match self {
            Self::Connection => None,
            Self::Stream(id) => Some(id),
        }
    }
    #[must_use]
    pub fn value(self) -> u32 {
        self.stream().map_or(0, StreamId::value)
    }
}
impl From<Option<StreamId>> for FlowTarget {
    fn from(id: Option<StreamId>) -> Self {
        id.map_or(Self::Connection, Self::Stream)
    }
}

impl fmt::Debug for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StreamId({})", self.0)
    }
}

/// A frame header (RFC 9113 section 4.1).
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::frame::{FrameHeader, FrameType};
///
/// let h = FrameHeader::parse(&[0, 0, 5, 0x0, 0x1, 0x80, 0, 0, 1]).unwrap();
/// assert_eq!(h.len, 5);
/// assert_eq!(h.kind, FrameType::DATA);
/// assert_eq!(h.flags, 0x1);
/// assert_eq!(h.stream.value(), 1); // the reserved bit is dropped
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// The payload length.
    pub len: u32,
    /// The frame type.
    pub kind: FrameType,
    /// The flags, as sent.
    pub flags: u8,
    /// The stream.
    pub stream: FlowTarget,
}

impl FrameHeader {
    // The type can be read before the rest of the header arrives.
    pub(super) const TYPE_OFFSET: usize = 3;

    /// Reads a header from the first 9 bytes of `bytes`; `None` when there
    /// are fewer.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let h: &[u8; HEADER_LEN] = bytes.get(..HEADER_LEN)?.try_into().ok()?;
        Some(Self {
            len: u32::from_be_bytes([0, h[0], h[1], h[2]]),
            kind: FrameType(h[Self::TYPE_OFFSET]),
            flags: h[4],
            stream: StreamId::masked(u32::from_be_bytes([h[5], h[6], h[7], h[8]])).into(),
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        let len = self.len.to_be_bytes();
        out.extend_from_slice(&[len[1], len[2], len[3], self.kind.0, self.flags]);
        out.extend_from_slice(&self.stream.value().to_be_bytes());
    }
}

/// A priority signal from RFC 7540 (in `HEADERS` and `PRIORITY` frames).
/// RFC 9113 deprecates the scheme; the fields are read so a stream that
/// depends on itself is refused, and otherwise ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Priority {
    /// The exclusive flag.
    pub exclusive: bool,
    /// The stream this one depends on.
    pub depends_on: Option<StreamId>,
    /// The weight minus one, as sent (0 means a weight of 1).
    pub weight: u8,
}

impl Priority {
    fn parse(b: &[u8; 5]) -> Self {
        let dep = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        Self {
            exclusive: dep & 0x8000_0000 != 0,
            depends_on: StreamId::masked(dep),
            weight: b[4],
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        let dep = self.depends_on.map_or(0, StreamId::value)
            | if self.exclusive { 0x8000_0000 } else { 0 };
        out.extend_from_slice(&dep.to_be_bytes());
        out.push(self.weight);
    }
}

/// One frame, borrowed from the buffer it was read from.
///
/// Padding is kept as its length (`Some(n)` when the `PADDED` flag was set,
/// with `n` bytes of padding), so a frame's flow-controlled length is
/// [`flow_len`](Self::flow_len) and an encoded frame reads back the same.
///
/// `Debug` shows the length of every payload, and not what is in it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Frame<'a> {
    /// `DATA`.
    Data {
        /// The stream.
        stream: StreamId,
        /// The last frame of the stream from this side.
        end_stream: bool,
        /// The data, without padding.
        data: &'a [u8],
        /// The padding length, when the frame is padded.
        padding: Option<u8>,
    },
    /// `HEADERS`.
    Headers {
        /// The stream.
        stream: StreamId,
        /// The last frame of the stream from this side.
        end_stream: bool,
        /// The field block is complete (no `CONTINUATION` follows).
        end_headers: bool,
        /// The deprecated priority signal, when present.
        priority: Option<Priority>,
        /// The field block fragment, without padding.
        fragment: &'a [u8],
        /// The padding length, when the frame is padded.
        padding: Option<u8>,
    },
    /// `PRIORITY` (deprecated by RFC 9113; read and ignored).
    Priority {
        /// The stream.
        stream: StreamId,
        /// The signal.
        priority: Priority,
    },
    /// `RST_STREAM`.
    RstStream {
        /// The stream.
        stream: StreamId,
        /// Why the stream ends.
        code: ErrorCode,
    },
    /// `SETTINGS`.
    Settings(Settings<'a>),
    /// `PUSH_PROMISE` (a server refuses every one it receives).
    PushPromise {
        /// The stream the promise is made on.
        stream: StreamId,
        /// The field block is complete.
        end_headers: bool,
        /// The promised stream.
        promised: StreamId,
        /// The field block fragment, without padding.
        fragment: &'a [u8],
        /// The padding length, when the frame is padded.
        padding: Option<u8>,
    },
    /// `PING`.
    Ping {
        /// An answer to a `PING`.
        ack: bool,
        /// The opaque data an answer echoes.
        payload: [u8; 8],
    },
    /// `GOAWAY`.
    GoAway {
        /// The last stream the sender may have processed.
        last_stream: Option<StreamId>,
        /// Why the connection ends.
        code: ErrorCode,
        /// Diagnostic data (opaque; never interpreted).
        debug: &'a [u8],
    },
    /// `WINDOW_UPDATE`.
    WindowUpdate {
        /// The stream, or 0 for the connection window.
        stream: FlowTarget,
        /// The increment, 1 to 2^31 - 1.
        increment: Increment,
    },
    /// `CONTINUATION`.
    Continuation {
        /// The stream.
        stream: StreamId,
        /// The field block is complete.
        end_headers: bool,
        /// The field block fragment.
        fragment: &'a [u8],
    },
    /// `PRIORITY_UPDATE` (RFC 9218).
    PriorityUpdate {
        /// The stream the signal is for.
        prioritized: StreamId,
        /// The Priority Field Value (a Structured Field dictionary), not
        /// interpreted here.
        field: &'a [u8],
    },
    /// A frame of a type this crate does not define. RFC 9113 says to
    /// ignore it, except in the middle of a field block.
    Unknown {
        /// The type.
        kind: FrameType,
        /// The flags, as sent.
        flags: u8,
        /// The stream.
        stream: FlowTarget,
        /// The payload.
        payload: &'a [u8],
    },
}

// Every field is named, so that a new one is decided on here.
impl fmt::Debug for Frame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Data {
                stream,
                end_stream,
                data,
                padding,
            } => f
                .debug_struct("Data")
                .field("stream", stream)
                .field("end_stream", end_stream)
                .field("data", &Hidden(data))
                .field("padding", padding)
                .finish(),
            Self::Headers {
                stream,
                end_stream,
                end_headers,
                priority,
                fragment,
                padding,
            } => f
                .debug_struct("Headers")
                .field("stream", stream)
                .field("end_stream", end_stream)
                .field("end_headers", end_headers)
                .field("priority", priority)
                .field("fragment", &Hidden(fragment))
                .field("padding", padding)
                .finish(),
            Self::Priority { stream, priority } => f
                .debug_struct("Priority")
                .field("stream", stream)
                .field("priority", priority)
                .finish(),
            Self::RstStream { stream, code } => f
                .debug_struct("RstStream")
                .field("stream", stream)
                .field("code", code)
                .finish(),
            Self::Settings(settings) => f.debug_tuple("Settings").field(settings).finish(),
            Self::PushPromise {
                stream,
                end_headers,
                promised,
                fragment,
                padding,
            } => f
                .debug_struct("PushPromise")
                .field("stream", stream)
                .field("end_headers", end_headers)
                .field("promised", promised)
                .field("fragment", &Hidden(fragment))
                .field("padding", padding)
                .finish(),
            Self::Ping { ack, payload } => f
                .debug_struct("Ping")
                .field("ack", ack)
                .field("payload", &Hidden(payload))
                .finish(),
            Self::GoAway {
                last_stream,
                code,
                debug,
            } => f
                .debug_struct("GoAway")
                .field("last_stream", last_stream)
                .field("code", code)
                .field("debug", &Hidden(debug))
                .finish(),
            Self::WindowUpdate { stream, increment } => f
                .debug_struct("WindowUpdate")
                .field("stream", stream)
                .field("increment", increment)
                .finish(),
            Self::Continuation {
                stream,
                end_headers,
                fragment,
            } => f
                .debug_struct("Continuation")
                .field("stream", stream)
                .field("end_headers", end_headers)
                .field("fragment", &Hidden(fragment))
                .finish(),
            Self::PriorityUpdate { prioritized, field } => f
                .debug_struct("PriorityUpdate")
                .field("prioritized", prioritized)
                .field("field", &Hidden(field))
                .finish(),
            Self::Unknown {
                kind,
                flags,
                stream,
                payload,
            } => f
                .debug_struct("Unknown")
                .field("kind", kind)
                .field("flags", flags)
                .field("stream", stream)
                .field("payload", &Hidden(payload))
                .finish(),
        }
    }
}

impl Frame<'_> {
    /// The stream the frame is on (0 for connection frames).
    #[must_use]
    pub const fn stream(&self) -> FlowTarget {
        match self {
            Self::Data { stream, .. }
            | Self::Headers { stream, .. }
            | Self::Priority { stream, .. }
            | Self::RstStream { stream, .. }
            | Self::PushPromise { stream, .. }
            | Self::Continuation { stream, .. } => FlowTarget::Stream(*stream),
            Self::WindowUpdate { stream, .. } | Self::Unknown { stream, .. } => *stream,
            Self::Settings(_) | Self::Ping { .. } | Self::GoAway { .. } => FlowTarget::Connection,
            Self::PriorityUpdate { .. } => FlowTarget::Connection,
        }
    }

    /// The bytes the frame counts against flow control: a `DATA` frame's
    /// whole payload, padding included (RFC 9113 section 6.9.1); 0 for
    /// every other frame.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h2::frame::{Frame, StreamId};
    ///
    /// let f = Frame::Data {
    ///     stream: StreamId::new(1).unwrap(),
    ///     end_stream: false,
    ///     data: b"abc",
    ///     padding: Some(4),
    /// };
    /// assert_eq!(f.flow_len(), 3 + 1 + 4);
    /// ```
    #[must_use]
    pub fn flow_len(&self) -> u32 {
        match self {
            Self::Data { data, padding, .. } => {
                let pad = padding.map_or(0, |p| u32::from(p) + 1);
                u32::try_from(data.len()).map_or(u32::MAX, |d| d.saturating_add(pad))
            }
            _ => 0,
        }
    }

    /// The payload length this frame encodes to.
    fn payload_len(&self) -> usize {
        let padded = |padding: &Option<u8>| padding.map_or(0, |p| usize::from(p) + 1);
        match self {
            Self::Data { data, padding, .. } => data.len() + padded(padding),
            Self::Headers {
                priority,
                fragment,
                padding,
                ..
            } => fragment.len() + padded(padding) + if priority.is_some() { 5 } else { 0 },
            Self::Priority { .. } => 5,
            Self::RstStream { .. } | Self::WindowUpdate { .. } => 4,
            Self::Settings(s) => s.payload().len(),
            Self::PushPromise {
                fragment, padding, ..
            } => fragment.len() + padded(padding) + 4,
            Self::Ping { .. } => 8,
            Self::GoAway { debug, .. } => debug.len() + 8,
            Self::Continuation { fragment, .. } => fragment.len(),
            Self::PriorityUpdate { field, .. } => field.len() + 4,
            Self::Unknown { payload, .. } => payload.len(),
        }
    }
}

/// What [`decode`] found at the front of the buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decoded<'a> {
    /// Not a whole frame yet; `needed` is the length the buffer must reach
    /// (the header, or the header and its payload). The payload length was
    /// already checked against the maximum, so it is safe to buffer.
    Incomplete {
        /// The buffer length that holds the next frame.
        needed: usize,
    },
    /// One frame, `len` bytes long including its header.
    Frame {
        /// The frame.
        frame: Frame<'a>,
        /// The bytes it took.
        len: usize,
    },
    /// A frame RFC 9113 says to refuse as a stream error: the stream is
    /// reset with `error.code()` and the connection goes on after `len`
    /// bytes. (A `PRIORITY` frame of the wrong length, or one naming its own
    /// stream; a `WINDOW_UPDATE` of 0 on a stream.)
    StreamError {
        /// The received frame type.
        kind: FrameType,
        /// The stream to reset.
        stream: StreamId,
        /// What was wrong.
        error: FrameError,
        /// The bytes the frame took.
        len: usize,
    },
}

/// A refusal and whether it ends the stream or the connection.
enum Fault {
    Stream(StreamId, FrameError),
    Connection(FrameError),
}

impl From<FrameError> for Fault {
    fn from(e: FrameError) -> Self {
        Self::Connection(e)
    }
}

/// Reads one frame from the front of `input`.
///
/// `max_frame_size` is the receiver's `SETTINGS_MAX_FRAME_SIZE`: a longer
/// frame is refused from its header alone, before its payload is waited for.
///
/// # Errors
///
/// A [`FrameError`] the connection must answer with `GOAWAY` and the
/// error's [`code`](FrameError::code). Refusals RFC 9113 scopes to a stream
/// come back as [`Decoded::StreamError`] instead.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::frame::{self, Decoded, Frame};
///
/// let ping = [0, 0, 8, 0x6, 0x1, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
/// assert_eq!(
///     frame::decode(&ping[..4], 16_384)?,
///     Decoded::Incomplete { needed: 9 }
/// );
/// assert_eq!(
///     frame::decode(&ping[..12], 16_384)?,
///     Decoded::Incomplete { needed: 17 }
/// );
/// let Decoded::Frame { frame: Frame::Ping { ack, payload }, len } =
///     frame::decode(&ping, 16_384)?
/// else {
///     panic!()
/// };
/// assert!(ack);
/// assert_eq!(payload, [1, 2, 3, 4, 5, 6, 7, 8]);
/// assert_eq!(len, 17);
/// # Ok::<(), straumr_http_core::h2::FrameError>(())
/// ```
pub fn decode(input: &[u8], max_frame_size: u32) -> Result<Decoded<'_>, FrameError> {
    let Some(header) = FrameHeader::parse(input) else {
        return Ok(Decoded::Incomplete { needed: HEADER_LEN });
    };
    if header.len > max_frame_size {
        return Err(FrameError::TooLarge {
            len: header.len,
            max: max_frame_size,
        });
    }
    // At most 2^24 - 1 + 9, so no overflow on any target.
    let len = HEADER_LEN + header.len as usize;
    let Some(payload) = input.get(HEADER_LEN..len) else {
        return Ok(Decoded::Incomplete { needed: len });
    };
    match parse(header, payload) {
        Ok(frame) => Ok(Decoded::Frame { frame, len }),
        Err(Fault::Stream(stream, error)) => Ok(Decoded::StreamError {
            kind: header.kind,
            stream,
            error,
            len,
        }),
        Err(Fault::Connection(e)) => Err(e),
    }
}

/// Splits a padded payload into its content and padding length. The content
/// starts with `fixed` bytes of mandatory fields. A frame too short for them
/// has the wrong size (RFC 9113 section 4.2); one that holds them, but whose
/// padding reaches into them, has bad padding (sections 6.2 and 6.6).
fn unpad(h: FrameHeader, payload: &[u8], fixed: usize) -> Result<(&[u8], Option<u8>), FrameError> {
    let (rest, pad) = if h.flags & flags::PADDED == 0 {
        (payload, None)
    } else {
        let (&pad, rest) = payload.split_first().ok_or_else(|| bad_length(h))?;
        (rest, Some(pad))
    };
    let room = rest.len().checked_sub(fixed).ok_or_else(|| bad_length(h))?;
    let variable = room
        .checked_sub(usize::from(pad.unwrap_or(0)))
        .ok_or(FrameError::Padding { kind: h.kind })?;
    Ok((rest.get(..fixed + variable).unwrap_or_default(), pad))
}

// A push links a client request to a new server stream (RFC 9113
// sections 5.1.1 and 8.4.1). Only the connection can check idleness.
fn check_push(stream: StreamId, promised: Option<StreamId>) -> Result<StreamId, FrameError> {
    promised
        .filter(|id| stream.is_client_initiated() && !id.is_client_initiated())
        .ok_or(FrameError::InvalidPushStreams { stream, promised })
}

/// A nonzero 31-bit flow-control increment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Increment(u32);
impl Increment {
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }
    pub const fn new(increment: u32) -> Result<Self, FrameError> {
        match increment {
            0 => Err(FrameError::ZeroIncrement),
            1..=MAX_WINDOW => Ok(Self(increment)),
            _ => Err(FrameError::IncrementTooLarge { increment }),
        }
    }
}

fn check_priority(stream: StreamId, priority: &Priority) -> Result<(), FrameError> {
    if priority.depends_on == Some(stream) {
        Err(FrameError::SelfDependency { stream })
    } else {
        Ok(())
    }
}

fn bad_length(h: FrameHeader) -> FrameError {
    FrameError::BadLength {
        kind: h.kind,
        len: h.len,
    }
}

fn be32(b: &[u8]) -> u32 {
    let mut a = [0u8; 4];
    if let Some(src) = b.get(..4) {
        a.copy_from_slice(src);
    }
    u32::from_be_bytes(a)
}

fn parse(h: FrameHeader, payload: &[u8]) -> Result<Frame<'_>, Fault> {
    let flag = |f: u8| h.flags & f != 0;
    let known = h.kind.known();
    let destination = h.stream;
    let stream = || {
        destination
            .stream()
            .ok_or(FrameError::NeedsStream { kind: h.kind })
    };
    match (known.map(KnownFrame::target), destination) {
        (Some(Target::Stream), FlowTarget::Connection) => {
            return Err(FrameError::NeedsStream { kind: h.kind }.into());
        }
        (Some(Target::Connection), FlowTarget::Stream(stream)) => {
            return Err(FrameError::NeedsConnection {
                kind: h.kind,
                stream,
            }
            .into());
        }
        _ => {}
    }
    let frame = match known {
        Some(KnownFrame::Data) => {
            let (data, padding) = unpad(h, payload, 0)?;
            Frame::Data {
                stream: stream()?,
                end_stream: flag(flags::END_STREAM),
                data,
                padding,
            }
        }
        Some(KnownFrame::Headers) => {
            let fixed = if flag(flags::PRIORITY) { 5 } else { 0 };
            let (rest, padding) = unpad(h, payload, fixed)?;
            let (priority, fragment) = if flag(flags::PRIORITY) {
                let (p, fragment) = rest.split_first_chunk::<5>().ok_or_else(|| bad_length(h))?;
                let p = Priority::parse(p);
                if let Err(error) = check_priority(stream()?, &p) {
                    // A stream error by RFC 9113 section 5.3.1, but the
                    // field block must still be decoded to keep HPACK in
                    // step; refusing the connection is the simpler safe
                    // answer, and no correct peer sends this.
                    return Err(Fault::Connection(error));
                }
                (Some(p), fragment)
            } else {
                (None, rest)
            };
            Frame::Headers {
                stream: stream()?,
                end_stream: flag(flags::END_STREAM),
                end_headers: flag(flags::END_HEADERS),
                priority,
                fragment,
                padding,
            }
        }
        Some(KnownFrame::Priority) => {
            let id = stream()?;
            let p: &[u8; 5] = payload
                .try_into()
                .map_err(|_| Fault::Stream(id, bad_length(h)))?;
            let priority = Priority::parse(p);
            check_priority(stream()?, &priority).map_err(|e| Fault::Stream(id, e))?;
            Frame::Priority {
                stream: stream()?,
                priority,
            }
        }
        Some(KnownFrame::RstStream) => {
            if payload.len() != 4 {
                return Err(bad_length(h).into());
            }
            Frame::RstStream {
                stream: stream()?,
                code: ErrorCode::new(be32(payload)),
            }
        }
        Some(KnownFrame::Settings) => {
            if flag(flags::ACK) {
                if !payload.is_empty() {
                    return Err(bad_length(h).into());
                }
                Frame::Settings(Settings::ack())
            } else {
                Frame::Settings(Settings::from_payload(payload)?)
            }
        }
        Some(KnownFrame::PushPromise) => {
            let (rest, padding) = unpad(h, payload, 4)?;
            let (promised, fragment) =
                rest.split_first_chunk::<4>().ok_or_else(|| bad_length(h))?;
            let promised = StreamId::masked(u32::from_be_bytes(*promised));
            let promised = check_push(stream()?, promised)?;
            Frame::PushPromise {
                stream: stream()?,
                end_headers: flag(flags::END_HEADERS),
                promised,
                fragment,
                padding,
            }
        }
        Some(KnownFrame::Ping) => {
            let payload: [u8; 8] = payload.try_into().map_err(|_| bad_length(h))?;
            Frame::Ping {
                ack: flag(flags::ACK),
                payload,
            }
        }
        Some(KnownFrame::GoAway) => {
            let (head, debug) = payload
                .split_first_chunk::<8>()
                .ok_or_else(|| bad_length(h))?;
            Frame::GoAway {
                last_stream: StreamId::masked(be32(&head[..4])),
                code: ErrorCode::new(be32(&head[4..])),
                debug,
            }
        }
        Some(KnownFrame::WindowUpdate) => {
            if payload.len() != 4 {
                return Err(bad_length(h).into());
            }
            let increment =
                Increment::new(be32(payload) & MAX_WINDOW).map_err(|error| match destination {
                    FlowTarget::Connection => Fault::Connection(error),
                    FlowTarget::Stream(id) => Fault::Stream(id, error),
                })?;
            Frame::WindowUpdate {
                stream: destination,
                increment,
            }
        }
        Some(KnownFrame::Continuation) => Frame::Continuation {
            stream: stream()?,
            end_headers: flag(flags::END_HEADERS),
            fragment: payload,
        },
        Some(KnownFrame::PriorityUpdate) => {
            let (id, field) = payload
                .split_first_chunk::<4>()
                .ok_or_else(|| bad_length(h))?;
            let prioritized = StreamId::masked(u32::from_be_bytes(*id));
            let prioritized = prioritized.ok_or(FrameError::PriorityUpdateForZero)?;
            Frame::PriorityUpdate { prioritized, field }
        }
        None => Frame::Unknown {
            kind: h.kind,
            flags: h.flags,
            stream: destination,
            payload,
        },
    };
    Ok(frame)
}

/// Checks a frame against every rule [`decode`] applies, so nothing is
/// written that a peer would refuse.
fn check(frame: &Frame<'_>, max_frame_size: u32) -> Result<u32, FrameError> {
    let kind = frame.kind();

    if matches!(frame, Frame::Unknown { .. }) && kind.known().is_some() {
        return Err(FrameError::DefinedType { kind });
    }
    match frame {
        Frame::Headers {
            stream,
            priority: Some(p),
            ..
        }
        | Frame::Priority {
            stream,
            priority: p,
        } => check_priority(*stream, p)?,
        Frame::PushPromise {
            stream, promised, ..
        } => {
            check_push(*stream, Some(*promised))?;
        }
        Frame::WindowUpdate { .. }
        | Frame::PriorityUpdate { .. }
        | Frame::Headers { priority: None, .. }
        | Frame::Data { .. }
        | Frame::Settings(_)
        | Frame::RstStream { .. }
        | Frame::Ping { .. }
        | Frame::GoAway { .. }
        | Frame::Continuation { .. }
        | Frame::Unknown { .. } => {}
    }
    checked_len(frame.payload_len(), max_frame_size)
}

fn checked_len(len: usize, max_frame_size: u32) -> Result<u32, FrameError> {
    let max = max_frame_size.min(MAX_FRAME_SIZE_LIMIT);
    let len = u32::try_from(len).unwrap_or(u32::MAX);
    if len > max {
        return Err(FrameError::TooLarge { len, max });
    }
    Ok(len)
}

/// Appends one frame to `out`. Undefined flags are never set; padding is
/// written as zeros.
///
/// `max_frame_size` is the peer's `SETTINGS_MAX_FRAME_SIZE`. Splitting a
/// field block or a body to fit is the caller's job.
///
/// # Errors
///
/// The [`FrameError`] [`decode`] would report for the frame (a payload over
/// `max_frame_size`, a stream that depends on itself, a push that does not go
/// from a client's stream to a server's). Nothing is written.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::{ErrorCode, frame::{self, Frame, StreamId}};
///
/// let mut out = Vec::new();
/// let rst = Frame::RstStream { stream: StreamId::new(5).unwrap(), code: ErrorCode::CANCEL };
/// frame::encode(&rst, 16_384, &mut out)?;
/// assert_eq!(out, [0, 0, 4, 0x3, 0, 0, 0, 0, 5, 0, 0, 0, 0x8]);
///
/// assert!(StreamId::new(0).is_none());
/// # Ok::<(), straumr_http_core::h2::FrameError>(())
/// ```
pub fn encode(frame: &Frame<'_>, max_frame_size: u32, out: &mut Vec<u8>) -> Result<(), FrameError> {
    let len = check(frame, max_frame_size)?;
    let mut flags = 0u8;
    let set = |flags: &mut u8, on: bool, f: u8| {
        if on {
            *flags |= f;
        }
    };
    match frame {
        Frame::Data {
            end_stream,
            padding,
            ..
        } => {
            set(&mut flags, *end_stream, flags::END_STREAM);
            set(&mut flags, padding.is_some(), flags::PADDED);
        }
        Frame::Headers {
            end_stream,
            end_headers,
            priority,
            padding,
            ..
        } => {
            set(&mut flags, *end_stream, flags::END_STREAM);
            set(&mut flags, *end_headers, flags::END_HEADERS);
            set(&mut flags, padding.is_some(), flags::PADDED);
            set(&mut flags, priority.is_some(), flags::PRIORITY);
        }
        Frame::Settings(s) => set(&mut flags, s.is_ack(), flags::ACK),
        Frame::PushPromise {
            end_headers,
            padding,
            ..
        } => {
            set(&mut flags, *end_headers, flags::END_HEADERS);
            set(&mut flags, padding.is_some(), flags::PADDED);
        }
        Frame::Ping { ack, .. } => set(&mut flags, *ack, flags::ACK),
        Frame::Continuation { end_headers, .. } => {
            set(&mut flags, *end_headers, flags::END_HEADERS);
        }
        Frame::Unknown { flags: f, .. } => flags = *f,
        Frame::Priority { .. }
        | Frame::RstStream { .. }
        | Frame::GoAway { .. }
        | Frame::WindowUpdate { .. }
        | Frame::PriorityUpdate { .. } => {}
    }
    out.reserve(HEADER_LEN + len as usize);
    FrameHeader {
        len,
        kind: frame.kind(),
        flags,
        stream: frame.stream(),
    }
    .write(out);
    let pad_start = |out: &mut Vec<u8>, padding: &Option<u8>| {
        if let Some(p) = padding {
            out.push(*p);
        }
    };
    let pad_end = |out: &mut Vec<u8>, padding: &Option<u8>| {
        if let Some(p) = padding {
            out.resize(out.len() + usize::from(*p), 0);
        }
    };
    match frame {
        Frame::Data { data, padding, .. } => {
            pad_start(out, padding);
            out.extend_from_slice(data);
            pad_end(out, padding);
        }
        Frame::Headers {
            priority,
            fragment,
            padding,
            ..
        } => {
            pad_start(out, padding);
            if let Some(p) = priority {
                p.write(out);
            }
            out.extend_from_slice(fragment);
            pad_end(out, padding);
        }
        Frame::Priority { priority, .. } => priority.write(out),
        Frame::RstStream { code, .. } => out.extend_from_slice(&code.value().to_be_bytes()),
        Frame::Settings(s) => out.extend_from_slice(s.payload()),
        Frame::PushPromise {
            promised,
            fragment,
            padding,
            ..
        } => {
            pad_start(out, padding);
            out.extend_from_slice(&promised.value().to_be_bytes());
            out.extend_from_slice(fragment);
            pad_end(out, padding);
        }
        Frame::Ping { payload, .. } => out.extend_from_slice(payload),
        Frame::GoAway {
            last_stream,
            code,
            debug,
        } => {
            out.extend_from_slice(&last_stream.map_or(0, StreamId::value).to_be_bytes());
            out.extend_from_slice(&code.value().to_be_bytes());
            out.extend_from_slice(debug);
        }
        Frame::WindowUpdate { increment, .. } => {
            out.extend_from_slice(&increment.value().to_be_bytes());
        }
        Frame::Continuation { fragment, .. } => out.extend_from_slice(fragment),
        Frame::PriorityUpdate { prioritized, field } => {
            out.extend_from_slice(&prioritized.value().to_be_bytes());
            out.extend_from_slice(field);
        }
        Frame::Unknown { payload, .. } => out.extend_from_slice(payload),
    }
    Ok(())
}

#[cfg(test)]
mod tests;
