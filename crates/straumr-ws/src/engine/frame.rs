//! The frame layer (RFC 6455 section 5.2): header decoding and encoding and
//! payload masking. [`Connection`](crate::Connection) is built on it; use it
//! directly only to build or inspect raw frames.

use std::vec::Vec;

use crate::engine::{InvalidControl, ValueError, WsError};

/// A frame opcode.
///
/// # Examples
///
/// ```
/// use straumr_ws::frame::Opcode;
///
/// assert_eq!(Opcode::from_u8(0x1), Some(Opcode::Text));
/// assert_eq!(Opcode::from_u8(0x3), None); // reserved
/// assert!(Opcode::Ping.is_control());
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Opcode {
    /// 0x0: a later fragment of a fragmented message.
    Continuation = 0,
    /// 0x1: the first (or only) frame of a UTF-8 text message.
    Text = 1,
    /// 0x2: the first (or only) frame of a binary message.
    Binary = 2,
    /// 0x8: begins or answers the closing handshake.
    Close = 8,
    /// 0x9: asks the peer for a Pong.
    Ping = 9,
    /// 0xA: answers a Ping (or is sent unsolicited as a heartbeat).
    Pong = 10,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Control {
    Close,
    Ping,
    Pong,
}
#[derive(Clone, Copy)]
pub(super) enum Kind {
    Continue,
    Start(crate::engine::MessageKind),
    Control(Control),
}

impl Opcode {
    /// The opcode for a 4-bit value, or `None` for reserved values.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::frame::Opcode::from_u8(0xA), Some(straumr_ws::frame::Opcode::Pong));
    /// ```
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        let mut index = 0;
        while index < Self::ALL.len() {
            let opcode = Self::ALL[index];
            if opcode.as_u8() == value {
                return Some(opcode);
            }
            index += 1;
        }
        None
    }

    const ALL: [Self; 6] = [
        Self::Continuation,
        Self::Text,
        Self::Binary,
        Self::Close,
        Self::Ping,
        Self::Pong,
    ];

    pub(super) const fn kind(self) -> Kind {
        match self {
            Self::Continuation => Kind::Continue,
            Self::Text => Kind::Start(crate::engine::MessageKind::Text),
            Self::Binary => Kind::Start(crate::engine::MessageKind::Binary),
            Self::Close => Kind::Control(Control::Close),
            Self::Ping => Kind::Control(Control::Ping),
            Self::Pong => Kind::Control(Control::Pong),
        }
    }

    /// The 4-bit wire value.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::frame::Opcode::Close.as_u8(), 0x8);
    /// ```
    #[must_use]
    pub const fn as_u8(&self) -> u8 {
        *self as u8
    }

    /// Whether this is a control opcode (close, ping, pong).
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(!straumr_ws::frame::Opcode::Binary.is_control());
    /// ```
    #[must_use]
    pub const fn is_control(&self) -> bool {
        matches!(self.kind(), Kind::Control(_))
    }

    /// Whether this is a data opcode (text, binary, continuation).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::frame::Opcode;
    ///
    /// assert!(Opcode::Continuation.is_data() && !Opcode::Pong.is_data());
    /// ```
    #[must_use]
    pub const fn is_data(&self) -> bool {
        !self.is_control()
    }
}

/// The longest frame header: 2 bytes, an 8-byte extended length, and a
/// 4-byte masking key.
///
/// # Examples
///
/// ```
/// use straumr_ws::frame::{FrameHeader, MAX_HEADER_LEN, MAX_PAYLOAD_LEN, Opcode};
///
/// let h = FrameHeader::try_new(Opcode::Binary, straumr_ws::frame::Finality::Last, MAX_PAYLOAD_LEN).unwrap().with_mask([1, 2, 3, 4]);
/// assert_eq!(h.encoded_len(), MAX_HEADER_LEN);
/// ```
pub const MAX_HEADER_LEN: usize = header_len(MAX_PAYLOAD_LEN, true);

/// The largest control frame payload (RFC 6455 section 5.5).
///
/// # Examples
///
/// ```
/// assert_eq!(straumr_ws::frame::MAX_CONTROL_PAYLOAD, 125);
/// ```
pub const MAX_CONTROL_PAYLOAD: usize = 125;

/// Bytes left for UTF-8 after the two-byte Close code.
pub const MAX_CLOSE_REASON: usize = MAX_CONTROL_PAYLOAD - 2;

/// Why the raw codec could not decode a frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DecodeError {
    /// Reserved opcode.
    ReservedOpcode,
    /// Non-final control frame.
    FragmentedControl,
    /// Control payload over 125 bytes.
    ControlTooLong,
    /// Nonminimal or out-of-range payload length.
    InvalidLength,
}
impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::ReservedOpcode => "reserved opcode",
            Self::FragmentedControl => "non-final control frame",
            Self::ControlTooLong => "control payload over 125 bytes",
            Self::InvalidLength => "nonminimal or out-of-range payload length",
        })
    }
}
impl std::error::Error for DecodeError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for DecodeError {}
/// Why the raw codec could not encode a frame header.
///
/// ```compile_fail
/// straumr_ws::frame::EncodeError::ControlTooLong.close_code();
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EncodeError {
    /// More than three reserved bits.
    ReservedBits,
    /// Non-final control frame.
    FragmentedControl,
    /// Control payload over 125 bytes.
    ControlTooLong,
    /// Out-of-range payload length.
    InvalidLength,
    /// Buffer shorter than the header.
    HeaderBufferShort,
}
impl core::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::ReservedBits => "more than three reserved bits",
            Self::FragmentedControl => "non-final control frame",
            Self::ControlTooLong => "control payload over 125 bytes",
            Self::InvalidLength => "out-of-range payload length",
            Self::HeaderBufferShort => "buffer shorter than the header",
        })
    }
}
impl std::error::Error for EncodeError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for EncodeError {}

/// A borrowed Ping or Pong payload within the control frame limit.
///
/// # Examples
///
/// ```
/// use straumr_ws::frame::ControlRef;
/// assert_eq!(ControlRef::new(b"hi")?.as_ref(), b"hi");
/// # Ok::<(),straumr_ws::InvalidControl>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ControlRef<'a>(&'a [u8]);
impl<'a> ControlRef<'a> {
    /// Encode a previously checked Close into one control payload.
    pub(super) fn close(
        frame: Option<crate::engine::CloseFrame<'_>>,
        payload: &'a mut [u8; MAX_CONTROL_PAYLOAD],
    ) -> Self {
        let Some(frame) = frame else { return Self(&[]) };
        payload[..2].copy_from_slice(&frame.code().as_u16().to_be_bytes());
        let reason = frame.reason().as_bytes();
        let end = 2 + reason.len();
        payload[2..end].copy_from_slice(reason);
        Self(&payload[..end])
    }

    /// Check the length without copying.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidControl::ControlTooLong`] for more than 125 bytes.
    ///
    /// # Examples
    ///
    /// See [`ControlRef`].
    pub fn new(bytes: &'a [u8]) -> Result<Self, InvalidControl> {
        if bytes.len() > MAX_CONTROL_PAYLOAD {
            return Err(InvalidControl::ControlTooLong);
        }
        Ok(Self(bytes))
    }
}
impl core::ops::Deref for ControlRef<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.0
    }
}
impl AsRef<[u8]> for ControlRef<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}
impl core::fmt::Debug for ControlRef<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(&straumr_http_core::Hidden(self.0), f)
    }
}

/// Owned Ping or Pong bytes, bounded by [`MAX_CONTROL_PAYLOAD`].
/// The payload is immutable so it stays valid after construction.
///
/// # Examples
///
/// ```
/// use straumr_ws::{Message, frame::ControlPayload};
///
/// let ping = Message::Ping(ControlPayload::new(b"hi")?);
/// assert!(ControlPayload::new(&[0; 126]).is_err());
/// # Ok::<(), straumr_ws::ValueError>(())
/// ```
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ControlPayload(Box<[u8]>);

impl core::fmt::Debug for ControlPayload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(&straumr_http_core::Hidden(&self.0), f)
    }
}

impl ControlPayload {
    /// Copies a payload after checking its wire length.
    ///
    /// # Errors
    ///
    /// Returns [`ValueError::Invalid`] with [`InvalidControl::ControlTooLong`]
    /// for more than 125 bytes.
    ///
    /// # Examples
    ///
    /// See [`ControlPayload`].
    pub fn new(bytes: &[u8]) -> Result<Self, ValueError> {
        Self::try_from(ControlRef::new(bytes)?).map_err(Into::into)
    }
}

impl TryFrom<ControlRef<'_>> for ControlPayload {
    type Error = crate::memory::AllocationFailed;
    fn try_from(control: ControlRef<'_>) -> Result<Self, Self::Error> {
        let bytes = control.as_ref();
        // At most MAX_CONTROL_PAYLOAD bytes.
        crate::memory::copy(bytes).map(|own| Self(own.into_boxed_slice()))
    }
}

impl AsRef<[u8]> for ControlPayload {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// The largest payload length a header can carry: the most significant bit
/// of the 64-bit length must be 0 (RFC 6455 section 5.2).
///
/// # Examples
///
/// ```
/// assert_eq!(straumr_ws::frame::MAX_PAYLOAD_LEN, (1 << 63) - 1);
/// ```
pub const MAX_PAYLOAD_LEN: u64 = i64::MAX as u64;

use crate::engine::masks::MaskKey;

/// Whether a data fragment ends its message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Finality {
    /// More fragments follow.
    More,
    /// The last or only fragment.
    Last,
}

impl From<bool> for Finality {
    fn from(fin: bool) -> Self {
        if fin { Self::Last } else { Self::More }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) enum Fragment {
    Start(crate::engine::MessageKind),
    #[default]
    Continue,
}

/// A frame header.
///
/// [`decode`](FrameHeader::decode) enforces every rule that holds whatever
/// the endpoint's role: reserved opcodes, control frames that are
/// fragmented or longer than 125 bytes, and payload lengths that are not
/// minimally encoded or exceed 2^63 - 1. Rules that depend on the role or
/// the negotiation (masking direction, RSV bits) are enforced by
/// [`Connection`](crate::Connection).
///
/// # Examples
///
/// ```
/// use straumr_ws::frame::{FrameHeader, Opcode};
///
/// let header = FrameHeader::try_new(Opcode::Text, straumr_ws::frame::Finality::Last, 5).unwrap().with_mask([1, 2, 3, 4]);
/// let mut wire = Vec::new();
/// header.encode(&mut wire);
/// assert_eq!(wire, [0x81, 0x85, 1, 2, 3, 4]);
///
/// let (decoded, len) = FrameHeader::decode(&wire).unwrap().unwrap();
/// assert_eq!(decoded, header);
/// assert!(decoded.is_final());
/// assert_eq!(decoded.opcode(), Opcode::Text);
/// assert_eq!(decoded.rsv(), 0);
/// assert_eq!(decoded.payload_len(), 5);
/// assert_eq!(decoded.mask(), Some([1, 2, 3, 4]));
/// let mut buf = [0; straumr_ws::frame::MAX_HEADER_LEN];
/// assert_eq!(decoded.encode_header_into(&mut buf), wire);
/// assert_eq!(len, 6);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameHeader {
    fin: Finality,
    rsv: u8,
    opcode: Opcode,
    mask: Option<MaskKey>,
    payload_len: u64,
}

const SHORT: u8 = 126;
const LONG: u8 = 127;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Length {
    Inline(u8),
    Short,
    Long,
}

impl Length {
    const fn canonical(n: u64) -> Self {
        if n <= MAX_CONTROL_PAYLOAD as u64 {
            Self::Inline(n.to_be_bytes()[7])
        } else if n <= u16::MAX as u64 {
            Self::Short
        } else {
            Self::Long
        }
    }
    const fn marker(self) -> u8 {
        match self {
            Self::Inline(n) => n,
            Self::Short => SHORT,
            Self::Long => LONG,
        }
    }
    const fn width(self) -> usize {
        match self {
            Self::Inline(_) => 0,
            Self::Short => 2,
            Self::Long => 8,
        }
    }
}

/// Width of the shortest encoding, including the optional masking key.
pub(super) const fn header_len(len: u64, masked: bool) -> usize {
    2 + Length::canonical(len).width() + if masked { 4 } else { 0 }
}

/// The side sending a frame determines whether its length includes a mask.
pub(super) const fn masks(role: crate::model::Role) -> bool {
    matches!(role, crate::model::Role::Client)
}

pub(super) struct CheckedHeader {
    pub fin: Finality,
    pub kind: Kind,
    pub mask: Option<MaskKey>,
    pub payload_len: u64,
}
impl CheckedHeader {
    /// Keep inspection independent of negotiated extensions. Only the
    /// connection requires zero reserved bits and a particular direction.
    pub(super) fn decode(
        bytes: &[u8],
        role: crate::model::Role,
        limits: &crate::engine::Limits,
    ) -> Result<Option<(Self, usize)>, WsError> {
        // Two bytes suffice to reject reserved opcodes, fragmented controls and
        // control frames with extended lengths. FrameHeader waits for the whole
        // header (including any mask key, at most 14 bytes in all) to check length
        // encoding. We then check reserved bits, masking direction and frame size.
        // The connection's message timeout, when enabled, bounds that wait.
        let Some((raw, n)) = FrameHeader::decode(bytes).map_err(|error| match error {
            DecodeError::ReservedOpcode => WsError::ReservedOpcode,
            DecodeError::FragmentedControl => WsError::FragmentedControl,
            DecodeError::ControlTooLong => WsError::ControlTooLong,
            DecodeError::InvalidLength => WsError::InvalidLength,
        })?
        else {
            return Ok(None);
        };
        if raw.rsv != 0 {
            return Err(WsError::ReservedBits);
        }
        if raw.mask.is_some() == masks(role) {
            return Err(if raw.mask.is_some() {
                WsError::MaskedFrame
            } else {
                WsError::UnmaskedFrame
            });
        }
        if !limits.accepts_frame(raw.payload_len) {
            return Err(WsError::FrameTooLarge);
        }
        Ok(Some((
            Self {
                fin: raw.fin,
                kind: raw.opcode.kind(),
                mask: raw.mask,
                payload_len: raw.payload_len,
            },
            n,
        )))
    }
}

impl Control {
    pub(super) const fn opcode(self) -> Opcode {
        match self {
            Self::Close => Opcode::Close,
            Self::Ping => Opcode::Ping,
            Self::Pong => Opcode::Pong,
        }
    }
}

/// The body supplies the wire length both for prepared and queued frames.
#[derive(Clone, Copy)]
pub(super) struct Piece<'a> {
    opcode: Opcode,
    fin: Finality,
    pub(super) body: &'a [u8],
}
impl<'a> Piece<'a> {
    pub(super) fn control(control: Control, bytes: ControlRef<'a>) -> Self {
        Self {
            opcode: control.opcode(),
            fin: Finality::Last,
            body: bytes.0,
        }
    }
    pub(super) fn header(&self, mask: Option<MaskKey>) -> FrameHeader {
        let mut h = FrameHeader::try_new(self.opcode, self.fin, self.body.len() as u64)
            .expect("bounded piece");
        h.mask = mask;
        h
    }
}

/// Chunks supplies both the admission count and the actual boundaries.
/// An empty message still needs exactly one header.
pub(super) struct Fragments<'a> {
    chunks: core::slice::Chunks<'a, u8>,
    empty: bool,
    len: usize,
    max: usize,
    first: Fragment,
    fin: Finality,
}
impl<'a> Fragments<'a> {
    pub(super) fn new(
        first: Fragment,
        fin: Finality,
        data: &'a [u8],
        max: core::num::NonZeroU64,
    ) -> Self {
        let max = usize::try_from(max.get()).unwrap_or(usize::MAX);
        Self {
            chunks: data.chunks(max),
            empty: data.is_empty(),
            len: data.len(),
            max,
            first,
            fin,
        }
    }
    pub(super) fn largest_frame(&self) -> u64 {
        self.len.min(self.max) as u64
    }
    pub(super) fn encoded_len(&self, masked: bool) -> usize {
        let Some(preceding) = (self.chunks.len() + usize::from(self.empty)).checked_sub(1) else {
            return 0;
        };
        let last = self.len - preceding * self.max;
        self.len
            .saturating_add(preceding.saturating_mul(header_len(self.max as u64, masked)))
            .saturating_add(header_len(last as u64, masked))
    }
}
impl<'a> Iterator for Fragments<'a> {
    type Item = Piece<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        let body: &[u8] = if core::mem::take(&mut self.empty) {
            &[]
        } else {
            self.chunks.next()?
        };
        self.len -= body.len();
        let opcode = match core::mem::take(&mut self.first) {
            Fragment::Continue => Opcode::Continuation,
            Fragment::Start(crate::engine::MessageKind::Text) => Opcode::Text,
            Fragment::Start(crate::engine::MessageKind::Binary) => Opcode::Binary,
        };
        Some(Piece {
            body,
            opcode,
            fin: if self.chunks.len() == 0 {
                self.fin
            } else {
                Finality::More
            },
        })
    }
}

// Control frames cannot use an extended length. Check the seven-bit
// indicator directly when reading, even before a mask or length arrives.
enum BadControl {
    Fragmented,
    TooLong,
}

const fn check_control(opcode: Opcode, fin: Finality, length: u64) -> Result<(), BadControl> {
    if opcode.is_control() {
        if matches!(fin, Finality::More) {
            return Err(BadControl::Fragmented);
        }
        if length > MAX_CONTROL_PAYLOAD as u64 {
            return Err(BadControl::TooLong);
        }
    }
    Ok(())
}

impl FrameHeader {
    /// A header with no RSV bits and no mask.
    ///
    /// # Errors
    ///
    /// Rejects fragmented or oversized controls and lengths above 2^63 - 1.
    ///
    /// # Examples
    ///
    /// See [`FrameHeader`].
    pub const fn try_new(
        opcode: Opcode,
        fin: Finality,
        payload_len: u64,
    ) -> Result<Self, EncodeError> {
        if let Err(error) = check_control(opcode, fin, payload_len) {
            return Err(match error {
                BadControl::Fragmented => EncodeError::FragmentedControl,
                BadControl::TooLong => EncodeError::ControlTooLong,
            });
        }
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(EncodeError::InvalidLength);
        }
        Ok(Self {
            fin,
            rsv: 0,
            opcode,
            mask: None,
            payload_len,
        })
    }

    /// Whether this frame ends its message.
    ///
    /// # Examples
    ///
    /// See [`FrameHeader`].
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(self.fin, Finality::Last)
    }

    /// The frame opcode.
    ///
    /// # Examples
    ///
    /// See [`FrameHeader`].
    #[must_use]
    pub const fn opcode(self) -> Opcode {
        self.opcode
    }

    /// The three reserved bits.
    ///
    /// # Examples
    ///
    /// See [`FrameHeader`].
    #[must_use]
    pub const fn rsv(self) -> u8 {
        self.rsv
    }

    /// The payload length in bytes.
    ///
    /// # Examples
    ///
    /// See [`FrameHeader`].
    #[must_use]
    pub const fn payload_len(self) -> u64 {
        self.payload_len
    }

    /// Expose the four wire bytes for unmasking.
    ///
    /// # Examples
    ///
    /// See [`FrameHeader`].
    #[must_use]
    pub fn mask(self) -> Option<[u8; 4]> {
        self.mask.map(|key| key.0)
    }

    /// Sets the masking key.
    ///
    /// # Examples
    ///
    /// ```
    /// let h = straumr_ws::frame::FrameHeader::try_new(straumr_ws::frame::Opcode::Text, straumr_ws::frame::Finality::Last, 0).unwrap().with_mask([9; 4]);
    /// assert_eq!(h.mask(), Some([9; 4]));
    /// ```
    #[must_use]
    pub const fn with_mask(mut self, key: [u8; 4]) -> Self {
        self.mask = Some(MaskKey(key));
        self
    }

    /// Sets the RSV1-3 bits (the low three bits of `rsv`), for an extension
    /// that defines them. The raw encoder can build extension test vectors.
    /// The connection negotiates no extensions and rejects reserved bits.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::ReservedBits`] above seven.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::frame::{FrameHeader, Opcode, Finality};
    /// let mut out = Vec::new();
    /// FrameHeader::try_new(Opcode::Text, Finality::Last, 0)?.try_with_rsv(4)?.encode(&mut out);
    /// assert_eq!(out, [0xc1, 0]);
    /// # Ok::<(), straumr_ws::frame::EncodeError>(())
    /// ```
    pub const fn try_with_rsv(mut self, rsv: u8) -> Result<Self, EncodeError> {
        if rsv > 7 {
            return Err(EncodeError::ReservedBits);
        }
        self.rsv = rsv;
        Ok(self)
    }

    /// Decodes a header from the start of `bytes`: `Ok(None)` if more bytes
    /// are needed, otherwise the header and its length in bytes (2 to 14).
    ///
    /// # Errors
    ///
    /// [`DecodeError::ReservedOpcode`], [`DecodeError::FragmentedControl`],
    /// [`DecodeError::ControlTooLong`], [`DecodeError::InvalidLength`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{frame::{FrameHeader, DecodeError}};
    ///
    /// assert_eq!(FrameHeader::decode(&[0x81]), Ok(None));
    /// // A 2-byte length used for a 5-byte payload.
    /// assert_eq!(FrameHeader::decode(&[0x82, 126, 0, 5]), Err(DecodeError::InvalidLength));
    /// ```
    pub fn decode(bytes: &[u8]) -> Result<Option<(Self, usize)>, DecodeError> {
        let [b0, b1, ..] = *bytes else {
            return Ok(None);
        };
        let opcode = Opcode::from_u8(b0 & 0x0f).ok_or(DecodeError::ReservedOpcode)?;
        let fin = b0 & 0x80 != 0;
        let masked = b1 & 0x80 != 0;
        let len7 = b1 & 0x7f;
        check_control(opcode, fin.into(), u64::from(len7)).map_err(|error| match error {
            BadControl::Fragmented => DecodeError::FragmentedControl,
            BadControl::TooLong => DecodeError::ControlTooLong,
        })?;
        let form = match len7 {
            SHORT => Length::Short,
            LONG => Length::Long,
            n => Length::Inline(n),
        };
        let ext = form.width();
        let total = 2 + ext + if masked { 4 } else { 0 };
        let Some(header) = bytes.get(..total) else {
            return Ok(None);
        };
        let payload_len = match form {
            Length::Inline(n) => u64::from(n),
            Length::Short | Length::Long => {
                let mut be = [0u8; 8];
                be[8 - ext..].copy_from_slice(&header[2..2 + ext]);
                u64::from_be_bytes(be)
            }
        };
        if payload_len > MAX_PAYLOAD_LEN || Length::canonical(payload_len) != form {
            return Err(DecodeError::InvalidLength);
        }
        let mask = masked.then(|| {
            let k = &header[2 + ext..total];
            MaskKey([k[0], k[1], k[2], k[3]])
        });
        Ok(Some((
            Self {
                fin: fin.into(),
                rsv: (b0 >> 4) & 0x07,
                opcode,
                mask,
                payload_len,
            },
            total,
        )))
    }

    /// The encoded header length in bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::frame::{FrameHeader, Opcode};
    /// assert_eq!(FrameHeader::try_new(Opcode::Binary, straumr_ws::frame::Finality::Last, 126).unwrap().encoded_len(), 4);
    /// assert_eq!(FrameHeader::try_new(Opcode::Binary, straumr_ws::frame::Finality::Last, 65_536).unwrap().encoded_len(), 10);
    /// ```
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        header_len(self.payload_len, self.mask.is_some())
    }

    /// Appends the validated header with the shortest length encoding.
    ///
    /// # Examples
    ///
    /// See [`FrameHeader`].
    pub fn encode(&self, out: &mut Vec<u8>) {
        // configured: one header, for the caller's own buffer
        out.extend_from_slice(self.encode_header_into(&mut [0; MAX_HEADER_LEN]));
    }

    /// Encodes the header into the front of `out`, with no allocation, and
    /// returns its length. `out` needs at least
    /// [`encoded_len`](Self::encoded_len) bytes ([`MAX_HEADER_LEN`] always
    /// suffices).
    ///
    /// # Errors
    ///
    /// [`EncodeError::HeaderBufferShort`] when `out`
    /// is too short. Nothing is written on error.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::frame::{FrameHeader, MAX_HEADER_LEN, Opcode};
    ///
    /// let mut buf = [0u8; MAX_HEADER_LEN];
    /// let n = FrameHeader::try_new(Opcode::Text, straumr_ws::frame::Finality::Last, 5).unwrap().encode_to_slice(&mut buf)?;
    /// assert_eq!(&buf[..n], [0x81, 0x05]);
    /// assert!(FrameHeader::try_new(Opcode::Text, straumr_ws::frame::Finality::Last, 500).unwrap().encode_to_slice(&mut buf[..3]).is_err());
    /// # Ok::<(), straumr_ws::frame::EncodeError>(())
    /// ```
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut header = [0u8; MAX_HEADER_LEN];
        let header = self.encode_header_into(&mut header);
        let Some(out) = out.get_mut(..header.len()) else {
            return Err(EncodeError::HeaderBufferShort);
        };
        out.copy_from_slice(header);
        Ok(header.len())
    }

    /// Write a validated header. The connection constructs only valid
    /// headers and can write straight into its stack buffer. Returns what was
    /// written.
    ///
    /// # Examples
    ///
    /// See [`FrameHeader`].
    pub fn encode_header_into<'h>(&self, header: &'h mut [u8; MAX_HEADER_LEN]) -> &'h [u8] {
        header[0] = (u8::from(self.is_final()) << 7) | (self.rsv << 4) | self.opcode.as_u8();
        let mask_bit = if self.mask.is_some() { 0x80 } else { 0 };
        let form = Length::canonical(self.payload_len);
        let at = 2 + form.width();
        header[1] = mask_bit | form.marker();
        header[2..at].copy_from_slice(&self.payload_len.to_be_bytes()[8 - form.width()..]);
        let end = if let Some(key) = self.mask {
            header[at..at + 4].copy_from_slice(&key.0);
            at + 4
        } else {
            at
        };
        &header[..end]
    }
}

/// XORs `data` with the masking `key` (RFC 6455 section 5.3), as if `data`
/// began `offset` bytes into the payload. Masking and unmasking are the same
/// operation, and a payload may be processed in pieces by passing each
/// piece's offset. Any `offset` is accepted; only its value modulo 4
/// matters.
///
/// # Examples
///
/// ```
/// use straumr_ws::frame::apply_mask;
///
/// let key = [0x37, 0xfa, 0x21, 0x3d];
/// let mut data = *b"Hello";
/// apply_mask(&mut data, key, 0);
/// assert_eq!(data, [0x7f, 0x9f, 0x4d, 0x51, 0x58]); // RFC 6455 section 5.7
/// apply_mask(&mut data[..2], key, 0);
/// apply_mask(&mut data[2..], key, 2);
/// assert_eq!(&data, b"Hello");
/// ```
#[inline]
pub fn apply_mask(data: &mut [u8], key: [u8; 4], offset: usize) {
    // Only the offset's position within the 4-byte key matters; reducing it
    // first keeps any offset (a 64-bit stream position) overflow-free.
    let phase = offset % 4;
    let mut rotated = [0u8; 8];
    for (i, b) in rotated.iter_mut().enumerate() {
        *b = key[(phase + i) % 4];
    }
    // Eight bytes at a time; the rotated key repeats every four bytes, so
    // after whole words the remainder starts at key position 0 again.
    let word = u64::from_ne_bytes(rotated);
    let (chunks, rest) = data.as_chunks_mut::<8>();
    for chunk in chunks {
        *chunk = (u64::from_ne_bytes(*chunk) ^ word).to_ne_bytes();
    }
    for (i, b) in rest.iter_mut().enumerate() {
        *b ^= rotated[i % 4];
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_fragment_admission_matches_every_encoded_piece() {
        let bytes = [0; 257];
        for max in [125, 126, 256] {
            for n in [0, 1, 124, 125, 126, 250, 256, 257] {
                for mask in [None, Some(MaskKey([1; 4]))] {
                    let pieces = super::Fragments::new(
                        Fragment::Start(crate::engine::MessageKind::Binary),
                        Finality::Last,
                        &bytes[..n],
                        core::num::NonZeroU64::new(max).unwrap(),
                    );
                    let admitted = pieces.encoded_len(mask.is_some());
                    let mut actual = 0;
                    let mut finals = 0;
                    for piece in pieces {
                        let h = piece.header(mask);
                        actual += h.encoded_len() + piece.body.len();
                        finals += usize::from(h.is_final());
                    }
                    assert_eq!(finals, 1);
                    assert_eq!(admitted, actual);
                }
            }
        }
    }

    use super::*;

    #[test]
    fn header_debug_hides_the_key() {
        let header = FrameHeader::try_new(Opcode::Text, Finality::Last, 5).unwrap();
        let a = header.with_mask([11; 4]);
        let b = header.with_mask([22; 4]);
        assert_eq!(format!("{a:?} {a:#?}"), format!("{b:?} {b:#?}"));
        assert_ne!(format!("{header:?}"), format!("{a:?}"));
    }

    #[test]
    fn test_every_opcode_byte() {
        for byte in 0..=255 {
            let parsed = Opcode::from_u8(byte);
            assert_eq!(parsed.is_some(), matches!(byte, 0..=2 | 8..=10));
            if let Some(code) = parsed {
                let literal = match code {
                    Opcode::Continuation => 0,
                    Opcode::Text => 1,
                    Opcode::Binary => 2,
                    Opcode::Close => 8,
                    Opcode::Ping => 9,
                    Opcode::Pong => 10,
                };
                assert_eq!(byte, literal);
                assert_eq!(code.as_u8(), byte);
                assert_eq!(code.is_control(), byte >= 8);
            }
        }
    }

    #[test]
    fn length_prefix_changes_at_the_wire_boundaries() {
        for (length, expected) in [
            (125, &[0x82, 125][..]),
            (126, &[0x82, 126, 0, 126]),
            (65535, &[0x82, 126, 255, 255]),
            (65536, &[0x82, 127, 0, 0, 0, 0, 0, 1, 0, 0]),
            (
                i64::MAX as u64,
                &[0x82, 127, 127, 255, 255, 255, 255, 255, 255, 255],
            ),
        ] {
            let mut out = Vec::new();
            let header = FrameHeader::try_new(Opcode::Binary, Finality::Last, length).unwrap();
            header.encode(&mut out);
            assert_eq!(out, expected);
            assert_eq!(
                FrameHeader::decode(expected)
                    .unwrap()
                    .unwrap()
                    .0
                    .payload_len,
                length
            );
        }
    }

    #[test]
    fn test_frame_rfc6455_section_5_7_examples_match() {
        // Unmasked "Hello".
        let (h, n) = FrameHeader::decode(&[0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f])
            .unwrap()
            .unwrap();
        assert_eq!(
            (h.is_final(), h.opcode, h.payload_len, h.mask, n),
            (true, Opcode::Text, 5, None, 2)
        );
        // Fragmented unmasked "Hel" + "lo".
        let (h, _) = FrameHeader::decode(&[0x01, 0x03]).unwrap().unwrap();
        assert_eq!((h.is_final(), h.opcode), (false, Opcode::Text));
        let (h, _) = FrameHeader::decode(&[0x80, 0x02]).unwrap().unwrap();
        assert_eq!((h.is_final(), h.opcode), (true, Opcode::Continuation));
        // 256-byte and 64 KiB binary messages.
        let (h, n) = FrameHeader::decode(&[0x82, 0x7E, 0x01, 0x00])
            .unwrap()
            .unwrap();
        assert_eq!((h.payload_len, n), (256, 4));
        let (h, n) = FrameHeader::decode(&[0x82, 0x7F, 0, 0, 0, 0, 0, 1, 0, 0])
            .unwrap()
            .unwrap();
        assert_eq!((h.payload_len, n), (65_536, 10));
    }

    #[test]
    fn test_frame_decode_invalid_headers_refused() {
        assert_eq!(
            FrameHeader::decode(&[0x83, 0x00]),
            Err(DecodeError::ReservedOpcode)
        );
        assert_eq!(
            FrameHeader::decode(&[0x8B, 0x00]),
            Err(DecodeError::ReservedOpcode)
        );
        assert_eq!(
            FrameHeader::decode(&[0x09, 0x00]),
            Err(DecodeError::FragmentedControl)
        );
        assert_eq!(
            FrameHeader::decode(&[0x89, 0x7E]),
            Err(DecodeError::ControlTooLong)
        );
        assert_eq!(
            FrameHeader::decode(&[0x82, 0x7F, 0, 0, 0, 0, 0, 0, 0xff, 0xff]),
            Err(DecodeError::InvalidLength)
        );
        assert_eq!(
            FrameHeader::decode(&[0x82, 0x7F, 0x80, 0, 0, 0, 0, 0, 0, 0]),
            Err(DecodeError::InvalidLength)
        );
        assert_eq!(FrameHeader::decode(&[0x82, 0x7E, 0x00]), Ok(None));
        assert_eq!(FrameHeader::decode(&[0x82, 0x80, 1, 2, 3]), Ok(None));
        let (h, _) = FrameHeader::decode(&[0xF1, 0x00]).unwrap().unwrap();
        assert_eq!(h.rsv, 0x7);
    }

    #[test]
    fn violations_before_and_after_the_mask_key_arrives() {
        let limits = crate::engine::Limits::new();
        let decode =
            |bytes: &[u8]| CheckedHeader::decode(bytes, crate::model::Role::Client, &limits);
        for (first, error) in [
            (0x83, WsError::ReservedOpcode),
            (0x09, WsError::FragmentedControl),
            (0x89, WsError::ControlTooLong),
        ] {
            assert!(decode(&[first]).unwrap().is_none());
            assert_eq!(decode(&[first, 0xff]).err(), Some(error));
        }
        for (first, error) in [(0xc2, WsError::ReservedBits), (0x82, WsError::MaskedFrame)] {
            let header = [first, 0xff, 0, 0, 0, 0, 0, 1, 0, 0, 1, 2, 3, 4];
            for end in 2..header.len() {
                assert!(decode(&header[..end]).unwrap().is_none());
            }
            assert_eq!(decode(&header).err(), Some(error));
        }
    }

    #[test]
    fn test_frame_encode_invalid_headers_refused() {
        use Finality::{Last, More};
        assert_eq!(
            FrameHeader::try_new(Opcode::Ping, Last, 126),
            Err(EncodeError::ControlTooLong)
        );
        assert_eq!(
            FrameHeader::try_new(Opcode::Close, More, 0),
            Err(EncodeError::FragmentedControl)
        );
        assert_eq!(
            FrameHeader::try_new(Opcode::Binary, Last, MAX_PAYLOAD_LEN + 1),
            Err(EncodeError::InvalidLength)
        );
        let h = FrameHeader::try_new(Opcode::Binary, Last, 0).unwrap();
        assert_eq!(h.try_with_rsv(8), Err(EncodeError::ReservedBits));
        let mut short = [0xaa];
        assert_eq!(
            h.encode_to_slice(&mut short),
            Err(EncodeError::HeaderBufferShort)
        );
        assert_eq!(short, [0xaa]);
    }

    #[test]
    fn test_apply_mask_any_split_matches_bytewise_reference() {
        let key = [0xde, 0xad, 0xbe, 0xef];
        for len in 0..40 {
            for offset in 0..9 {
                let mut fast: Vec<u8> = (0..u8::try_from(len).unwrap()).collect();
                let mut slow = fast.clone();
                apply_mask(&mut fast, key, offset);
                for (i, b) in slow.iter_mut().enumerate() {
                    *b ^= key[(offset + i) % 4];
                }
                assert_eq!(fast, slow, "len {len} offset {offset}");
            }
        }
    }
}
