//! The frame layer (RFC 6455 section 5.2): header decoding and encoding and
//! payload masking. [`Connection`](crate::Connection) is built on it; use it
//! directly only to build or inspect raw frames.

use std::vec::Vec;

use crate::error::{CallRefusal, WsError};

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
pub enum Opcode {
    /// 0x0: a later fragment of a fragmented message.
    Continuation,
    /// 0x1: the first (or only) frame of a UTF-8 text message.
    Text,
    /// 0x2: the first (or only) frame of a binary message.
    Binary,
    /// 0x8: begins or answers the closing handshake.
    Close,
    /// 0x9: asks the peer for a Pong.
    Ping,
    /// 0xA: answers a Ping (or is sent unsolicited as a heartbeat).
    Pong,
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
        Some(match value {
            0x0 => Self::Continuation,
            0x1 => Self::Text,
            0x2 => Self::Binary,
            0x8 => Self::Close,
            0x9 => Self::Ping,
            0xA => Self::Pong,
            _ => return None,
        })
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
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xA,
        }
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
        matches!(self, Self::Close | Self::Ping | Self::Pong)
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
/// let h = FrameHeader::new(Opcode::Binary, true, MAX_PAYLOAD_LEN).with_mask([1, 2, 3, 4]);
/// assert_eq!(h.encoded_len(), MAX_HEADER_LEN);
/// ```
pub const MAX_HEADER_LEN: usize = 14;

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
/// # Ok::<(), straumr_ws::WsError>(())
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
    /// Returns [`WsError::Refused`] with [`CallRefusal::ControlTooLong`]
    /// for more than 125 bytes.
    ///
    /// # Examples
    ///
    /// See [`ControlPayload`].
    pub fn new(bytes: &[u8]) -> Result<Self, WsError> {
        if bytes.len() > MAX_CONTROL_PAYLOAD {
            return Err(WsError::Refused(CallRefusal::ControlTooLong));
        }
        // budget: fixed: at most MAX_CONTROL_PAYLOAD bytes
        Ok(Self(bytes.into()))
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
/// let header = FrameHeader::new(Opcode::Text, true, 5).with_mask([1, 2, 3, 4]);
/// let mut wire = Vec::new();
/// header.encode(&mut wire).unwrap();
/// assert_eq!(wire, [0x81, 0x85, 1, 2, 3, 4]);
///
/// let (decoded, len) = FrameHeader::decode(&wire).unwrap().unwrap();
/// assert_eq!(decoded, header);
/// assert_eq!(len, 6);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameHeader {
    /// Whether this is the final frame of its message.
    pub fin: bool,
    /// The RSV1, RSV2, RSV3 bits (in the low three bits).
    pub rsv: u8,
    /// The opcode.
    pub opcode: Opcode,
    /// The masking key, present on every frame a client sends.
    pub mask: Option<[u8; 4]>,
    /// The payload length.
    pub payload_len: u64,
}

/// Width of the shortest encoding, including the optional masking key.
pub(crate) const fn header_len(len: u64, masked: bool) -> usize {
    const INLINE_MAX: u64 = MAX_CONTROL_PAYLOAD as u64;
    let base = match len {
        0..=INLINE_MAX => 2,
        126..=65535 => 4,
        _ => 10,
    };
    base + if masked { 4 } else { 0 }
}

/// The remaining frames of a data send. Even an empty send has one frame.
/// The caller supplies the first opcode and whether the last piece ends the
/// message, so this also represents part of an explicitly fragmented send.
pub(crate) struct Fragments<'a> {
    rest: Option<&'a [u8]>,
    max: usize,
    opcode: Opcode,
    fin: bool,
}

impl<'a> Fragments<'a> {
    pub(crate) fn new(opcode: Opcode, fin: bool, data: &'a [u8], limits: &crate::Limits) -> Self {
        Self {
            rest: Some(data),
            max: usize::try_from(limits.send_frame()).unwrap_or(usize::MAX),
            opcode,
            fin,
        }
    }

    /// Constant-time admission even for a huge send with tiny fragments.
    pub(crate) fn encoded_len(&self, masked: bool) -> usize {
        let Some(data) = self.rest else { return 0 };
        let len = data.len();
        if len <= self.max {
            return len + header_len(len as u64, masked);
        }
        let preceding = (len - 1) / self.max;
        let last = len - preceding * self.max;
        len.saturating_add(preceding.saturating_mul(header_len(self.max as u64, masked)))
            .saturating_add(header_len(last as u64, masked))
    }
}

impl<'a> Iterator for Fragments<'a> {
    type Item = (FrameHeader, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let data = self.rest.take()?;
        let (piece, rest) = data.split_at(data.len().min(self.max));
        let opcode = core::mem::replace(&mut self.opcode, Opcode::Continuation);
        if !rest.is_empty() {
            self.rest = Some(rest);
        }
        Some((
            FrameHeader::new(opcode, self.fin && rest.is_empty(), piece.len() as u64),
            piece,
        ))
    }
}

impl FrameHeader {
    /// A header with no RSV bits and no mask.
    ///
    /// # Examples
    ///
    /// ```
    /// let h = straumr_ws::frame::FrameHeader::new(straumr_ws::frame::Opcode::Ping, true, 0);
    /// assert_eq!(h.encoded_len(), 2);
    /// ```
    #[must_use]
    pub const fn new(opcode: Opcode, fin: bool, payload_len: u64) -> Self {
        Self {
            fin,
            rsv: 0,
            opcode,
            mask: None,
            payload_len,
        }
    }

    /// Sets the masking key.
    ///
    /// # Examples
    ///
    /// ```
    /// let h = straumr_ws::frame::FrameHeader::new(straumr_ws::frame::Opcode::Text, true, 0).with_mask([9; 4]);
    /// assert_eq!(h.mask, Some([9; 4]));
    /// ```
    #[must_use]
    pub const fn with_mask(mut self, key: [u8; 4]) -> Self {
        self.mask = Some(key);
        self
    }

    /// Sets the RSV1-3 bits (the low three bits of `rsv`), for an extension
    /// that defines them. The raw encoder can build extension test vectors.
    /// The connection negotiates no extensions and rejects reserved bits.
    /// A value above 7 is refused by
    /// [`encode`](Self::encode) with [`WsError::ReservedBits`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{WsError, frame::{FrameHeader, Opcode}};
    ///
    /// let mut out = Vec::new();
    /// FrameHeader::new(Opcode::Text, true, 0).with_rsv(0b100).encode(&mut out)?;
    /// assert_eq!(out, [0xC1, 0x00]); // FIN, RSV1, text
    /// assert_eq!(FrameHeader::new(Opcode::Text, true, 0).with_rsv(8).encode(&mut out), Err(WsError::ReservedBits));
    /// # Ok::<(), WsError>(())
    /// ```
    #[must_use]
    pub const fn with_rsv(mut self, rsv: u8) -> Self {
        self.rsv = rsv;
        self
    }

    /// Decodes a header from the start of `bytes`: `Ok(None)` if more bytes
    /// are needed, otherwise the header and its length in bytes (2 to 14).
    ///
    /// # Errors
    ///
    /// [`WsError::ReservedOpcode`], [`WsError::FragmentedControl`],
    /// [`WsError::ControlTooLong`], [`WsError::InvalidLength`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{frame::FrameHeader, WsError};
    ///
    /// assert_eq!(FrameHeader::decode(&[0x81]), Ok(None));
    /// // A 2-byte length used for a 5-byte payload.
    /// assert_eq!(FrameHeader::decode(&[0x82, 126, 0, 5]), Err(WsError::InvalidLength));
    /// ```
    pub fn decode(bytes: &[u8]) -> Result<Option<(Self, usize)>, WsError> {
        let [b0, b1, ..] = *bytes else {
            return Ok(None);
        };
        let opcode = Opcode::from_u8(b0 & 0x0f).ok_or(WsError::ReservedOpcode)?;
        let fin = b0 & 0x80 != 0;
        let masked = b1 & 0x80 != 0;
        let len7 = b1 & 0x7f;
        if opcode.is_control() {
            if !fin {
                return Err(WsError::FragmentedControl);
            }
            if usize::from(len7) > MAX_CONTROL_PAYLOAD {
                return Err(WsError::ControlTooLong);
            }
        }
        let ext = match len7 {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let total = 2 + ext + if masked { 4 } else { 0 };
        let Some(header) = bytes.get(..total) else {
            return Ok(None);
        };
        let payload_len = match len7 {
            126 => {
                let n = u64::from(u16::from_be_bytes([header[2], header[3]]));
                if n < 126 {
                    return Err(WsError::InvalidLength);
                }
                n
            }
            127 => {
                let mut be = [0u8; 8];
                be.copy_from_slice(&header[2..10]);
                let n = u64::from_be_bytes(be);
                if n <= u64::from(u16::MAX) || n > MAX_PAYLOAD_LEN {
                    return Err(WsError::InvalidLength);
                }
                n
            }
            n => u64::from(n),
        };
        let mask = masked.then(|| {
            let k = &header[2 + ext..total];
            [k[0], k[1], k[2], k[3]]
        });
        Ok(Some((
            Self {
                fin,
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
    /// assert_eq!(FrameHeader::new(Opcode::Binary, true, 126).encoded_len(), 4);
    /// assert_eq!(FrameHeader::new(Opcode::Binary, true, 65_536).encoded_len(), 10);
    /// ```
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        header_len(self.payload_len, self.mask.is_some())
    }

    /// Appends the header to `out`, with the payload length in its shortest
    /// encoding.
    ///
    /// # Errors
    ///
    /// The same rules [`decode`](Self::decode) enforces, so every encoded
    /// header decodes: [`WsError::FragmentedControl`] and
    /// [`WsError::Refused`] with [`CallRefusal::ControlTooLong`] for control frames,
    /// [`WsError::InvalidLength`] above 2^63 - 1, and
    /// [`WsError::ReservedBits`] when `rsv` uses more than three bits.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{frame::{FrameHeader, Opcode}, WsError};
    ///
    /// let mut out = Vec::new();
    /// FrameHeader::new(Opcode::Binary, false, 300).encode(&mut out).unwrap();
    /// assert_eq!(out, [0x02, 126, 0x01, 0x2c]);
    /// let ping = FrameHeader::new(Opcode::Ping, true, 126);
    /// let error = ping.encode(&mut out).unwrap_err();
    /// assert_eq!(error, WsError::Refused(straumr_ws::CallRefusal::ControlTooLong));
    /// ```
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), WsError> {
        let mut stack = [0u8; MAX_HEADER_LEN];
        let n = self.encode_to_slice(&mut stack)?;
        // budget: fixed: `MAX_HEADER_LEN` bytes
        out.extend_from_slice(stack.get(..n).unwrap_or(&[]));
        Ok(())
    }

    /// Encodes the header into the front of `out`, with no allocation, and
    /// returns its length. `out` needs at least
    /// [`encoded_len`](Self::encoded_len) bytes ([`MAX_HEADER_LEN`] always
    /// suffices).
    ///
    /// # Errors
    ///
    /// As [`encode`](Self::encode); [`WsError::Refused`] when `out`
    /// is too short. Nothing is written on error.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::frame::{FrameHeader, MAX_HEADER_LEN, Opcode};
    ///
    /// let mut buf = [0u8; MAX_HEADER_LEN];
    /// let n = FrameHeader::new(Opcode::Text, true, 5).encode_to_slice(&mut buf)?;
    /// assert_eq!(&buf[..n], [0x81, 0x05]);
    /// assert!(FrameHeader::new(Opcode::Text, true, 500).encode_to_slice(&mut buf[..3]).is_err());
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, WsError> {
        if self.rsv > 0x07 {
            return Err(WsError::ReservedBits);
        }
        if self.opcode.is_control() {
            if !self.fin {
                return Err(WsError::FragmentedControl);
            }
            if self.payload_len > MAX_CONTROL_PAYLOAD as u64 {
                return Err(WsError::Refused(CallRefusal::ControlTooLong));
            }
        }
        if self.payload_len > MAX_PAYLOAD_LEN {
            return Err(WsError::InvalidLength);
        }
        let len = self.encoded_len();
        let Some(out) = out.get_mut(..len) else {
            return Err(WsError::Refused(CallRefusal::HeaderBufferShort));
        };
        let mut header = [0u8; MAX_HEADER_LEN];
        self.encode_header_into(&mut header);
        out.copy_from_slice(&header[..len]);
        Ok(len)
    }

    /// Write a validated header. The connection constructs only valid
    /// headers and can write straight into its stack buffer.
    pub(crate) fn encode_header_into(&self, header: &mut [u8; MAX_HEADER_LEN]) -> usize {
        header[0] = (u8::from(self.fin) << 7) | (self.rsv << 4) | self.opcode.as_u8();
        let mask_bit = if self.mask.is_some() { 0x80 } else { 0 };
        let at = header_len(self.payload_len, false);
        let bytes = self.payload_len.to_be_bytes();
        match at {
            2 => header[1] = mask_bit | bytes[7],
            4 => {
                header[1] = mask_bit | 126;
                header[2..4].copy_from_slice(&bytes[6..]);
            }
            _ => {
                header[1] = mask_bit | 127;
                header[2..10].copy_from_slice(&bytes);
            }
        }
        if let Some(key) = self.mask {
            header[at..at + 4].copy_from_slice(&key);
            at + 4
        } else {
            at
        }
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
    use super::*;

    #[test]
    fn test_frame_rfc6455_section_5_7_examples_match() {
        // Unmasked "Hello".
        let (h, n) = FrameHeader::decode(&[0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f])
            .unwrap()
            .unwrap();
        assert_eq!(
            (h.fin, h.opcode, h.payload_len, h.mask, n),
            (true, Opcode::Text, 5, None, 2)
        );
        // Fragmented unmasked "Hel" + "lo".
        let (h, _) = FrameHeader::decode(&[0x01, 0x03]).unwrap().unwrap();
        assert_eq!((h.fin, h.opcode), (false, Opcode::Text));
        let (h, _) = FrameHeader::decode(&[0x80, 0x02]).unwrap().unwrap();
        assert_eq!((h.fin, h.opcode), (true, Opcode::Continuation));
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
            Err(WsError::ReservedOpcode)
        );
        assert_eq!(
            FrameHeader::decode(&[0x8B, 0x00]),
            Err(WsError::ReservedOpcode)
        );
        assert_eq!(
            FrameHeader::decode(&[0x09, 0x00]),
            Err(WsError::FragmentedControl)
        );
        assert_eq!(
            FrameHeader::decode(&[0x89, 0x7E]),
            Err(WsError::ControlTooLong)
        );
        assert_eq!(
            FrameHeader::decode(&[0x82, 0x7F, 0, 0, 0, 0, 0, 0, 0xff, 0xff]),
            Err(WsError::InvalidLength)
        );
        assert_eq!(
            FrameHeader::decode(&[0x82, 0x7F, 0x80, 0, 0, 0, 0, 0, 0, 0]),
            Err(WsError::InvalidLength)
        );
        assert_eq!(FrameHeader::decode(&[0x82, 0x7E, 0x00]), Ok(None));
        assert_eq!(FrameHeader::decode(&[0x82, 0x80, 1, 2, 3]), Ok(None));
        let (h, _) = FrameHeader::decode(&[0xF1, 0x00]).unwrap().unwrap();
        assert_eq!(h.rsv, 0x7);
    }

    #[test]
    fn test_frame_encode_invalid_headers_refused() {
        let mut out = Vec::new();
        let oversized = FrameHeader::new(Opcode::Ping, true, 126)
            .encode(&mut out)
            .unwrap_err();
        assert_eq!(oversized, WsError::Refused(CallRefusal::ControlTooLong));
        assert_eq!(oversized.close_code(), None);
        let mut h = FrameHeader::new(Opcode::Close, false, 0);
        assert_eq!(h.encode(&mut out), Err(WsError::FragmentedControl));
        h = FrameHeader::new(Opcode::Binary, true, MAX_PAYLOAD_LEN + 1);
        assert_eq!(h.encode(&mut out), Err(WsError::InvalidLength));
        h = FrameHeader::new(Opcode::Binary, true, 0);
        h.rsv = 8;
        assert_eq!(h.encode(&mut out), Err(WsError::ReservedBits));
        assert!(out.is_empty());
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
