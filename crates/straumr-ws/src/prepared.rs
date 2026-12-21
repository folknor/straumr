//! [`PreparedMessage`]: a server message encoded once and sent to many
//! connections, one copy each.

use std::sync::Arc;

use crate::{
    frame::{FrameHeader, Opcode},
    limits::Limits,
};

/// A server message encoded once, as complete unmasked frames, for sending
/// to many connections with
/// [`Connection::send_prepared`](crate::Connection::send_prepared): one
/// copy per recipient and no re-encoding. Cloning it shares the encoding, so a
/// broadcast can put one clone in each recipient's queue. A client cannot use it, because a
/// client masks each frame with a fresh key.
///
/// # Examples
///
/// ```
/// use straumr_ws::{Connection, PreparedMessage};
///
/// let update = PreparedMessage::text(r#"{"jsonrpc":"2.0","method":"tick"}"#);
/// let mut subscribers = vec![Connection::server(), Connection::server()];
/// for conn in &mut subscribers {
///     conn.send_prepared(&update)?;
///     assert_eq!(conn.output(), update.as_bytes());
/// }
/// # Ok::<(), straumr_ws::WsError>(())
/// ```
/// The connection output limit applies when a message is queued on that
/// connection. The caller bounds any subscriber queues it owns.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PreparedMessage {
    frames: Arc<[u8]>,
    payload_len: usize,
}

/// Lengths only: a broadcast may carry what its recipients must not see in
/// a log.
impl core::fmt::Debug for PreparedMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedMessage")
            .field("len", &self.frames.len())
            .field("payload_len", &self.payload_len)
            .finish()
    }
}

impl PreparedMessage {
    /// A text message, split into frames at the default send-frame size.
    ///
    /// # Examples
    ///
    /// See [`PreparedMessage`].
    #[must_use]
    pub fn text(text: &str) -> Self {
        Self::encode(Opcode::Text, text.as_bytes(), &Limits::new())
    }

    /// A binary message, split into frames at the default send-frame size.
    ///
    /// # Examples
    ///
    /// ```
    /// let m = straumr_ws::PreparedMessage::binary(&[1, 2, 3]);
    /// assert_eq!(m.as_bytes(), [0x82, 3, 1, 2, 3]);
    /// assert_eq!((m.len(), m.payload_len()), (5, 3));
    /// ```
    #[must_use]
    pub fn binary(data: &[u8]) -> Self {
        Self::encode(Opcode::Binary, data, &Limits::new())
    }

    /// A text message split into frames of at most `limits.send_frame()`
    /// bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Limits, PreparedMessage};
    ///
    /// let m = PreparedMessage::text_with(&"x".repeat(300), &Limits::new().with_send_frame(200));
    /// assert_eq!(m.as_bytes()[0], 0x01); // text, not final
    /// ```
    #[must_use]
    pub fn text_with(text: &str, limits: &Limits) -> Self {
        Self::encode(Opcode::Text, text.as_bytes(), limits)
    }

    /// A binary message split into frames of at most `limits.send_frame()`
    /// bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Limits, PreparedMessage};
    ///
    /// let m = PreparedMessage::binary_with(&[0; 250], &Limits::new().with_send_frame(125));
    /// assert_eq!(m.len(), 2 * (2 + 125));
    /// ```
    #[must_use]
    pub fn binary_with(data: &[u8], limits: &Limits) -> Self {
        Self::encode(Opcode::Binary, data, limits)
    }

    fn encode(opcode: Opcode, data: &[u8], limits: &Limits) -> Self {
        let max = usize::try_from(limits.send_frame())
            .unwrap_or(usize::MAX)
            .max(1);
        let count = data.len().div_ceil(max).max(1);
        // budget: caller: the caller's message
        let mut frames = Vec::with_capacity(data.len() + count * 10);
        let mut pieces = data.chunks(max);
        for i in 0..count {
            let piece = pieces.next().unwrap_or(&[]);
            let op = if i == 0 { opcode } else { Opcode::Continuation };
            // Data frames of any length up to 2^63 - 1 encode; a slice is
            // never longer.
            FrameHeader::new(op, i + 1 == count, piece.len() as u64)
                .encode(&mut frames)
                .expect("data frame payload length fits in 63 bits");
            frames.extend_from_slice(piece);
        }
        Self {
            frames: frames.into(),
            payload_len: data.len(),
        }
    }

    /// The encoded frames.
    ///
    /// # Examples
    ///
    /// See [`PreparedMessage`].
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.frames
    }

    /// The encoded length in bytes, headers included.
    ///
    /// # Examples
    ///
    /// See [`binary`](Self::binary).
    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Whether the encoding is empty (never: an empty message is one
    /// two-byte frame).
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(!straumr_ws::PreparedMessage::text("").is_empty());
    /// ```
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// The message payload length.
    ///
    /// # Examples
    ///
    /// See [`binary`](Self::binary).
    #[must_use]
    pub fn payload_len(&self) -> usize {
        self.payload_len
    }
}
