//! [`PreparedMessage`]: a server message encoded once and sent to many
//! connections, one copy each.

use std::sync::Arc;

use crate::{MessageKind, frame::Fragments, limits::Limits};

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
/// # Ok::<(), straumr_ws::SendRefusal>(())
/// ```
/// Each recipient checks its output budget and refuses frames larger than
/// its [`Limits::send_frame`]. Prepare with the smallest recipient frame
/// limit to share the encoding across them all.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PreparedMessage {
    frames: Arc<Vec<u8>>,
    payload_len: usize,
    largest_frame: u64,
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
        Self::encode(MessageKind::Text, text.as_bytes(), &Limits::new())
    }

    /// A binary message, split into frames at the default send-frame size.
    ///
    /// # Examples
    ///
    /// ```
    /// let m = straumr_ws::PreparedMessage::binary(&[1, 2, 3]);
    /// assert_eq!(m.as_bytes(), [0x82, 3, 1, 2, 3]);
    /// assert_eq!((m.encoded_len(), m.payload_len()), (5, 3));
    /// ```
    #[must_use]
    pub fn binary(data: &[u8]) -> Self {
        Self::encode(MessageKind::Binary, data, &Limits::new())
    }

    /// A text message split into frames of at most `limits.send_frame()`
    /// bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Limits, PreparedMessage};
    ///
    /// let m = PreparedMessage::text_with(&"x".repeat(300), &Limits::new().try_with_send_frame(200).unwrap());
    /// assert_eq!(m.as_bytes()[0], 0x01); // text, not final
    /// ```
    #[must_use]
    pub fn text_with(text: &str, limits: &Limits) -> Self {
        Self::encode(MessageKind::Text, text.as_bytes(), limits)
    }

    /// A binary message split into frames of at most `limits.send_frame()`
    /// bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Limits, PreparedMessage};
    ///
    /// let m = PreparedMessage::binary_with(&[0; 250], &Limits::new().try_with_send_frame(125).unwrap());
    /// assert_eq!(m.encoded_len(), 2 * (2 + 125));
    /// ```
    #[must_use]
    pub fn binary_with(data: &[u8], limits: &Limits) -> Self {
        Self::encode(MessageKind::Binary, data, limits)
    }

    /// Prepare binary data under a wire byte ceiling, including fragmentation.
    ///
    /// # Errors
    ///
    /// [`crate::ValueError::TooLarge`] before allocation if too large, or
    /// [`crate::ValueError::AllocationFailed`] if the encoding cannot be reserved.
    /// The fixed-size reference counter uses the ordinary allocator.
    pub fn try_binary(
        data: &[u8],
        limits: &Limits,
        ceiling: usize,
    ) -> Result<Self, crate::ValueError> {
        Self::bounded(MessageKind::Binary, data, limits, ceiling)
    }

    /// Prepare UTF-8 text under the same ceiling as [`Self::try_binary`].
    ///
    /// # Errors
    ///
    /// As [`Self::try_binary`].
    pub fn try_text(
        text: &str,
        limits: &Limits,
        ceiling: usize,
    ) -> Result<Self, crate::ValueError> {
        Self::bounded(MessageKind::Text, text.as_bytes(), limits, ceiling)
    }

    fn encode(opcode: MessageKind, data: &[u8], limits: &Limits) -> Self {
        Self::bounded(opcode, data, limits, usize::MAX).expect("memory for prepared frames")
    }

    fn bounded(
        opcode: MessageKind,
        data: &[u8],
        limits: &Limits,
        ceiling: usize,
    ) -> Result<Self, crate::ValueError> {
        let fragments = Fragments::new(Some(opcode), true, data, limits);
        let size = fragments.encoded_len(false);
        if size > ceiling {
            return Err(crate::ValueError::TooLarge);
        }
        let largest_frame = fragments.largest_frame();
        let mut frames = Vec::new();
        // budget: caller: exact encoded size under the supplied ceiling
        frames
            .try_reserve_exact(size)
            .map_err(|_| crate::ValueError::AllocationFailed)?;
        for piece in fragments {
            let mut header = [0; crate::frame::MAX_HEADER_LEN];
            let n = piece.header(None).encode_header_into(&mut header);
            // budget: capacity
            frames.extend_from_slice(&header[..n]);
            // budget: capacity
            frames.extend_from_slice(piece.body);
        }
        Ok(Self {
            // budget: fixed: shared ownership of the already reserved buffer
            frames: Arc::new(frames),
            payload_len: data.len(),
            largest_frame,
        })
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

    pub(crate) fn largest_frame(&self) -> u64 {
        self.largest_frame
    }

    /// The encoded length in bytes, headers included.
    ///
    /// # Examples
    ///
    /// See [`binary`](Self::binary).
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.frames.len()
    }

    /// Whether the payload is empty. Its frame still has a header.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(straumr_ws::PreparedMessage::text("").is_empty());
    /// ```
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.payload_len == 0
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
