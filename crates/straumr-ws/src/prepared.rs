//! [`PreparedMessage`]: a server message encoded once and sent to many
//! connections, one copy each.

use std::sync::Arc;

use crate::{
    frame::{Fragments, Opcode},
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
/// Each recipient checks its output budget and refuses frames larger than
/// its [`Limits::send_frame`]. Prepare with the smallest recipient frame
/// limit to share the encoding across them all.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PreparedMessage {
    frames: Arc<[u8]>,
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
    /// let m = PreparedMessage::text_with(&"x".repeat(300), &Limits::new().try_with_send_frame(200).unwrap());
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
    /// let m = PreparedMessage::binary_with(&[0; 250], &Limits::new().try_with_send_frame(125).unwrap());
    /// assert_eq!(m.len(), 2 * (2 + 125));
    /// ```
    #[must_use]
    pub fn binary_with(data: &[u8], limits: &Limits) -> Self {
        Self::encode(Opcode::Binary, data, limits)
    }

    // Without memory for it this aborts, like any other allocation of the
    // caller's, and there is no fallible constructor. The encoding is the
    // caller's own object, made outside of any connection from a message that
    // the caller already holds, so no peer has a say in its size. The
    // connection reserves its own queue fallibly when it accepts these frames.
    fn encode(opcode: Opcode, data: &[u8], limits: &Limits) -> Self {
        let fragments = Fragments::new(opcode, true, data, limits);
        // budget: caller: the caller's message with its exact frame overhead
        let mut frames = Vec::with_capacity(fragments.encoded_len(false));
        for (header, piece) in fragments {
            header
                .encode(&mut frames)
                .expect("data frame payload length fits in 63 bits");
            frames.extend_from_slice(piece);
        }
        Self {
            frames: frames.into(),
            payload_len: data.len(),
            largest_frame: limits.send_frame().min(data.len() as u64),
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

    pub(crate) fn largest_frame(&self) -> u64 {
        self.largest_frame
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
