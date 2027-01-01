//! [`PreparedMessage`]: a server message encoded once and sent to many
//! connections, one copy each.

use std::sync::Arc;

use crate::engine::frame::{Fragments, MAX_HEADER_LEN};
use crate::engine::{Data, Limits, ValueError};
use crate::memory::{Allowance, WipedVec, no_more};

/// How a [`PreparedMessage`] may be encoded. It belongs to none of the recipients, who still hold
/// it against their own [`Limits`], so it is made of what suits them all: the smallest
/// [`send_frame`](Limits::send_frame) among them, and as much memory as one broadcast is worth.
///
/// # Examples
///
/// ```
/// use straumr_ws::{Limits, PreparationLimits};
///
/// let of_recipients = Limits::new().try_with_send_frame(4096)?;
/// let limits = PreparationLimits::from(&of_recipients).with_max_encoded(64 * 1024);
/// assert_eq!((limits.send_frame(), limits.max_encoded()), (4096, 64 * 1024));
/// # Ok::<(), straumr_ws::InvalidLimit>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreparationLimits {
    frame: core::num::NonZeroU64,
    encoded: usize,
}

/// As for a connection with these limits: what its output takes, it can be given.
impl From<&Limits> for PreparationLimits {
    fn from(limits: &Limits) -> Self {
        Self {
            frame: limits.fragment_size(),
            encoded: limits.output_capacity(),
        }
    }
}

impl Default for PreparationLimits {
    fn default() -> Self {
        Self::from(&Limits::new())
    }
}

impl PreparationLimits {
    /// Sets the most bytes of the encoded message, frame headers included.
    #[must_use]
    pub const fn with_max_encoded(mut self, bytes: usize) -> Self {
        self.encoded = bytes;
        self
    }

    /// The largest payload of one frame.
    #[must_use]
    pub const fn send_frame(&self) -> u64 {
        self.frame.get()
    }

    /// The most bytes of the encoded message.
    #[must_use]
    pub const fn max_encoded(&self) -> usize {
        self.encoded
    }
}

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
/// use straumr_ws::{Connection, PreparationLimits, PreparedMessage};
///
/// let update = PreparedMessage::new(r#"{"jsonrpc":"2.0","method":"tick"}"#, &PreparationLimits::default())?;
/// let mut subscribers = vec![Connection::server(), Connection::server()];
/// for conn in &mut subscribers {
///     conn.send_prepared(&update)?;
///     assert_eq!(conn.output(), update.as_bytes());
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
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
    /// Encodes `data`: a `&str` as text and a `&[u8]` as binary.
    ///
    /// # Errors
    ///
    /// [`ValueError::TooLarge`] over [`PreparationLimits::max_encoded`], before anything is
    /// allocated, or [`ValueError::AllocationFailed`]. The reference counter, whose size is
    /// fixed, uses the ordinary allocator.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Limits, PreparationLimits, PreparedMessage};
    ///
    /// let m = PreparedMessage::new(&[1, 2, 3], &PreparationLimits::default())?;
    /// assert_eq!(m.as_bytes(), [0x82, 3, 1, 2, 3]);
    /// assert_eq!((m.encoded_len(), m.payload_len()), (5, 3));
    ///
    /// let small = PreparationLimits::from(&Limits::new().try_with_send_frame(125)?);
    /// let m = PreparedMessage::new(&[0; 250], &small)?;
    /// assert_eq!(m.encoded_len(), 2 * (2 + 125));
    /// assert!(PreparedMessage::new(&[0; 250], &small.with_max_encoded(253)).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new<'a>(
        data: impl Into<Data<'a>>,
        limits: &PreparationLimits,
    ) -> Result<Self, ValueError> {
        let data = data.into();
        let fragments = Fragments::new(
            crate::engine::frame::Fragment::Start(data.kind()),
            crate::engine::frame::Finality::Last,
            data.bytes(),
            limits.frame,
        );
        let size = fragments.encoded_len(false);
        let allowed = Allowance::within(0, size, limits.encoded).ok_or(ValueError::TooLarge)?;
        let largest_frame = fragments.largest_frame();
        let mut frames = WipedVec::default();
        let mut room = frames.grant(allowed, no_more)?;
        for piece in fragments {
            let mut stack = [0; MAX_HEADER_LEN];
            room.add(piece.header(None).encode_header_into(&mut stack));
            room.add(piece.body);
        }
        Ok(Self {
            frames: Arc::new(frames.take()),
            payload_len: data.bytes().len(),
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

    pub(super) fn largest_frame(&self) -> u64 {
        self.largest_frame
    }

    /// The encoded length in bytes, headers included.
    ///
    /// # Examples
    ///
    /// See [`new`](Self::new).
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.frames.len()
    }

    /// Whether the payload is empty. Its frame still has a header.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{PreparationLimits, PreparedMessage};
    /// assert!(PreparedMessage::new("", &PreparationLimits::default())?.is_empty());
    /// # Ok::<(), straumr_ws::ValueError>(())
    /// ```
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.payload_len == 0
    }

    /// The message payload length.
    ///
    /// # Examples
    ///
    /// See [`new`](Self::new).
    #[must_use]
    pub fn payload_len(&self) -> usize {
        self.payload_len
    }
}
