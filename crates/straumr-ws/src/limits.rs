//! [`Limits`]: every size budget of a connection.

use crate::frame::MAX_CONTROL_PAYLOAD;

/// The size budgets of a connection.
///
/// | Budget | Default | Bounds |
/// |---|---|---|
/// | incoming frame payload ([`max_frame`](Self::max_frame)) | that of a message | at least 125 |
/// | incoming message, all fragments ([`max_message`](Self::max_message)) | 16 MiB | any |
/// | outgoing frame payload ([`send_frame`](Self::send_frame)) | 1 MiB | at least 125 |
/// | pending output ([`max_output`](Self::max_output)) | 32 MiB | any; [`CONTROL_HEADROOM`](Self::CONTROL_HEADROOM) extra bytes for automatic frames and the Close |
/// | input buffer ([`input_buffer`](Self::input_buffer)) | 64 KiB | 256 B to 1 MiB |
/// | Tokio send-ahead ([`send_ahead`](Self::send_ahead)) | 64 KiB | any |
/// | post-deadline Close search ([`close_search`](Self::close_search)) | 1 MiB | any |
/// | capacity kept per buffer after use ([`retain`](Self::retain)) | 64 KiB | any |
///
/// Frame and input-buffer setters clamp when called, so every constructed
/// limit already satisfies the frame and buffer invariants. A message cap
/// can be smaller than one control-frame payload. To reject invalid inputs,
/// use [`Self::try_with_max_frame`], [`Self::try_with_send_frame`], and
/// [`Self::try_with_input_buffer`]. The other setters accept their entire
/// input range.
///
/// The incoming budgets are checked from frame headers, before the payload
/// is read: a frame over the frame budget, or one that would take its
/// message over the message budget, fails the connection with close code
/// 1009. The frame budget is that of a message until it is set, because most
/// peers send a message as one frame, whatever its size. A send that would take the
/// pending output over its budget is
/// refused with [`WsError::OutputFull`](crate::WsError::OutputFull), and
/// changes nothing.
///
/// # Examples
///
/// ```
/// let limits = straumr_ws::Limits::new().with_max_frame(64 * 1024).with_max_message(1 << 20);
/// assert_eq!(limits.max_frame(), 64 * 1024);
/// assert_eq!(limits.max_message(), 1 << 20);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Limits {
    frame: Option<u64>,
    message: u64,
    /// Outgoing frame payload size, when set.
    send_frame: u64,
    output: u64,
    input: usize,
    retain: usize,
    send_ahead: usize,
    close_search: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self::new()
    }
}

impl Limits {
    /// Extra output bytes reserved for automatic frames and the Close.
    ///
    /// # Examples
    ///
    /// See [`Self::with_max_output`].
    pub const CONTROL_HEADROOM: u64 = crate::conn::CONTROL_HEADROOM;

    /// Extra bytes available to automatic frames before closing.
    pub const AUTOMATIC_HEADROOM: u64 = crate::conn::AUTOMATIC as u64;

    /// The default incoming frame budget: 16 MiB, a full default message.
    pub const DEFAULT_MAX_FRAME: u64 = Self::DEFAULT_MAX_MESSAGE;
    /// The default outgoing frame payload: 1 MiB.
    pub const DEFAULT_SEND_FRAME: u64 = 1024 * 1024;
    /// The default incoming message budget: 16 MiB.
    pub const DEFAULT_MAX_MESSAGE: u64 = 16 * 1024 * 1024;
    /// The default pending-output budget: 32 MiB, a full default message
    /// plus framing with room to spare.
    pub const DEFAULT_MAX_OUTPUT: u64 = 32 * 1024 * 1024;
    /// The default input buffer: 64 KiB.
    pub const DEFAULT_INPUT_BUFFER: usize = 64 * 1024;
    /// The default capacity kept in each buffer after use: 64 KiB.
    pub const DEFAULT_RETAIN: usize = 64 * 1024;
    /// Default queued message allowance in the Tokio driver.
    pub const DEFAULT_SEND_AHEAD: usize = 64 * 1024;
    /// Default byte budget for finding Close after the deadline.
    pub const DEFAULT_CLOSE_SEARCH: usize = 1024 * 1024;
    /// The smallest input buffer: room for a whole masked control frame and a whole header (14 bytes) with space to spare.
    pub const MIN_INPUT_BUFFER: usize = 256;
    /// The largest input buffer: 1 MiB.
    pub const MAX_INPUT_BUFFER: usize = 1024 * 1024;

    /// The defaults (see the table on [`Limits`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::Limits;
    ///
    /// assert_eq!(Limits::new(), Limits::default());
    /// assert_eq!(Limits::new().max_output(), Limits::DEFAULT_MAX_OUTPUT);
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            frame: None,
            message: Self::DEFAULT_MAX_MESSAGE,
            send_frame: Self::DEFAULT_SEND_FRAME,
            output: Self::DEFAULT_MAX_OUTPUT,
            input: Self::DEFAULT_INPUT_BUFFER,
            send_ahead: Self::DEFAULT_SEND_AHEAD,
            close_search: Self::DEFAULT_CLOSE_SEARCH,
            retain: Self::DEFAULT_RETAIN,
        }
    }

    /// Sets the largest accepted frame payload. Values below
    /// [`MAX_CONTROL_PAYLOAD`] are raised to that minimum.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Limits::new().with_max_frame(1).max_frame(), 125);
    /// ```
    #[must_use]
    pub const fn with_max_frame(mut self, bytes: u64) -> Self {
        self.frame = Some(if bytes < MAX_CONTROL_PAYLOAD as u64 {
            MAX_CONTROL_PAYLOAD as u64
        } else {
            bytes
        });
        self
    }

    /// Sets the incoming frame budget, returning `None` below 125 bytes.
    #[must_use]
    pub const fn try_with_max_frame(self, bytes: u64) -> Option<Self> {
        if bytes < MAX_CONTROL_PAYLOAD as u64 {
            return None;
        }
        Some(self.with_max_frame(bytes))
    }

    /// Sets the largest accepted message, summed over its fragments.
    /// The frame limit follows this value (minimum 125) unless explicitly
    /// set with [`with_max_frame`](Self::with_max_frame), in either order.
    ///
    /// A message within this limit still has to arrive in time: for larger ones
    /// raise [`Keepalive::with_message_timeout`](crate::Keepalive::with_message_timeout)
    /// too, whose default suits a message of the default size.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Limits::new().with_max_message(0).max_message(), 0);
    /// ```
    #[must_use]
    pub const fn with_max_message(mut self, bytes: u64) -> Self {
        self.message = bytes;
        self
    }

    /// The frame payload budget.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Limits::new().max_frame(), 16 << 20);
    /// ```
    #[must_use]
    pub const fn max_frame(&self) -> u64 {
        match self.frame {
            Some(bytes) => bytes,
            None if self.message < MAX_CONTROL_PAYLOAD as u64 => MAX_CONTROL_PAYLOAD as u64,
            None => self.message,
        }
    }

    /// The message budget.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Limits::new().max_message(), 16 << 20);
    /// ```
    #[must_use]
    pub const fn max_message(&self) -> u64 {
        self.message
    }

    /// Sets the largest outgoing frame payload, clamped to at least
    /// [`MAX_CONTROL_PAYLOAD`]. Larger
    /// messages are split into frames of this size. The default is 1 MiB.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::Limits;
    ///
    /// // Accept frames up to 16 MiB, send frames of at most 16 KiB.
    /// let limits = Limits::new().with_send_frame(16 * 1024);
    /// assert_eq!((limits.max_frame(), limits.send_frame()), (16 << 20, 16 * 1024));
    /// assert_eq!(Limits::new().with_send_frame(0).send_frame(), 125);
    /// ```
    #[must_use]
    pub const fn with_send_frame(mut self, bytes: u64) -> Self {
        self.send_frame = if bytes < MAX_CONTROL_PAYLOAD as u64 {
            MAX_CONTROL_PAYLOAD as u64
        } else {
            bytes
        };
        self
    }

    /// Sets the outgoing frame size, returning `None` below 125 bytes.
    #[must_use]
    pub const fn try_with_send_frame(self, bytes: u64) -> Option<Self> {
        if bytes < MAX_CONTROL_PAYLOAD as u64 {
            return None;
        }
        Some(self.with_send_frame(bytes))
    }

    /// The largest outgoing frame payload.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::Limits;
    ///
    /// assert_eq!(Limits::new().with_max_frame(4096).send_frame(), 1 << 20);
    /// ```
    #[must_use]
    pub const fn send_frame(&self) -> u64 {
        self.send_frame
    }

    /// Sets the pending-output budget: a send that would take the bytes
    /// waiting for the transport over it is refused with
    /// [`WsError::OutputFull`](crate::WsError::OutputFull). Frames
    /// the connection queues by itself (Pongs, keepalive Pings) and the Close
    /// may use [`CONTROL_HEADROOM`](Self::CONTROL_HEADROOM) extra bytes, so a connection whose peer stopped reading can
    /// still answer and close. `u64::MAX`
    /// lifts the budget.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Limits, WsError};
    ///
    /// let mut conn = Connection::server().with_limits(Limits::new().with_max_output(1024));
    /// conn.send_binary(&[0; 1000])?;
    /// assert_eq!(conn.send_binary(&[0; 100]), Err(WsError::OutputFull));
    /// conn.close(straumr_ws::CloseCode::GOING_AWAY, "slow reader")?; // the headroom
    /// # Ok::<(), WsError>(())
    /// ```
    #[must_use]
    pub const fn with_max_output(mut self, bytes: u64) -> Self {
        self.output = bytes;
        self
    }

    /// The pending-output budget.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Limits::new().max_output(), 32 << 20);
    /// ```
    #[must_use]
    pub const fn max_output(&self) -> u64 {
        self.output
    }

    /// Sets the input buffer capacity, clamped to 256 bytes to 1 MiB: how
    /// much input one [`feed`](crate::Connection::feed) or
    /// [`read_buf`](crate::Connection::read_buf) takes at most
    /// ([`feed_all`](crate::Connection::feed_all) holds a larger read until
    /// it is read). Smaller means less memory per connection and more calls
    /// per message.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::Limits;
    ///
    /// assert_eq!(Limits::new().with_input_buffer(16 * 1024).input_buffer(), 16 * 1024);
    /// assert_eq!(Limits::new().with_input_buffer(1).input_buffer(), Limits::MIN_INPUT_BUFFER);
    /// ```
    #[must_use]
    pub const fn with_input_buffer(mut self, bytes: usize) -> Self {
        self.input = if bytes < Self::MIN_INPUT_BUFFER {
            Self::MIN_INPUT_BUFFER
        } else if bytes > Self::MAX_INPUT_BUFFER {
            Self::MAX_INPUT_BUFFER
        } else {
            bytes
        };
        self
    }

    /// Sets the input buffer size, returning `None` outside the inclusive
    /// range [`Self::MIN_INPUT_BUFFER`] to [`Self::MAX_INPUT_BUFFER`].
    #[must_use]
    pub const fn try_with_input_buffer(self, bytes: usize) -> Option<Self> {
        if bytes < Self::MIN_INPUT_BUFFER || bytes > Self::MAX_INPUT_BUFFER {
            return None;
        }
        Some(self.with_input_buffer(bytes))
    }

    /// The input buffer capacity.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Limits::new().input_buffer(), 64 * 1024);
    /// ```
    #[must_use]
    pub const fn input_buffer(&self) -> usize {
        self.input
    }

    /// Sets the Tokio send-ahead budget. An empty queue may accept one message
    /// up to the connection output limit.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Limits::new().with_send_ahead(0).send_ahead(), 0);
    /// ```
    #[must_use]
    pub const fn with_send_ahead(mut self, bytes: usize) -> Self {
        self.send_ahead = bytes;
        self
    }

    /// The Tokio send-ahead budget.
    ///
    /// # Examples
    ///
    /// See [`Self::with_send_ahead`].
    #[must_use]
    pub const fn send_ahead(&self) -> usize {
        self.send_ahead
    }

    /// Sets the read allowance for finding a peer Close after the close deadline.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Limits::new().with_close_search(0).close_search(), 0);
    /// ```
    #[must_use]
    pub const fn with_close_search(mut self, bytes: usize) -> Self {
        self.close_search = bytes;
        self
    }

    /// The post-deadline read allowance.
    ///
    /// # Examples
    ///
    /// See [`Self::with_close_search`].
    #[must_use]
    pub const fn close_search(&self) -> usize {
        self.close_search
    }

    /// Sets the capacity each buffer keeps after use. A buffer that grew
    /// past it (a large message, a burst of output) is shrunk back once it
    /// holds nothing pending, so an idle connection does not keep its
    /// largest burst. `0` frees each buffer as soon as it empties.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Limits::new().with_retain(4096).retain(), 4096);
    /// ```
    #[must_use]
    pub const fn with_retain(mut self, bytes: usize) -> Self {
        self.retain = bytes;
        self
    }

    /// The capacity kept per buffer after use.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::Limits::new().retain(), 64 * 1024);
    /// ```
    #[must_use]
    pub const fn retain(&self) -> usize {
        self.retain
    }
}

#[cfg(test)]
mod tests {
    use super::Limits;

    #[test]
    fn checked_setters_reject_values_that_would_clamp() {
        let limits = Limits::new();
        assert_eq!(limits.try_with_max_frame(124), None);
        assert_eq!(limits.try_with_send_frame(124), None);
        assert_eq!(
            limits.try_with_input_buffer(Limits::MIN_INPUT_BUFFER - 1),
            None
        );
        assert_eq!(
            limits.try_with_input_buffer(Limits::MAX_INPUT_BUFFER + 1),
            None
        );

        assert_eq!(
            limits.try_with_max_frame(125),
            Some(limits.with_max_frame(125))
        );
        assert_eq!(
            limits.try_with_send_frame(125),
            Some(limits.with_send_frame(125))
        );
        for bytes in [Limits::MIN_INPUT_BUFFER, Limits::MAX_INPUT_BUFFER] {
            assert_eq!(
                limits.try_with_input_buffer(bytes),
                Some(limits.with_input_buffer(bytes))
            );
        }
    }
}
