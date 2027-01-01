//! [`Limits`]: every size budget of a connection.

use crate::frame::MAX_CONTROL_PAYLOAD;

/// A rejected byte budget and its inclusive bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InvalidLimit {
    /// Which budget.
    pub budget: Budget,
    /// Requested number of bytes.
    pub value: u64,
    /// Smallest accepted number of bytes.
    pub min: u64,
    /// Largest accepted number of bytes.
    pub max: u64,
}

impl core::fmt::Display for InvalidLimit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} = {} bytes, expected {}..={}",
            self.budget, self.value, self.min, self.max
        )
    }
}

impl std::error::Error for InvalidLimit
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidLimit {}

/// A byte budget that has bounds. It is written as the name of its getter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Budget {
    /// [`Limits::max_frame`].
    MaxFrame,
    /// [`Limits::send_frame`].
    SendFrame,
    /// [`Limits::input_buffer`].
    InputBuffer,
    /// [`AcceptPolicy::max_request_head`](crate::AcceptPolicy::max_request_head), and
    /// [`ClientHandshake::max_request_head`](crate::ClientHandshake::max_request_head).
    MaxRequestHead,
    /// [`ClientHandshake::max_response_head`](crate::ClientHandshake::max_response_head).
    MaxResponseHead,
}

pub(crate) enum HeadBudget {
    Request,
    Response,
}
impl HeadBudget {
    /// `bytes`, if it can be one of the two for the heads of an opening.
    pub(crate) const fn head(self, bytes: usize) -> Result<usize, InvalidLimit> {
        use crate::tuning::{HEAD_MIN, HEAD_MOST};
        if bytes < HEAD_MIN || bytes > HEAD_MOST {
            return Err(InvalidLimit {
                budget: match self {
                    Self::Request => Budget::MaxRequestHead,
                    Self::Response => Budget::MaxResponseHead,
                },
                value: bytes as u64,
                min: HEAD_MIN as u64,
                max: HEAD_MOST as u64,
            });
        }
        Ok(bytes)
    }
}

impl core::fmt::Display for Budget {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::MaxFrame => "max_frame",
            Self::SendFrame => "send_frame",
            Self::InputBuffer => "input_buffer",
            Self::MaxRequestHead => "max_request_head",
            Self::MaxResponseHead => "max_response_head",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum FrameCeiling {
    FollowMessage,
    Fixed(core::num::NonZeroU64),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct MessageBytes(u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FragmentBytes(u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct QueueBytes(u64);

/// The size budgets of a connection. Those of the HTTP heads that open it are not here: see
/// [`AcceptPolicy::try_with_max_request_head`](crate::AcceptPolicy::try_with_max_request_head) and
/// [`ClientHandshake::try_with_max_response_head`](crate::ClientHandshake::try_with_max_response_head).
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
/// | capacity kept after use, for each of input, reassembly and output ([`retain`](Self::retain)) | 64 KiB | any |
///
/// Frame and input-buffer setters return [`InvalidLimit`] outside the bounds
/// above. A message cap can be smaller than one control-frame payload.
/// The other setters accept their entire input range.
///
/// The incoming budgets are checked from frame headers, before the payload
/// is read: a frame over the frame budget, or one that would take its
/// message over the message budget, fails the connection with close code
/// 1009. The frame budget is that of a message until it is set, because most
/// peers send a message as one frame, whatever its size. A send that would take the
/// pending output over its budget is
/// refused with [`crate::SendRefusal::Busy`] or [`crate::SendRefusal::TooLarge`], and
/// changes nothing.
///
/// # Examples
///
/// ```
/// let limits = straumr_ws::Limits::new().try_with_max_frame(64 * 1024).unwrap().with_max_message(1 << 20);
/// assert_eq!(limits.max_frame(), 64 * 1024);
/// assert_eq!(limits.max_message(), 1 << 20);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Limits {
    frame: FrameCeiling,
    message: MessageBytes,
    /// Outgoing frame payload size, when set.
    send_frame: FragmentBytes,
    output: QueueBytes,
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

const _: () = assert!(Limits::DEFAULT_MAX_FRAME == Limits::new().max_frame());

const fn frame_budget(budget: Budget, bytes: u64) -> Result<(), InvalidLimit> {
    if bytes < MAX_CONTROL_PAYLOAD as u64 {
        return Err(InvalidLimit {
            budget,
            value: bytes,
            min: MAX_CONTROL_PAYLOAD as u64,
            max: u64::MAX,
        });
    }
    Ok(())
}

impl Limits {
    pub(crate) fn accepts_frame(&self, n: u64) -> bool {
        n <= self.max_frame()
    }
    pub(crate) fn accepts_message(&self, n: u64) -> bool {
        n <= self.message.0
    }
    pub(crate) fn accepts_fragment(&self, n: u64) -> bool {
        n <= self.send_frame.0
    }
    pub(crate) fn accepts_output(&self, n: u64) -> bool {
        n <= self.output.0
    }

    pub(crate) fn check_send_size(&self, size: usize) -> Result<(), crate::SendRefusal> {
        if self.accepts_output(size as u64) {
            Ok(())
        } else {
            Err(crate::SendRefusal::TooLarge {
                size,
                limit: self.max_output(),
            })
        }
    }

    /// Extra output bytes reserved for automatic frames and the Close.
    ///
    /// # Examples
    ///
    /// See [`Self::with_max_output`].
    pub const CONTROL_HEADROOM: u64 = crate::conn::CONTROL_HEADROOM;

    /// Extra bytes available to automatic frames before closing.
    pub const AUTOMATIC_HEADROOM: u64 = crate::conn::AUTOMATIC as u64;

    /// The default incoming frame budget: 16 MiB, a full default message.
    pub const DEFAULT_MAX_FRAME: u64 = Self::new().max_frame();
    /// The default outgoing frame payload: 1 MiB.
    pub const DEFAULT_SEND_FRAME: u64 = crate::tuning::DEFAULT_SEND_FRAME;
    /// The default incoming message budget: 16 MiB.
    pub const DEFAULT_MAX_MESSAGE: u64 = crate::tuning::DEFAULT_MAX_MESSAGE;
    /// The default pending-output budget: 32 MiB, a full default message
    /// plus framing with room to spare.
    pub const DEFAULT_MAX_OUTPUT: u64 = crate::tuning::DEFAULT_MAX_OUTPUT;
    /// The default input buffer: 64 KiB.
    pub const DEFAULT_INPUT_BUFFER: usize = crate::tuning::DEFAULT_INPUT_BUFFER;
    /// The default capacity kept in each buffer after use: 64 KiB.
    pub const DEFAULT_RETAIN: usize = crate::tuning::DEFAULT_RETAIN;
    /// Default queued message allowance in the Tokio driver.
    pub const DEFAULT_SEND_AHEAD: usize = crate::tuning::DEFAULT_SEND_AHEAD;
    /// Default byte budget for finding Close after the deadline.
    pub const DEFAULT_CLOSE_SEARCH: usize = crate::tuning::DEFAULT_CLOSE_SEARCH;
    /// The smallest input buffer: room for a whole masked control frame and a whole header (14 bytes) with space to spare.
    pub const MIN_INPUT_BUFFER: usize = crate::tuning::MIN_INPUT_BUFFER;
    /// The largest input buffer: 1 MiB.
    pub const MAX_INPUT_BUFFER: usize = crate::tuning::MAX_INPUT_BUFFER;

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
            frame: FrameCeiling::FollowMessage,
            message: MessageBytes(Self::DEFAULT_MAX_MESSAGE),
            send_frame: FragmentBytes(Self::DEFAULT_SEND_FRAME),
            output: QueueBytes(Self::DEFAULT_MAX_OUTPUT),
            input: Self::DEFAULT_INPUT_BUFFER,
            send_ahead: Self::DEFAULT_SEND_AHEAD,
            close_search: Self::DEFAULT_CLOSE_SEARCH,
            retain: Self::DEFAULT_RETAIN,
        }
    }

    /// Sets the largest accepted frame payload.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidLimit`] below 125 bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// let limits = straumr_ws::Limits::new().try_with_max_frame(4096).unwrap();
    /// assert_eq!(limits.max_frame(), 4096);
    /// ```
    pub const fn try_with_max_frame(mut self, bytes: u64) -> Result<Self, InvalidLimit> {
        if let Err(e) = frame_budget(Budget::MaxFrame, bytes) {
            return Err(e);
        }
        self.frame = FrameCeiling::Fixed(
            core::num::NonZeroU64::new(bytes).expect("validated positive frame limit"),
        );
        Ok(self)
    }

    /// Sets the largest accepted message, summed over its fragments.
    /// The frame limit follows this value (minimum 125) unless explicitly
    /// set with [`try_with_max_frame`](Self::try_with_max_frame), in either order.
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
        self.message = MessageBytes(bytes);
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
            FrameCeiling::Fixed(bytes) => bytes.get(),
            FrameCeiling::FollowMessage if self.message.0 < MAX_CONTROL_PAYLOAD as u64 => {
                MAX_CONTROL_PAYLOAD as u64
            }
            FrameCeiling::FollowMessage => self.message.0,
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
        self.message.0
    }

    /// Sets the largest outgoing frame payload.
    /// Larger messages are split into frames of this size.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidLimit`] below 125 bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// let limits = straumr_ws::Limits::new().try_with_send_frame(4096).unwrap();
    /// assert_eq!(limits.send_frame(), 4096);
    /// ```
    pub const fn try_with_send_frame(mut self, bytes: u64) -> Result<Self, InvalidLimit> {
        if let Err(e) = frame_budget(Budget::SendFrame, bytes) {
            return Err(e);
        }
        self.send_frame = FragmentBytes(bytes);
        Ok(self)
    }

    /// The largest outgoing frame payload.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::Limits;
    ///
    /// assert_eq!(Limits::new().try_with_max_frame(4096).unwrap().send_frame(), 1 << 20);
    /// ```
    #[must_use]
    pub const fn send_frame(&self) -> u64 {
        self.send_frame.0
    }

    /// Sets the pending-output budget: a send that would take the bytes
    /// waiting for the transport over it is refused with
    /// [`crate::SendRefusal::Busy`] or [`crate::SendRefusal::TooLarge`]. Keepalive Pings also have to fit this budget,
    /// counting all pending bytes, because they can wait for the next interval.
    /// Automatic Pongs and the Close may use [`CONTROL_HEADROOM`](Self::CONTROL_HEADROOM) extra bytes, so a connection whose peer stopped reading can
    /// still answer and close. `u64::MAX`
    /// lifts the budget.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Limits, SendRefusal};
    ///
    /// let mut conn = Connection::server().with_limits(Limits::new().with_max_output(1024));
    /// conn.send_binary(&[0; 1000])?;
    /// assert_eq!(conn.send_binary(&[0; 100]), Err(SendRefusal::Busy));
    /// conn.close(straumr_ws::CloseFrame::new(straumr_ws::CloseCode::GOING_AWAY, "slow reader")?)?; // the headroom
    /// # Ok::<(), SendRefusal>(())
    /// ```
    #[must_use]
    pub const fn with_max_output(mut self, bytes: u64) -> Self {
        self.output = QueueBytes(bytes);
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
        self.output.0
    }

    /// Sets the input buffer capacity.
    /// This bounds one [`feed`](crate::Connection::feed) or
    /// [`read_buf`](crate::Connection::read_buf). [`feed_all`](crate::Connection::feed_all)
    /// holds a larger read until consumed.
    ///
    /// The buffer begins at 4 KiB and grows up to this while reads fill it. One that
    /// has grown past [`retain`](Self::with_retain) begins anew after each message that
    /// leaves nothing unread, so raise that too for a larger buffer that is to last.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidLimit`] outside 256 bytes through 1 MiB.
    ///
    /// # Examples
    ///
    /// ```
    /// let limits = straumr_ws::Limits::new().try_with_input_buffer(4096).unwrap();
    /// assert_eq!(limits.input_buffer(), 4096);
    /// ```
    pub const fn try_with_input_buffer(mut self, bytes: usize) -> Result<Self, InvalidLimit> {
        if bytes < Self::MIN_INPUT_BUFFER || bytes > Self::MAX_INPUT_BUFFER {
            return Err(InvalidLimit {
                budget: Budget::InputBuffer,
                value: bytes as u64,
                min: Self::MIN_INPUT_BUFFER as u64,
                max: Self::MAX_INPUT_BUFFER as u64,
            });
        }
        self.input = bytes;
        Ok(self)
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

    /// Sets the pacing budget for [`crate::Connection::send_ahead`] and Tokio
    /// feed. The first caller message may use the whole output limit even
    /// with automatic replies pending. Explicit queue operations use only
    /// the hard output limit.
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

    /// The send-ahead budget.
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

    /// Sets the capacity that the input buffer, the reassembly buffer and the
    /// output buffer each keep after use. One that grew past it (a large
    /// message, a burst of output) is freed once it holds nothing pending, so
    /// an idle connection does not keep its largest burst. `0` frees each of
    /// them whenever it empties.
    ///
    /// For the output that is as soon as all of it was
    /// [written](crate::Connection::advance_output). What held a message goes with the next
    /// [`poll`](crate::Connection::poll), since the event borrows it, so poll until
    /// [`NeedInput`](crate::Event::NeedInput). The input buffer is kept between the reads of
    /// one message. A client's batch of masking keys, 1 KiB, is none of these:
    /// [`release_memory`](crate::Connection::release_memory) frees it.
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

    /// The capacity that each buffer keeps after use, see [`with_retain`](Self::with_retain).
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
    use super::{Budget, Limits};

    #[test]
    fn restricted_budgets_report_the_value_and_bounds() {
        let limits = Limits::new();
        for err in [
            limits.try_with_max_frame(124).unwrap_err(),
            limits.try_with_send_frame(124).unwrap_err(),
        ] {
            assert_eq!((err.value, err.min, err.max), (124, 125, u64::MAX));
        }
        assert_eq!(
            limits.try_with_max_frame(0).unwrap_err().budget,
            Budget::MaxFrame
        );
        assert_eq!(
            limits.try_with_send_frame(0).unwrap_err().budget,
            Budget::SendFrame
        );
        assert_eq!(limits.try_with_max_frame(125).unwrap().max_frame(), 125);
        assert_eq!(limits.try_with_send_frame(125).unwrap().send_frame(), 125);

        for bytes in [
            Limits::MIN_INPUT_BUFFER - 1,
            Limits::MAX_INPUT_BUFFER + 1,
            usize::MAX,
        ] {
            let err = limits.try_with_input_buffer(bytes).unwrap_err();
            assert_eq!(err.budget, Budget::InputBuffer);
            assert_eq!(err.value, bytes as u64);
            assert_eq!(err.min, Limits::MIN_INPUT_BUFFER as u64);
            assert_eq!(err.max, Limits::MAX_INPUT_BUFFER as u64);
        }
        for bytes in [Limits::MIN_INPUT_BUFFER, Limits::MAX_INPUT_BUFFER] {
            assert_eq!(
                limits.try_with_input_buffer(bytes).unwrap().input_buffer(),
                bytes
            );
        }
    }
}
