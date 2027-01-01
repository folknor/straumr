//! A byte budget with bounds that was set outside of them. Connections and openings have some.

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
    /// [`Limits::max_frame`](crate::Limits::max_frame).
    MaxFrame,
    /// [`Limits::send_frame`](crate::Limits::send_frame).
    SendFrame,
    /// [`Limits::input_buffer`](crate::Limits::input_buffer).
    InputBuffer,
    /// That of [`ServerOpening`](crate::ServerOpening::max_request_head), and of
    /// [`ClientHandshake`](crate::ClientHandshake::max_request_head).
    MaxRequestHead,
    /// [`ClientHandshake::max_response_head`](crate::ClientHandshake::max_response_head).
    MaxResponseHead,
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
