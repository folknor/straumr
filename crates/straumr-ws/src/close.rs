//! Close status codes (RFC 6455 section 7.4 and the IANA registry).

use core::fmt;
use straumr_http_core::Hidden;

/// A status code that may appear in a Close frame on the wire: 1000 to 1003,
/// 1007 to 1014, and 3000 to 4999.
///
/// No other number can be held. 1005 (no status), 1006 (no Close at all) and
/// 1015 (TLS failure) only report a condition: this crate reports a Close
/// without a status as `None` in its place, and a failure as
/// [`WsError`](crate::WsError).
///
/// # Examples
///
/// ```
/// use straumr_ws::CloseCode;
///
/// const LOGGED_OUT: CloseCode = CloseCode::new(4000).unwrap(); // private use
///
/// assert_eq!(LOGGED_OUT.as_u16(), 4000);
/// assert_eq!(CloseCode::new(1001), Some(CloseCode::GOING_AWAY));
/// assert_eq!(CloseCode::new(1006), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CloseCode(u16);

impl CloseCode {
    /// 1000: the purpose of the connection has been fulfilled.
    pub const NORMAL: Self = Self(1000);
    /// 1001: the endpoint is going away (server shutdown, page navigation).
    pub const GOING_AWAY: Self = Self(1001);
    /// 1002: a protocol error.
    pub const PROTOCOL_ERROR: Self = Self(1002);
    /// 1003: a data type the endpoint cannot accept.
    pub const UNSUPPORTED_DATA: Self = Self(1003);
    /// 1007: data inconsistent with the message type (invalid UTF-8).
    pub const INVALID_PAYLOAD: Self = Self(1007);
    /// 1008: a message violates the endpoint's policy.
    pub const POLICY_VIOLATION: Self = Self(1008);
    /// 1009: a message too big to process.
    pub const MESSAGE_TOO_BIG: Self = Self(1009);
    /// 1010: the client expected an extension the server did not negotiate.
    /// A server may echo it but not start a Close with it.
    pub const MANDATORY_EXTENSION: Self = Self(1010);
    /// 1011: the server hit an unexpected condition.
    pub const INTERNAL_ERROR: Self = Self(1011);
    /// 1012: the service is restarting.
    pub const SERVICE_RESTART: Self = Self(1012);
    /// 1013: try again later.
    pub const TRY_AGAIN_LATER: Self = Self(1013);
    /// 1014: a gateway received an invalid response.
    pub const BAD_GATEWAY: Self = Self(1014);

    /// The code with this number, or `None` if it may not be in a Close frame.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::CloseCode;
    /// assert_eq!(CloseCode::new(1000), Some(CloseCode::NORMAL));
    /// assert!(CloseCode::new(1004).is_none() && CloseCode::new(2999).is_none());
    /// ```
    #[must_use]
    pub const fn new(code: u16) -> Option<Self> {
        let code = Self(code);
        if matches!(
            code,
            Self::NORMAL
                | Self::GOING_AWAY
                | Self::PROTOCOL_ERROR
                | Self::UNSUPPORTED_DATA
                | Self::INVALID_PAYLOAD
                | Self::POLICY_VIOLATION
                | Self::MESSAGE_TOO_BIG
                | Self::MANDATORY_EXTENSION
                | Self::INTERNAL_ERROR
                | Self::SERVICE_RESTART
                | Self::TRY_AGAIN_LATER
                | Self::BAD_GATEWAY
        ) || code.is_registered()
            || code.is_private_use()
        {
            Some(code)
        } else {
            None
        }
    }

    /// The numeric code.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::CloseCode::MESSAGE_TOO_BIG.as_u16(), 1009);
    /// ```
    #[must_use]
    pub const fn as_u16(&self) -> u16 {
        self.0
    }

    /// Whether the code is for private use by applications (4000-4999).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::CloseCode;
    /// assert!(CloseCode::new(4001).unwrap().is_private_use());
    /// assert!(!CloseCode::new(3001).unwrap().is_private_use());
    /// ```
    #[must_use]
    pub const fn is_private_use(&self) -> bool {
        matches!(self.0, 4000..=4999)
    }

    /// Whether the code is in the range registered with IANA for libraries,
    /// frameworks, and applications (3000-3999).
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(straumr_ws::CloseCode::new(3000).unwrap().is_registered());
    /// ```
    #[must_use]
    pub const fn is_registered(&self) -> bool {
        matches!(self.0, 3000..=3999)
    }
}

impl fmt::Display for CloseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl From<CloseCode> for u16 {
    fn from(code: CloseCode) -> Self {
        code.0
    }
}

/// The status code and reason of a Close frame, received or to be sent. Both
/// may be on the wire: the reason is at most 123 bytes.
///
/// A [`CloseCode`] alone converts into a frame without a reason.
///
/// # Examples
///
/// ```
/// use straumr_ws::{CloseCode, CloseFrame, Connection, Event};
///
/// let mut client = Connection::try_client().unwrap();
/// assert_eq!(client.feed(&[0x88, 0x05, 0x03, 0xE8, b'b', b'y', b'e']), 7);
/// match client.poll().unwrap() {
///     Event::Close(Some(frame)) => {
///         assert_eq!(frame, CloseFrame::new(CloseCode::NORMAL, "bye").unwrap());
///     }
///     other => panic!("{other:?}"),
/// }
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CloseFrame<'a> {
    code: CloseCode,
    reason: &'a str,
}

/// The owned status and reason of a [`Message::Close`](crate::Message::Close),
/// under the same rules as a [`CloseFrame`].
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedCloseFrame {
    code: CloseCode,
    reason: String,
}

fn debug(name: &str, code: CloseCode, reason: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct(name)
        .field("code", &code)
        .field("reason", &Hidden(reason.as_bytes()))
        .finish()
}

impl fmt::Debug for CloseFrame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug("CloseFrame", self.code, self.reason, f)
    }
}

impl fmt::Debug for OwnedCloseFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug("OwnedCloseFrame", self.code, &self.reason, f)
    }
}

impl<'a> CloseFrame<'a> {
    /// A status with a reason. Whether this end may start a Close with it
    /// depends on its role, and is checked by the call that sends it.
    ///
    /// # Errors
    ///
    /// [`InvalidControl::ReasonTooLong`](crate::InvalidControl::ReasonTooLong)
    /// for more than 123 bytes.
    pub const fn new(code: CloseCode, reason: &'a str) -> Result<Self, crate::InvalidControl> {
        if reason.len() > crate::frame::MAX_CLOSE_REASON {
            return Err(crate::InvalidControl::ReasonTooLong);
        }
        Ok(Self { code, reason })
    }
    /// The status.
    #[must_use]
    pub const fn code(&self) -> CloseCode {
        self.code
    }
    /// The UTF-8 reason, at most 123 bytes.
    #[must_use]
    pub const fn reason(&self) -> &'a str {
        self.reason
    }
}
impl From<CloseCode> for CloseFrame<'static> {
    fn from(code: CloseCode) -> Self {
        Self { code, reason: "" }
    }
}
impl<'a> From<&'a OwnedCloseFrame> for CloseFrame<'a> {
    fn from(frame: &'a OwnedCloseFrame) -> Self {
        Self {
            code: frame.code,
            reason: &frame.reason,
        }
    }
}
impl OwnedCloseFrame {
    /// Copies a status and its reason.
    ///
    /// # Errors
    ///
    /// As [`CloseFrame::new`], or allocation failure.
    pub fn new(code: CloseCode, reason: &str) -> Result<Self, crate::ValueError> {
        Self::try_from(CloseFrame::new(code, reason)?).map_err(Into::into)
    }
    /// The status.
    #[must_use]
    pub fn code(&self) -> CloseCode {
        self.code
    }
    /// The UTF-8 reason.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}
impl TryFrom<CloseFrame<'_>> for OwnedCloseFrame {
    type Error = crate::AllocationFailed;
    fn try_from(frame: CloseFrame<'_>) -> Result<Self, Self::Error> {
        // budget: fixed: a validated reason is at most 123 bytes
        let mut reason = String::new();
        reason
            .try_reserve_exact(frame.reason.len())
            .map_err(|_| crate::AllocationFailed)?;
        // budget: capacity
        reason.push_str(frame.reason);
        Ok(Self {
            code: frame.code,
            reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_codes_of_the_wire_can_be_held() {
        for n in 0..=u16::MAX {
            let on_wire = matches!(n, 1000..=1003 | 1007..=1014 | 3000..=4999);
            assert_eq!(
                CloseCode::new(n).map(|code| code.as_u16()),
                on_wire.then_some(n)
            );
        }
        assert_eq!(u16::from(CloseCode::NORMAL), 1000);
        assert_eq!(std::format!("{}", CloseCode::NORMAL), "1000");
    }

    #[test]
    fn a_frame_bounds_its_reason() {
        let (most, over) = ("a".repeat(123), "a".repeat(124));
        let code = CloseCode::NORMAL;
        assert_eq!(
            OwnedCloseFrame::new(code, &over),
            Err(crate::ValueError::Invalid(
                crate::InvalidControl::ReasonTooLong
            ))
        );
        let owned = OwnedCloseFrame::new(code, &most).unwrap();
        assert_eq!(
            CloseFrame::from(&owned),
            CloseFrame::new(code, &most).unwrap()
        );
        assert_eq!(CloseFrame::from(code), CloseFrame::new(code, "").unwrap());
    }
}
