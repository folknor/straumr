//! Close status codes (RFC 6455 section 7.4 and the IANA registry).

use core::fmt;
use straumr_http_core::Hidden;

/// A Close frame status code.
///
/// Any `u16` can be represented; [`is_sendable`](CloseCode::is_sendable)
/// says whether it may appear in a Close frame on the wire. Codes 1005,
/// 1006, and 1015 are reserved for reporting and never sent; codes below
/// 1000, 1004, 1016 to 2999, and 5000 and above are not assigned.
///
/// # Examples
///
/// ```
/// use straumr_ws::CloseCode;
///
/// assert!(CloseCode::NORMAL.is_sendable());
/// assert!(CloseCode::new(4000).is_sendable()); // private use
/// assert!(!CloseCode::NO_STATUS.is_sendable());
/// assert_eq!(CloseCode::GOING_AWAY.as_u16(), 1001);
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
    /// 1005: no status code was present (reporting only, never sent).
    pub const NO_STATUS: Self = Self(1005);
    /// 1006: the connection closed without a Close frame (reporting only).
    pub const ABNORMAL: Self = Self(1006);
    /// 1007: data inconsistent with the message type (invalid UTF-8).
    pub const INVALID_PAYLOAD: Self = Self(1007);
    /// 1008: a message violates the endpoint's policy.
    pub const POLICY_VIOLATION: Self = Self(1008);
    /// 1009: a message too big to process.
    pub const MESSAGE_TOO_BIG: Self = Self(1009);
    /// 1010: the client expected an extension the server did not negotiate.
    pub const MANDATORY_EXTENSION: Self = Self(1010);
    /// 1011: the server hit an unexpected condition.
    pub const INTERNAL_ERROR: Self = Self(1011);
    /// 1012: the service is restarting.
    pub const SERVICE_RESTART: Self = Self(1012);
    /// 1013: try again later.
    pub const TRY_AGAIN_LATER: Self = Self(1013);
    /// 1014: a gateway received an invalid response.
    pub const BAD_GATEWAY: Self = Self(1014);
    /// 1015: TLS handshake failure (reporting only, never sent).
    pub const TLS_HANDSHAKE: Self = Self(1015);

    /// Wraps any code.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::CloseCode::new(1000), straumr_ws::CloseCode::NORMAL);
    /// ```
    #[must_use]
    pub const fn new(code: u16) -> Self {
        Self(code)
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

    /// Whether the code may be sent in a Close frame: 1000 to 1003, 1007 to
    /// 1014, and 3000 to 4999.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::CloseCode;
    /// assert!(CloseCode::new(3000).is_sendable());
    /// assert!(!CloseCode::new(1004).is_sendable());
    /// assert!(!CloseCode::new(2999).is_sendable());
    /// ```
    #[must_use]
    pub const fn is_sendable(&self) -> bool {
        matches!(
            *self,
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
        ) || self.is_registered()
            || self.is_private_use()
    }

    /// Whether the code is for private use by applications (4000-4999).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::CloseCode;
    /// assert!(CloseCode::new(4001).is_private_use() && !CloseCode::new(3001).is_private_use());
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
    /// assert!(straumr_ws::CloseCode::new(3000).is_registered());
    /// ```
    #[must_use]
    pub const fn is_registered(&self) -> bool {
        matches!(self.0, 3000..=3999)
    }

    /// Whether the code only reports a condition and is never sent on the
    /// wire: 1005 (no status), 1006 (abnormal closure), 1015 (TLS failure).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::CloseCode;
    /// assert!(CloseCode::ABNORMAL.is_reporting_only() && !CloseCode::NORMAL.is_reporting_only());
    /// ```
    #[must_use]
    pub const fn is_reporting_only(&self) -> bool {
        matches!(
            *self,
            Self::NO_STATUS | Self::ABNORMAL | Self::TLS_HANDSHAKE
        )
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

/// The status code and reason of a received Close frame.
///
/// # Examples
///
/// ```
/// use straumr_ws::{CloseCode, Connection, Event};
///
/// let mut client = Connection::try_client().unwrap();
/// assert_eq!(client.feed(&[0x88, 0x05, 0x03, 0xE8, b'b', b'y', b'e']), 7);
/// match client.poll().unwrap() {
///     Event::Close(Some(frame)) => {
///         assert_eq!(frame.code(), CloseCode::NORMAL);
///         assert_eq!(frame.reason(), "bye");
///     }
///     other => panic!("{other:?}"),
/// }
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CloseFrame<'a> {
    /// The status code (always sendable: invalid codes fail the connection).
    pub(crate) code: CloseCode,
    /// The reason, validated as UTF-8 (at most 123 bytes).
    pub(crate) reason: &'a str,
}

/// The owned status and reason of a [`Message::Close`](crate::Message::Close).
/// Sending checks that the code is sendable and the reason fits in 123 bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedCloseFrame {
    /// WebSocket close status.
    pub(crate) code: CloseCode,
    /// UTF-8 reason following the status.
    pub(crate) reason: String,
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
    /// Validate a status and reason for the wire. Initiation also checks the endpoint role.
    ///
    /// # Errors
    ///
    /// Reporting-only or invalid codes and reasons longer than 123 bytes are refused.
    pub fn new(code: CloseCode, reason: &'a str) -> Result<Self, crate::WsError> {
        if !code.is_sendable() {
            return Err(crate::WsError::Refused(
                crate::CallRefusal::CloseCodeNotSendable,
            ));
        }
        if reason.len() > crate::frame::MAX_CLOSE_REASON {
            return Err(crate::WsError::Refused(crate::CallRefusal::ReasonTooLong));
        }
        Ok(Self { code, reason })
    }
    /// The validated wire status.
    #[must_use]
    pub fn code(&self) -> CloseCode {
        self.code
    }
    /// The UTF-8 reason, at most 123 bytes.
    #[must_use]
    pub fn reason(&self) -> &'a str {
        self.reason
    }
    pub(crate) fn initiate(self, role: crate::Role) -> Result<Self, crate::WsError> {
        if role == crate::Role::Server && self.code == CloseCode::MANDATORY_EXTENSION {
            return Err(crate::WsError::Refused(
                crate::CallRefusal::CloseCodeNotSendable,
            ));
        }
        Ok(self)
    }
}
impl OwnedCloseFrame {
    /// Copy a validated status and bounded reason.
    ///
    /// # Errors
    ///
    /// As [`CloseFrame::new`], or allocation failure.
    pub fn new(code: CloseCode, reason: &str) -> Result<Self, crate::WsError> {
        Self::try_from(CloseFrame::new(code, reason)?)
    }
    /// The validated status.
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
    type Error = crate::WsError;
    fn try_from(frame: CloseFrame<'_>) -> Result<Self, Self::Error> {
        // budget: fixed: a validated reason is at most 123 bytes
        let mut reason = String::new();
        reason
            .try_reserve_exact(frame.reason.len())
            .map_err(|_| crate::WsError::AllocationFailed)?;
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
    fn test_all_wire_statuses() {
        for n in 0..=u16::MAX {
            let code = CloseCode::new(n);
            assert_eq!(
                code.is_sendable(),
                matches!(n, 1000..=1003 | 1007..=1014 | 3000..=4999)
            );
            assert_eq!(code.is_reporting_only(), matches!(n, 1005 | 1006 | 1015));
        }
    }

    #[test]
    fn test_close_code_sendable_ranges_at_boundaries() {
        for (code, ok) in [
            (0, false),
            (999, false),
            (1000, true),
            (1003, true),
            (1004, false),
            (1005, false),
            (1006, false),
            (1007, true),
            (1014, true),
            (1015, false),
            (1016, false),
            (2999, false),
            (3000, true),
            (4999, true),
            (5000, false),
            (u16::MAX, false),
        ] {
            assert_eq!(CloseCode::new(code).is_sendable(), ok, "{code}");
        }
        assert_eq!(u16::from(CloseCode::NORMAL), 1000);
        assert_eq!(std::format!("{}", CloseCode::NORMAL), "1000");
    }
}

#[test]
fn test_wire_close_construction() {
    assert_eq!(
        OwnedCloseFrame::new(CloseCode::ABNORMAL, &"a".repeat(124)),
        Err(crate::WsError::Refused(
            crate::CallRefusal::CloseCodeNotSendable
        ))
    );
    assert!(OwnedCloseFrame::new(CloseCode::ABNORMAL, "").is_err());
    assert!(OwnedCloseFrame::new(CloseCode::NORMAL, &"a".repeat(124)).is_err());
    assert!(OwnedCloseFrame::new(CloseCode::NORMAL, &"a".repeat(123)).is_ok());
}
