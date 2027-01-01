//! Owned messages ([`Message`]), the kind of a data message
//! ([`MessageKind`]), and the connection's counters ([`Stats`]).

use std::{fmt, string::String, vec::Vec};

use straumr_http_core::Hidden;

use crate::engine::OwnedCloseFrame;
use crate::engine::frame::ControlPayload;

/// An owned message, as the drivers send and receive it.
/// [`Event`](crate::Event) is the borrowed, zero-copy form.
///
/// `Debug` of either shows the length of a payload or a close reason, not what
/// it says.
///
/// # Examples
///
/// ```
/// use straumr_ws::{CloseCode, Message};
///
/// assert_eq!(Message::from("hi"), Message::Text("hi".to_string()));
/// assert_eq!(Message::from(vec![1, 2]), Message::Binary(vec![1, 2]));
/// let bye = Message::Close(Some(straumr_ws::OwnedCloseFrame::new(CloseCode::NORMAL,"done").unwrap()));
/// assert!(bye.is_close());
/// ```
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub enum Message {
    /// A text message.
    Text(String),
    /// A binary message.
    Binary(Vec<u8>),
    /// A Ping, payload at most 125 bytes.
    Ping(ControlPayload),
    /// A Pong, payload at most 125 bytes.
    Pong(ControlPayload),
    /// A Close, with its status code and reason (`None`: no status code).
    Close(Option<OwnedCloseFrame>),
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f
                .debug_tuple("Text")
                .field(&Hidden(text.as_bytes()))
                .finish(),
            Self::Binary(data) => f.debug_tuple("Binary").field(&Hidden(data)).finish(),
            Self::Ping(data) => f.debug_tuple("Ping").field(data).finish(),
            Self::Pong(data) => f.debug_tuple("Pong").field(data).finish(),
            Self::Close(frame) => f.debug_tuple("Close").field(frame).finish(),
        }
    }
}

impl Message {
    /// Whether this is a text or binary message.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(straumr_ws::Message::from("x").is_data());
    /// assert!(!straumr_ws::Message::Ping(Default::default()).is_data());
    /// ```
    #[must_use]
    pub const fn is_data(&self) -> bool {
        matches!(self, Self::Text(_) | Self::Binary(_))
    }

    /// Whether this is text.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(straumr_ws::Message::text("x").is_text());
    /// ```
    #[must_use]
    pub const fn is_text(&self) -> bool {
        matches!(self, Self::Text(_))
    }

    /// A text message.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::Message;
    ///
    /// assert_eq!(Message::text("hi"), Message::Text("hi".to_owned()));
    /// assert_eq!(Message::text(String::from("hi")).as_text(), Some("hi"));
    /// ```
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text(text.into())
    }

    /// The text of a text message.
    ///
    /// # Examples
    ///
    /// See [`text`](Self::text).
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    /// Whether this is a Close.
    ///
    /// # Examples
    ///
    /// See [`Message`].
    #[must_use]
    pub const fn is_close(&self) -> bool {
        matches!(self, Self::Close(_))
    }
}

impl From<&str> for Message {
    fn from(text: &str) -> Self {
        // configured: the caller asks for a copy of its own
        Self::Text(String::from(text))
    }
}

impl From<String> for Message {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<&[u8]> for Message {
    fn from(data: &[u8]) -> Self {
        // configured: the caller asks for a copy of its own
        Self::Binary(data.to_vec())
    }
}

impl From<Vec<u8>> for Message {
    fn from(data: Vec<u8>) -> Self {
        Self::Binary(data)
    }
}

/// The kind of a data message.
///
/// # Examples
///
/// See [`Connection::detach_message`](crate::Connection::detach_message).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MessageKind {
    /// Text, valid UTF-8.
    Text,
    /// Binary.
    Binary,
}

/// A data message that is borrowed, to be encoded.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Data<'a> {
    /// Text.
    Text(&'a str),
    /// Binary.
    Binary(&'a [u8]),
}

impl fmt::Debug for Data<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple(match self {
            Self::Text(_) => "Text",
            Self::Binary(_) => "Binary",
        })
        .field(&Hidden(self.bytes()))
        .finish()
    }
}

impl<'a> Data<'a> {
    /// Which of the two it is.
    #[must_use]
    pub const fn kind(self) -> MessageKind {
        match self {
            Self::Text(_) => MessageKind::Text,
            Self::Binary(_) => MessageKind::Binary,
        }
    }

    /// The payload.
    #[must_use]
    pub const fn bytes(self) -> &'a [u8] {
        match self {
            Self::Text(text) => text.as_bytes(),
            Self::Binary(data) => data,
        }
    }
}

impl<'a> From<&'a str> for Data<'a> {
    fn from(text: &'a str) -> Self {
        Self::Text(text)
    }
}
impl<'a> From<&'a [u8]> for Data<'a> {
    fn from(data: &'a [u8]) -> Self {
        Self::Binary(data)
    }
}
impl<'a> From<&'a String> for Data<'a> {
    fn from(text: &'a String) -> Self {
        Self::Text(text)
    }
}
impl<'a> From<&'a Vec<u8>> for Data<'a> {
    fn from(data: &'a Vec<u8>) -> Self {
        Self::Binary(data)
    }
}
impl<'a, const N: usize> From<&'a [u8; N]> for Data<'a> {
    fn from(data: &'a [u8; N]) -> Self {
        Self::Binary(data)
    }
}

/// What a driver's `read_into` (blocking) or `recv_into` (Tokio) delivered.
///
/// A data message lands in the caller's buffer, which the connection keeps
/// the old allocation of for the next one: a caller that reuses one buffer
/// allocates nothing per message. Control messages come owned, as from
/// `read` and `recv`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// A data message, now in the caller's buffer. Text is valid UTF-8.
    Data(MessageKind),
    /// A received Ping.
    Ping(ControlPayload),
    /// A received Pong.
    Pong(ControlPayload),
    /// The peer's Close, possibly without a status.
    Close(Option<OwnedCloseFrame>),
}

/// A connection's counters, for metrics and rate limiting (frame floods,
/// ping floods, byte rates). Every counter saturates at `u64::MAX`.
///
/// # Examples
///
/// ```
/// let mut conn = straumr_ws::Connection::server();
/// assert_eq!(conn.feed(&[0x89, 0x80, 0, 0, 0, 0]), 6); // a masked empty Ping
/// let _ = conn.poll();
/// let stats = conn.stats();
/// assert_eq!((stats.bytes_in, stats.frames_in, stats.pings_in), (6, 1, 1));
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Stats {
    /// Bytes taken by `feed` and `commit`.
    pub bytes_in: u64,
    /// Bytes acknowledged by `advance_output`.
    pub bytes_out: u64,
    /// Frame headers parsed.
    pub frames_in: u64,
    /// Complete data messages received.
    pub messages_in: u64,
    /// Data messages queued (a fragmented one counts when it ends).
    pub messages_out: u64,
    /// Pings received.
    pub pings_in: u64,
    /// Pongs received.
    pub pongs_in: u64,
    /// Close frames received.
    pub closes_in: u64,
}

impl Stats {
    /// Data frames received (Text, Binary, and Continuation): the frames
    /// that are not Ping, Pong, or Close.
    ///
    /// With [`messages_in`](Self::messages_in) and
    /// [`pings_in`](Self::pings_in) it gives the two ratios that flag an
    /// abusive peer sooner than byte rates: fragments per message
    /// (`data_frames_in / messages_in`) and Pings per message
    /// (`pings_in / messages_in`). A browser sends one frame per message
    /// and few Pings.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_ws::Connection::server();
    /// // A masked Ping, then "hi" in two fragments.
    /// assert_eq!(conn.feed(&[0x89, 0x80, 0, 0, 0, 0]), 6);
    /// assert_eq!(conn.feed(&[0x01, 0x81, 0, 0, 0, 0, b'h', 0x80, 0x81, 0, 0, 0, 0, b'i']), 14);
    /// while !matches!(conn.poll(), Ok(straumr_ws::Event::NeedInput)) {}
    /// let stats = conn.stats();
    /// assert_eq!((stats.data_frames_in(), stats.messages_in, stats.pings_in), (2, 1, 1));
    /// ```
    #[must_use]
    pub const fn data_frames_in(&self) -> u64 {
        self.frames_in
            .saturating_sub(self.pings_in)
            .saturating_sub(self.pongs_in)
            .saturating_sub(self.closes_in)
    }
}
