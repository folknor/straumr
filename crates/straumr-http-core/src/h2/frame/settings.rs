//! `SETTINGS` (RFC 9113 section 6.5, RFC 8441 section 3, RFC 9218 section
//! 2.1).

use std::fmt;

use super::{
    DEFAULT_MAX_FRAME_SIZE, FlowTarget, FrameHeader, FrameType, MAX_FRAME_SIZE_LIMIT, MAX_WINDOW,
};
use crate::h2::error::FrameError;

/// A `SETTINGS` parameter identifier. Identifiers this crate does not
/// define are read and ignored, as RFC 9113 says.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::frame::SettingId;
///
/// assert_eq!(SettingId::MAX_FRAME_SIZE.value(), 0x5);
/// assert_eq!(format!("{:?}", SettingId::new(0x5)), "MAX_FRAME_SIZE");
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SettingId(u16);

codepoints! {
    SettingId {
        /// `SETTINGS_HEADER_TABLE_SIZE`: the largest HPACK dynamic table the
        /// sender's decoder keeps.
        HEADER_TABLE_SIZE = 0x1,
        /// `SETTINGS_ENABLE_PUSH`: 0 or 1.
        ENABLE_PUSH = 0x2,
        /// `SETTINGS_MAX_CONCURRENT_STREAMS`.
        MAX_CONCURRENT_STREAMS = 0x3,
        /// `SETTINGS_INITIAL_WINDOW_SIZE`: at most 2^31 - 1.
        INITIAL_WINDOW_SIZE = 0x4,
        /// `SETTINGS_MAX_FRAME_SIZE`: 2^14 to 2^24 - 1.
        MAX_FRAME_SIZE = 0x5,
        /// `SETTINGS_MAX_HEADER_LIST_SIZE`: advisory.
        MAX_HEADER_LIST_SIZE = 0x6,
        /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441): 0 or 1.
        ENABLE_CONNECT_PROTOCOL = 0x8,
        /// `SETTINGS_NO_RFC7540_PRIORITIES` (RFC 9218): 0 or 1.
        NO_RFC7540_PRIORITIES = 0x9,
    }
}

/// A flow-control window setting in 0..=2^31 - 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WindowSize(u32);
impl WindowSize {
    #[must_use]
    pub const fn new(n: u32) -> Option<Self> {
        if n <= MAX_WINDOW { Some(Self(n)) } else { None }
    }
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }
}
/// A peer or local maximum frame size in 2^14..=2^24 - 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FrameSize(u32);
impl FrameSize {
    pub const INITIAL: Self = Self(DEFAULT_MAX_FRAME_SIZE);
    #[must_use]
    pub const fn new(n: u32) -> Option<Self> {
        if n >= DEFAULT_MAX_FRAME_SIZE && n <= MAX_FRAME_SIZE_LIMIT {
            Some(Self(n))
        } else {
            None
        }
    }
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }
}
/// An extension parameter whose identifier the engine does not interpret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownSetting(SettingId, u32);
/// A checked SETTINGS parameter, including unknown extensions in wire order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parameter {
    HeaderTableSize(u32),
    EnablePush(bool),
    MaxConcurrentStreams(u32),
    InitialWindowSize(WindowSize),
    MaxFrameSize(FrameSize),
    MaxHeaderListSize(u32),
    EnableConnectProtocol(bool),
    NoRfc7540Priorities(bool),
    Unknown(UnknownSetting),
}
impl Parameter {
    /// Validate a wire identifier and its value together.
    pub fn new(id: SettingId, value: u32) -> Result<Self, FrameError> {
        id.check(value)?;
        Ok(Self::validated(id, value))
    }
    fn validated(id: SettingId, value: u32) -> Self {
        match id {
            SettingId::HEADER_TABLE_SIZE => Self::HeaderTableSize(value),
            SettingId::ENABLE_PUSH => Self::EnablePush(value == 1),
            SettingId::MAX_CONCURRENT_STREAMS => Self::MaxConcurrentStreams(value),
            SettingId::INITIAL_WINDOW_SIZE => Self::InitialWindowSize(WindowSize(value)),
            SettingId::MAX_FRAME_SIZE => Self::MaxFrameSize(FrameSize(value)),
            SettingId::MAX_HEADER_LIST_SIZE => Self::MaxHeaderListSize(value),
            SettingId::ENABLE_CONNECT_PROTOCOL => Self::EnableConnectProtocol(value == 1),
            SettingId::NO_RFC7540_PRIORITIES => Self::NoRfc7540Priorities(value == 1),
            _ => Self::Unknown(UnknownSetting(id, value)),
        }
    }
    #[must_use]
    pub fn wire(self) -> (SettingId, u32) {
        match self {
            Self::HeaderTableSize(v) => (SettingId::HEADER_TABLE_SIZE, v),
            Self::EnablePush(v) => (SettingId::ENABLE_PUSH, u32::from(v)),
            Self::MaxConcurrentStreams(v) => (SettingId::MAX_CONCURRENT_STREAMS, v),
            Self::InitialWindowSize(v) => (SettingId::INITIAL_WINDOW_SIZE, v.value()),
            Self::MaxFrameSize(v) => (SettingId::MAX_FRAME_SIZE, v.value()),
            Self::MaxHeaderListSize(v) => (SettingId::MAX_HEADER_LIST_SIZE, v),
            Self::EnableConnectProtocol(v) => (SettingId::ENABLE_CONNECT_PROTOCOL, u32::from(v)),
            Self::NoRfc7540Priorities(v) => (SettingId::NO_RFC7540_PRIORITIES, u32::from(v)),
            Self::Unknown(UnknownSetting(id, value)) => (id, value),
        }
    }
}
impl SettingId {
    /// The identifier with this value.
    #[must_use]
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// The identifier's value on the wire.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// Checks `value` against the range RFC 9113, RFC 8441, and RFC 9218
    /// give this parameter. Unknown parameters take any value.
    ///
    /// # Errors
    ///
    /// [`FrameError::SettingValue`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h2::frame::SettingId;
    ///
    /// assert!(SettingId::MAX_FRAME_SIZE.check(16_384).is_ok());
    /// assert!(SettingId::MAX_FRAME_SIZE.check(16_383).is_err());
    /// assert!(SettingId::ENABLE_PUSH.check(2).is_err());
    /// assert!(SettingId::new(0xff).check(u32::MAX).is_ok());
    /// ```
    pub const fn check(self, value: u32) -> Result<(), FrameError> {
        let ok = match self {
            Self::ENABLE_PUSH | Self::ENABLE_CONNECT_PROTOCOL | Self::NO_RFC7540_PRIORITIES => {
                value <= 1
            }
            Self::INITIAL_WINDOW_SIZE => WindowSize::new(value).is_some(),
            Self::MAX_FRAME_SIZE => FrameSize::new(value).is_some(),
            _ => true,
        };
        if ok {
            Ok(())
        } else {
            Err(FrameError::SettingValue { id: self, value })
        }
    }
}

impl fmt::Debug for SettingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(name) = self.name() else {
            return write!(f, "SettingId({:#x})", self.0);
        };
        f.write_str(name)
    }
}

/// The parameters of a `SETTINGS` frame, every value already checked.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::frame::{SettingId, Settings};
///
/// let payload = [0, 0x3, 0, 0, 0, 100, 0, 0x4, 0, 1, 0, 0];
/// let s = Settings::from_payload(&payload)?;
/// let all: Vec<_> = s.iter().map(|p| p.wire()).collect();
/// assert_eq!(
///     all,
///     [(SettingId::MAX_CONCURRENT_STREAMS, 100), (SettingId::INITIAL_WINDOW_SIZE, 65_536)]
/// );
/// assert!(Settings::from_payload(&payload[..5]).is_err());
/// # Ok::<(), straumr_http_core::h2::FrameError>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Settings<'a> {
    ack: bool,
    payload: &'a [u8],
}

impl<'a> Settings<'a> {
    /// An acknowledgment: the `ACK` flag and no parameters.
    #[must_use]
    pub const fn ack() -> Settings<'static> {
        Settings {
            ack: true,
            payload: &[],
        }
    }

    /// Parameters from a `SETTINGS` payload, checked.
    ///
    /// # Errors
    ///
    /// [`FrameError::BadLength`] when the payload is not a whole number of
    /// 6-byte parameters; [`FrameError::SettingValue`] for the first value
    /// out of its range.
    pub fn from_payload(payload: &'a [u8]) -> Result<Self, FrameError> {
        if !payload.len().is_multiple_of(PARAMETER_WIDTH) {
            return Err(FrameError::BadLength {
                kind: FrameType::SETTINGS,
                len: u32::try_from(payload.len()).unwrap_or(u32::MAX),
            });
        }
        let settings = Self {
            ack: false,
            payload,
        };
        for raw in payload.as_chunks::<PARAMETER_WIDTH>().0 {
            let (id, value) = pair(raw);
            id.check(value)?;
        }
        Ok(settings)
    }

    /// Whether this is an acknowledgment.
    #[must_use]
    pub const fn is_ack(&self) -> bool {
        self.ack
    }

    /// The raw payload.
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// The number of parameters.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.payload.len() / PARAMETER_WIDTH
    }

    /// Whether there are no parameters.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.payload.is_empty()
    }

    /// The parameters in the order sent. A parameter may repeat; the last
    /// one wins.
    #[must_use]
    pub fn iter(&self) -> SettingsIter<'a> {
        SettingsIter { rest: self.payload }
    }
}

impl fmt::Debug for Settings<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.ack {
            return f.write_str("Settings(ACK)");
        }
        let mut map = f.debug_map();
        // SETTINGS counts unknown identifiers among the omissions even inside
        // the preview. Its map of numeric parameters has no header-name policy.
        use crate::h2::tuning::SETTINGS_PREVIEW;
        let mut omitted = self.len().saturating_sub(SETTINGS_PREVIEW);
        for param in self.iter().take(SETTINGS_PREVIEW) {
            let (id, value) = param.wire();
            if id.name().is_some() {
                map.entry(&id, &value);
            } else {
                omitted += 1;
            }
        }
        if omitted != 0 {
            map.entry(&"omitted", &omitted);
        }
        map.finish()
    }
}

/// The parameters of a [`Settings`], in order.
#[derive(Clone)]
pub struct SettingsIter<'a> {
    rest: &'a [u8],
}

/// Shows how many are left.
impl fmt::Debug for SettingsIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsIter")
            .field("left", &self.len())
            .finish()
    }
}

impl Iterator for SettingsIter<'_> {
    type Item = Parameter;

    fn next(&mut self) -> Option<Self::Item> {
        let (p, rest) = self.rest.split_first_chunk::<PARAMETER_WIDTH>()?;
        self.rest = rest;
        let (id, value) = pair(p);
        Some(Parameter::validated(id, value))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.rest.len() / PARAMETER_WIDTH;
        (n, Some(n))
    }
}

impl ExactSizeIterator for SettingsIter<'_> {}

/// Appends a `SETTINGS` frame carrying `params` to `out`.
///
/// # Errors
///
/// [`FrameError::TooLarge`] when the parameters do not fit in
/// `max_frame_size`. Nothing is written.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::frame::{self, Decoded, Frame, Parameter};
///
/// let mut out = Vec::new();
/// frame::settings_frame(&[Parameter::MaxConcurrentStreams(100)], 16_384, &mut out)?;
/// let Decoded::Frame { frame: Frame::Settings(s), .. } = frame::decode(&out, 16_384)? else {
///     panic!()
/// };
/// assert_eq!(s.iter().next(), Some(Parameter::MaxConcurrentStreams(100)));
/// # Ok::<(), straumr_http_core::h2::FrameError>(())
/// ```
pub fn settings_frame(
    params: &[Parameter],
    max_frame_size: u32,
    out: &mut Vec<u8>,
) -> Result<(), FrameError> {
    let len = super::checked_len(params.len().saturating_mul(PARAMETER_WIDTH), max_frame_size)?;
    out.reserve(super::HEADER_LEN + len as usize);
    FrameHeader {
        len,
        kind: FrameType::SETTINGS,
        flags: 0,
        stream: FlowTarget::Connection,
    }
    .write(out);
    for param in params {
        let (id, value) = param.wire();
        out.extend_from_slice(&id.0.to_be_bytes());
        out.extend_from_slice(&value.to_be_bytes());
    }
    Ok(())
}

/// The values of every parameter this crate acts on, starting at RFC 9113's
/// initial values. One side's settings: what it told the other side.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::frame::{SettingValues, Settings};
///
/// let mut peer = SettingValues::default();
/// assert_eq!(peer.initial_window_size.value(), 65_535);
/// peer.apply(&Settings::from_payload(&[0, 0x4, 0, 0, 0x10, 0])?);
/// assert_eq!(peer.initial_window_size.value(), 4096);
/// # Ok::<(), straumr_http_core::h2::FrameError>(())
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingValues {
    /// `SETTINGS_HEADER_TABLE_SIZE` (initially 4096).
    pub header_table_size: u32,
    /// `SETTINGS_ENABLE_PUSH` (initially on).
    /// The frame codec tracks this even though neither connection role sends push promises.
    pub enable_push: bool,
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` (initially unlimited, `None`).
    pub max_concurrent_streams: Option<u32>,
    /// `SETTINGS_INITIAL_WINDOW_SIZE` (initially 65,535).
    pub initial_window_size: WindowSize,
    /// `SETTINGS_MAX_FRAME_SIZE` (initially 16,384).
    pub max_frame_size: FrameSize,
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` (initially unlimited, `None`).
    /// Advisory only. Connections record this value but neither reject nor flag
    /// outgoing sections on its account. Local receive budgets apply independently.
    pub max_header_list_size: Option<u32>,
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (initially off).
    pub enable_connect_protocol: bool,
    /// `SETTINGS_NO_RFC7540_PRIORITIES` (initially off).
    pub no_rfc7540_priorities: bool,
}

impl Default for SettingValues {
    fn default() -> Self {
        Self {
            header_table_size: super::INITIAL_HEADER_TABLE_SIZE,
            enable_push: true,
            max_concurrent_streams: None,
            initial_window_size: WindowSize(super::INITIAL_WINDOW_SIZE),
            max_frame_size: FrameSize::INITIAL,
            max_header_list_size: None,
            enable_connect_protocol: false,
            no_rfc7540_priorities: false,
        }
    }
}

impl SettingValues {
    /// Applies every parameter of `settings` in order. The values were
    /// checked when the frame was read. Use this for the final values only.
    /// A connection must process each setting separately so intermediate
    /// changes take effect even when a later entry overrides them.
    pub fn apply(&mut self, settings: &Settings<'_>) {
        for param in settings.iter() {
            self.apply_parameter(param);
        }
    }

    /// Sets one parameter. Unknown extensions are ignored.
    ///
    /// # Errors
    /// Returns [FrameError::SettingValue] without changing the snapshot if
    /// the supplied value is outside the known parameter's range.
    pub fn set(&mut self, id: SettingId, value: u32) -> Result<(), FrameError> {
        self.apply_parameter(Parameter::new(id, value)?);
        Ok(())
    }

    pub fn apply_parameter(&mut self, param: Parameter) {
        match param {
            Parameter::HeaderTableSize(v) => self.header_table_size = v,
            Parameter::EnablePush(v) => self.enable_push = v,
            Parameter::MaxConcurrentStreams(v) => self.max_concurrent_streams = Some(v),
            Parameter::InitialWindowSize(v) => self.initial_window_size = v,
            Parameter::MaxFrameSize(v) => self.max_frame_size = v,
            Parameter::MaxHeaderListSize(v) => self.max_header_list_size = Some(v),
            Parameter::EnableConnectProtocol(v) => self.enable_connect_protocol = v,
            Parameter::NoRfc7540Priorities(v) => self.no_rfc7540_priorities = v,
            Parameter::Unknown(_) => {}
        }
    }
}
fn pair(raw: &[u8]) -> (SettingId, u32) {
    let [a, b, c, d, e, f] = *raw else {
        unreachable!("one SETTINGS parameter")
    };
    (
        SettingId(u16::from_be_bytes([a, b])),
        u32::from_be_bytes([c, d, e, f]),
    )
}
const PARAMETER_WIDTH: usize = size_of::<u16>() + size_of::<u32>();
