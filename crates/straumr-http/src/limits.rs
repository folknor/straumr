//! Defaults and bounds for the HTTP client driver.

pub(crate) const HEAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
pub(crate) const IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
pub(crate) const TOTAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
pub(crate) const CONTINUE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
#[cfg(feature = "h2")]
pub(crate) const PING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(feature = "h2")]
pub(crate) const PING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
pub(crate) const IDLE_RETENTION: std::time::Duration = std::time::Duration::from_secs(60);
pub(crate) const IDLE_PER_HOST: usize = 8;
pub(crate) const PER_HOST: usize = 64;

// The upload allowance is per reader.
pub(crate) const EMPTY_CHUNKS: usize = 32;
pub(crate) const DECODE_TURNS: u8 = 16;
pub(crate) const ZSTD_WINDOW_LOG: u8 = 24;

pub(crate) fn refill(pipe: usize) -> usize {
    (pipe / 2).min(READ_BLOCK)
}

/// Socket read buffer and maximum HTTP/1 refill threshold.
pub(crate) const READ_BLOCK: usize = 16 * 1024;
/// Scratch space per upload.
pub(crate) const UPLOAD_BLOCK: usize = 16 * 1024;
/// Pause admission and uploads at this output queue depth.
pub(crate) const OUTPUT_HIGH_WATER: usize = 16 * 1024;
/// The same depth on HTTP/2, where DATA has to fit with its frame header. Without room for
/// that, each full block of an upload leaves a few bytes behind for a frame and a write of
/// their own.
#[cfg(feature = "h2")]
pub(crate) const H2_OUTPUT_HIGH_WATER: usize = OUTPUT_HIGH_WATER + h2::frame::HEADER_LEN;
/// Maximum decoded chunk and body budget probe.
pub(crate) const CHUNK: usize = 16 * 1024;
// Local work boundaries for blocking adaptation and cooperative polling.
#[cfg(feature = "blocking")]
pub(crate) const BLOCKING_READER_BUFFER: usize = 32 * 1024;
pub(crate) const DECODE_BUFFER: usize = 8 * 1024;
/// How long an idle connection beyond [`IdlePool::max_per_host`](crate::IdlePool::max_per_host)
/// is there for the next burst of requests. Without this each burst dials for all but those few,
/// however close it comes behind the last.
pub(crate) const EXCESS_TIME: std::time::Duration = std::time::Duration::from_secs(1);
pub(crate) const DEFAULT_REPRESENTATION_LIMIT: u64 = 2 << 30;
/// Bound the number of origin records retained by a client.
pub(crate) const MAX_ORIGINS: usize = 256;
/// Each field also counts 32 bytes against [`MAX_REQUEST_FIELD_BYTES`]. At 2048
/// fields these alone would use that up, and this limit could never be the one
/// that is met.
pub(crate) const MAX_REQUEST_FIELDS: usize = 1024;
pub(crate) const MAX_URL_BYTES: usize = 64 * 1024;
pub(crate) const MAX_REQUEST_FIELD_BYTES: usize = 64 * 1024;
pub(crate) const MAX_RESPONSE_HEAD_BYTES: usize = 64 * 1024;
#[cfg(feature = "h2")]
pub(crate) const MAX_H2_RESPONSE_HEADER_LIST_SIZE: u32 = 64 * 1024;
/// Bound unread response body data in the HTTP/1.1 pipe: a budget of this client,
/// independent of the flow control of HTTP/2.
pub(crate) const H1_READ_AHEAD: usize = 65_535; // no HTTP/2 initial value

/// Encoded representation bytes consumed before content decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireBytes(pub u64);

/// Bytes delivered to the caller after decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedBytes(pub u64);

/// Bytes collected by one buffering helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferedBytes(pub u64);

macro_rules! quantities {
    ($($name:ident($ty:ty)),+ $(,)?) => {$(
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(pub $ty);
    )+};
}
quantities! {
    PendingDialCount(usize), RequestFields(usize), RequestFieldBytes(usize),
    ResponseHeadBytes(usize), ResponseFields(usize), InterimCount(u16),
}

use crate::InvalidSetting;
#[cfg(feature = "h2")]
quantities! { H2ResponseHeaderListSize(u32), StreamCount(u32), StreamWindow(u32), ConnectionWindow(u32) }
#[cfg(feature = "h2")]
use straumr_http_core::h2;

macro_rules! positive {
    ($($name:ident => $id:ident),+ $(,)?) => {$(
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(std::num::NonZeroUsize);
        impl $name {
            pub fn new(n: usize) -> Result<Self, InvalidSetting> {
                std::num::NonZeroUsize::new(n).map(Self).ok_or(InvalidSetting::$id)
            }
            pub fn get(self) -> usize { self.0.get() }
        }
    )+};
}
positive! {
    OriginCount => Origins, ConnectionCount => Connections,
    ConnectionsPerHost => MaxConnectionsPerHost, ReadAheadBytes => H1ReadAhead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UrlBytes(usize);
impl UrlBytes {
    pub fn new(n: usize) -> Result<Self, InvalidSetting> {
        (n >= "http://a/".len())
            .then_some(Self(n))
            .ok_or(InvalidSetting::UrlBytes)
    }
    pub fn get(self) -> usize {
        self.0
    }
}

/// The setting responsible for a configuration refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientSetting {
    Addresses,
    MaxConnectionsPerHost,
    SchemePolicy,
    Origins,
    RequestFields,
    UrlBytes,
    RequestFieldBytes,
    ResponseHeadBytes,
    ResponseFields,
    Interim,
    #[cfg(feature = "h2")]
    H2ResponseHeaderListSize,
    H1ReadAhead,
    #[cfg(feature = "h2")]
    H2Streams,
    #[cfg(feature = "h2")]
    H2StreamWindow,
    #[cfg(feature = "h2")]
    H2ConnectionWindow,
    BufferedBody,
    Connections,
    PendingDials,
}
impl ClientSetting {
    pub fn path(self) -> &'static str {
        match self {
            Self::Addresses => "addresses",
            Self::SchemePolicy => "scheme_policy",
            Self::MaxConnectionsPerHost => "max_connections_per_host",
            Self::Origins => "limits.origins",
            Self::RequestFields => "limits.request_fields",
            Self::UrlBytes => "limits.url_bytes",
            Self::RequestFieldBytes => "limits.request_field_bytes",
            Self::ResponseHeadBytes => "limits.response_head_bytes",
            Self::ResponseFields => "limits.response_fields",
            Self::Interim => "limits.interim",
            #[cfg(feature = "h2")]
            Self::H2ResponseHeaderListSize => "limits.h2_response_header_list_size",
            Self::H1ReadAhead => "limits.h1_read_ahead",
            #[cfg(feature = "h2")]
            Self::H2Streams => "limits.h2_streams",
            #[cfg(feature = "h2")]
            Self::H2StreamWindow => "limits.h2_stream_window",
            #[cfg(feature = "h2")]
            Self::H2ConnectionWindow => "limits.h2_connection_window",
            Self::BufferedBody => "limits.buffered_body",
            Self::Connections => "limits.connections",
            Self::PendingDials => "limits.pending_dials",
        }
    }
}

/// Resource limits. Protocol setters commit the complete change only on success.
///
/// ```compile_fail
/// let mut limits = straumr_http::ClientLimits::default();
/// limits.request_fields = limits.request_field_bytes;
/// ```
#[derive(Clone, Debug)]
pub struct ClientLimits {
    h1: straumr_http_core::Limits,
    #[cfg(feature = "h2")]
    h2: h2::conn::ClientConfig,
    /// Origins a client keeps connections for. A request to one more takes the place of the
    /// origin that has not been asked for the longest, unless all of them are in use: then it is
    /// refused with [`PoolLimit::Origins`](crate::PoolLimit::Origins). At least 1.
    /// Default: 256.
    pub origins: OriginCount,
    /// Default: 1,024.
    pub request_fields: RequestFields,
    /// Longest request URL, without its fragment. At least 9, the length of
    /// `http://a/`.
    /// Default: 64 KiB.
    pub url_bytes: UrlBytes,
    /// Name and value lengths plus 32 bytes per field, including defaults.
    /// Default: 64 KiB.
    pub request_field_bytes: RequestFieldBytes,
    /// Bytes of an HTTP/1.1 response body read before the caller asks for them.
    /// At least 1.
    /// Default: 65,535 bytes.
    pub h1_read_ahead: ReadAheadBytes,
    /// Maximum bytes collected by response buffering helpers.
    /// Default: 32 MiB.
    pub buffered_body: BufferedBytes,
    /// Maximum simultaneous connections per client. One counts from its dial
    /// until its socket is closed, also while it no longer takes requests. A
    /// request that needs another takes the place of an idle one, or waits for
    /// that of one that is closing, or for a dial that it could share, were that
    /// not from before a change of network, to end. If all are in use it is refused with
    /// [`PoolLimit::Connections`](crate::PoolLimit::Connections), as at
    /// [`Config::max_connections_per_host`](crate::Config::max_connections_per_host). At
    /// least 1. Each established blocking connection holds a system thread
    /// with the default stack, including while idle. A full pool may check
    /// every connection under the pool lock when admitting a new dial.
    /// Default: 256 total, with 64 per host by default.
    pub connections: ConnectionCount,
    /// Callers that can join shared dial queues across this client. This includes the
    /// caller claiming the next turn until it starts dialing. Zero refuses new shared
    /// dials. Existing available connections remain usable.
    /// Default: 1,024.
    pub pending_dials: PendingDialCount,
}
impl ClientLimits {
    pub(crate) fn http1(&self) -> straumr_http_core::Limits {
        self.h1
    }
    #[cfg(feature = "h2")]
    pub(crate) fn http2(&self) -> h2::conn::ClientConfig {
        self.h2.message_limits(self.h1)
    }
    /// Section bytes of a response head or trailers. HTTP/1 counts wire bytes.
    /// HTTP/2 counts each name and value plus four, and two for the end. The range is that of
    /// [`Limits::try_with_max_header_bytes`](straumr_http_core::Limits::try_with_max_header_bytes).
    /// Default: 64 KiB.
    pub fn response_head_bytes(&mut self, value: ResponseHeadBytes) -> Result<(), InvalidSetting> {
        let invalid = InvalidSetting::ResponseHeadBytes;
        self.h1 = self
            .h1
            .try_with_max_header_bytes(value.0)
            .map_err(invalid)?
            .try_with_max_trailer_bytes(value.0)
            .map_err(invalid)?
            .try_with_max_chunk_extension_bytes(value.0)
            .map_err(invalid)?
            .try_with_max_interim_bytes(value.0)
            .map_err(invalid)?;
        Ok(())
    }
    /// Fields in one response head or trailer section. The range is that of
    /// [`Limits::try_with_max_headers`](straumr_http_core::Limits::try_with_max_headers).
    /// Default: 100.
    pub fn response_fields(&mut self, value: ResponseFields) -> Result<(), InvalidSetting> {
        let invalid = InvalidSetting::ResponseFields;
        self.h1 = self
            .h1
            .try_with_max_headers(value.0)
            .map_err(invalid)?
            .try_with_max_trailer_fields(value.0)
            .map_err(invalid)?;
        Ok(())
    }
    /// Maximum informational responses per request on HTTP/1.1 and HTTP/2.
    /// Default: 16.
    pub fn interim(&mut self, count: InterimCount) {
        self.h1 = self.h1.with_max_interim(count.0);
        #[cfg(feature = "h2")]
        {
            self.h2 = self.h2.max_interim(count.0);
        }
    }
    /// Size of one HTTP/2 response head, counting 32 bytes for each field
    /// beside its name and value. The range is that of
    /// [`Config::try_max_header_list_size`](straumr_http_core::h2::conn::ClientConfig::try_max_header_list_size).
    /// Default: 64 KiB.
    #[cfg(feature = "h2")]
    pub fn h2_response_header_list_size(
        &mut self,
        value: H2ResponseHeaderListSize,
    ) -> Result<(), InvalidSetting> {
        let invalid = InvalidSetting::H2ResponseHeaderListSize;
        self.h2 = self.h2.try_max_header_list_size(value.0).map_err(invalid)?;
        Ok(())
    }
    /// Requests at once on one HTTP/2 connection, if the peer allows as many,
    /// in 1..=2^32-1.
    /// Default: 32.
    #[cfg(feature = "h2")]
    pub fn h2_streams(&mut self, value: StreamCount) -> Result<(), InvalidSetting> {
        let invalid = InvalidSetting::H2Streams;
        self.h2 = self
            .h2
            .try_max_concurrent_streams(value.0)
            .map_err(invalid)?;
        Ok(())
    }
    /// Initial HTTP/2 receive windows, each in 65,535..=2^31-1.
    /// Default: 65,535 bytes.
    #[cfg(feature = "h2")]
    pub fn h2_stream_window(&mut self, value: StreamWindow) -> Result<(), InvalidSetting> {
        let invalid = InvalidSetting::H2StreamWindow;
        self.h2 = self.h2.try_stream_window(value.0).map_err(invalid)?;
        Ok(())
    }
    /// Default: 8 MiB.
    #[cfg(feature = "h2")]
    pub fn h2_connection_window(&mut self, value: ConnectionWindow) -> Result<(), InvalidSetting> {
        let invalid = InvalidSetting::H2ConnectionWindow;
        self.h2 = self.h2.try_connection_window(value.0).map_err(invalid)?;
        Ok(())
    }
}
impl Default for ClientLimits {
    fn default() -> Self {
        let mut limits = Self {
            h1: straumr_http_core::Limits::new()
                .with_max_body(straumr_http_core::BodyLimit(u64::MAX)),
            #[cfg(feature = "h2")]
            h2: h2::conn::ClientConfig::new()
                .try_max_output(u32::try_from(H2_OUTPUT_HIGH_WATER).unwrap())
                .unwrap(),
            origins: OriginCount::new(MAX_ORIGINS).unwrap(),
            request_fields: RequestFields(MAX_REQUEST_FIELDS),
            url_bytes: UrlBytes::new(MAX_URL_BYTES).unwrap(),
            request_field_bytes: RequestFieldBytes(MAX_REQUEST_FIELD_BYTES),
            h1_read_ahead: ReadAheadBytes::new(H1_READ_AHEAD).unwrap(),
            buffered_body: BufferedBytes(32 * 1024 * 1024),
            connections: ConnectionCount::new(256).unwrap(),
            pending_dials: PendingDialCount(1024),
        };
        limits
            .response_head_bytes(ResponseHeadBytes(MAX_RESPONSE_HEAD_BYTES))
            .unwrap();
        limits
            .response_fields(ResponseFields(
                straumr_http_core::Limits::new().max_headers(),
            ))
            .unwrap();
        limits.interim(InterimCount(straumr_http_core::Limits::new().max_interim()));
        #[cfg(feature = "h2")]
        {
            limits
                .h2_response_header_list_size(H2ResponseHeaderListSize(
                    MAX_H2_RESPONSE_HEADER_LIST_SIZE,
                ))
                .unwrap();
            limits.h2_streams(StreamCount(32)).unwrap();
            limits
                .h2_stream_window(StreamWindow(
                    straumr_http_core::h2::frame::INITIAL_WINDOW_SIZE,
                ))
                .unwrap();
            limits
                .h2_connection_window(ConnectionWindow(1 << 23))
                .unwrap();
        }
        limits
    }
}

impl ClientLimits {
    pub fn get_response_head_bytes(&self) -> ResponseHeadBytes {
        ResponseHeadBytes(self.h1.max_header_bytes())
    }
    pub fn get_response_fields(&self) -> ResponseFields {
        ResponseFields(self.h1.max_headers())
    }
    pub fn get_interim(&self) -> InterimCount {
        InterimCount(self.h1.max_interim())
    }
    #[cfg(feature = "h2")]
    pub fn get_h2_response_header_list_size(&self) -> H2ResponseHeaderListSize {
        H2ResponseHeaderListSize(self.h2.get_max_header_list_size())
    }
    #[cfg(feature = "h2")]
    pub fn get_h2_streams(&self) -> StreamCount {
        StreamCount(self.h2.get_max_concurrent_streams())
    }
    #[cfg(feature = "h2")]
    pub fn get_h2_stream_window(&self) -> StreamWindow {
        StreamWindow(self.h2.get_stream_window())
    }
    #[cfg(feature = "h2")]
    pub fn get_h2_connection_window(&self) -> ConnectionWindow {
        ConnectionWindow(self.h2.get_connection_window())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_protocol_limits_are_atomic() {
        let mut limits = ClientLimits::default();
        limits.response_head_bytes(ResponseHeadBytes(128)).unwrap();
        let before = limits.http1();
        #[cfg(feature = "h2")]
        let http2 = {
            limits.h2_streams(StreamCount(8)).unwrap();
            limits.http2()
        };
        assert!(limits.response_head_bytes(ResponseHeadBytes(1)).is_err());
        #[cfg(feature = "h2")]
        {
            assert!(limits.h2_streams(StreamCount(0)).is_err());
            assert_eq!(limits.http2(), http2);
        }
        assert_eq!(limits.http1(), before);
    }

    #[test]
    fn settings_refill() {
        for (pipe, expected) in [
            (1, 0),
            (7, 3),
            (2 * READ_BLOCK - 1, READ_BLOCK - 1),
            (2 * READ_BLOCK + 2, READ_BLOCK),
        ] {
            assert_eq!(refill(pipe), expected);
        }
    }
}
