//! Defaults and bounds for the HTTP client driver.

pub(crate) const HEAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
pub(crate) const IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
pub(crate) const TOTAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
pub(crate) const CONTINUE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
pub(crate) const PING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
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
pub(crate) const MAX_H1_RESPONSE_HEAD_BYTES: usize = 64 * 1024;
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
    OriginCount(usize), ConnectionCount(usize), PendingDialCount(usize),
    ReadAheadBytes(usize), StreamCount(u32), StreamWindow(u32), ConnectionWindow(u32),
}

// A field has one unit, path, identifier and default. Keep the consumer
// groups exhaustive in the configuration compiler.
macro_rules! limits {
    ($($(#[$attr:meta])* pub $field:ident : $unit:ty => $id:ident = $default:expr,)+) => {
        /// Resource limits for requests, responses and connection admission.
        #[derive(Clone,Debug)]
        pub struct ClientLimits { $($(#[$attr])* pub $field:$unit,)+ }
        impl Default for ClientLimits {
            fn default()->Self { Self { $($field:$default,)+ } }
        }
        /// The setting responsible for a configuration refusal.
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        #[non_exhaustive]
        pub enum ClientSetting { Addresses, MaxConnectionsPerHost, SchemePolicy, $($id,)+ }
        impl ClientSetting {
            pub fn path(self)->&'static str {
                match self {
                    Self::Addresses=>"addresses",
                    Self::SchemePolicy=>"scheme_policy",
                    Self::MaxConnectionsPerHost=>"max_connections_per_host",
                    $(Self::$id=>concat!("limits.",stringify!($field)),)+
                }
            }
        }
    };
}
limits! {
    /// Origins a client keeps connections for. A request to one more takes the place of the
    /// origin that has not been asked for the longest, unless all of them are in use: then it is
    /// refused with [`PoolLimit::Origins`](crate::PoolLimit::Origins). At least 1.
    /// Default: 256.
    pub origins: OriginCount => Origins = OriginCount(MAX_ORIGINS),
    /// Default: 1,024.
    pub request_fields: usize => RequestFields = MAX_REQUEST_FIELDS,
    /// Longest request URL, without its fragment. At least 9, the length of
    /// `http://a/`.
    /// Default: 64 KiB.
    pub url_bytes: usize => UrlBytes = MAX_URL_BYTES,
    /// Name and value lengths plus 32 bytes per field, including defaults.
    /// Default: 64 KiB.
    pub request_field_bytes: usize => RequestFieldBytes = MAX_REQUEST_FIELD_BYTES,
    /// Bytes of the field lines in one HTTP/1.1 response head and of the empty
    /// line after them. The range is that of
    /// [`Limits::try_with_max_header_bytes`](straumr_http_core::Limits::try_with_max_header_bytes).
    /// Default: 64 KiB.
    pub h1_response_head_bytes: usize => H1ResponseHeadBytes = MAX_H1_RESPONSE_HEAD_BYTES,
    /// Fields in one HTTP/1.1 response head. The range is that of
    /// [`Limits::try_with_max_headers`](straumr_http_core::Limits::try_with_max_headers).
    /// Default: 100.
    pub h1_response_fields: usize => H1ResponseFields = straumr_http_core::Limits::new().max_headers(),
    /// Maximum informational responses per request on HTTP/1.1 and HTTP/2.
    /// Default: 16.
    pub interim: u16 => Interim = straumr_http_core::Limits::new().max_interim(),
    /// Size of one HTTP/2 response head, counting 32 bytes for each field
    /// beside its name and value. The range is that of
    /// [`Config::try_max_header_list_size`](straumr_http_core::h2::conn::Config::try_max_header_list_size).
    /// Default: 64 KiB.
    pub h2_response_header_list_size: u32 => H2ResponseHeaderListSize = MAX_H2_RESPONSE_HEADER_LIST_SIZE,
    /// Bytes of an HTTP/1.1 response body read before the caller asks for them.
    /// At least 1.
    /// Default: 65,535 bytes.
    pub h1_read_ahead: ReadAheadBytes => H1ReadAhead = ReadAheadBytes(H1_READ_AHEAD),
    /// Requests at once on one HTTP/2 connection, if the peer allows as many,
    /// in 1..=2^32-1.
    /// Default: 32.
    pub h2_streams: StreamCount => H2Streams = StreamCount(32),
    /// Initial HTTP/2 receive windows, each in 65,535..=2^31-1.
    /// Default: 65,535 bytes.
    pub h2_stream_window: StreamWindow => H2StreamWindow = StreamWindow(straumr_http_core::h2::frame::INITIAL_WINDOW_SIZE),
    /// Default: 8 MiB.
    pub h2_connection_window: ConnectionWindow => H2ConnectionWindow = ConnectionWindow(1 << 23),
    /// Maximum bytes collected by response buffering helpers.
    /// Default: 32 MiB.
    pub buffered_body: BufferedBytes => BufferedBody = BufferedBytes(32 * 1024 * 1024),
    /// Maximum simultaneous connections per client. One counts from its dial
    /// until its socket is closed, also while it no longer takes requests. A
    /// request that needs another takes the place of an idle one, or waits for
    /// that of one that is closing. If all are in use it is refused with
    /// [`PoolLimit::Connections`](crate::PoolLimit::Connections), as at
    /// [`Config::max_connections_per_host`](crate::Config::max_connections_per_host). At
    /// least 1. Each established blocking connection holds a system thread
    /// with the default stack, including while idle. A full pool may check
    /// every connection under the pool lock when admitting a new dial.
    /// Default: 256 total, with 64 per host by default.
    pub connections: ConnectionCount => Connections = ConnectionCount(256),
    /// Callers that can join shared dial queues across this client. This includes the
    /// caller claiming the next turn until it starts dialing. Zero refuses new shared
    /// dials. Existing available connections remain usable.
    /// Default: 1,024.
    pub pending_dials: PendingDialCount => PendingDials = PendingDialCount(1024),
}

#[cfg(test)]
mod tests {
    use super::*;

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
