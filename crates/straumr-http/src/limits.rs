//! Defaults and bounds for the HTTP client driver.

/// Upper bound on bytes moved by one body read or pump operation.
pub(crate) const BODY_BLOCK: usize = 16 * 1024;
// Local work boundaries for blocking adaptation and cooperative polling.
#[cfg(feature = "blocking")]
pub(crate) const BLOCKING_READER_BUFFER: usize = 32 * 1024;
pub(crate) const DECODE_BUFFER: usize = 8 * 1024;
pub(crate) const PUMP_STEPS_PER_POLL: usize = 32;
pub(crate) const DEFAULT_REPRESENTATION_LIMIT: u64 = 2 << 30;
/// Bound the number of origin records retained by a client.
pub(crate) const MAX_ORIGINS: usize = 256;
pub(crate) const MAX_REQUEST_FIELDS: usize = 2048;
pub(crate) const MAX_URL_BYTES: usize = 64 * 1024;
pub(crate) const MAX_REQUEST_FIELD_BYTES: usize = 64 * 1024;
pub(crate) const MAX_H1_RESPONSE_HEAD_BYTES: usize = 64 * 1024;
pub(crate) const MAX_H2_RESPONSE_HEADER_LIST_SIZE: u32 = 64 * 1024;
/// Bound unread response body data in the HTTP/1.1 pipe.
pub(crate) const H1_READ_AHEAD: usize = 65_535;
pub(crate) const STREAMS: usize = 32;

/// Resource limits for client requests, responses, and connection admission.
///
/// The HTTP/2 stream cap may be lowered from the default to reduce concurrency.
#[derive(Clone, Debug)]
pub struct ClientLimits {
    pub origins: usize,
    pub request_fields: usize,
    pub url_bytes: usize,
    pub request_field_bytes: usize,
    /// HTTP/1 field-line bytes in one response head, subject to core bounds.
    pub h1_response_head_bytes: usize,
    pub h1_response_fields: usize,
    /// Maximum informational responses per request on HTTP/1.1 and HTTP/2.
    pub interim: u16,
    pub h2_response_header_list_size: u32,
    pub h1_read_ahead: usize,
    pub h2_streams: usize,
    /// Maximum bytes collected by response buffering helpers.
    pub buffered_body: u64,
    /// Maximum simultaneous connection pumps per client.
    pub connections: usize,
}

impl Default for ClientLimits {
    fn default() -> Self {
        Self {
            origins: MAX_ORIGINS,
            request_fields: MAX_REQUEST_FIELDS,
            url_bytes: MAX_URL_BYTES,
            request_field_bytes: MAX_REQUEST_FIELD_BYTES,
            h1_response_head_bytes: MAX_H1_RESPONSE_HEAD_BYTES,
            h1_response_fields: 100,
            interim: crate::h1::Limits::new().max_interim(),
            h2_response_header_list_size: MAX_H2_RESPONSE_HEADER_LIST_SIZE,
            h1_read_ahead: H1_READ_AHEAD,
            h2_streams: STREAMS,
            buffered_body: 32 * 1024 * 1024,
            connections: 256,
        }
    }
}
