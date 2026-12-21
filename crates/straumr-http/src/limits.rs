//! Defaults and bounds for the HTTP client driver.

/// Upper bound on bytes moved by one body read or pump operation.
pub(crate) const BODY_BLOCK: usize = 16 * 1024;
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
pub(crate) const MAX_H2_INTERIM: u8 = 16;
pub(crate) const STREAMS: usize = 32;
