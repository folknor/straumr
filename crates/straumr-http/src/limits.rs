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

/// Encoded representation bytes consumed before content decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireBytes(pub u64);

/// Bytes delivered to the caller after decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedBytes(pub u64);

/// Bytes collected by one buffering helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferedBytes(pub u64);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BodyFailure {
    Limit,
    Short,
    Over,
}

/// One cursor against both the caller's ceiling and an exact range length.
pub(crate) struct BodyBudget {
    read: u64,
    limit: DecodedBytes,
    exact: Option<u64>,
    buffered: BufferedBytes,
}

impl BodyBudget {
    pub(crate) fn new(limit: DecodedBytes, exact: Option<u64>, buffered: BufferedBytes) -> Self {
        Self {
            read: 0,
            limit,
            exact,
            buffered,
        }
    }

    pub(crate) fn collecting(&mut self) {
        self.limit.0 = self.limit.0.min(self.read.saturating_add(self.buffered.0));
    }

    pub(crate) fn probe(&self) -> usize {
        let end = self.limit.0.min(self.exact.unwrap_or(u64::MAX));
        usize::try_from((end - self.read).saturating_add(1))
            .unwrap_or(usize::MAX)
            .min(BODY_BLOCK)
    }

    pub(crate) fn accept(&mut self, n: usize) -> Result<(), BodyFailure> {
        if n as u64 > self.limit.0 - self.read {
            return Err(BodyFailure::Limit);
        }
        let read = self.read + n as u64;
        if let Some(exact) = self.exact {
            if read > exact {
                return Err(BodyFailure::Over);
            }
            if n == 0 && read < exact {
                return Err(BodyFailure::Short);
            }
        }
        self.read = read;
        Ok(())
    }
}

/// Resource limits for client requests, responses, and connection admission.
#[derive(Clone, Debug)]
pub struct ClientLimits {
    /// Origins a client keeps connections for. At least 1.
    pub origins: usize,
    pub request_fields: usize,
    /// Longest request URL, without its fragment. At least 9, the length of
    /// `http://a/`.
    pub url_bytes: usize,
    pub request_field_bytes: usize,
    /// Bytes of the field lines in one HTTP/1.1 response head and of the empty
    /// line after them. The range is that of
    /// [`Limits::try_with_max_header_bytes`](straumr_http_core::Limits::try_with_max_header_bytes).
    pub h1_response_head_bytes: usize,
    /// Fields in one HTTP/1.1 response head. The range is that of
    /// [`Limits::try_with_max_headers`](straumr_http_core::Limits::try_with_max_headers).
    pub h1_response_fields: usize,
    /// Maximum informational responses per request on HTTP/1.1 and HTTP/2.
    pub interim: u16,
    /// Size of one HTTP/2 response head, counting 32 bytes for each field
    /// beside its name and value. At least 42, which `:status` alone takes.
    pub h2_response_header_list_size: u32,
    /// Bytes of an HTTP/1.1 response body read before the caller asks for them.
    /// At least 1.
    pub h1_read_ahead: usize,
    /// Requests at once on one HTTP/2 connection, if the peer allows as many,
    /// in 1..=2^32-1.
    pub h2_streams: usize,
    /// Initial HTTP/2 receive windows, each in 65,535..=2^31-1.
    pub h2_stream_window: u32,
    pub h2_connection_window: u32,
    /// Delay between concurrent direct address attempts.
    pub attempt_delay: std::time::Duration,
    /// Shared OS lookup permits for direct connections.
    pub dns: crate::socket::DnsPool,
    /// Maximum bytes collected by response buffering helpers.
    pub buffered_body: BufferedBytes,
    /// Maximum simultaneous connections per client. One counts from its dial
    /// until its socket is closed, also while it no longer takes requests. A
    /// request that needs the place of one that is closing waits for it. At
    /// least 1.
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
            interim: straumr_http_core::Limits::new().max_interim(),
            h2_response_header_list_size: MAX_H2_RESPONSE_HEADER_LIST_SIZE,
            h1_read_ahead: H1_READ_AHEAD,
            h2_streams: 32,
            h2_stream_window: 65_535,
            h2_connection_window: 1 << 23,
            attempt_delay: crate::socket::DEFAULT_ATTEMPT_DELAY,
            dns: crate::socket::DnsPool::default(),
            buffered_body: BufferedBytes(32 * 1024 * 1024),
            connections: 256,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_probes_eof_and_distinguishes_resume_failures() {
        let budget = |limit| BodyBudget::new(DecodedBytes(limit), Some(4), BufferedBytes(2));
        let mut short = budget(3);
        assert_eq!(short.probe(), 4);
        short.accept(3).unwrap();
        assert_eq!(short.probe(), 1);
        assert_eq!(short.accept(0), Err(BodyFailure::Short));

        let mut exact = budget(u64::MAX);
        assert_eq!(exact.probe(), 5);
        exact.accept(4).unwrap();
        assert_eq!(exact.probe(), 1);
        exact.accept(0).unwrap();
        assert_eq!(budget(5).accept(5), Err(BodyFailure::Over));
        assert_eq!(budget(4).accept(5), Err(BodyFailure::Limit));

        let mut buffered = budget(9);
        buffered.accept(1).unwrap();
        buffered.collecting();
        assert_eq!(buffered.probe(), 3);
        assert_eq!(buffered.accept(3), Err(BodyFailure::Limit));
    }
}
