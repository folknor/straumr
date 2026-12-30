pub use straumr_diagnostics::SftpStatusCode as StatusCode;

/// The outcome the server gives for a request.
#[derive(Clone, PartialEq, Eq)]
pub struct Status {
    /// The server's outcome code.
    pub code: StatusCode,
    /// The server's text, as sent.
    pub message: Vec<u8>,
}

impl std::fmt::Debug for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Status")
            .field("code", &self.code)
            .field("message", &crate::proto::Hidden(self.message.len()))
            .finish()
    }
}
