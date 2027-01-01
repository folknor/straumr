//! These streams already speak SFTP. Neither entry accepts SSH settings.

use crate::{Result, SessionOptions};

/// Open a blocking session on the two ends of a test peer.
pub fn blocking(
    read: impl std::io::Read + Send + 'static,
    write: impl std::io::Write + Send + 'static,
    interrupt: Option<Box<dyn FnOnce() + Send>>,
    options: SessionOptions,
) -> Result<crate::Sftp> {
    crate::Sftp::from_io(read, write, interrupt, options)
}

/// Open a Tokio session on the two ends of a test peer.
#[cfg(feature = "tokio")]
pub async fn tokio(
    read: impl tokio::io::AsyncRead + Send + 'static,
    write: impl tokio::io::AsyncWrite + Send + 'static,
    options: SessionOptions,
) -> Result<crate::tokio::Sftp> {
    crate::tokio::Sftp::from_io(read, write, options).await
}
