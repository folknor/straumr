//! Sans-IO h2-net engine.

pub mod conn;
mod error;
pub mod frame;
pub mod hpack;

pub use error::{ErrorCode, FrameError};
pub use hpack::HpackError;

/// The published `straumr-http` crate version. This module-level alias is
/// retained for callers that already report it in diagnostics.
///
/// # Examples
///
/// ```
/// assert_eq!(straumr_http::h2::VERSION.split('.').count(), 3);
/// ```
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    #[test]
    fn test_version_matches_the_manifest() {
        assert_eq!(crate::h2::VERSION, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn test_public_types_are_send_and_sync() {
        fn assert<T: Send + Sync>() {}
        assert::<crate::h2::ErrorCode>();
        assert::<crate::h2::FrameError>();
        assert::<crate::h2::frame::Frame<'_>>();
        assert::<crate::h2::hpack::Decoder>();
        assert::<crate::h2::hpack::Encoder>();
        assert::<crate::h2::hpack::HeaderList>();
        assert::<crate::h2::HpackError>();
    }
}
