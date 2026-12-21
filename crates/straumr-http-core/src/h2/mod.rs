//! Sans-IO h2-net engine.

pub mod conn;
mod error;
pub mod frame;
pub mod hpack;

pub use error::{ErrorCode, FrameError};
pub use hpack::HpackError;

#[cfg(test)]
mod tests {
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
