//! Sans-IO HTTP/2 engine.

macro_rules! codepoints {
    ($ty:ident { $( $(#[$attr:meta])* $name:ident = $value:literal, )* }) => {
        impl $ty {
            $(
                $(#[$attr])*
                pub const $name: Self = Self($value);
            )*

            /// The registered name, or `None` for an unknown wire value.
            #[must_use]
            pub const fn name(self) -> Option<&'static str> {
                match self {
                    $(Self::$name => Some(stringify!($name)),)*
                    _ => None,
                }
            }
        }
    };
}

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
