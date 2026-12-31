//! The one way in which the crates write down rules that somebody can break, and the places
//! where they are broken.

/// Enums whose variants are described by the text that is printed. A variant with fields has
/// them in its text. Another attribute of a variant can only be more documentation.
#[doc(hidden)]
#[macro_export]
macro_rules! described {
    ($(#[$attr:meta])* $name:ident {
        $($(#[$note:meta])* $variant:ident = $text:literal $(=> $message:literal [$($arg:expr),+])?,)*
        $(;$($(#[$doc:meta])* $with:ident($($field:ident: $type:ty),+) = $format:literal,)+)?
    }) => {
        $(#[$attr])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $name {
            $(#[doc = $text] $(#[$note])* $variant,)*
            $($($(#[$doc])* $with($($type),+),)+)?
        }

        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self {
                    $(Self::$variant => $crate::described!(@display f, $text $(=> $message [$($arg),+])?),)*
                    $($(Self::$with($($field),+) => write!(f, $format),)+)?
                }
            }
        }
    };
    (@display $f:ident, $text:literal) => { $f.write_str($text) };
    (@display $f:ident, $text:literal => $message:literal [$($arg:expr),+]) => {
        write!($f, $message, $($arg),+)
    };
}
