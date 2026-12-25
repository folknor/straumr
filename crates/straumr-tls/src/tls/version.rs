//! TLS wire identifiers. Connections accept only TLS 1.2 and TLS 1.3.

// Each wire identifier has one code and one protocol spelling. Preserve
// unknown values for round trips and diagnostics.
macro_rules! wire_ids {
    ($(#[$attr:meta])* $vis:vis enum $id:ident($ty:ty, $encode:ident, $decode:ident) {
        $($(#[$note:meta])* $variant:ident = $code:literal => $name:literal,)*
    }) => {
        $(#[$attr])*
        $vis enum $id {
            $(
                #[doc = concat!("`", $name, "` (", stringify!($code), ").")]
                $(#[$note])*
                $variant,
            )*
            /// An unrecognized wire value.
            Unknown($ty),
        }

        impl $id {
            /// The wire encoding.
            $vis fn $encode(self) -> $ty {
                match self {
                    $(Self::$variant => $code,)*
                    Self::Unknown(value) => value,
                }
            }

            /// Decodes a wire value.
            $vis fn $decode(value: $ty) -> Self {
                match value {
                    $($code => Self::$variant,)*
                    other => Self::Unknown(other),
                }
            }

            /// Protocol spelling, or `unknown` for an unrecognized value.
            $vis fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                    Self::Unknown(_) => "unknown",
                }
            }
        }
    };
}
pub(crate) use wire_ids;

wire_ids! {
    /// A TLS protocol version, as carried on the wire (a `u16`).
    /// Peer extensions can name legacy and unknown versions. Policies reject
    /// those values explicitly so a mixed list cannot silently lose entries.
    #[derive(Copy, Clone, PartialEq, Eq, Debug)]
    #[non_exhaustive]
    pub enum ProtocolVersion(u16, as_u16, from_u16) {
        SSLv3 = 0x0300 => "SSL 3.0",
        TLSv1_0 = 0x0301 => "TLS 1.0",
        TLSv1_1 = 0x0302 => "TLS 1.1",
        TLSv1_2 = 0x0303 => "TLS 1.2",
        TLSv1_3 = 0x0304 => "TLS 1.3",
    }
}

impl core::fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({:#06x})", self.name(), self.as_u16())
    }
}

wire_ids! {
    /// A TLS record content type (the first byte of a record).
    #[derive(Copy, Clone, PartialEq, Eq, Debug)]
    pub(crate) enum ContentType(u8, as_u8, from_u8) {
        /// Ignored in TLS 1.3 (middlebox compat).
        ChangeCipherSpec = 20 => "change_cipher_spec",
        Alert = 21 => "alert",
        Handshake = 22 => "handshake",
        /// Also the outer type of all encrypted records.
        ApplicationData = 23 => "application_data",
    }
}

impl core::fmt::Display for ContentType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({})", self.name(), self.as_u8())
    }
}
