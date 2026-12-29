/// The outcome code in an SFTP status reply. Unknown codes retain their number.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StatusCode(u32);

macro_rules! codes {
    ($(#[$doc:meta] $name:ident = $number:literal,)*) => {
        #[allow(non_upper_case_globals)]
        impl StatusCode {
            $(#[$doc] pub const $name: Self = Self($number);)*
        }

        impl std::fmt::Debug for StatusCode {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match *self {
                    $(Self::$name => f.write_str(stringify!($name)),)*
                    Self(raw) => f.debug_tuple("Other").field(&raw).finish(),
                }
            }
        }
    };
}

codes! {
    /// Success.
    Ok = 0,
    /// The end of a file or of a listing.
    Eof = 1,
    /// The path does not exist.
    NoSuchFile = 2,
    /// Access was denied.
    PermissionDenied = 3,
    /// Any failure without a code of its own.
    Failure = 4,
    /// The server could not parse the request.
    BadMessage = 5,
    /// A client-side code; a server should not send it.
    NoConnection = 6,
    /// A client-side code; a server should not send it.
    ConnectionLost = 7,
    /// The server does not implement the request.
    OpUnsupported = 8,
}

impl StatusCode {
    /// Decode a status code from its wire number.
    pub const fn from_raw(code: u32) -> Self {
        Self(code)
    }

    /// Return the wire number for this status code.
    pub const fn as_raw(self) -> u32 {
        self.0
    }

    pub(crate) const fn client_only(self) -> bool {
        matches!(self, Self::NoConnection | Self::ConnectionLost)
    }

    pub(crate) const fn denied(self) -> bool {
        matches!(self, Self::PermissionDenied)
    }

    pub(crate) const fn io_kind(self) -> std::io::ErrorKind {
        use std::io::ErrorKind;
        if self.means_absent() {
            ErrorKind::NotFound
        } else if self.denied() {
            ErrorKind::PermissionDenied
        } else if self.means_unsupported() {
            ErrorKind::Unsupported
        } else {
            ErrorKind::Other
        }
    }

    /// Whether the server reported a missing path.
    pub const fn means_absent(self) -> bool {
        matches!(self, Self::NoSuchFile)
    }

    /// Whether the server explicitly reported an unsupported request.
    pub const fn means_unsupported(self) -> bool {
        matches!(self, Self::OpUnsupported)
    }
}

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
