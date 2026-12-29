//! The reasons that this crate gives as the source of its errors. None prints what was refused: a URL, a value, a body or a parser's text.
use std::fmt;
/// A list of reasons, each with its sentence.
macro_rules! reasons {
    ($(#[$meta:meta])* $name:ident { $($(#[$doc:meta])* $variant:ident $(($value:ident: $ty:ty))? => $text:literal $(; expected = $expected:expr)?, )* }) => {
        $(#[$meta])*
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($(#[$doc])* $variant $(($ty))?,)* }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self { $(Self::$variant $(($value))? => write!(f,$text $(,$expected)? $(,$value.as_u16())?),)* }
            }
        }
        impl std::error::Error for $name
        where
            Self: Send + Sync + 'static,
        {}
    };
}

reasons! {
    /// What of a request, and which rule it breaks: a source of
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid).
    InvalidRequest {
        Url => "the URL cannot be parsed",
        /// The URL parser takes such a path or query and HTTP does not, as one
        /// with a broken percent escape.
        Target => "the path or the query of the URL is no valid request target",
        UrlCredentials => "the URL holds a user name or a password",
        Host => "the URL has no host that can be asked for",
        /// Another scheme than `http` and `https`, or one that the connector does
        /// not have.
        Scheme => "the scheme of the URL is not supported",
        /// `Config::scheme_policy` refuses it.
        SchemePolicy => "the scheme policy refuses a request without TLS",
        /// The policy lets only loopback go without TLS, and the address that is
        /// pinned for the host is another.
        PinnedAddress => "the pinned address is not a loopback one",
        /// `CONNECT` is a connector's to send.
        Method => "the method cannot be sent by this client",
        /// Anything but a body whose length is known to be zero.
        TraceBody => "a TRACE request cannot have a body",
        /// The answer to `TRACE` repeats the request.
        TraceCredentials => "a TRACE request cannot carry credentials",
        HeaderName => "a header name is not valid",
        HeaderValue => "a header value has a byte that is not allowed",
        BasicCredentials => "the user name or the password cannot be sent as Basic credentials",
        Range => "the range ends before it starts",
        Query => "the query cannot be serialised",
        Form => "the form cannot be serialised",
        Json => "the JSON body cannot be serialised",
        PartName => "a name in the multipart form has a control character",
        PartType => "a content type in the multipart form is not a valid header value",
        /// The entity tag of a resumed download is not a strong one in quotes.
        EntityTag => "the entity tag is not a strong one",
        /// There is nothing left to download from there.
        ResumeOffset => "the offset is not below the complete length",
        /// It has no declared length, is empty, or does not fit in the whole.
        UploadChunk => "the chunk has no length, or it does not fit in the upload",
        /// The URL, the method, the body, the redirect policy or one of the
        /// fields that pin the download.
        ResumedUpload => "the pinned upload was changed after it was made",
        ResumedDownload => "the pinned download was changed after it was made",
        /// The path given to the `Unix` connector is empty, too long or has a zero
        /// byte in it. A name outside the file system, which Linux has, begins with
        /// one and can have more.
        EmptySocketPath => "empty Unix socket name",
        RelativeSocketPath => "Unix socket path must be absolute",
        SocketPathNul => "Unix socket path contains a zero byte",
        SocketPathTooLong => "Unix socket name is too long",
        /// A Tokio client was polled outside a runtime.
        Runtime => "the client requires a current Tokio runtime",
        /// See `Client::send_within`.
        Clock => "the cutoff is not on the clock of the client",
        /// The connector omitted origin authentication for HTTPS, returned a
        /// forwarder where forbidden, or chose the wrong tunnel protocol.
        Route => "the connector gave a route that this request cannot take",
    }
}

#[cfg(feature = "high-level-client")]
pub use client::*;
#[cfg(feature = "high-level-client")]
mod client;
