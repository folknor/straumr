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
        {
            straumr_base::quotes_nobody!();
        }
        impl straumr_base::QuotesNobody for $name {}
    };
}

reasons! {
    /// What of a request, and which rule it breaks: a source of
    /// [`ErrorKind::Invalid`](crate::ErrorKind::Invalid).
    AdmissionRule {
        /// The URL parser takes such a path or query and HTTP does not, as one
        /// with a broken percent escape.
        Target => "the path or the query of the URL is no valid request target",
        UrlCredentials => "the URL holds a user name or a password",
        Host => "the URL has no host that can be asked for",
        /// Another scheme than `http` and `https`.
        Scheme => "the scheme of the URL is not supported",
        /// `Config::scheme_policy` refuses it.
        SchemePolicy => "the scheme policy refuses a request without TLS",
        /// `CONNECT` is a connector's to send.
        Method => "the method cannot be sent by this client",
        /// Anything but a body whose length is known to be zero.
        TraceBody => "a TRACE request cannot have a body",
        /// The answer to `TRACE` repeats the request.
        TraceCredentials => "a TRACE request cannot carry credentials",
    }
}
reasons! { BuildError {
        Url => "the URL cannot be parsed",
        HeaderName => "a header name is not valid",
        HeaderValue => "a header value has a byte that is not allowed",
        BasicCredentials => "the user name or the password cannot be sent as Basic credentials",
        Range => "the range ends before it starts",
        Query => "the query cannot be serialised",
        Form => "the form cannot be serialised",
        Json => "the JSON body cannot be serialised",
        PartName => "a name in the multipart form has a control character that is no line break",
        PartType => "a content type in the multipart form is not a valid header value",
        /// The entity tag of a resumed download is not a strong one in quotes.
        EntityTag => "the entity tag is not a strong one",
        /// There is nothing left to download from there.
        ResumeOffset => "the offset is not below the complete length",
        /// It has no declared length, is empty, or does not fit in the whole.
        UploadChunk => "the chunk has no length, or it does not fit in the upload",
        /// `Range`, `If-Range`, `Accept-Encoding` or `Content-Range` was given to a
        /// `resume::ResumeRequest`, which has set them itself.
        PinnedHeader => "a resume field cannot be replaced",
    }
}
reasons! { ContextError {
        /// A Tokio client could not find its runtime or use its timers.
        Runtime => "the client requires a current Tokio runtime with timers",
        /// The configured clock requires the executor that the caller would block.
        BlockingClock => "a blocking client needs an independent clock",
        /// See `Client::send_within`.
        Clock => "the cutoff is not on the clock of the client",
    }
}

pub use client::*;
mod client;
