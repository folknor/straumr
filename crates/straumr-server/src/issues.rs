//! Typed payloads that can cross the application boundary inside an I/O
//! error. Keep their safe formatting and cloning independent of the code
//! that produces them.
mod capacity;
mod reply;
pub use capacity::{NoPlace, NoWorker, Refusal};
pub use reply::{InvalidField, MetadataOnly, NoValue, ProducerPanicked, SettledErrorTooLarge};

/// A view of the direct payload of a handler error. Keep the original
/// I/O error intact for diagnostics and for matching a shared transport loss.
/// Looking through its causes would also blame failures of the application's
/// own connections on the request.
#[non_exhaustive]
pub enum HandlerError<'a> {
    Body(&'a crate::BodyError),
    Refused(Refusal),
    Rewrite(&'a RewriteError),
    Value(&'a NoValue),
    #[cfg(feature = "extract")]
    Path(&'a PathError),
    Other(&'a std::io::Error),
}

impl<'a> HandlerError<'a> {
    /// Classify a handler result before it becomes a reply. A body error
    /// that reports lack of capacity is still a body error here.
    pub fn of(error: &'a std::io::Error) -> Self {
        if let Some(body) = crate::BodyError::of(error) {
            return Self::Body(body);
        }
        if let Some(reason) = Refusal::direct(error) {
            return Self::Refused(reason);
        }
        if let Some(payload) = error.get_ref() {
            if let Some(e) = payload.downcast_ref() {
                return Self::Rewrite(e);
            }
            if let Some(e) = payload.downcast_ref() {
                return Self::Value(e);
            }
            #[cfg(feature = "extract")]
            if let Some(e) = payload.downcast_ref() {
                return Self::Path(e);
            }
        }
        Self::Other(error)
    }

    pub(crate) fn body(self) -> Option<&'a crate::BodyError> {
        if let Self::Body(body) = self {
            Some(body)
        } else {
            None
        }
    }
}

/// A rejected intermediate path or a request head that could not hold the final path.
#[derive(Debug, Clone)]
pub struct RewriteError {
    /// Zero-based position in registration order.
    pub step: usize,
    pub cause: crate::UsageError,
}
impl std::fmt::Display for RewriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "App::rewrite_path step {} failed ({})",
            self.step, self.cause
        )
    }
}
impl std::error::Error for RewriteError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
impl straumr_base::QuotesNobody for RewriteError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CookieError {
    InvalidName,
    InvalidValue,
    SecureRequired,
}
impl std::fmt::Display for CookieError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidName => "cookie name must be a token",
            Self::InvalidValue => "cookie value contains a forbidden byte",
            Self::SecureRequired => "cookie prefix requires secure transport",
        })
    }
}
impl std::error::Error for CookieError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for CookieError {}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forwarding {
    XForwardedFor,
    RealIp,
    Forwarded,
}
/// Why there is no client address to trust.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WalkProblem {
    /// A trusted proxy has not sent the header.
    Missing,
    /// The header is not of its form, or names no address.
    Malformed,
    /// There are more trusted proxies than the limit.
    TooManyHops,
}
impl std::fmt::Display for WalkProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => "a trusted proxy sent no forwarding header",
            Self::Malformed => "the forwarding header is malformed",
            Self::TooManyHops => "the forwarding header has too many hops",
        })
    }
}
impl std::error::Error for WalkProblem
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for WalkProblem {}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalkError {
    pub field: Forwarding,
    pub max_hops: usize,
    pub problem: WalkProblem,
}
impl std::fmt::Display for WalkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({} with a limit of {} hops)",
            self.problem,
            self.field.name(),
            self.max_hops
        )
    }
}
impl std::error::Error for WalkError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for WalkError {}

impl Forwarding {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::XForwardedFor => "x-forwarded-for",
            Self::RealIp => "x-real-ip",
            Self::Forwarded => "forwarded",
        }
    }
}

#[cfg(feature = "compression")]
mod encoding {
    /// The Zstandard encoder neither consumed input nor produced output.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ZstdStalled(pub EncoderOperation);
    impl std::fmt::Display for ZstdStalled {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "Zstandard encoder stalled during {:?}", self.0)
        }
    }
    impl std::error::Error for ZstdStalled
    where
        Self: Send + Sync + 'static,
    {
        straumr_base::quotes_nobody!();
    }
    impl straumr_base::QuotesNobody for ZstdStalled {}

    /// What comes behind the bytes that an encoder is given.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum EncoderOperation {
        More,
        /// Nothing for now, so all that there was has to come out.
        Flush,
        End,
    }
}
#[cfg(feature = "compression")]
pub use encoding::{EncoderOperation, ZstdStalled};
#[cfg(feature = "extract")]
mod path {
    use crate::ContentError;
    use std::fmt;
    /// The captures of the route are not what `Path` was asked for.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum PathError {
        /// The client has asked for a path that the handler cannot use, which is a 400: a capture
        /// is no `T`, or is [malformed](ContentError::is_malformed). What a type of the
        /// application's says without naming a reason of the other kind is taken for this.
        Content(ContentError),
        /// The route does not have the captures that the type with this name asks for, or no
        /// capture can be one of its parts. That is a fault of the application, so it is a 500, with
        /// this error in `Reply::outcome`.
        Route(TypeName),
    }
    /// The name of a type that `Path` was asked for.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct TypeName(pub(crate) &'static str);
    impl TypeName {
        /// As [`std::any::type_name`] gives it.
        pub fn as_str(&self) -> &'static str {
            self.0
        }
    }
    impl fmt::Display for TypeName {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }
    impl fmt::Debug for TypeName {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }
    impl fmt::Display for PathError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Content(error) => error.fmt(f),
                Self::Route(name) => write!(f, "the captures of the route do not make a {name}"),
            }
        }
    }
    impl std::error::Error for PathError
    where
        Self: Send + Sync + 'static,
    {
        straumr_base::quotes_nobody!();
    }
    impl straumr_base::QuotesNobody for PathError {}
}
#[cfg(feature = "extract")]
pub use path::{PathError, TypeName};
#[cfg(feature = "files")]
mod file {
    use std::io;
    use straumr_http_core::ContentCoding;
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FileStep {
        CloneRoot,
        Component {
            index: std::num::NonZeroUsize,
            operation: FileOperation,
            representation: ContentCoding,
        },
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FileOperation {
        Open,
        Metadata,
        Modified,
        Validate,
        Seek,
        Read,
    }
    /// Context carried by an I/O error while serving a file.
    ///
    /// ```
    /// use straumr_server::web::files::FileError;
    ///
    /// fn encoded_tail_length(error: &std::io::Error) -> Option<usize> {
    ///     Some(error.get_ref()?.downcast_ref::<FileError>()?.tail_bytes)
    /// }
    /// ```
    pub struct FileError {
        pub step: FileStep,
        /// Length in bytes of the encoded path tail supplied to the directory.
        pub tail_bytes: usize,

        pub(crate) source: io::Error,
    }
    impl std::fmt::Debug for FileError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("FileError")
                .field("step", &self.step)
                .field("tail_bytes", &self.tail_bytes)
                .field("source", &straumr_base::Shown::new(&self.source))
                .finish()
        }
    }
    impl std::fmt::Display for FileError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self.step {
                FileStep::CloneRoot => write!(
                    f,
                    "could not clone file root (encoded tail {} bytes)",
                    self.tail_bytes
                ),
                FileStep::Component {
                    index,
                    operation,
                    representation,
                } => write!(
                    f,
                    "could not serve a file ({operation:?} component {index}, encoded tail {} bytes, representation {})",
                    self.tail_bytes,
                    representation.token()
                ),
            }
        }
    }
    impl std::error::Error for FileError
    where
        Self: Send + Sync + 'static,
    {
        straumr_base::quotes_nobody!();
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.source)
        }
    }
    impl straumr_base::QuotesNobody for FileError {}
}
#[cfg(feature = "files")]
pub use file::{FileError, FileOperation, FileStep};

use std::error::Error;
crate::failure::copied_types! {
    ProducerPanicked,
    #[cfg(any(feature = "json", feature = "form", feature = "multipart", feature = "extract"))]
    crate::ContentError,
    NoPlace,
    NoValue,
    MetadataOnly,
    SettledErrorTooLarge,
    InvalidField,
    crate::FieldError,
    CookieError,
    RewriteError,
    #[cfg(feature = "compression")]
    ZstdStalled,
    NoWorker,
    Refusal,
    WalkError,
    #[cfg(feature = "extract")]
    PathError,
}
