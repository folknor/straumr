use super::*;
/// What the HTTP client observed while consuming the request body.
#[non_exhaustive]
#[derive(Clone)]
pub enum RequestBodyFailure {
    /// The reader panicked while the connection read from it.
    Panicked,
    /// The reader reported more bytes than its buffer holds. If it met such a count in a stream
    /// that it reads from itself, that is an error of the reader's and [`Self::Reader`].
    ImpossibleCount(straumr_base::BadCount),
    /// The body did not have the declared length. A reader's own error that holds such a
    /// mismatch is about something else, and is [`Self::Reader`].
    Length(crate::BodyMismatch),
    /// Inspect explicitly. The reader's error may contain private data.
    Reader(Held<io::Error>),
}

impl fmt::Debug for RequestBodyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Panicked => f.write_str("Panicked"),
            Self::ImpossibleCount(count) => f.debug_tuple("ImpossibleCount").field(count).finish(),
            Self::Length(mismatch) => f.debug_tuple("Length").field(mismatch).finish(),
            Self::Reader(error) => f
                .debug_tuple("Reader")
                .field(&straumr_base::Shown::new(&***error))
                .finish(),
        }
    }
}
impl fmt::Display for RequestBodyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Panicked => "the reader of the request body panicked",
            Self::ImpossibleCount(_) => {
                "request body reader returned more bytes than its buffer holds"
            }
            Self::Length(_) => "the request body did not have its declared length",
            Self::Reader(_) => "the reader of the request body failed",
        })
    }
}
impl StdError for RequestBodyFailure
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Panicked => None,
            Self::ImpossibleCount(count) => Some(count),
            Self::Length(mismatch) => Some(mismatch),
            Self::Reader(error) => Some(&***error),
        }
    }
}
impl straumr_base::QuotesNobody for RequestBodyFailure {}
impl RequestBodyFailure {
    /// The source of the [`Error`]: what the reader or the length said by itself, if that is an
    /// error already.
    pub(super) fn cause(&self) -> &(dyn StdError + 'static) {
        match self {
            Self::Length(mismatch) => mismatch,
            Self::Reader(error) => &***error,
            Self::Panicked | Self::ImpossibleCount(_) => self,
        }
    }
}
