use super::*;
pub(crate) type Pending = Pin<Box<dyn Future<Output = io::Result<Trailers>> + Send>>;
/// The fields of [`Reply::trailers`]. As on a [`Response`], the first field that
/// may not be sent is reported when they are, and breaks the reply off. A field
/// that a recipient needs before the body, such as `content-type`, `set-cookie`
/// or `date`, is a
/// [`UsageError::TrailerNotAllowed`](crate::UsageError::TrailerNotAllowed).
#[derive(Clone, Default)]
pub struct Trailers {
    fields: Vec<(String, Vec<u8>)>,
    error: Option<crate::UsageError>,
}
impl Trailers {
    pub fn new() -> Self {
        Self::default()
    }
    #[must_use]
    pub fn field(mut self, name: &str, value: impl AsRef<[u8]>) -> Self {
        let value = value.as_ref();
        match validate_trailer(name, value) {
            Ok(()) => self.fields.push((name.to_ascii_lowercase(), value.into())),
            Err(error) => {
                self.error.get_or_insert(
                    error.at(straumr_http_core::FieldSection::Trailers.field(self.fields.len())),
                );
            }
        }
        self
    }
    pub(crate) fn checked(self) -> io::Result<CheckedTrailers> {
        match self.error {
            Some(error) => Err(error.into()),
            None => Ok(CheckedTrailers(self.fields)),
        }
    }
}
#[derive(Default)]
pub(crate) struct CheckedTrailers(Vec<(String, Vec<u8>)>);
impl CheckedTrailers {
    #[cfg(feature = "h2")]
    pub(crate) fn nonempty(self) -> Option<Self> {
        (!self.0.is_empty()).then_some(self)
    }
    pub(crate) fn fields(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.0.iter().map(|(n, v)| (&n[..], &v[..]))
    }
}
/// Shows the names of the fields and the lengths of the values.
impl std::fmt::Debug for Trailers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let fields = self.fields.iter().map(|(name, value)| (name, value.len()));
        f.debug_map().entries(fields).finish()
    }
}
/// The trailers as the end of a body, so that whatever watches over a source
/// does so over them.
pub(crate) struct Closing {
    trailers: Pending,
    done: Arc<crate::locks::TrailersLock<Option<Trailers>>>,
}
impl Closing {
    pub fn watch(trailers: Pending) -> (Reader, Arc<crate::locks::TrailersLock<Option<Trailers>>>) {
        let done = Arc::default();
        let closing = Self {
            trailers,
            done: Arc::clone(&done),
        };
        (Reader::plain(closing), done)
    }
}
impl AsyncRead for Closing {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let trailers = std::task::ready!(self.trailers.as_mut().poll(cx))?;
        *self.done.lock() = Some(trailers);
        Poll::Ready(Ok(0))
    }
}
