//! An error of others in an event.
use std::{borrow::Borrow, fmt, io, ops::Deref, sync::Arc};

/// The error of a [`ListenerEvent`](crate::ListenerEvent), which reads as the
/// [`io::Error`] that it holds. An application can get one from a handler or a stream of its
/// own, with any text in it, and a log prints events with `Debug`. So that of this shows its
/// kind and no such text. Whoever wants all of it takes the error itself, by [`Deref`] or
/// [`into_inner`](Self::into_inner).
pub struct Reported<E = io::Error>(straumr_base::panics::Contained<E>);
impl<E> Reported<E> {
    pub fn new(error: E) -> Self {
        Self(straumr_base::panics::Contained::new(error))
    }
    /// Take the error and responsibility for dropping its payload.
    pub fn into_inner(self) -> E {
        self.0.into_inner()
    }
}
impl<E> From<E> for Reported<E> {
    fn from(error: E) -> Self {
        Self::new(error)
    }
}
impl<E: Borrow<io::Error>> Deref for Reported<E> {
    type Target = io::Error;
    fn deref(&self) -> &io::Error {
        E::borrow(&self.0)
    }
}
impl<E: Borrow<io::Error>> fmt::Debug for Reported<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        straumr_base::Shown::new(&**self).fmt(f)
    }
}
impl Reported<Arc<io::Error>> {
    /// Another owner of the same error.
    pub fn shared(&self) -> straumr_base::Shared<io::Error> {
        straumr_base::Shared::new(Arc::clone(&self.0))
    }
}

#[cfg(test)]
mod tests;
