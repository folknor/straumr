//! An error of others in an event.
use std::{borrow::Borrow, fmt, io, ops::Deref, sync::Arc};

/// The error of a [`ListenerEvent`](crate::ListenerEvent), which reads as the
/// [`io::Error`] that it holds. An application can get one from a handler or a stream of its
/// own, with any text in it, and a log prints events with `Debug`. So that of this shows its
/// kind and no such text. Whoever wants all of it takes the error itself, by [`Deref`] or
/// [`into_inner`](Self::into_inner).
pub struct Reported<E = io::Error>(E);
impl<E> Reported<E> {
    pub fn new(error: E) -> Self {
        Self(error)
    }
    pub fn into_inner(self) -> E {
        self.0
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
        self.0.borrow()
    }
}
impl<E: Borrow<io::Error>> fmt::Debug for Reported<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        straumr_base::Shown::new(&**self).fmt(f)
    }
}
impl Reported<Arc<io::Error>> {
    /// Another owner of the same error.
    pub fn shared(&self) -> Arc<io::Error> {
        Arc::clone(&self.0)
    }
}

#[test]
fn what_is_printed_is_not_what_others_wrote() {
    #[derive(Debug)]
    struct Theirs;
    impl fmt::Display for Theirs {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("SECRET")
        }
    }
    impl std::error::Error for Theirs {}
    let owned = Reported::new(io::Error::other(Theirs));
    let shared = Reported::new(Arc::new(io::Error::other("SECRET")));
    for shown in [format!("{owned:?}"), format!("{shared:#?}")] {
        assert!(!shown.contains("SECRET") && !shown.contains("Theirs"));
        assert!(shown.contains("Other"));
    }
    // The error is still there, for whoever asks for it.
    assert_eq!(owned.to_string(), "SECRET");
    assert!(
        owned
            .into_inner()
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Theirs>)
    );
    let again = shared.shared();
    assert!(Arc::ptr_eq(&again, &shared.into_inner()));
}
