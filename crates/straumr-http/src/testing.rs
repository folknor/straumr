//! Forwarding proxies for tests.
use crate::{Cutoff, ForwardProxy, ForwardRequest, OriginHost};

/// A proxy that forwards, with what `make` gives for each request.
pub(crate) fn forwards(
    make: impl FnMut() -> Box<dyn ForwardRequest> + Send + 'static,
) -> Box<dyn ForwardProxy> {
    struct Forwards<F>(F);
    impl<F: FnMut() -> Box<dyn ForwardRequest> + Send> ForwardProxy for Forwards<F> {
        fn request(&mut self, _: &OriginHost, _: &Cutoff) -> Box<dyn ForwardRequest> {
            (self.0)()
        }
    }
    Box::new(Forwards(make))
}
/// The same for a single request.
pub(crate) fn forwards_one(request: Box<dyn ForwardRequest>) -> Box<dyn ForwardProxy> {
    let mut request = Some(request);
    forwards(move || request.take().expect("one request"))
}
