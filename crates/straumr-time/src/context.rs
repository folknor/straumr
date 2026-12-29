//! Work in the middle of a poll that is not of that poll. `straumr_base::ambient` owns the rule.

#[cfg(feature = "stream")]
/// Does something in the middle of a poll that has nothing to do with the stream that is polled,
/// such as a call of a waker or a poll of another connection. Whoever polls through
/// [`ask`](crate::ask) or [`crate::read_past_loss`] hears nothing of it, and it does not find itself in
/// their call. Blocking operation bounds and transport suspensions
/// remain in effect throughout this synchronous call.
///
/// ```
/// use straumr_time::{Asked, apart, ask, come_again};
/// use std::task::{Context, Poll, Waker};
///
/// let mut cx = Context::from_waker(Waker::noop());
/// let asked = ask(&mut cx, |cx| {
///     assert!(apart(|| come_again::<()>(cx)).is_pending());
///     Poll::<()>::Pending
/// });
/// assert_eq!(asked, Asked::Nothing);
/// ```
pub fn apart<T>(work: impl FnOnce() -> T) -> T {
    straumr_base::ambient::apart(work)
}

/// Request another poll. The executor may run a task inline.
pub fn repoll(waker: &std::task::Waker) {
    straumr_base::ambient::foreign(|| waker.wake_by_ref());
}
