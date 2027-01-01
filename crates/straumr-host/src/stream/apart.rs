//! Work in the middle of a poll that is not of that poll. `straumr_base::ambient` owns the rule.

/// Does something in the middle of a poll that has nothing to do with the stream that is polled,
/// such as a call of a waker or a poll of another connection. Whoever polls through
/// [`ask`](crate::stream::ask) or [`read_past_loss`](crate::stream::read_past_loss) hears nothing of it, and it does not find itself in
/// their call.
///
/// Nor does it find itself in a call that blocks. The [bounds](crate::stream::Bound) around it do not hold for it, it
/// takes nothing that was kept for a call which goes on, and no transport is
/// [suspended](crate::stream::without_waiting) for it. So what it waits for is its own to limit, and it can wait for
/// ever. That goes for the very transport of the call around it too: nobody may use that in here.
///
/// ```
/// use straumr_host::stream::{Asked, apart, ask, come_again};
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
