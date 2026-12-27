//! Whether a stream that gave `Pending` has nothing, or has only put its caller off.
use std::{
    cell::Cell,
    task::{Context, Poll},
};

thread_local! {
    /// Whether the poll that runs in this thread was put off. A mark beside the result passes
    /// through every stream that only hands a poll on, whoever wrote it.
    static PUT_OFF: Cell<bool> = const { Cell::new(false) };
}

/// What [`ask`] heard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked<T> {
    Ready(T),
    /// There is nothing, as far as the streams below know, and the task is woken when that
    /// changes.
    Nothing,
    /// Nobody has looked to the end, and there may well be something. The task has been woken,
    /// or is as soon as its poll is over, to ask again.
    PutOff,
}

/// For a stream that ends a poll before it knows whether there is anything, because it was
/// interrupted too often or to give other tasks a turn: wakes the task and returns `Pending`.
/// Whoever polls through [`ask`] is told that this is no sign of an empty stream.
///
/// [`poll_again`](crate::poll_again) does it for a call that was interrupted.
///
/// ```
/// use straumr_time::{Asked, ask, come_again};
/// use std::task::{Context, Poll, Waker};
///
/// let mut cx = Context::from_waker(Waker::noop());
/// assert_eq!(ask(&mut cx, |cx| come_again::<()>(cx)), Asked::PutOff);
/// assert_eq!(ask(&mut cx, |_| Poll::<()>::Pending), Asked::Nothing);
/// ```
pub fn come_again<T>(cx: &Context<'_>) -> Poll<T> {
    put_off();
    crate::apart(|| cx.waker().wake_by_ref());
    Poll::Pending
}

/// [`come_again`] for a stream whose task is sure to be woken already, once its poll is over.
#[doc(hidden)]
pub fn put_off() {
    PUT_OFF.set(true);
}

/// Puts the mark back as it was, also if the poll panics and somebody around it goes on.
pub(crate) struct Restore(bool);
impl Drop for Restore {
    fn drop(&mut self) {
        PUT_OFF.set(self.0);
    }
}
/// Begins without a mark, for as long as this is kept.
pub(crate) fn unmarked() -> Restore {
    Restore(PUT_OFF.replace(false))
}

/// Polls a stream and tells apart the two things that `Pending` can mean.
///
/// It hears what is said with [`come_again`] anywhere below in this call, also through streams
/// that know nothing of it, and with the feature `tokio` that Tokio holds back a task that has
/// used its share of a turn. It cannot hear a stream that puts its caller off in some other
/// way, or that is read by another task.
///
/// What is heard here goes no further. A stream that asks another one and then puts off its own
/// caller says so again, and one that polls something else on the side, such as output during a
/// read, does that within an `ask` of its own, or [`apart`](crate::apart) if it is nothing to
/// this stream.
pub fn ask<T>(cx: &mut Context<'_>, poll: impl FnOnce(&mut Context<'_>) -> Poll<T>) -> Asked<T> {
    let _around = unmarked();
    if let Poll::Ready(ready) = poll(cx) {
        return Asked::Ready(ready);
    }
    if PUT_OFF.get() {
        return Asked::PutOff;
    }
    // Without any budget nobody can tell whether Tokio has looked or has held the task back. If
    // the stream is not Tokio's it may have looked, and does not wake the task then.
    #[cfg(feature = "tokio")]
    if !tokio::task::coop::has_budget_remaining() {
        crate::apart(|| cx.waker().wake_by_ref());
        return Asked::PutOff;
    }
    Asked::Nothing
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{self, ErrorKind},
        panic::{AssertUnwindSafe, catch_unwind},
        task::Waker,
    };

    #[test]
    fn what_is_heard_goes_no_further_and_hides_nothing_from_before() {
        let mut cx = Context::from_waker(Waker::noop());
        let pending = |_: &mut Context<'_>| Poll::<()>::Pending;
        let cut = |cx: &mut Context<'_>| {
            crate::poll_again::<()>(
                Poll::Ready(Err(io::Error::from(ErrorKind::Interrupted))),
                cx,
            )
        };
        assert!(matches!(ask(&mut cx, cut), Asked::PutOff));
        // Nothing is left of it, nor of one that nobody asked for.
        assert_eq!(ask(&mut cx, pending), Asked::Nothing);
        assert!(cut(&mut cx).is_pending());
        assert_eq!(ask(&mut cx, pending), Asked::Nothing);
        let within = ask(&mut cx, |cx| {
            assert!(matches!(ask(cx, cut), Asked::PutOff));
            Poll::<()>::Pending
        });
        assert_eq!(within, Asked::Nothing);
        let before = ask(&mut cx, |cx| {
            assert!(cut(cx).is_pending());
            assert_eq!(ask(cx, pending), Asked::Nothing);
            let panic = || ask(cx, |_| -> Poll<()> { panic!("on purpose") });
            assert!(catch_unwind(AssertUnwindSafe(panic)).is_err());
            Poll::<()>::Pending
        });
        assert_eq!(before, Asked::PutOff);
        let ready = ask(&mut cx, |cx| {
            assert!(cut(cx).is_pending());
            Poll::Ready(1)
        });
        assert_eq!(ready, Asked::Ready(1));
    }

    /// Tokio's socket has input, and does not look.
    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn a_task_that_tokio_holds_back_has_heard_nothing_of_the_stream() {
        use std::{future::poll_fn, pin::pin};
        use tokio::{io::AsyncReadExt, net::TcpStream, task::coop};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut near = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (far, _) = listener.accept().await.unwrap();
        far.writable().await.unwrap();
        assert_eq!(far.try_write(b"x").unwrap(), 1);
        near.readable().await.unwrap();
        let mut buf = [0; 2];
        poll_fn(|cx| {
            while coop::has_budget_remaining() {
                assert!(pin!(coop::consume_budget()).poll(cx).is_ready());
            }
            let asked = ask(cx, |cx| pin!(near.read(&mut buf)).poll(cx));
            assert!(matches!(asked, Asked::PutOff), "{asked:?}");
            Poll::Ready(())
        })
        .await;
        assert_eq!(near.read(&mut buf).await.unwrap(), 1);
        poll_fn(|cx| {
            let asked = ask(cx, |cx| pin!(near.read(&mut buf)).poll(cx));
            assert!(matches!(asked, Asked::Nothing), "{asked:?}");
            Poll::Ready(())
        })
        .await;
    }
}
