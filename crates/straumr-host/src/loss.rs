//! Who ends the wait for input once a stream can send nothing any more.
use crate::{Asked, ask, is_news_of_loss};
#[cfg(test)]
use crate::{apart, news_of_loss};
use std::{
    io,
    task::{Context, Poll},
    time::Duration,
};
#[cfg(test)]
use straumr_base::time::repoll;
use straumr_base::{
    ambient::{listen, listener},
    panics::discard,
};

/// How long a client waits for an answer once it can send nothing any more. The peer can have
/// said why, in a refusal or a goodbye that is still on its way. But the failure is known
/// by then, and a caller that has turned all its times off is to hear of it too.
///
/// HTTP can renew this allowance once the answer has started. WebSocket
/// opening counts from the failed write, capped by its opening deadline.
/// An open WebSocket starts on the first receive needing input. Neither
/// WebSocket wait renews. The protocol decides when it can still use an answer.
pub const LAST_ANSWER_TIME: Duration = crate::tuning::LAST_ANSWER_TIME;

/// Makes a read for a caller that has a limit of its own for how long it waits, also after the
/// output of the stream was lost. Beside what came of `read` it gives the error of the output, if
/// a stream below has lost it. To poll a stream there is [`ask_past_loss`].
///
/// A stream with a protocol of its own, such as TLS, can find out in a read that it can send
/// nothing any more. Its peer may then wait for what it will never get, so a read that
/// finds no input reports the loss after a short search, and is over. In here it
/// [does not](waits_past_loss): it goes on to be `Pending`, and [says](say_loss) the loss
/// beside that. An answer that the peer still sends is found so. The loss is said again by each
/// read, so whoever reads on has to know it already.
///
/// It reaches as far as [`ask`](crate::ask) does: through any streams that only hand the
/// read on, and not to one that is read by another task. A stream that also polls something
/// that has nothing to do with this read does that [`crate::apart`].
///
/// A read that blocks tells nobody anything before it returns. So this is for one whose caller
/// has the loss already and has begun its limit, over a stream that a limit can end, see
/// [`BoundedIo`](crate::BoundedIo). Before that there is [`read_until_loss`].
///
/// ```
/// use straumr_host::{read_past_loss, say_loss, waits_past_loss};
/// use std::{io::ErrorKind, task::Poll};
///
/// let (read, lost) = read_past_loss(|| {
///     say_loss(|| ErrorKind::BrokenPipe.into());
///     assert!(waits_past_loss());
///     Poll::<()>::Pending
/// });
/// assert!(read.is_pending());
/// assert_eq!(lost.unwrap().kind(), ErrorKind::BrokenPipe);
/// assert!(!waits_past_loss());
/// ```
pub fn read_past_loss<T>(read: impl FnOnce() -> T) -> (T, Option<io::Error>) {
    listen(true, read)
}

/// [`read_past_loss`] for a blocking read whose caller does not know of a loss yet. If the
/// stream finds one and would keep the thread waiting, it ends the read with the
/// [news](crate::news_of_loss) instead. The caller begins its limit then and makes the read again, past
/// the loss.
pub fn read_until_loss<T>(read: impl FnOnce() -> T) -> (T, Option<io::Error>) {
    listen(false, read)
}

/// [`ask`] and [`read_past_loss`] in one, for whoever polls a stream. The caller ends the wait at
/// a time of its own once it has heard of a loss, which each poll says again.
///
/// A loss comes before what the poll has read: that can end the caller's work, which is then
/// told of it. Only a read that failed for good knows the reason itself, or a better one, such
/// as an alert of the peer. So nothing is said beside that.
///
/// ```
/// use straumr_host::{Asked, ask_past_loss, say_loss};
/// use std::{io::{self, ErrorKind}, task::{Context, Poll, Waker}};
///
/// let mut cx = Context::from_waker(Waker::noop());
/// let (asked, lost) = ask_past_loss(&mut cx, |_| {
///     say_loss(|| ErrorKind::BrokenPipe.into());
///     Poll::<io::Result<()>>::Pending
/// });
/// assert!(matches!(asked, Asked::Nothing));
/// assert_eq!(lost.unwrap().kind(), ErrorKind::BrokenPipe);
/// ```
pub fn ask_past_loss<T>(
    cx: &mut Context<'_>,
    poll: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> (Asked<io::Result<T>>, Option<io::Error>) {
    // No poll waits, so there is nothing to end for the news.
    let (asked, lost) = read_past_loss(|| ask(cx, poll));
    let failure = match &asked {
        Asked::Ready(Err(e)) => Some(e),
        _ => None,
    };
    let lost = simultaneous_loss(lost, failure);
    (asked, lost)
}

/// Resolve simultaneous input and output failures after the driver has
/// classified retryable timeouts. Only a permanent read error supersedes
/// the output loss. Disposing of it cannot mark a surrounding poll.
#[must_use]
pub fn simultaneous_loss(
    lost: Option<io::Error>,
    failure: Option<&io::Error>,
) -> Option<io::Error> {
    if lost.is_some()
        && failure.is_some_and(|e| e.kind() != io::ErrorKind::Interrupted && !is_news_of_loss(e))
    {
        discard(lost);
        None
    } else {
        lost
    }
}

/// Whether the read that runs in this thread belongs to a caller of [`read_past_loss`], who ends
/// the wait for input.
#[must_use]
pub fn waits_past_loss() -> bool {
    listener().is_some()
}

/// Whether a loss was said that the caller does not know of, who then reads [until](read_until_loss) one.
pub(crate) fn is_news() -> bool {
    listener() == Some((false, true))
}

/// For a stream that is read and has lost its output for good: tells a caller of
/// [`read_past_loss`], whatever the read comes to. The first one that is said counts. `error` is
/// not asked for if nobody listens.
pub fn say_loss(error: impl FnOnce() -> io::Error) {
    straumr_base::ambient::say_loss(error);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::{
        io::ErrorKind::{self, BrokenPipe, ConnectionReset, WriteZero},
        panic::{AssertUnwindSafe, catch_unwind},
    };

    fn say(kind: ErrorKind) {
        say_loss(|| kind.into());
    }
    fn heard(read: impl FnOnce()) -> Option<ErrorKind> {
        read_past_loss(read).1.map(|error| error.kind())
    }

    #[test]
    fn only_a_loss_that_nobody_knows_of_is_news() {
        let news = || {
            assert!(news_of_loss().is_none(), "nothing was said yet");
            say(BrokenPipe);
            apart(|| assert!(news_of_loss().is_none()));
            news_of_loss()
        };
        assert!(news().is_none());
        assert!(read_past_loss(news).0.is_none());
        let (told, lost) = read_until_loss(news);
        let told = told.unwrap();
        assert!(is_news_of_loss(&told));
        assert_eq!(told.kind(), ErrorKind::WouldBlock);
        assert_eq!(lost.unwrap().kind(), BrokenPipe);
        assert!(!is_news_of_loss(&ErrorKind::WouldBlock.into()));
        assert!(!is_news_of_loss(&io::Error::other(told)));
    }

    #[test]
    fn a_read_that_failed_for_good_knows_better_than_the_loss() {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut heard = |read: Poll<io::Result<()>>| {
            let polled = ask_past_loss(&mut cx, |_| {
                say(BrokenPipe);
                read
            });
            polled.1.map(|error| error.kind())
        };
        let fails = |kind: ErrorKind| Poll::Ready(Err(kind.into()));
        assert_eq!(heard(Poll::Pending), Some(BrokenPipe));
        assert_eq!(heard(Poll::Ready(Ok(()))), Some(BrokenPipe));
        assert_eq!(heard(fails(ErrorKind::Interrupted)), Some(BrokenPipe));
        assert_eq!(heard(fails(ErrorKind::InvalidData)), None);
    }

    #[test]
    fn the_first_loss_is_heard_and_goes_no_further() {
        say_loss(|| panic!("nobody listens"));
        assert!(!waits_past_loss());
        assert_eq!(heard(|| ()), None);
        let first = heard(|| {
            say(BrokenPipe);
            say(WriteZero);
            assert!(waits_past_loss());
        });
        assert_eq!(first, Some(BrokenPipe));
        assert_eq!(
            heard(|| assert_eq!(heard(|| say(WriteZero)), Some(WriteZero))),
            None
        );
        let around = heard(|| {
            say(ConnectionReset);
            assert_eq!(heard(|| ()), None);
            let panic = || {
                heard(|| {
                    say(WriteZero);
                    panic!("on purpose")
                })
            };
            assert!(catch_unwind(AssertUnwindSafe(panic)).is_err());
        });
        assert_eq!(around, Some(ConnectionReset));
        assert!(!waits_past_loss());
    }

    #[test]
    fn a_synchronous_wake_and_discard_are_outside_the_read() {
        struct Inline;
        impl std::task::Wake for Inline {
            fn wake(self: std::sync::Arc<Self>) {
                say(BrokenPipe);
            }
        }
        impl Drop for Inline {
            fn drop(&mut self) {
                say(ConnectionReset);
            }
        }
        let waker = std::task::Waker::from(std::sync::Arc::new(Inline));
        let ((), loss) = read_past_loss(|| {
            repoll(&waker);
            discard(waker);
        });
        assert!(loss.is_none());
    }

    #[test]
    fn base_wakes_and_cleanup_cannot_mark_the_enclosing_poll() {
        use std::{sync::Arc, task::Waker};
        use straumr_base::{
            panics::{Contained, discard, let_go},
            wakers::{CallerWaker, handoff, wake_all},
        };

        struct Inline;
        impl std::task::Wake for Inline {
            fn wake(self: Arc<Self>) {
                crate::put_off();
                say(BrokenPipe);
                panic!("inline task");
            }
        }
        impl Drop for Inline {
            fn drop(&mut self) {
                crate::put_off();
                say(ConnectionReset);
            }
        }
        let task = || CallerWaker::from(Waker::from(Arc::new(Inline)));
        let mut cx = Context::from_waker(Waker::noop());
        let (asked, lost) = ask_past_loss(&mut cx, |_| {
            task().wake();
            wake_all([task()]);
            handoff([task()]);
            drop(Contained::new(Inline));
            discard(Inline);
            let_go(Inline);
            Poll::<io::Result<()>>::Pending
        });
        assert!(matches!(asked, Asked::Nothing));
        assert!(lost.is_none());

        let (asked, lost) = ask_past_loss(&mut cx, |_| {
            crate::put_off();
            say(WriteZero);
            task().wake();
            Poll::<io::Result<()>>::Pending
        });
        assert!(matches!(asked, Asked::PutOff));
        assert_eq!(lost.unwrap().kind(), WriteZero);
    }

    #[test]
    fn what_is_done_apart_neither_hears_nor_is_heard() {
        let around = heard(|| {
            apart(|| {
                assert!(!waits_past_loss());
                say(WriteZero);
            });
            assert!(waits_past_loss());
        });
        assert_eq!(around, None);
        let before = heard(|| {
            say(BrokenPipe);
            let panic = || apart(|| panic!("on purpose"));
            assert!(catch_unwind(AssertUnwindSafe(panic)).is_err());
        });
        assert_eq!(before, Some(BrokenPipe));
    }

    /// An error can be of a type whose drop runs any code, and so can what makes it.
    #[test]
    fn an_error_that_is_given_up_says_nothing() {
        use std::sync::OnceLock;
        /// Whether it found itself in somebody's call. An assertion of its own would go no further.
        static WITHIN: OnceLock<bool> = OnceLock::new();
        #[derive(Debug)]
        struct Speaks;
        impl std::fmt::Display for Speaks {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("speaks")
            }
        }
        impl std::error::Error for Speaks {}
        impl Drop for Speaks {
            fn drop(&mut self) {
                WITHIN.get_or_init(waits_past_loss);
                say(WriteZero);
            }
        }
        let around = heard(|| {
            let panic = || {
                read_past_loss(|| {
                    say_loss(|| io::Error::other(Speaks));
                    panic!("on purpose")
                })
            };
            assert!(catch_unwind(AssertUnwindSafe(panic)).is_err());
            assert!(waits_past_loss());
        });
        assert_eq!(around, None);
        assert_eq!(WITHIN.get(), Some(&false));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let around = heard(|| {
            let (_, lost) = ask_past_loss::<()>(&mut cx, |_| {
                say_loss(|| io::Error::other(Speaks));
                Poll::Ready(Err(ConnectionReset.into()))
            });
            assert!(lost.is_none());
        });
        assert_eq!(around, None);
        let around = heard(|| {
            let cut = io::Error::new(ErrorKind::Interrupted, Speaks);
            assert!(crate::poll_again::<()>(Poll::Ready(Err(cut)), &cx).is_pending());
        });
        assert_eq!(around, None);
        let made = heard(|| {
            let panic = || say_loss(|| panic!("on purpose"));
            assert!(catch_unwind(AssertUnwindSafe(panic)).is_err());
            say(BrokenPipe);
        });
        assert_eq!(made, Some(BrokenPipe));
    }

    #[test]
    fn making_a_loss_cannot_put_off_the_read() {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (asked, lost) = ask_past_loss::<()>(&mut cx, |_| {
            struct Deferred;
            impl Drop for Deferred {
                fn drop(&mut self) {
                    crate::put_off();
                }
            }
            say_loss(|| {
                crate::put_off();
                BrokenPipe.into()
            });
            let unused = Deferred;
            say_loss(move || {
                drop(unused);
                WriteZero.into()
            });
            Poll::Pending
        });
        assert!(matches!(asked, Asked::Nothing));
        assert_eq!(lost.unwrap().kind(), BrokenPipe);
    }

    /// The variables of a thread go in no order that anybody can rely on.
    #[test]
    fn a_read_as_the_thread_ends_has_a_result() {
        struct Late(std::sync::mpsc::Sender<bool>);
        impl Drop for Late {
            fn drop(&mut self) {
                let (open, lost) = read_past_loss(|| {
                    say(BrokenPipe);
                    waits_past_loss()
                });
                // Either there is a scope or there is none.
                self.0.send(open == lost.is_some()).unwrap();
            }
        }
        thread_local! {
            static LATE: Cell<Option<Late>> = const { Cell::new(None) };
        }
        let (done, read) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            LATE.set(Some(Late(done)));
            assert_eq!(heard(|| say(BrokenPipe)), Some(BrokenPipe));
        });
        thread.join().unwrap();
        assert_eq!(read.recv(), Ok(true));
    }
}
