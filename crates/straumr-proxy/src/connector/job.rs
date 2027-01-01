//! The work of one route, where others can get at it than the caller whose it is.
//!
//! A login that was never seen to work is tried by one attempt at a time. While that one is
//! under way its caller can stop polling: another arm of a `select` runs, or a stream is not
//! read. The turn cannot be taken from it, since the answer to the password may lie in the
//! socket already. So whoever waits for the turn polls the attempt. What comes of the route is
//! its own caller's all the same.
use crate::locks::JobLock;
use crate::logins::{Helped, PasswordTurn};
use std::{
    any::Any,
    future::Future,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll, Wake, Waker},
};
use straumr_base::{
    panics::{Contained, discard},
    wakers::{wake_all, waker_of},
};

type Work<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// It is polled by one at a time, with a waker of its own. The lock is held neither for that
/// nor when any of it is dropped, and no other lock is taken with it.
struct Job<T> {
    state: JobLock<State<T>>,
    waker: Waker,
    /// Of the caller that began it, whose sockets and timers need it.
    #[cfg(feature = "tokio")]
    runtime: Option<tokio::runtime::Handle>,
}

struct State<T> {
    stage: Stage<T>,
    /// It was woken since the last poll began.
    ready: bool,
    /// `None` if the caller was woken and has not looked since.
    caller: Option<Waker>,
    /// The turn that it has with a login, for which others wait.
    turn: Option<PasswordTurn>,
}

enum Stage<T> {
    Stored(Work<T>),
    /// Whoever polls it has it, and brings it back only if this is still so.
    Out,
    /// It ended in a poll of somebody else's, and the caller has not seen that yet.
    Over(Outcome<T>),
    /// The caller has the result, or has given it up.
    Closed,
}

enum Outcome<T> {
    Done(T),
    Panicked(Contained<Option<Box<dyn Any + Send>>>),
}

/// Weak, since whatever the work waits for can keep the waker.
struct Bell<T>(Weak<Job<T>>);
impl<T: Send + 'static> Wake for Bell<T> {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(job) = self.0.upgrade() {
            job.ring();
        }
    }
}

impl<T: Send + 'static> Job<T> {
    /// The work can go on. While somebody polls it, that is told once it is back.
    fn ring(&self) {
        let mut state = self.state.lock();
        state.ready = true;
        let callers = state.callers();
        drop(state);
        callers.wake();
    }

    fn run(&self, work: &mut Work<T>) -> Poll<T> {
        #[cfg(feature = "tokio")]
        let _entered = self.runtime.as_ref().map(tokio::runtime::Handle::enter);
        work.as_mut().poll(&mut Context::from_waker(&self.waker))
    }

    fn put_back(&self, work: Work<T>) {
        let mut state = self.state.lock();
        if !matches!(state.stage, Stage::Out) {
            drop(state);
            discard(work);
            return;
        }
        state.stage = Stage::Stored(work);
        let callers = state.callers();
        drop(state);
        callers.wake();
    }

    fn poll(&self, cx: &Context<'_>) -> Poll<T> {
        let mut waker = Some(waker_of(cx));
        let mut state = self.state.lock();
        std::mem::swap(&mut state.caller, &mut waker);
        let stage = match &state.stage {
            Stage::Stored(_) => {
                state.ready = false;
                std::mem::replace(&mut state.stage, Stage::Out)
            }
            Stage::Over(_) => std::mem::replace(&mut state.stage, Stage::Closed),
            Stage::Out | Stage::Closed => Stage::Out,
        };
        drop(state);
        discard(waker);
        let mut work = match stage {
            Stage::Stored(work) => work,
            Stage::Over(Outcome::Done(result)) => return Poll::Ready(result),
            Stage::Over(Outcome::Panicked(mut panic)) => match panic.take() {
                // panic: is that of the work, which somebody else had polled for this caller.
                Some(panic) => std::panic::resume_unwind(panic),
                None => return Poll::Pending,
            },
            Stage::Out | Stage::Closed => return Poll::Pending,
        };
        let polled = self.run(&mut work);
        if polled.is_pending() {
            self.put_back(work);
        } else {
            self.state.lock().stage = Stage::Closed;
        }
        polled
    }

    /// For good. What is left of it is for whoever closes it, so that nothing of it runs or is
    /// dropped before they are ready for that. `None` if somebody polls it right now, who then
    /// drops it.
    fn close(&self) -> Option<Stage<T>> {
        let mut state = self.state.lock();
        let stage = std::mem::replace(&mut state.stage, Stage::Closed);
        let caller = state.caller.take();
        drop(state);
        discard(caller);
        (!matches!(stage, Stage::Out)).then_some(stage)
    }
}

/// Whom to wake.
#[derive(Default)]
struct Callers {
    own: Option<Waker>,
    others: Option<PasswordTurn>,
}
impl Callers {
    fn wake(self) {
        wake_all(self.own);
        if let Some(turn) = self.others {
            turn.call();
        }
    }
}
impl<T> State<T> {
    /// All who can poll the work, if it is there and can go on.
    fn callers(&mut self) -> Callers {
        if !self.ready || !matches!(self.stage, Stage::Stored(_)) {
            return Callers::default();
        }
        Callers {
            own: self.caller.take(),
            others: self.turn.clone(),
        }
    }
}

impl<T: Send + 'static> Helped for Job<T> {
    fn serve(&self, turn: Option<PasswordTurn>) {
        let before = std::mem::replace(&mut self.state.lock().turn, turn);
        drop(before);
    }

    fn help(&self, turn: &PasswordTurn) -> bool {
        let mut state = self.state.lock();
        // Its caller can have gone on without the turn, and what it does then is nobody
        // else's business.
        let has_turn = state.turn.as_ref().is_some_and(|own| own.is(turn));
        if !has_turn || !state.ready || !matches!(state.stage, Stage::Stored(_)) {
            return false;
        }
        let Stage::Stored(mut work) = std::mem::replace(&mut state.stage, Stage::Out) else {
            return false;
        };
        state.ready = false;
        drop(state);
        // panic: goes on in the caller, if it is polled again.
        let outcome = match catch_unwind(AssertUnwindSafe(|| self.run(&mut work))) {
            Ok(Poll::Pending) => {
                self.put_back(work);
                return true;
            }
            Ok(Poll::Ready(result)) => Outcome::Done(result),
            Err(panic) => Outcome::Panicked(Contained::new(Some(panic))),
        };
        discard(work);
        let mut state = self.state.lock();
        let given_up = !matches!(state.stage, Stage::Out);
        let left = if given_up {
            Some(outcome)
        } else {
            state.stage = Stage::Over(outcome);
            None
        };
        let caller = state.caller.take();
        drop(state);
        discard(left);
        wake_all(caller);
        true
    }
}

/// What the caller has of it. Dropping it gives the work up.
pub(super) struct Running<T: Send + 'static>(Arc<Job<T>>);

/// What was left of work that was given up. Its drop is that of the work.
pub(super) struct Rest<T>(Option<Stage<T>>);

impl<T: Send + 'static> Running<T> {
    /// `make` gets what the work says to a login that it takes a turn with.
    pub fn new<W: Future<Output = T> + Send + 'static>(
        make: impl FnOnce(Weak<dyn Helped>) -> W,
    ) -> Self {
        Self(Arc::new_cyclic(|job: &Weak<Job<T>>| Job {
            waker: Arc::new(Bell(Weak::clone(job))).into(),
            state: JobLock::new(State {
                stage: Stage::Stored(Box::pin(make(Weak::clone(job) as Weak<dyn Helped>))),
                ready: false,
                caller: None,
                turn: None,
            }),
            #[cfg(feature = "tokio")]
            runtime: tokio::runtime::Handle::try_current().ok(),
        }))
    }

    pub fn poll(&mut self, cx: &Context<'_>) -> Poll<T> {
        self.0.poll(cx)
    }

    /// Something that the work looks at has changed.
    pub fn ring(&self) {
        self.0.ring();
    }

    /// Gives it up, and keeps what is left. The second is whether it was at rest: otherwise
    /// somebody else is in the middle of a poll of it, and whatever it says about itself can
    /// still change.
    pub fn give_up(&mut self) -> (Rest<T>, bool) {
        let left = self.0.close();
        let at_rest = left.is_some();
        (Rest(left), at_rest)
    }
}

impl<T: Send + 'static> Drop for Running<T> {
    fn drop(&mut self) {
        drop(self.0.close());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Proxy,
        logins::{Logins, Permit},
        tuning::login::LOGIN_BACKOFF,
    };
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    };
    use straumr_test_support::HandClock;

    #[derive(Default)]
    struct Woken(AtomicUsize);
    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, SeqCst);
        }
    }
    impl Woken {
        fn take(&self) -> usize {
            self.0.swap(0, SeqCst)
        }
    }
    type Waiting = Pin<Box<dyn Future<Output = crate::HandshakeResult<Option<Permit>>> + Send>>;
    /// The memory of one login, and callers that wait for it.
    #[derive(Clone)]
    struct Login(Arc<Logins>, Arc<HandClock>);
    impl Login {
        fn new() -> Self {
            let clock = HandClock::new();
            Self(Arc::new(Logins::new(clock.handle())), clock)
        }
        fn admit(&self, own: Option<Weak<dyn Helped>>) -> Waiting {
            let logins = Arc::clone(&self.0);
            Box::pin(async move {
                let proxy = Proxy::parse("http://u:p@p").unwrap();
                logins
                    .admit(
                        crate::logins::test_route(),
                        &crate::logins::Key::configured(&proxy).unwrap(),
                        straumr_base::time::Timeout::After(LOGIN_BACKOFF),
                        own,
                    )
                    .await
                    .map(Some)
            })
        }
    }
    fn poll<T>(work: &mut Pin<Box<dyn Future<Output = T> + Send>>, woken: &Arc<Woken>) -> Poll<T> {
        let waker = Waker::from(Arc::clone(woken));
        work.as_mut().poll(&mut Context::from_waker(&waker))
    }
    fn poll_job<T: Send + 'static>(job: &mut Running<T>) -> Poll<T> {
        job.poll(&Context::from_waker(Waker::noop()))
    }

    /// The work is woken while somebody polls it. One who came for it meanwhile found nothing,
    /// and has to hear of it again once it is back.
    #[test]
    fn a_wake_during_a_poll_is_told_when_the_work_is_back() {
        let login = Login::new();
        let [woken, other] = [(); 2].map(|()| Arc::<Woken>::default());
        let mut second = login.admit(None);
        let (of, seen) = (login.clone(), Arc::clone(&other));
        let mut job = Running::new(|own| async move {
            let _permit = of.admit(Some(own)).await;
            let mut polls = 0;
            std::future::poll_fn(|cx| {
                polls += 1;
                if polls == 2 {
                    assert!(poll(&mut second, &seen).is_pending());
                    cx.waker().wake_by_ref();
                    assert_eq!(seen.take(), 0, "there is nothing to poll yet");
                }
                Poll::<()>::Pending
            })
            .await;
        });
        assert!(poll_job(&mut job).is_pending());
        let mut first = login.admit(None);
        assert!(poll(&mut first, &woken).is_pending());
        assert_eq!(woken.take(), 0);
        job.ring();
        assert_eq!(woken.take(), 1);
        assert!(poll(&mut first, &woken).is_pending());
        assert_eq!((woken.take(), other.take()), (1, 1));
    }

    /// The caller goes while somebody else polls its attempt. Until that one is done with it
    /// nobody has the turn, and the password that is out counts once.
    #[test]
    fn work_that_is_given_up_during_a_poll_is_dropped_after_it() {
        let login = Login::new();
        let woken = Arc::<Woken>::default();
        let owner = Arc::new(Mutex::new(None::<Running<()>>));
        let (of, own_handle) = (login.clone(), Arc::clone(&owner));
        let mut other = login.admit(None);
        let job = Running::new(|own| async move {
            let mut permit = of.admit(Some(own)).await.unwrap().unwrap();
            let sent = permit.poll_send(|| Poll::Ready(Ok(1)));
            assert!(matches!(sent, Poll::Ready(Ok(1))));
            std::future::poll_fn(|_| {
                let owner = own_handle.lock().unwrap().take();
                if owner.is_some() {
                    drop(owner);
                    assert!(poll(&mut other, &Arc::default()).is_pending());
                }
                Poll::<()>::Pending
            })
            .await;
        });
        let mut job = job;
        assert!(poll_job(&mut job).is_pending());
        job.ring();
        *owner.lock().unwrap() = Some(job);
        let mut waiting = login.admit(None);
        // It polls the attempt, and then waits for the pause that this leaves.
        assert!(poll(&mut waiting, &woken).is_pending());
        assert!(owner.lock().unwrap().is_none());
        login.1.advance(crate::tuning::login::login_delay(
            1,
            straumr_base::time::Timeout::After(LOGIN_BACKOFF),
        ));
        assert!(woken.take() > 0);
        assert!(poll(&mut waiting, &woken).is_ready());
    }

    /// Once the attempt has let go of the turn it is nobody else's business.
    #[test]
    fn nobody_helps_an_attempt_without_its_turn() {
        /// Between a login and its attempt.
        struct Spy(Weak<dyn Helped>, Mutex<Option<PasswordTurn>>);
        impl Helped for Spy {
            fn serve(&self, turn: Option<PasswordTurn>) {
                if let Some(turn) = &turn {
                    *self.1.lock().unwrap() = Some(turn.clone());
                }
                self.0.upgrade().unwrap().serve(turn);
            }
            fn help(&self, turn: &PasswordTurn) -> bool {
                self.0.upgrade().unwrap().help(turn)
            }
        }
        let login = Login::new();
        let (of, polls) = (login.clone(), Arc::new(AtomicUsize::new(0)));
        let count = Arc::clone(&polls);
        let spy = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&spy);
        let mut job = Running::new(|own| async move {
            let spy = Arc::new(Spy(own, Mutex::default()));
            *kept.lock().unwrap() = Some(Arc::clone(&spy));
            let spy = Arc::downgrade(&spy) as Weak<dyn Helped>;
            let mut permit = of.admit(Some(spy)).await.unwrap().unwrap();
            std::future::poll_fn(|_| {
                if count.fetch_add(1, SeqCst) == 1 {
                    permit.pass_turn();
                }
                Poll::<()>::Pending
            })
            .await;
        });
        assert!(poll_job(&mut job).is_pending());
        let spy = spy.lock().unwrap().take().unwrap();
        let turn = spy.1.lock().unwrap().take().unwrap();
        assert!(!spy.help(&turn), "it cannot go on");
        for (helps, polled) in [(true, 2), (false, 2)] {
            job.ring();
            assert_eq!((spy.help(&turn), polls.load(SeqCst)), (helps, polled));
        }
    }
}
