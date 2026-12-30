//! The one stop that every server and every request of theirs knows of, whatever runs them.
//!
//! Wakers and what they wake are somebody else's code, which can do anything, also stop the
//! same source. So none is cloned, woken or dropped here with anything locked.
use crate::{
    Clocks,
    locks::{StopLineLock, StopPlaceLock},
    time::Deadline,
};
#[cfg(test)]
use std::time::Duration;
use std::{
    collections::BTreeMap,
    fmt,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll, Waker},
};
use straumr_base::{nothing_locked, panics::discard, wakers::wake_all};
use straumr_time::{BlockingClock, Sleeper, SystemClock};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum End {
    Stopped = 1,
    Abandoned = 2,
}

/// Zero while live. Only the first transition publishes an end.
#[derive(Default)]
struct Publication(AtomicU8);
impl Publication {
    fn end(&self) -> Option<End> {
        match self.0.load(Ordering::Acquire) {
            0 => None,
            1 => Some(End::Stopped),
            2 => Some(End::Abandoned),
            _ => unreachable!("only End values can be published"),
        }
    }

    fn publish(&self, end: End) -> bool {
        self.0
            .compare_exchange(0, end as u8, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

#[derive(Default)]
struct Shared {
    state: Publication,
    line: StopLineLock<Line>,
}
/// Everybody who waits. Nobody comes in once an end has been published.
#[derive(Default)]
struct Line {
    /// How many have ever waited, which numbers them.
    joined: u64,
    waiting: BTreeMap<u64, Arc<Place>>,
}
/// The waker of one who waits. It has a lock of its own, so that a poll holds up nobody else.
#[derive(Default)]
struct Place(StopPlaceLock<Option<Waker>>);
impl Place {
    fn take(&self) -> Option<Waker> {
        self.0.lock().take()
    }
    fn install(&self, waker: &Waker) {
        let known = self.0.lock().as_ref().is_some_and(|w| w.will_wake(waker));
        if !known {
            nothing_locked();
            let waker = waker.clone();
            let before = self.0.lock().replace(waker);
            discard(before);
        }
    }
}
impl Shared {
    fn join(&self) -> Option<(u64, Arc<Place>)> {
        let mut line = self.line.lock();
        if self.state.end().is_some() {
            return None;
        }
        let id = line.joined;
        line.joined += 1;
        let place = Arc::<Place>::default();
        line.waiting.insert(id, Arc::clone(&place));
        Some((id, place))
    }
    fn leave(&self, (id, place): (u64, Arc<Place>)) {
        let listed = self.line.lock().waiting.remove(&id);
        drop(listed);
        discard(place.take());
    }
    /// Those who wait, after the state has changed. Whoever installs a waker looks at that
    /// again, so it does not matter who comes first to an empty place.
    fn empty(&self) -> Vec<Waker> {
        let waiting = std::mem::take(&mut self.line.lock().waiting);
        waiting.values().filter_map(|place| place.take()).collect()
    }
}
/// What the clones of a source share.
struct Owner(Arc<Shared>);
impl Drop for Owner {
    fn drop(&mut self) {
        if self.0.state.publish(End::Abandoned) {
            // A task that waits for what never comes would otherwise be kept by its own waker.
            self.0.empty().into_iter().for_each(discard);
        }
    }
}

/// Stops whoever has a [`StopToken`] of it. Clones are the same source.
///
/// It is for a connection that you drive yourself, whose `web::ContextInfo::stop` it gives, and
/// for anything else of yours that is to end together. The servers have their own:
/// [`ShutdownHandle::token`](crate::blocking::ShutdownHandle::token) is that of a blocking one,
/// and each request has the token of its server.
///
/// If the last one is dropped without a stop, there is none.
///
/// ```
/// # #[cfg(all(feature = "web", feature = "tokio"))] {
/// use straumr_server::{DrainReport, StopSource, web::{App, runtime::Server}};
/// use tokio::net::TcpListener;
///
/// async fn both(a: TcpListener, b: TcpListener, stop: &StopSource) -> std::io::Result<(DrainReport, DrainReport)> {
///     let (a, b) = tokio::join!(
///         Server::new(App::default()).tcp(a, stop.token().stopped()),
///         Server::new(App::default()).tcp(b, stop.token().stopped()),
///     );
///     Ok((a?, b?))
/// }
/// # }
/// ```
#[derive(Clone)]
pub struct StopSource(Arc<Owner>);
impl Default for StopSource {
    fn default() -> Self {
        Self(Arc::new(Owner(Arc::default())))
    }
}
impl StopSource {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Stop, for good. This wakes whoever waits, on this thread and before it returns. Others
    /// can see the stop before that is done, and a second call does not wait for the first.
    pub fn stop(&self) {
        if self.mark() {
            self.notify();
        }
    }
    /// Whether this caller was the first to mark the stop. This runs no code
    /// of anybody else's, so it can be called under a lock.
    pub(crate) fn mark(&self) -> bool {
        self.0.0.state.publish(End::Stopped)
    }
    pub(crate) fn is_marked(&self) -> bool {
        self.0.0.state.end() == Some(End::Stopped)
    }
    /// Tell those who wait of the [mark](Self::mark).
    pub(crate) fn notify(&self) {
        wake_all(self.0.0.empty());
    }
    #[must_use]
    pub fn token(&self) -> StopToken {
        StopToken(Some(Arc::clone(&self.0.0)))
    }
}
impl fmt::Debug for StopSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.token().shown("StopSource", f)
    }
}

/// Lets code watch for a stop, without the means to cause one. It is the same on every server,
/// for synchronous code and for async code on any executor.
///
/// The default is one that never stops.
#[derive(Clone, Default)]
pub struct StopToken(Option<Arc<Shared>>);
impl StopToken {
    /// Whether the stop is there. It stays.
    #[must_use]
    pub fn stopping(&self) -> bool {
        self.state() == Some(End::Stopped)
    }
    /// Wait for the stop.
    ///
    /// ```
    /// use straumr_server::StopToken;
    ///
    /// async fn say_goodbye(stop: StopToken) {
    ///     stop.stopped().await;
    ///     println!("goodbye");
    /// }
    /// ```
    pub fn stopped(&self) -> Stopped {
        Stopped {
            token: self.clone(),
            place: None,
        }
    }
    /// Have this thread sleep for `timeout`, or less if the stop comes. Whether that is there.
    /// It goes by the monotonic one of these clocks. In a request that is what
    /// `web::ContextInfo::wait_stop` does with the clocks of its server. A clock that needs its
    /// runtime to advance, such as that of a current-thread Tokio server, wakes no thread, so
    /// `timeout` is then measured by the system's.
    pub fn wait(&self, timeout: impl Into<straumr_time::Timeout>, clocks: &Clocks) -> bool {
        let clock = BlockingClock::new(Arc::clone(clocks.clock()))
            .unwrap_or_else(|| BlockingClock::require(Arc::clone(SystemClock::shared())));
        let mut sleeper = Sleeper::alone(clock);
        let end = Deadline::after(sleeper.now(), timeout);
        let waker = sleeper.waker();
        let mut stopped = self.stopped();
        let mut cx = Context::from_waker(&waker);
        loop {
            sleeper.begin();
            if Pin::new(&mut stopped).poll(&mut cx).is_ready() {
                return true;
            }
            if !sleeper.sleep(end, None, |()| true).recheck() {
                // The clock may have caused it.
                return self.stopping();
            }
        }
    }
    /// Whether it makes sense to look again.
    pub(crate) fn can_stop(&self) -> bool {
        self.state() != Some(End::Abandoned)
    }
    fn state(&self) -> Option<End> {
        self.0
            .as_ref()
            .map_or(Some(End::Abandoned), |shared| shared.state.end())
    }
    fn shown(&self, name: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(name)
            .field("stopping", &self.stopping())
            .finish_non_exhaustive()
    }
}
impl fmt::Debug for StopToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.shown("StopToken", f)
    }
}

/// Ready once the stop is there, and then whenever it is polled. From
/// [`StopToken::stopped`].
#[must_use = "futures do nothing unless they are polled"]
pub struct Stopped {
    token: StopToken,
    /// In the line, from the first poll until there is nothing to wait for any more.
    place: Option<(u64, Arc<Place>)>,
}
impl Stopped {
    #[cfg(all(feature = "web", feature = "tokio"))]
    pub(crate) fn stopping(&self) -> bool {
        self.token.stopping()
    }
    fn leave(&mut self) {
        if let Some(shared) = &self.token.0
            && let Some(place) = self.place.take()
        {
            shared.leave(place);
        }
    }
}
impl Future for Stopped {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.place.is_none() {
            self.place = self.token.0.as_ref().and_then(|shared| shared.join());
        }
        if let Some((_, place)) = &self.place {
            place.install(cx.waker());
        }
        // Behind the waker. A stop from here on finds it.
        match self.token.state() {
            None => Poll::Pending,
            Some(end) => {
                self.leave();
                match end {
                    End::Stopped => Poll::Ready(()),
                    End::Abandoned => Poll::Pending,
                }
            }
        }
    }
}
impl Drop for Stopped {
    fn drop(&mut self) {
        self.leave();
    }
}
impl fmt::Debug for Stopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.token.shown("Stopped", f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{Mutex, atomic::AtomicUsize, mpsc},
        task::Wake,
        thread,
    };
    use straumr_test_support::{AskedClock, HandClock, patience, watched};

    #[test]
    fn only_the_first_end_is_published() {
        for first in [End::Stopped, End::Abandoned] {
            let state = Publication::default();
            assert_eq!(state.end(), None);
            assert!(state.publish(first));
            assert!(!state.publish(End::Stopped));
            assert!(!state.publish(End::Abandoned));
            assert_eq!(state.end(), Some(first));
        }
    }

    const BEYOND: Duration = Duration::from_secs(3600);

    /// Counts its wakes, and does something with each and as it is dropped.
    struct Task {
        woken: AtomicUsize,
        on_wake: fn(&StopSource),
        on_drop: Mutex<Option<StopSource>>,
        source: StopSource,
    }
    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.woken.fetch_add(1, Ordering::SeqCst);
            (self.on_wake)(&self.source);
        }
    }
    impl Drop for Task {
        fn drop(&mut self) {
            if let Some(source) = self.on_drop.get_mut().unwrap() {
                source.stop();
            }
        }
    }
    fn task(source: &StopSource, on_wake: fn(&StopSource)) -> Arc<Task> {
        Arc::new(Task {
            woken: AtomicUsize::new(0),
            on_wake,
            on_drop: Mutex::new(None),
            source: source.clone(),
        })
    }
    fn poll(stopped: &mut Stopped, waker: &Waker) -> bool {
        let polled = Pin::new(stopped).poll(&mut Context::from_waker(waker));
        polled.is_ready()
    }
    fn waiting(source: &StopSource) -> usize {
        source.0.0.line.lock().waiting.len()
    }

    /// Synchronous handlers of a current-thread server wait with its clock.
    #[cfg(feature = "tokio")]
    #[test]
    fn a_wait_needs_no_clock_that_wakes_threads() {
        watched(patience(), || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            let clock = straumr_time::TokioClock::from(runtime.handle().clone());
            let clocks = Clocks {
                monotonic: Some(Arc::new(clock)),
                ..Clocks::default()
            };
            let source = StopSource::new();
            let token = source.token();
            assert!(!token.wait(Duration::from_millis(1), &clocks));
            source.stop();
            assert!(token.wait(BEYOND, &clocks));
        });
    }

    #[test]
    fn a_second_stop_leaves_the_wakes_to_the_first() {
        let source = StopSource::new();
        let task = task(&source, |_| {});
        let mut stopped = source.token().stopped();
        assert!(!poll(&mut stopped, &Arc::clone(&task).into()));
        // Pause the first caller after publishing the stop, before taking the line.
        source.mark();
        assert!(source.token().stopping());
        source.clone().stop();
        assert_eq!(task.woken.load(Ordering::SeqCst), 0);
        source.notify();
        assert_eq!(task.woken.load(Ordering::SeqCst), 1);
        assert!(poll(&mut stopped, Waker::noop()));
    }

    #[test]
    fn everybody_hears_of_a_stop_and_of_nothing_else() {
        let source = StopSource::new();
        let token = source.token();
        let tasks = [(); 3].map(|()| task(&source, |_| {}));
        let wakers = tasks.each_ref().map(|task| Waker::from(Arc::clone(task)));
        let mut all = [(); 3].map(|()| token.stopped());
        for (stopped, waker) in all.iter_mut().zip(&wakers) {
            assert!(!poll(stopped, waker) && !poll(stopped, waker));
        }
        // One moves to another task, and one gives up.
        assert!(!poll(&mut all[0], &wakers[1]));
        let [mut a, b, mut c] = all;
        drop(b);
        assert_eq!(waiting(&source), 2);
        assert!(!token.stopping());
        source.stop();
        let woken = tasks.each_ref().map(|t| t.woken.load(Ordering::SeqCst));
        assert_eq!(woken, [0, 1, 1]);
        assert!(token.stopping());
        for _ in 0..2 {
            assert!(poll(&mut a, &wakers[0]) && poll(&mut c, &wakers[2]));
        }
        assert!(poll(&mut token.stopped(), &wakers[0]));
        assert_eq!(waiting(&source), 0);
        drop(source);
        assert!(token.stopping() && token.can_stop());
        drop((a, c, wakers));
        assert!(tasks.iter().all(|task| Arc::strong_count(task) == 1));
    }

    #[test]
    fn without_a_source_there_is_no_stop_and_nobody_is_kept() {
        let source = StopSource::new();
        let other = StopSource::new();
        let token = source.token();
        let task = task(&other, |_| {});
        let waker = Waker::from(Arc::clone(&task));
        let mut stopped = token.stopped();
        assert!(!poll(&mut stopped, &waker));
        let clone = source.clone();
        drop(source);
        assert!(token.can_stop());
        drop(clone);
        assert!(!token.can_stop() && !token.stopping());
        assert_eq!(Arc::strong_count(&task), 2);
        // Also if somebody asks again.
        assert!(!poll(&mut stopped, &waker));
        assert!(!poll(&mut token.stopped(), &waker));
        assert!(!poll(&mut StopToken::default().stopped(), &waker));
        assert_eq!(Arc::strong_count(&task), 2);
        assert_eq!(task.woken.load(Ordering::SeqCst), 0);
        assert!(!token.wait(Duration::from_millis(1), &Clocks::default()));
        assert!(!StopToken::default().can_stop());
    }

    /// A stop as it is woken, a panic, and a stop as the waker is dropped in the middle of a poll.
    #[test]
    fn a_waker_may_do_anything() {
        watched(patience(), || {
            let source = StopSource::new();
            let token = source.token();
            let again = task(&source, StopSource::stop);
            let panics = task(&source, |_| panic!("test waker panic"));
            let last = task(&source, |_| {});
            let mut all = Vec::new();
            for task in [&again, &panics, &last] {
                let mut stopped = token.stopped();
                assert!(!poll(&mut stopped, &Arc::clone(task).into()));
                all.push(stopped);
            }
            source.stop();
            for task in [again, panics, last] {
                assert_eq!(task.woken.load(Ordering::SeqCst), 1);
            }

            let source = StopSource::new();
            let task = task(&StopSource::new(), |_| {});
            *task.on_drop.lock().unwrap() = Some(source.clone());
            let mut stopped = source.token().stopped();
            assert!(!poll(&mut stopped, &task.into()));
            assert!(poll(&mut stopped, Waker::noop()));
            assert_eq!(waiting(&source), 0);
        });
    }

    #[test]
    fn a_stop_ends_a_wait_whenever_it_comes() {
        watched(patience(), || {
            for round in 0..200_u32 {
                let source = StopSource::new();
                let token = source.token();
                let (tx, begins) = mpsc::channel();
                let waits = thread::spawn(move || {
                    tx.send(()).unwrap();
                    token.wait(BEYOND, &Clocks::default())
                });
                begins.recv().unwrap();
                for _ in 0..round {
                    std::hint::spin_loop();
                }
                source.stop();
                assert!(waits.join().unwrap());
            }
        });
    }

    #[test]
    fn a_wait_ends_by_the_clock_it_is_given() {
        watched(patience(), || {
            let clock = HandClock::new();
            let clocks = Clocks {
                monotonic: Some(clock.handle()),
                ..Clocks::default()
            };
            assert!(!StopToken::default().wait(Duration::ZERO, &clocks));
            let source = StopSource::new();
            for token in [StopToken::default(), source.token()] {
                let _mover = clock.run_out(straumr_test_support::Wait::One(BEYOND), || true);
                let start = clock.time();
                assert!(!token.wait(BEYOND, &clocks));
                assert_eq!(clock.time(), start + BEYOND);
            }
        });
    }

    /// The clock itself stops, at any time that it is asked, and takes the unpark of the thread.
    #[test]
    fn a_clock_may_cause_the_stop() {
        thread_local! {
            static LEFT: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
            static STOP: std::cell::RefCell<StopSource> = std::cell::RefCell::default();
        }
        watched(patience(), || {
            let clock = AskedClock::new(|| {
                let left = LEFT.get();
                LEFT.set(left.wrapping_sub(1));
                if left == 0 {
                    STOP.with_borrow(StopSource::stop);
                    thread::park();
                }
            });
            let clocks = Clocks {
                monotonic: Some(clock.handle()),
                ..Clocks::default()
            };
            for asked in 0..2 {
                let source = StopSource::new();
                STOP.set(source.clone());
                LEFT.set(asked);
                // The unpark that it takes is there in any case.
                thread::current().unpark();
                assert!(source.token().wait(BEYOND, &clocks), "{asked}");
            }
        });
    }
}
