//! How the thread of a handler sleeps while it waits, and what can end that.
use super::bell::Bell;
use super::endpoint::{Endpoint, READABLE, timespec};
use super::listener::{Blocking, Slot};
use crate::EventSink;
use crate::model::HandlerWaitFailure as Failure;
use crate::time::Deadline;
use rustix::event::{PollFlags, poll};
use std::{sync::Arc, task::Waker, time::Instant};
use straumr_base::time::Clock;
use straumr_host::{Alone, Sleeper, Timer};

/// What has ended a rest. Each is a call to look again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Rested {
    /// The waker, the time, or nothing.
    Again,
    /// The socket has input, or an end.
    Client,
    /// This cannot be rested on any more.
    Broken,
}

/// Until its waker is woken, or a time comes on the clock of the server.
pub(super) enum Rest<'a> {
    Alone(Sleeper<Alone>),
    /// Or until the client sends something, or leaves.
    Beside(Beside<'a>),
}
pub(super) struct Beside<'a> {
    timer: Timer,
    bell: Borrowed<'a>,
    client: &'a Endpoint,
}

impl<'a> Rest<'a> {
    pub fn alone(clock: &straumr_base::Shared<dyn Clock>) -> Self {
        Self::Alone(Sleeper::alone(straumr_host::BlockingClock::require(
            clock.clone(),
        )))
    }
    /// Alone if the system has no descriptor for it.
    pub fn beside(slot: &'a Slot, clock: &straumr_base::Shared<dyn Clock>) -> Self {
        let home = (&slot.hall().driver, &slot.sink);
        let Some(bell) = Borrowed::open(home, Bell::new) else {
            return Self::alone(clock);
        };
        Self::Beside(Beside {
            timer: Timer::new(
                straumr_host::BlockingClock::require(clock.clone()),
                bell.bell.waker(),
            ),
            bell,
            client: slot.socket(),
        })
    }
    pub fn hears_the_client(&self) -> bool {
        matches!(self, Self::Beside(_))
    }
    pub fn waker(&self) -> Waker {
        match self {
            Self::Alone(sleeper) => sleeper.waker(),
            Self::Beside(beside) => beside.bell.bell.waker(),
        }
    }
    /// Before a look at anything that may end the wait. A wake from here on ends the rest. False
    /// if this is broken.
    pub fn begin(&mut self) -> bool {
        match self {
            Self::Alone(sleeper) => {
                sleeper.begin();
                true
            }
            Self::Beside(beside) => beside.bell.drain(),
        }
    }
    /// Until `until`, or no longer than `cap` by the time of the system. With one the client is
    /// not listened to.
    pub fn rest(&mut self, until: Deadline, cap: Option<Instant>) -> Rested {
        match self {
            Self::Alone(sleeper) => {
                // That the time is up is found by the next look.
                let _late = sleeper.sleep(until, cap.map(straumr_host::SystemWake::at), |()| true);
                Rested::Again
            }
            Self::Beside(beside) => beside.rest(until, cap),
        }
    }
}

impl Beside<'_> {
    fn rest(&mut self, until: Deadline, cap: Option<Instant>) -> Rested {
        let Some(left) = self
            .timer
            .wait(until)
            .left(cap.map(straumr_host::SystemWake::at))
        else {
            return Rested::Again;
        };
        let mut fds = [self.bell.bell.poll_fd(), self.client.poll_fd(READABLE)];
        let both = if cap.is_some() { 1 } else { 2 };
        // real-time: on a clock of another time, the timer rings the bell.
        match poll(&mut fds[..both], Some(&timespec(left))) {
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            // It says nothing of the client. The other rest needs no poll.
            Err(error) => {
                return self
                    .bell
                    .broken(Failure::Poll(std::io::Error::from(error).kind()));
            }
        }
        let ends = PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL;
        if fds[0].revents().intersects(ends) {
            return self.bell.broken(Failure::Descriptor);
        }
        if both == 2 && !fds[1].revents().is_empty() {
            return Rested::Client;
        }
        Rested::Again
    }
}

/// A bell of the server's, which goes back unless it is broken. Nobody else drains it meanwhile.
/// Whoever had it before can still ring it, which is one look for nothing.
struct Borrowed<'a> {
    bell: Arc<Bell>,
    home: &'a Blocking,
    sink: &'a EventSink,
    sound: bool,
}
impl<'a> Borrowed<'a> {
    fn open(
        (home, sink): (&'a Blocking, &'a EventSink),
        create: impl FnOnce() -> std::io::Result<Bell>,
    ) -> Option<Self> {
        let bell = match home.spare_bell() {
            Some(bell) => bell,
            None => match create() {
                Ok(bell) => Arc::new(bell),
                Err(error) => {
                    sink.handler_wait(Err(Failure::Open(error.kind())));
                    return None;
                }
            },
        };
        Some(Self {
            bell,
            home,
            sink,
            sound: true,
        })
    }
    fn drain(&mut self) -> bool {
        if self.sound
            && let Err(error) = self.bell.try_drain()
        {
            self.broken(Failure::Drain(error.kind()));
        }
        self.sound
    }
    fn broken(&mut self, reason: Failure) -> Rested {
        self.sound = false;
        self.sink.handler_wait(Err(reason));
        Rested::Broken
    }
}
impl Drop for Borrowed<'_> {
    fn drop(&mut self) {
        // It can have broken with its last ring. If a late one still breaks it, whoever has it next
        // finds that.
        if self.sound && self.bell.drain() {
            self.home.keep_bell(Arc::clone(&self.bell));
            self.sink.handler_wait(Ok(()));
        }
    }
}

#[test]
fn handler_sampling_counts_fallbacks_until_a_sound_wait_recovers() {
    use crate::ListenerEvent;
    let (tx, rx) = std::sync::mpsc::sync_channel(4);
    let hall = crate::admission::Hall::<Blocking>::detached();
    let events = super::listener::Events::default().with_channel(tx);
    let home = (&hall.driver, &events.sink);
    let kind = std::io::ErrorKind::OutOfMemory;
    for _ in 0..2 {
        assert!(Borrowed::open(home, || Err(kind.into())).is_none());
    }
    assert!(
        matches!(rx.try_recv(), Ok(ListenerEvent::HandlerSampling { reason: Failure::Open(k), total: 1 }) if k == kind)
    );
    assert!(rx.try_recv().is_err());
    drop(Borrowed::open(home, Bell::new).unwrap());
    assert!(matches!(
        rx.try_recv(),
        Ok(ListenerEvent::Recovered {
            from: crate::Streak::HandlerWait,
            ..
        })
    ));
    let mut bell = Borrowed::open(home, Bell::new).unwrap();
    assert_eq!(bell.broken(Failure::Descriptor), Rested::Broken);
    drop(bell);
    assert!(matches!(
        rx.try_recv(),
        Ok(ListenerEvent::HandlerSampling {
            reason: Failure::Descriptor,
            total: 3
        })
    ));
    assert_eq!(events.stop.stats().sampled_waits(), 3);
    assert!(rx.try_recv().is_err());
}
