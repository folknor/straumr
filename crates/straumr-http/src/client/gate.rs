//! Whose turn it is to dial, among the callers that can share a connection.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct CallerId(u64);

use super::{dial::Driven, pool::DialLease, *};
use crate::locks::GateLock;
use std::{collections::BTreeMap, sync::Weak, task::Waker};
use straumr_base::{
    panics::discard,
    wakers::{CallerWaker, wake_all},
};
use straumr_time::Deadline;

/// One caller at a time dials, and the others wait in the order in which they came, to
/// share its connection or to be next.
///
/// Nobody can say whether a caller is still polled. A future that is kept and not polled,
/// in a `select!` for one, must not keep the others from a connection. So nobody waits for
/// what only the polls of another caller can bring about. The [`Attendant`], a task on the
/// runtime of the route, sees to that for as long as somebody waits:
/// - A turn that is not taken within [`OFFER_TIME`](crate::socket::tuning::OFFER_TIME) goes to the next. Its caller gets its
///   old place in the order back as soon as it is polled again.
/// - A dial that could go on, and that its caller does not poll for that long, is polled by
///   the attendant. If it ends well there, it is [`Finished`], and whoever has the turn next
///   takes it over.
///
/// The callers of the blocking client are threads that wait for nothing else, so there is
/// no attendant for them.
#[derive(Default)]
pub(super) struct Gate(GateLock<State>);

#[derive(Default)]
struct State {
    last: u64,
    /// A negotiated fallback releases the callers already waiting for that
    /// dial, even if its connection closes before they are polled.
    fallback: Option<(CallerId, Stamp)>,
    /// How many callers have a [`Spot`], also those that are in no queue.
    spots: usize,
    /// Those that wait and were polled since they last had the turn, in the order in which
    /// they came. Without a waker if they were woken to look around.
    queue: BTreeMap<CallerId, Option<CallerWaker>>,
    /// If there is none, nobody is in the queue.
    turn: Option<Turn>,
    /// The answer to all that have a spot. A gate with one is of no use to others.
    failure: Option<Error>,
    /// Only while nobody dials here.
    finished: Option<Finished>,
    attended: bool,
    /// None if it was woken and has not looked since. It is a task of our own, so its waker can
    /// be cloned and dropped with the lock held.
    attendant: Option<Waker>,
}

struct Turn {
    id: Owner,
    hold: Hold,
}
/// Nobody has the turn while what nobody took over is dropped: its room is not free before.
#[derive(PartialEq, Eq)]
enum Owner {
    Clearing,
    Caller(CallerId),
}

enum Hold {
    /// Until then, or it goes to the next. The attendant sets the end when it first sees it.
    Open(Option<Deadline>),
    /// Its caller is at work and does not come back from its poll with this.
    Working,
    Dialing(Weak<dyn Driven>),
}

/// A dial that ended well with the attendant, for whoever has the turn next. This hands a
/// connection over and does not store it: nobody looks after it meanwhile. So it has an end,
/// and is not for those who want a connection from after a later loss.
struct Finished {
    // Before the ticket, which gives back its room.
    transport: Transport,
    ticket: DialLease,
    /// When it was finished, in the order of the pool.
    number: Stamp,
    end: Deadline,
}

impl State {
    /// Gives the turn to the next, who is to be woken once the lock is free.
    fn pass(&mut self) -> Option<CallerWaker> {
        let next = self.queue.pop_first();
        self.turn = next.as_ref().map(|(id, _)| Turn {
            id: Owner::Caller(*id),
            hold: Hold::Open(None),
        });
        next.and_then(|(_, waker)| waker)
    }

    fn holds(&self, id: CallerId) -> bool {
        self.turn
            .as_ref()
            .is_some_and(|turn| turn.id == Owner::Caller(id))
    }

    fn all(&mut self) -> Vec<CallerWaker> {
        let queue = std::mem::take(&mut self.queue);
        let attendant = self.attendant.take().map(CallerWaker::from);
        queue.into_values().chain([attendant]).flatten().collect()
    }
}

/// What a caller finds at the gate.
pub(super) enum Look<'a> {
    Waits,
    /// It has the turn, and nobody takes that from it before the end of this poll.
    Mine(Grant<'a>),
    /// The dial that it waited for has failed.
    Failed(Error),
}

/// The place of one caller, until it goes. It can lose its turn, but not its order.
pub(super) struct Spot {
    gate: Arc<Gate>,
    id: CallerId,
}

impl Gate {
    pub fn join(self: Arc<Self>) -> Spot {
        let mut state = self.0.lock();
        state.last += 1;
        state.spots += 1;
        let id = CallerId(state.last);
        drop(state);
        Spot { gate: self, id }
    }

    /// Somebody has a spot, polled or not, and means this gate and this origin.
    pub fn in_use(&self) -> bool {
        self.0.lock().spots > 0
    }

    pub fn failed(&self) -> bool {
        self.0.lock().failure.is_some()
    }

    /// The attendant is there and has looked.
    #[cfg(all(test, feature = "tokio"))]
    pub fn is_attended(&self) -> bool {
        self.0.lock().attendant.is_some()
    }

    /// There is something for the attendant to look at.
    pub fn call(&self) {
        let attendant = self.0.lock().attendant.take();
        wake_all(attendant);
    }

    /// What the attendant is to do next. It is called for all that comes later.
    fn duty(&self, now: straumr_time::Reading, waker: &Waker, turn: Duration) -> Duty {
        let mut state = self.0.lock();
        state.attendant = Some(waker.clone());
        let open = !matches!(
            state.turn,
            Some(Turn {
                hold: Hold::Working | Hold::Dialing(_),
                ..
            })
        );
        let kept = state.finished.as_ref().map(|finished| finished.end);
        // Nobody may dial before its room is given back. If somebody has the turn and is at
        // work, that one sees to it.
        if open && kept.is_some_and(|end| end.passed(now).unwrap_or(true)) {
            let before = state.turn.replace(Turn {
                id: Owner::Clearing,
                hold: Hold::Working,
            });
            // Its turn is not up, so it is in line again. It was woken for it already.
            if let Some(Turn {
                id: Owner::Caller(id),
                hold: Hold::Open(end),
            }) = before
                && !end.is_some_and(|end| end.passed(now).unwrap_or(true))
            {
                state.queue.entry(id).or_default();
            }
            return Duty::TakeDown(state.finished.take());
        }
        if state.queue.is_empty() && kept.is_none() || state.failure.is_some() {
            state.attended = false;
            state.attendant = None;
            return Duty::Over;
        }
        let end = match &mut state.turn {
            Some(Turn {
                hold: Hold::Open(end),
                ..
            }) => {
                let end = *end.get_or_insert_with(|| Deadline::after(now, turn));
                if end.passed(now).unwrap_or(true) {
                    return Duty::Wake(state.pass());
                }
                end
            }
            Some(Turn {
                hold: Hold::Dialing(dial),
                ..
            }) => return Duty::Dial(Weak::clone(dial)),
            Some(Turn {
                hold: Hold::Working,
                ..
            }) => return Duty::Wait(Deadline::Never),
            None => Deadline::Never,
        };
        Duty::Wait(kept.map_or(end, |kept| kept.earlier(end).unwrap_or(Deadline::At(now))))
    }

    /// The attendant is gone before its time: its runtime was shut down, or it panicked.
    /// Nobody else would see to those that wait, and another one may end like this one.
    fn deserted(&self) {
        let gone = Error::new(crate::Reason::Local(crate::LocalKind::Task));
        let mut state = self.0.lock();
        state.attended = false;
        state.failure.get_or_insert_with(|| gone.clone());
        let wakers = state.all();
        let finished = state.finished.take();
        let dial = match state.turn.take() {
            Some(Turn {
                hold: Hold::Dialing(dial),
                ..
            }) => dial.upgrade(),
            _ => None,
        };
        drop(state);
        discard(finished);
        if let Some(dial) = dial {
            dial.lost(gone);
        }
        wake_all(wakers);
    }
}

impl Spot {
    /// Takes the turn if nobody has it.
    pub fn claim(&self) -> bool {
        let mut state = self.gate.0.lock();
        if state.failure.is_some() || state.turn.is_some() {
            return false;
        }
        state.turn = Some(Turn {
            id: Owner::Caller(self.id),
            hold: Hold::Working,
        });
        true
    }

    /// Whoever waits is woken for the next look. Whoever has the turn either goes on to dial
    /// or [`leaves it open`](Self::leave_open).
    pub fn look(&self, waker: &Waker) -> Look<'_> {
        let mut waker = Some(CallerWaker::new(waker));
        let mut state = self.gate.0.lock();
        let found = if let Some(failure) = &state.failure {
            Look::Failed(failure.clone())
        } else if state.turn.is_none() || state.holds(self.id) {
            state.turn = Some(Turn {
                id: Owner::Caller(self.id),
                hold: Hold::Working,
            });
            Look::Mine(Grant(self))
        } else {
            let kept = state.queue.entry(self.id).or_default();
            std::mem::swap(kept, &mut waker);
            Look::Waits
        };
        drop(state);
        discard(waker);
        found
    }

    /// The poll ends, and the caller has the turn and did not dial.
    pub fn leave_open(&self) {
        let mut state = self.gate.0.lock();
        if let Some(turn) = state
            .turn
            .as_mut()
            .filter(|turn| turn.id == Owner::Caller(self.id))
        {
            turn.hold = Hold::Open(None);
        }
        drop(state);
        self.gate.call();
    }

    /// From here on the attendant sees to the dial. Returns why not if it is gone by now, and
    /// nobody would.
    pub fn dials(&self, dial: Weak<dyn Driven>) -> Option<Error> {
        let mut state = self.gate.0.lock();
        if let Some(turn) = state
            .turn
            .as_mut()
            .filter(|turn| turn.id == Owner::Caller(self.id))
        {
            turn.hold = Hold::Dialing(dial);
        }
        state.failure.clone()
    }

    pub fn gate(&self) -> &Arc<Gate> {
        &self.gate
    }

    pub fn is_at(&self, gate: &Weak<Gate>) -> bool {
        std::ptr::eq(gate.as_ptr(), Arc::as_ptr(&self.gate))
    }

    pub fn has_finished(&self) -> bool {
        self.gate.0.lock().finished.is_some()
    }
}
pub(super) struct Grant<'a>(&'a Spot);
impl Grant<'_> {
    /// With the turn. Takes down a finished dial that this caller cannot use, so that its
    /// room is there for a new one. Call it without the lock of the pool. This is where the
    /// end is judged, as of `now`: what is left is this caller's as long as it has the turn.
    pub fn sort_out(&self, after: Option<Stamp>, now: straumr_time::Reading) {
        let mut state = self.0.gate.0.lock();
        if !state.holds(self.0.id) {
            return;
        }
        let useless = state.finished.take_if(|finished| {
            !finished.number.newer_than(after) || finished.end.passed(now).unwrap_or(true)
        });
        drop(state);
        discard(useless);
    }

    pub fn take_over(
        &self,
        after: Option<Stamp>,
        now: straumr_time::Reading,
    ) -> Option<(Transport, DialLease)> {
        let mut state = self.0.gate.0.lock();
        if !state.holds(self.0.id) {
            return None;
        }
        let finished = state
            .finished
            .take_if(|f| f.number.newer_than(after) && !f.end.passed(now).unwrap_or(true))?;
        Some((finished.transport, finished.ticket))
    }
}
impl Spot {
    /// The attendant leaves its caller's dial to the next in line.
    pub fn finish(self, transport: Transport, ticket: DialLease, number: Stamp, end: Deadline) {
        let finished = Finished {
            transport,
            ticket,
            number,
            end,
        };
        let mut state = self.gate.0.lock();
        let before = if state.holds(self.id) {
            state.finished.replace(finished)
        } else {
            Some(finished)
        };
        drop(state);
        discard(before);
        // The turn goes on with this spot.
        drop(self);
    }

    /// All that have a spot get this answer, whenever they look. Returns whom to wake.
    pub fn fail(&self, error: Error) -> Vec<CallerWaker> {
        let mut state = self.gate.0.lock();
        if !state.holds(self.id) {
            return Vec::new();
        }
        // There is none but that of an attendant that is gone, which has no cause.
        state.failure = Some(error);
        state.all()
    }

    pub fn fallback(&self, opened: Stamp) -> Vec<CallerWaker> {
        let mut state = self.gate.0.lock();
        state.fallback = Some((CallerId(state.last), opened));
        state.queue.values_mut().filter_map(Option::take).collect()
    }

    pub fn saw_fallback(&self, after: Option<Stamp>) -> bool {
        self.gate
            .0
            .lock()
            .fallback
            .is_some_and(|(last, opened)| self.id <= last && opened.newer_than(after))
    }

    /// Whoever waits calls this before its poll ends.
    pub fn attend(&self, home: &Home, clock: &Arc<dyn Clock>, turn: Duration) {
        home.attend(|| {
            let mut state = self.gate.0.lock();
            if state.attended || state.failure.is_some() {
                return None;
            }
            state.attended = true;
            drop(state);
            Some(Attendant {
                turn,
                gate: Arc::downgrade(&self.gate),
                alarm: straumr_time::Alarm::off(Arc::clone(clock)),
                over: false,
            })
        });
    }
}

impl Drop for Spot {
    fn drop(&mut self) {
        let mut state = self.gate.0.lock();
        state.spots -= 1;
        let own = state.queue.remove(&self.id).flatten();
        // Not left to the end of the gate, which can come with the pool locked.
        let finished = if state.spots == 0 {
            state.finished.take()
        } else {
            None
        };
        let clears = finished.is_some();
        let next = if clears {
            state.turn = Some(Turn {
                id: Owner::Clearing,
                hold: Hold::Working,
            });
            None
        } else if state.holds(self.id) {
            state.pass()
        } else {
            None
        };
        let attendant = state.attendant.take().map(CallerWaker::from);
        drop(state);
        discard(own);
        wake_all(next.into_iter().chain(attendant));
        if clears {
            self.gate.clear(finished);
        }
    }
}
impl Gate {
    /// The slot must be free before a caller arriving during teardown can dial.
    fn clear(&self, finished: Option<Finished>) {
        discard(finished);
        let mut state = self.0.lock();
        if !matches!(
            state.turn,
            Some(Turn {
                id: Owner::Clearing,
                ..
            })
        ) {
            return;
        }
        let next = state.pass();
        let attendant = state.attendant.take().map(CallerWaker::from);
        drop(state);
        wake_all(next.into_iter().chain(attendant));
    }
}

enum Duty {
    /// Until then, or until it is called.
    Wait(Deadline),
    Wake(Option<CallerWaker>),
    Dial(Weak<dyn Driven>),
    TakeDown(Option<Finished>),
    Over,
}

/// See [`Gate`]. It is there from before it is spawned, so that a runtime that takes no more
/// tasks is noticed too. It keeps the gate only while it is polled.
struct Attendant {
    turn: Duration,
    gate: Weak<Gate>,
    alarm: Alarm,
    over: bool,
}

impl Future for Attendant {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let Some(gate) = self.gate.upgrade() else {
            self.over = true;
            return Poll::Ready(());
        };
        loop {
            let now = straumr_time::now(self.alarm.cutoff().clock().as_ref());
            let end = match gate.duty(now, cx.waker(), self.turn) {
                Duty::Over => {
                    self.over = true;
                    return Poll::Ready(());
                }
                Duty::Wake(next) => {
                    wake_all(next);
                    continue;
                }
                Duty::TakeDown(finished) => {
                    gate.clear(finished);
                    continue;
                }
                Duty::Wait(end) => end,
                Duty::Dial(dial) => {
                    let Some(dial) = dial.upgrade() else {
                        return Poll::Pending;
                    };
                    let Some(end) = dial.help(now, self.turn) else {
                        // Others have their turn on this thread as well.
                        straumr_time::repoll(cx.waker());
                        return Poll::Pending;
                    };
                    end
                }
            };
            self.alarm.set(end);
            std::task::ready!(self.alarm.poll(cx));
        }
    }
}

impl Drop for Attendant {
    fn drop(&mut self) {
        if !self.over
            && let Some(gate) = self.gate.upgrade()
        {
            gate.deserted();
        }
    }
}
