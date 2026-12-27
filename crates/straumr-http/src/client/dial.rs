//! A dial under way, which its caller drives as long as it is polled.
use super::{gate::Gate, pool::DialTicket, *};
use crate::{LocalKind, limits::HANDOVER_TIME, locks::DialLock};
use std::{
    any::Any,
    panic::AssertUnwindSafe,
    sync::{
        Weak,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::{Wake, Waker},
};
use straumr_base::{
    nothing_locked,
    panics::{CallerWaker, Contained, discard, wake_all},
};
use straumr_time::Deadline;

/// A connector's future. If its drop panics, that is for whoever drops it.
struct Work(Pin<Box<dyn Future<Output = Result<Transport>> + Send>>);
impl Drop for Work {
    fn drop(&mut self) {
        nothing_locked();
    }
}

/// A [`Dial`] as all others have it. The gate, the pool, the ticket and the dial lead from one to
/// the other in a circle. Whoever spawns a request has the compiler look through all of them to see
/// that it is `Send`, and it gives up at 128 types within each other. With this it does not
/// get as far as the dial. `tests/send_depth.rs` keeps an eye on how much is left.
pub(super) trait Driven: Send + Sync {
    /// See [`Dial::help`].
    fn help(&self, now: Instant) -> Option<Deadline>;
    /// See [`Dial::lost`].
    fn lost(&self, error: Error);
    /// For its caller.
    fn poll(&self, cx: &mut Context<'_>) -> Poll<Result<Dialed>>;
    /// Its caller goes, and gives it up.
    fn leave(&self);
}

/// The connector's work, where the attendant of the [`Gate`] gets at it too. It is polled
/// with a waker of its own, so that both hear when it can go on, and by one of them at a
/// time.
struct Dial {
    /// Weak, and what the [`Bell`] has is too: a connector can keep the waker.
    gate: Weak<Gate>,
    /// The number of the connection.
    connection: u64,
    state: DialLock<State>,
    waker: Waker,
}

struct State {
    stage: Stage,
    /// It was woken since the last poll began.
    ready: bool,
    /// When the attendant steps in. Set when it first sees that the work is ready.
    end: Option<Deadline>,
    /// The attendant has stepped in, and the caller was not polled since.
    absent: bool,
    /// None if the caller was woken and has not looked since.
    caller: Option<CallerWaker>,
}

enum Stage {
    Stored(Box<Job>),
    /// Whoever polls it has it, and may bring it back or say what came of it only if this is
    /// still so.
    Out,
    /// It has ended, for good and not in a poll of the caller, who has not seen this yet.
    Over(Outcome),
    /// The caller has its answer, or is gone.
    Closed,
}

struct Job {
    // Before the ticket, which gives back its room and then the turn.
    work: Work,
    ticket: DialTicket,
}

enum Outcome {
    /// It is there for all, and this caller has to look around like the others.
    Elsewhere,
    Failed(Error),
    Panicked(Contained<Option<Box<dyn Any + Send>>>),
}

pub(super) enum Dialed {
    // In this order, for a result that comes too late: the room is given back last.
    Here(Transport, DialTicket),
    /// The attendant had to finish it, and the connection is or was for whoever came first.
    Elsewhere,
}

struct Bell(Weak<Dial>);
impl Wake for Bell {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        let Some(dial) = self.0.upgrade() else {
            return;
        };
        let mut state = dial.state.lock();
        state.ready = true;
        let caller = state.caller.take();
        drop(state);
        wake_all(caller);
        dial.call_attendant();
    }
}

/// The attendant has the work. If it panics with it, outside the connector, the caller hears
/// that nobody drives its dial any more.
struct Helping<'a>(&'a Dial);
impl Drop for Helping<'_> {
    fn drop(&mut self) {
        self.0.lost(Error::new(ErrorKind::Local(LocalKind::Task)));
    }
}

impl Dial {
    fn call_attendant(&self) {
        if let Some(gate) = self.gate.upgrade() {
            gate.call();
        }
    }

    /// Puts back work that is not done, unless its caller has gone meanwhile or was told that
    /// it is over.
    fn put_back(&self, job: Box<Job>) {
        let mut state = self.state.lock();
        if !matches!(state.stage, Stage::Out) {
            drop(state);
            discard(job);
            return;
        }
        state.stage = Stage::Stored(job);
        let ready = state.ready;
        // The caller may have come for it while it was out.
        let caller = if ready { state.caller.take() } else { None };
        drop(state);
        wake_all(caller);
        if ready {
            // As the attendant may have, and gone to sleep.
            self.call_attendant();
        }
    }

    /// False if it had ended already.
    fn settle(&self, outcome: Outcome) -> bool {
        let mut state = self.state.lock();
        if matches!(state.stage, Stage::Closed | Stage::Over(_)) {
            drop(state);
            discard(outcome);
            return false;
        }
        let before = std::mem::replace(&mut state.stage, Stage::Over(outcome));
        let caller = state.caller.take();
        drop(state);
        discard(before);
        wake_all(caller);
        true
    }

    /// Nobody looks after it any more.
    fn lost(&self, error: Error) {
        let error = error.of_dial(self.connection);
        let event = error.dial_failed();
        if self.settle(Outcome::Failed(error)) {
            straumr_diagnostics::report!(event);
        }
    }

    fn ended(outcome: Outcome) -> Poll<Result<Dialed>> {
        match outcome {
            Outcome::Elsewhere => Poll::Ready(Ok(Dialed::Elsewhere)),
            Outcome::Failed(error) => Poll::Ready(Err(error)),
            Outcome::Panicked(mut panic) => match panic.take() {
                // panic: is the connector's, which the attendant had polled for this caller.
                Some(panic) => std::panic::resume_unwind(panic),
                None => Poll::Pending,
            },
        }
    }

    /// Polls the work once in place of the caller, if that has not done so for too long since
    /// the work was ready. Otherwise returns when that will be so if nothing happens before.
    ///
    /// If the work ends in this poll, that holds for all who wait, also if the caller goes
    /// meanwhile. If it does not, it goes with the caller.
    fn help(&self, now: Instant) -> Option<Deadline> {
        let mut state = self.state.lock();
        if !state.ready || !matches!(state.stage, Stage::Stored(_)) {
            return Some(Deadline::NEVER);
        }
        if !state.absent {
            let end = state
                .end
                .get_or_insert_with(|| Deadline::after(now, OFFER_TIME));
            if !end.passed(now) {
                return Some(*end);
            }
        }
        let Stage::Stored(mut job) = std::mem::replace(&mut state.stage, Stage::Out) else {
            return Some(Deadline::NEVER);
        };
        state.ready = false;
        state.end = None;
        state.absent = true;
        drop(state);
        let helping = Helping(self);
        let mut cx = Context::from_waker(&self.waker);
        let poll = AssertUnwindSafe(|| job.work.0.as_mut().poll(&mut cx));
        // panic: goes on in the caller, if it is polled again.
        let polled = std::panic::catch_unwind(poll);
        let outcome = match polled {
            Ok(Poll::Pending) => {
                std::mem::forget(helping);
                self.put_back(job);
                return None;
            }
            Ok(Poll::Ready(result)) => {
                let Job { work, ticket } = *job;
                discard(work);
                match result {
                    Ok(transport) => {
                        ticket.hand_over(transport, Deadline::after(now, HANDOVER_TIME));
                        Outcome::Elsewhere
                    }
                    Err(error) => Outcome::Failed(ticket.failed(error)),
                }
            }
            Err(panic) => {
                discard(job);
                Outcome::Panicked(Contained::new(Some(panic)))
            }
        };
        self.settle(outcome);
        // It has nothing more to say.
        drop(helping);
        None
    }
}

impl Driven for Dial {
    fn help(&self, now: Instant) -> Option<Deadline> {
        Self::help(self, now)
    }

    fn lost(&self, error: Error) {
        Self::lost(self, error);
    }

    fn poll(&self, cx: &mut Context<'_>) -> Poll<Result<Dialed>> {
        let mut waker = Some(CallerWaker::new(cx.waker()));
        let mut state = self.state.lock();
        std::mem::swap(&mut state.caller, &mut waker);
        state.absent = false;
        state.end = None;
        let stage = match &state.stage {
            Stage::Stored(_) => std::mem::replace(&mut state.stage, Stage::Out),
            Stage::Over(_) => std::mem::replace(&mut state.stage, Stage::Closed),
            Stage::Out | Stage::Closed => Stage::Out,
        };
        if matches!(stage, Stage::Stored(_)) {
            state.ready = false;
        }
        drop(state);
        discard(waker);
        let mut job = match stage {
            Stage::Stored(job) => job,
            Stage::Over(outcome) => return Self::ended(outcome),
            Stage::Out | Stage::Closed => return Poll::Pending,
        };
        let mut cx = Context::from_waker(&self.waker);
        let Poll::Ready(result) = job.work.0.as_mut().poll(&mut cx) else {
            self.put_back(job);
            return Poll::Pending;
        };
        let before = std::mem::replace(&mut self.state.lock().stage, Stage::Closed);
        if let Stage::Over(outcome) = before {
            drop(result);
            drop(job);
            return Self::ended(outcome);
        }
        let Job { work, ticket } = *job;
        drop(work);
        Poll::Ready(match result {
            Ok(transport) => Ok(Dialed::Here(transport, ticket)),
            Err(error) => {
                // Before it is made this request's own, and before the clock is read: this
                // can wake others and drop what is not ours.
                Err(ticket.failed(error))
            }
        })
    }

    fn leave(&self) {
        let mut state = self.state.lock();
        let stage = std::mem::replace(&mut state.stage, Stage::Closed);
        let caller = state.caller.take();
        drop(state);
        discard(caller);
        drop(stage);
    }
}

/// What the caller has of its dial. Dropping it gives the dial up at once: the connector's
/// work, then the room that it took, then the turn.
pub(super) struct Dialing {
    dial: Arc<dyn Driven>,
    connects: Arc<AtomicBool>,
}

impl Dialing {
    /// `work` begins once the slot is there, which is waited for until `deadline`.
    pub fn new(
        ticket: DialTicket,
        deadline: &Cutoff,
        work: impl Future<Output = Result<Transport>> + Send + 'static,
    ) -> Self {
        let connects = Arc::new(AtomicBool::new(ticket.granted()));
        let work: Work = {
            let (home, slot) = (ticket.home().clone(), ticket.slot());
            let (deadline, connects) = (deadline.clone(), Arc::clone(&connects));
            Work(Box::pin(async move {
                if !connects.load(SeqCst) {
                    let granted = async {
                        slot.await;
                        Ok(())
                    };
                    let late = Error::timeout(ConnectStage::Pool, deadline.end());
                    deadline.race(granted, late).await?;
                    connects.store(true, SeqCst);
                }
                home.run(work).await
            }))
        };
        let gate = ticket.gate().map_or_else(Weak::new, Arc::downgrade);
        let dial = Arc::new_cyclic(|dial| Dial {
            waker: Arc::new(Bell(Weak::clone(dial))).into(),
            gate,
            connection: ticket.connection(),
            state: DialLock::new(State {
                stage: Stage::Out,
                ready: false,
                end: None,
                absent: false,
                caller: None,
            }),
        });
        let seen: Weak<Dial> = Arc::downgrade(&dial);
        if let Some(gone) = ticket.dials(seen) {
            dial.lost(gone);
        }
        dial.put_back(Box::new(Job { work, ticket }));
        Self { dial, connects }
    }

    /// True once the connector is at work, whoever polls it.
    pub fn connects(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.connects)
    }

    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Dialed>> {
        self.dial.poll(cx)
    }
}

impl Drop for Dialing {
    fn drop(&mut self) {
        self.dial.leave();
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests;
