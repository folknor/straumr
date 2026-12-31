//! A dial under way, which its caller drives as long as it is polled.
use super::{pool::DialTicket, *};
use crate::{LocalKind, locks::DialLock, socket::tuning::HANDOVER_TIME};
use std::{
    any::Any,
    panic::AssertUnwindSafe,
    sync::{
        Weak,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::{Wake, Waker},
};
use straumr_base::time::Deadline;
use straumr_base::{
    nothing_locked,
    panics::{Contained, discard},
    wakers::{CallerWaker, wake_all},
};

/// A connector's future. If its drop panics, that is for whoever drops it.
type Connected = (Transport, crate::scheduler::slots::Granted);
struct Work(Pin<Box<dyn Future<Output = Result<Connected>> + Send>>);
impl Drop for Work {
    fn drop(&mut self) {
        nothing_locked();
    }
}

/// A [`Dial`] as all others have it. The gate, the pool, the ticket and the dial lead from one to
/// the other in a circle. Whoever spawns a request has the compiler look through all of them to see
/// that it is `Send`, and it gives up at 128 types within each other. With this it does not
/// get as far as the dial. `tests/send_depth.rs` keeps an eye on how much is left.
pub(crate) trait Driven: Send + Sync {
    /// See [`Dial::help`].
    fn help(&self, now: straumr_base::time::Reading) -> Option<Deadline>;
    /// See [`Dial::lost`].
    fn lost(&self, error: Error);
    /// For its caller.
    fn poll(&self, cx: &mut Context<'_>) -> Poll<Result<Dialed>>;
    /// Its caller goes, and gives it up.
    fn leave(&self);
}

/// The connector's work, where the attendant of the [`Waiting`] gets at it too. It is polled
/// with a waker of its own, so that both hear when it can go on, and by one of them at a
/// time.
struct Dial {
    /// Weak, and what the [`Bell`] has is too: a connector can keep the waker.
    gate: Weak<Waiting>,
    owner: Option<crate::scheduler::WaiterId>,
    connection: ClientConnection,
    state: DialLock<State>,
    waker: Waker,
}

struct State {
    stage: Stage,
    /// It was woken since the last poll began.
    ready: bool,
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
    ticket: DialTicket<ClientConnection>,
}

enum Outcome {
    /// It is there for all, and this caller has to look around like the others.
    Elsewhere,
    Failed(Error),
    Panicked(Contained<Option<Box<dyn Any + Send>>>),
}

pub(crate) enum Dialed {
    // In this order, for a result that comes too late: the room is given back last.
    Here(Transport, DialTicket<crate::scheduler::slots::Granted>),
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
struct Helping<'a>(Option<&'a Dial>);
impl Drop for Helping<'_> {
    fn drop(&mut self) {
        if let Some(dial) = self.0 {
            dial.lost(Error::new(crate::Reason::Local(LocalKind::Task)));
        }
    }
}

impl State {
    /// Move the work out exactly once, before releasing the lock. A wake
    /// during the poll then belongs to the next turn.
    fn checkout(&mut self) -> Option<Box<Job>> {
        if !matches!(self.stage, Stage::Stored(_)) {
            return None;
        }
        let Stage::Stored(job) = std::mem::replace(&mut self.stage, Stage::Out) else {
            unreachable!()
        };
        self.ready = false;

        Some(job)
    }
}

impl Dial {
    fn poll_work(&self, job: &mut Job) -> Poll<Result<Connected>> {
        job.work
            .0
            .as_mut()
            .poll(&mut Context::from_waker(&self.waker))
    }

    fn complete_poll(
        &self,
        job: Box<Job>,
        polled: Poll<Result<Connected>>,
    ) -> Poll<(Result<Connected>, Work, DialTicket<ClientConnection>)> {
        let Poll::Ready(result) = polled else {
            self.put_back(job);
            return Poll::Pending;
        };
        let Job { work, ticket } = *job;
        Poll::Ready((result, work, ticket))
    }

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
        let event = error.dial_failed(self.connection);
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
    fn help(&self, now: straumr_base::time::Reading) -> Option<Deadline> {
        let mut state = self.state.lock();
        if !state.ready || !matches!(state.stage, Stage::Stored(_)) {
            return Some(Deadline::Never);
        }
        if let Stage::Stored(job) = &state.stage
            && let Some(end) = job.ticket.help(now)
        {
            return Some(end);
        }
        let mut job = state.checkout()?;
        drop(state);
        let mut helping = Helping(Some(self));
        // Catch only the connector poll. Its panic belongs to the caller.
        // panic: Keep the payload in Contained until the caller takes it.
        let polled = std::panic::catch_unwind(AssertUnwindSafe(|| self.poll_work(&mut job)));
        let outcome = match polled {
            Ok(polled) => {
                let Poll::Ready((result, work, ticket)) = self.complete_poll(job, polled) else {
                    helping.0 = None;
                    return None;
                };
                discard(work);
                match result {
                    Ok((transport, grant)) => {
                        ticket
                            .ready(grant)
                            .hand_over(transport, Deadline::after(now, HANDOVER_TIME));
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
        helping.0 = None;
        None
    }
}

impl Driven for Dial {
    fn help(&self, now: straumr_base::time::Reading) -> Option<Deadline> {
        Self::help(self, now)
    }

    fn lost(&self, error: Error) {
        Self::lost(self, error);
    }

    fn poll(&self, cx: &mut Context<'_>) -> Poll<Result<Dialed>> {
        let mut waker = Some(CallerWaker::new(cx.waker()));
        let gate = self.gate.upgrade();
        let mut state = self.state.lock();
        std::mem::swap(&mut state.caller, &mut waker);
        // The helper can have checked the job out when its caller returns.
        if let (Some(owner), Some(gate)) = (self.owner, &gate) {
            gate.dial_polled(owner);
        }
        let stage = if let Some(job) = state.checkout() {
            Stage::Stored(job)
        } else if matches!(state.stage, Stage::Over(_)) {
            std::mem::replace(&mut state.stage, Stage::Closed)
        } else {
            Stage::Out
        };
        drop(state);
        discard(waker);
        let mut job = match stage {
            Stage::Stored(job) => job,
            Stage::Over(outcome) => return Self::ended(outcome),
            Stage::Out | Stage::Closed => return Poll::Pending,
        };
        let polled = self.poll_work(&mut job);
        let (result, work, ticket) = std::task::ready!(self.complete_poll(job, polled));
        let before = std::mem::replace(&mut self.state.lock().stage, Stage::Closed);
        if let Stage::Over(outcome) = before {
            drop(result);
            drop(work);
            drop(ticket);
            return Self::ended(outcome);
        }
        drop(work);
        Poll::Ready(match result {
            Ok((transport, grant)) => Ok(Dialed::Here(transport, ticket.ready(grant))),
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
        let connection = ticket.connection();
        let (slot, ticket) = ticket.split();
        let connects = Arc::<AtomicBool>::default();
        let work: Work = {
            let home = ticket.home().clone();
            let (deadline, connects) = (deadline.clone(), Arc::clone(&connects));
            Work(Box::pin(async move {
                let late = Error::timeout(ConnectStage::Pool, deadline.end());
                let grant = deadline.race(slot.acquire(), late).await?;
                connects.store(true, SeqCst);
                let transport = home.run(work).await?;
                Ok((transport, grant))
            }))
        };
        let gate = ticket.gate().map_or_else(Weak::new, Arc::downgrade);
        let dial = Arc::new_cyclic(|dial| Dial {
            waker: Arc::new(Bell(Weak::clone(dial))).into(),
            gate,
            owner: ticket.owner(),
            connection,
            state: DialLock::new(State {
                stage: Stage::Out,
                ready: false,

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
#[cfg(feature = "h2")]
mod tests;
