//! Worker lifetime, restart and reply delivery.
use super::{RUNTIME, Runtime, evaluate, names, program::load};
use crate::error::{LookupError as Error, LookupResult as Result, ScriptFailure, WorkerFailure};
use crate::target::Target;
use crate::telemetry::Event;
use crate::tuning::pac as limits;
use crate::work::answer::{NoAnswer, answer};
use std::sync::{
    Arc,
    mpsc::{self, Receiver, Sender},
};
use straumr_base::time::Cutoff;
use straumr_diagnostics::{gather, report};
/// Bound the caller's copy before formatting it. Never take a clone
/// of the target, which could include a hidden path of arbitrary length.
pub(super) struct Input {
    url: String,
    host: String,
}
impl Input {
    pub(super) fn of(target: &Target) -> Result<Self> {
        let name = match target.host.identity() {
            url::Host::Domain(name) => name.len(),
            _ => 47,
        };
        let path = if target.shows_path() {
            target.path.len()
        } else {
            1
        };
        if target
            .scheme()
            .as_str()
            .len()
            .saturating_add(name)
            .saturating_add(path)
            .saturating_add(9)
            > limits::QUESTION_BYTES
        {
            return Err(Error::Script(ScriptFailure::ExecutionLimit));
        }
        Ok(Self {
            url: target.pac_url(),
            host: target.host(),
        })
    }
}
pub(super) struct Question {
    url: String,
    host: String,
    reply: async_channel::Sender<Reply<String>>,
    budget: Cutoff,
}

/// What the script's thread has to say, once.
pub(super) struct Reply<T> {
    answer: Result<T>,
    /// What happened on that thread, for whoever gets the reply to report. Until then that
    /// one is waited for by others, and a logger that asks the script would be too.
    events: straumr_diagnostics::PendingEvents,
}
/// If nobody takes it any more the thread reports by itself: nobody waits for it either.
pub(super) fn deliver<T>(
    to: &async_channel::Sender<Reply<T>>,
    answer: Result<T>,
    events: straumr_diagnostics::PendingEvents,
) {
    if let Err(unsent) = to.try_send(Reply { answer, events }) {
        unsent.into_inner().events.deliver();
    }
}
/// A reply that comes when the time is up is no answer, but its events are reported.
pub(super) fn receive<T>(
    budget: &Cutoff,
    from: &async_channel::Receiver<Reply<T>>,
) -> std::result::Result<Result<T>, NoAnswer> {
    match answer(budget, from) {
        Ok(reply) => {
            reply.events.deliver();
            Ok(reply.answer)
        }
        Err(why) => {
            // From here on the thread keeps what it has.
            from.close();
            if let Ok(late) = from.try_recv() {
                late.events.deliver();
            }
            Err(why)
        }
    }
}
pub(super) enum State {
    Running(Sender<Question>),
    /// Refused until then, so that a looping script costs one thread.
    Stuck(Cutoff),
    /// The thread is gone, so it costs nothing, and what ended it was one question. The next
    /// one gets another thread. It is also this while a question is under way: who asks can
    /// panic then, and the thread must not be given another one that it cannot get to.
    Lost,
}

/// The thread of a script, and all it takes to start another one. A script keeps it
/// in its [`Turn`], so whoever asks it has been admitted, and waits for nobody else
/// from then on.
pub(super) struct Worker {
    text: Arc<str>,
    runtime: Runtime,
    pub(super) state: State,
    #[cfg(test)]
    pub(super) starts: usize,
}

impl Worker {
    // Callers bound the input in bytes before any character decoding.
    pub(super) fn load(text: &str, budget: &Cutoff, runtime: Runtime) -> Result<Self> {
        let text: Arc<str> = text.into();
        let started = start(Arc::clone(&text), budget, runtime.clone())?;
        Ok(Self {
            text,
            runtime,
            state: State::Running(started),
            #[cfg(test)]
            starts: 1,
        })
    }

    /// Until the answer is there or the time is up, so that a timeout sets aside
    /// the very context that did not answer. Whoever calls this holds the turn, and gathers
    /// what is reported until that is over.
    pub(super) fn ask(&mut self, target: &Target, budget: &Cutoff) -> Result<String> {
        self.ask_input(Input::of(target)?, budget)
    }
    pub(super) fn ask_input(&mut self, input: Input, budget: &Cutoff) -> Result<String> {
        if budget.expired() {
            return Err(Error::Script(ScriptFailure::BudgetSpent));
        }
        let tx = match &self.state {
            State::Running(tx) => tx.clone(),
            State::Stuck(until) if !until.expired() => {
                return Err(Error::Script(ScriptFailure::Quarantined));
            }
            State::Stuck(_) | State::Lost => {
                #[cfg(test)]
                {
                    self.starts += 1;
                }
                let tx = start(Arc::clone(&self.text), budget, self.runtime.clone())?;
                self.state = State::Running(tx.clone());
                tx
            }
        };
        // Starting it can have taken all of that. A thread that has not been asked is not
        // set aside for keeping silent.
        if budget.expired() {
            return Err(Error::Script(ScriptFailure::BudgetSpent));
        }
        let (reply, rx) = async_channel::bounded(1);
        let question = Question {
            url: input.url,
            host: input.host,
            reply,
            budget: budget.clone(),
        };
        self.state = State::Lost;
        // A panic there, in the engine or in a clock of the application. That is no answer
        // of the script and no silence either, and says nothing about the next question.
        let gone = || Err(Error::Script(ScriptFailure::Worker(WorkerFailure::Stopped)));
        if tx.send(question).is_err() {
            return gone();
        }
        match receive(budget, &rx) {
            Ok(answer) => {
                self.state = State::Running(tx);
                answer
            }
            Err(NoAnswer::Gone) => gone(),
            Err(NoAnswer::Expired) => {
                let wait = self.runtime.tuning.quarantine;
                self.state = State::Stuck(Cutoff::after(self.runtime.clock.clone(), wait));
                match wait {
                    straumr_base::time::Timeout::After(wait) => {
                        report!(Event::ProxyPacWorkerQuarantined { wait });
                    }
                    straumr_base::time::Timeout::Off => report!(Event::ProxyPacWorkerRetired),
                }
                Err(Error::Script(ScriptFailure::NoAnswer))
            }
        }
    }
}

fn start(text: Arc<str>, budget: &Cutoff, runtime: Runtime) -> Result<Sender<Question>> {
    let failed = |why| Err(Error::Script(why));
    if budget.expired() {
        return failed(ScriptFailure::LoadTimeout);
    }
    let Ok(slot) = runtime.capacity.scripts.take() else {
        return failed(ScriptFailure::Worker(WorkerFailure::Capacity));
    };
    let (tx, rx) = mpsc::channel();
    let (ready_tx, ready) = async_channel::bounded(1);
    let worker_budget = budget.clone();
    let started = straumr_host::NamedThread::new(straumr_host::ThreadRole::Pac)
        .with_stack_size(limits::SCRIPT_STACK)
        .spawn(move || {
            let _slot = slot;
            RUNTIME.set(runtime);
            work(&text, worker_budget, &ready_tx, &rx);
        });
    if let Err(error) = started {
        return failed(ScriptFailure::Worker(WorkerFailure::Start(error.into())));
    }
    let loaded = receive(budget, &ready).unwrap_or_else(|why| {
        Err(Error::Script(match why {
            NoAnswer::Expired => ScriptFailure::LoadTimeout,
            NoAnswer::Gone => ScriptFailure::Worker(WorkerFailure::Stopped),
        }))
    });
    loaded.map(|()| tx)
}

fn work(
    text: &str,
    budget: Cutoff,
    ready: &async_channel::Sender<Reply<()>>,
    questions: &Receiver<Question>,
) {
    let (loaded, events) = gather(|| evaluate(budget, true, || load(text)));
    let mut program = match loaded {
        Ok(program) => {
            deliver(ready, Ok(()), events);
            Some(program)
        }
        Err(why) => return deliver(ready, Err(Error::Script(why)), events),
    };
    while let Ok(q) = questions.recv() {
        let Question {
            url,
            host,
            reply,
            budget,
        } = q;
        // All that is done for the question: whoever asked holds the turn of the script.
        let (answer, events) = gather(|| {
            // What a script keeps from its load can rest on a name that nobody knew then. By
            // now it is known, and the script goes on as if it were not. A script that does
            // not load with the answer has no routes, and those without it are not given.
            if names::contradict_the_load() {
                program = None;
            }
            let ready = match program.take() {
                Some(program) => program,
                None => evaluate(budget.clone(), true, || load(text))?,
            };
            let program = program.insert(ready);
            if budget.expired() {
                return Err(ScriptFailure::BudgetSpent);
            }
            evaluate(budget, false, || program.ask(&url, &host))
        });
        deliver(&reply, answer.map_err(Error::Script), events);
    }
}

#[cfg(test)]
mod tests;
