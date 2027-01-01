//! What the engines of the system have in common: a thread to ask them on, and what a failure
//! of theirs says.
use crate::error::{
    LookupError as Error, LookupResult as Result, NativePacFailure, PacDiscovery, PacFailureCause,
    ScriptFailure, WorkerFailure,
};
use crate::pac::Pac;
use crate::target::Target;
use crate::work::{Allowance, Runner};
use straumr_base::time::Cutoff;

pub(super) async fn on_a_thread(
    discovery: PacDiscovery,
    target: &Target,
    runner: &Runner,
    time: &mut Allowance,
    ask: impl FnOnce(&Target, &Cutoff) -> Result<Pac> + Send + 'static,
) -> Result<Pac> {
    // Time that was spent before says nothing about a script, so nobody is
    // asked for one, and this is not a network without one either.
    if time.is_spent() {
        return Err(discovery.failure(PacFailureCause::Evaluate(ScriptFailure::BudgetSpent)));
    }
    let target = target.clone();
    time.admit(runner, runner.claim())
        .await
        .map_err(|_| Error::LookupCapacity)?
        .run(time, move |_: &mut (), budget: &Cutoff| {
            ask(&target, budget)
        })
        .await
        .unwrap_or_else(|error| {
            // The engine of the system was not asked, for want of a thread.
            let why = NativePacFailure::Worker(WorkerFailure::Start(error.into()));
            Err(discovery.failure(PacFailureCause::Native(why)))
        })
        .map_err(|error| match error {
            // The native engine ran the script; its answer was unusable.
            Error::Script(why) => discovery.failure(PacFailureCause::Evaluate(why)),
            other => other,
        })
}
