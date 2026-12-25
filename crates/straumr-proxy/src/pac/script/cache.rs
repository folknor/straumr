//! One shared load per source with separate lifetimes for scripts and failures.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
mod fetch;

use super::{PacScript, Runtime};
use crate::{
    Error, PacFailureCause as Cause, Result, ScriptFailure, Target,
    pac::{Pac, Source, parse_pac_result},
    tuning::pac as limits,
    work::{Allowance, Flight, Runner},
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use straumr_http::Cutoff;

enum Loaded {
    Script(Arc<PacScript>),
    #[cfg(any(test, not(any(windows, target_os = "macos"))))]
    /// No way to the script, or none on this network.
    Unreachable,
    Failed(Cause),
    /// A local resource limit or a shortened deadline says nothing about
    /// the script, so whoever asks next tries again.
    Hurried(Cause),
}
impl Cause {
    fn is_about_source(&self, whole: bool) -> bool {
        use crate::{PacFetchFailure as Fetch, WpadFailure as Discovery};
        match self {
            Self::Fetch(Fetch::ReaderCapacity | Fetch::ReaderStart)
            | Self::Discovery(Discovery::ReaderCapacity | Discovery::ReaderStart)
            | Self::Evaluate(
                ScriptFailure::WorkerCapacity
                | ScriptFailure::WorkerStart
                | ScriptFailure::Limit
                | ScriptFailure::BudgetSpent
                | ScriptFailure::CacheCapacity,
            ) => false,
            Self::Fetch(Fetch::Deadline)
            | Self::Discovery(Discovery::LeaseDeadline | Discovery::DomainDeadline)
            | Self::Evaluate(ScriptFailure::LoadTimeout) => whole,
            Self::Fetch(
                Fetch::Location
                | Fetch::FileUnreadable
                | Fetch::TooLong
                | Fetch::Redirect
                | Fetch::Failed
                | Fetch::Refused,
            )
            | Self::Discovery(Discovery::Lease | Discovery::Domain)
            | Self::Evaluate(
                ScriptFailure::TooLong
                | ScriptFailure::Quarantined
                | ScriptFailure::NoAnswer
                | ScriptFailure::Engine
                | ScriptFailure::ExecutionLimit
                | ScriptFailure::DoesNotLoad
                | ScriptFailure::Threw
                | ScriptFailure::NotText
                | ScriptFailure::UnusableAnswer,
            )
            | Self::Native(_)
            | Self::Unreachable => true,
        }
    }
}

impl Loaded {
    fn on(self, whole: bool) -> Self {
        match self {
            Self::Failed(why) if !why.is_about_source(whole) => Self::Hurried(why),
            loaded => loaded,
        }
    }
}
type CachedScript = Arc<Flight<Loaded>>;
pub(in crate::pac) struct Cache {
    entries: Mutex<HashMap<Source, CachedScript>>,
    runtime: Runtime,
}
impl Cache {
    pub fn new(clock: Arc<dyn straumr_http::Clock>, tuning: crate::PacTuning) -> Self {
        Self {
            entries: Mutex::default(),
            runtime: Runtime {
                clock,
                tuning,
                dates: None,
            },
        }
    }

    fn entry(&self, source: &Source) -> Result<CachedScript> {
        // The application supplies the clock and can re-enter the resolver.
        let now = self.runtime.clock.now();
        let mut cache = crate::util::lock(&self.entries);
        cache.retain(|_, entry| {
            // Asked first: a load can end, and let go, in between.
            let held = Arc::get_mut(entry).is_none();
            match entry.done() {
                Some((at, loaded)) => {
                    now.saturating_duration_since(at)
                        < match loaded {
                            Loaded::Script(_) => self.runtime.tuning.script_ttl,
                            Loaded::Hurried(_) => Duration::ZERO,
                            _ => self.runtime.tuning.failure_ttl,
                        }
                }
                // Every caller gave up before the script was asked for.
                None => held,
            }
        });
        if let Some(entry) = cache.get(source) {
            return Ok(Arc::clone(entry));
        }
        if cache.len() >= limits::CACHED_SCRIPTS {
            let oldest = cache
                .iter()
                .filter(|(_, entry)| Arc::strong_count(entry) == 1)
                .filter_map(|(key, entry)| entry.done().map(|(at, _)| (at, key)))
                .min_by_key(|(at, _)| *at)
                .map(|(_, key)| key.clone())
                .ok_or_else(|| {
                    source.failure(crate::PacFailureCause::Evaluate(
                        crate::ScriptFailure::CacheCapacity,
                    ))
                })?;
            cache.remove(&oldest);
        }
        let entry = CachedScript::default();
        cache.insert(source.clone(), Arc::clone(&entry));
        Ok(entry)
    }

    /// As if a search had ended this way: with this failure, or with nothing.
    #[cfg(all(test, not(any(windows, target_os = "macos"))))]
    pub fn searched(&self, failure: Option<Cause>) {
        let entry = self.entry(&Source::Detect).unwrap();
        let mut time = Allowance::new(Arc::clone(&self.runtime.clock), Duration::MAX);
        let loaded = move |_: &Cutoff| failure.map_or(Loaded::Unreachable, Loaded::Failed);
        futures_lite::future::block_on(entry.join(&Runner::Caller, &mut time, loaded));
    }

    pub async fn evaluate(
        &self,
        source: &Source,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Pac> {
        if matches!(source, Source::Text(text) if text.len() > limits::SCRIPT_BYTES) {
            return Err(source.failure(crate::PacFailureCause::Evaluate(
                crate::ScriptFailure::TooLong,
            )));
        }
        let entry = self.entry(source)?;
        // Time that was spent before the load says nothing about the script,
        // so it is no failure to keep, nor a network without one.
        if entry.done().is_none() && time.is_spent() {
            return Err(source.failure(crate::PacFailureCause::Evaluate(
                crate::ScriptFailure::BudgetSpent,
            )));
        }
        let (named, runtime) = (source.clone(), self.runtime.clone());
        let whole = time.is_whole();
        let load = move |budget: &Cutoff| load_source(&named, budget, &runtime).on(whole);
        match entry.join(runner, time, load).await {
            Loaded::Script(script) => script
                .find_on(target, runner, time)
                .await
                .and_then(|answer| parse_pac_result(&answer))
                .map(Pac::Routes)
                .map_err(|error| match error {
                    Error::Script(why) => source.failure(crate::PacFailureCause::Evaluate(why)),
                    other => other,
                }),
            #[cfg(any(test, not(any(windows, target_os = "macos"))))]
            Loaded::Unreachable => Ok(Pac::Unreachable),
            Loaded::Failed(why) | Loaded::Hurried(why) => Err(source.failure(*why)),
        }
    }
}
fn load_source(source: &Source, budget: &Cutoff, runtime: &Runtime) -> Loaded {
    match source {
        Source::Text(text) => load_text(text, budget, runtime),
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
        Source::Location(url) => fetch::load_named(url, budget, runtime),
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
        Source::Detect => fetch::search(crate::pac::wpad::discover(budget), budget, runtime),
        #[cfg(all(not(test), windows))]
        Source::Location(_) | Source::Detect => unreachable!("native PAC handles remote sources"),
    }
}
fn load_text(text: &str, budget: &Cutoff, runtime: &Runtime) -> Loaded {
    match PacScript::load(text, budget.left(), budget, runtime.clone()) {
        Ok(script) => Loaded::Script(Arc::new(script)),
        Err(Error::Script(why)) => Loaded::Failed(Cause::Evaluate(why)),
        Err(_) => Loaded::Failed(Cause::Evaluate(ScriptFailure::Engine)),
    }
}

#[cfg(test)]
mod tests;
