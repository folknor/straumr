//! One shared load per source with separate lifetimes for scripts and failures.
#[cfg(test)]
use super::load::discovery as fetch;
use super::load::{Judged, Loaded, load_source};

use super::Runtime;
use crate::error::{
    LookupError as Error, LookupResult as Result, PacFailureCause as Cause, ScriptFailure,
};
use crate::helpers::HelperEnvironment;
use crate::network_change::NetworkChanges;
use crate::pac::{Pac, parse_pac_result};
use crate::pac_source::PortableSource as Source;
use crate::target::Target;
use crate::tuning::pac as limits;
use crate::work::{Allowance, Errand, Flight, NotRun, Runner, Standing};
use std::{collections::HashMap, sync::Arc};
use straumr_base::time::Cutoff;
use straumr_dial::TlsPolicy;

type CachedScript = Arc<Flight<Judged>>;
pub(in crate::pac) struct Cache {
    entries: crate::locks::ScriptsLock<HashMap<Source, CachedScript>>,
    network: NetworkChanges,
    /// Of this cache, and with a script to get it for this cache.
    errand: Errand,
    /// Of each script.
    runtime: Runtime,
    script_ttl: straumr_base::time::Timeout,
    failure_ttl: straumr_base::time::Timeout,
    /// For the lease that a search begins with.
    helpers: HelperEnvironment,
    /// For every script that is fetched. Its clones share the roots once they are loaded.
    tls: TlsPolicy,
}
impl Cache {
    pub fn new(
        clock: Arc<dyn straumr_base::time::Clock>,
        tuning: crate::tuning::PacTuning,
        helpers: HelperEnvironment,
        tls: TlsPolicy,
        network: NetworkChanges,
    ) -> Self {
        let crate::tuning::PacTuning {
            script,
            script_ttl,
            failure_ttl,
        } = tuning;
        Self {
            entries: crate::locks::ScriptsLock::default(),
            network,
            errand: Errand::new(),
            runtime: Runtime::configured(clock, script),
            script_ttl,
            failure_ttl,
            helpers,
            tls,
        }
    }

    /// Lets go of the scripts of an earlier network. Nobody is given one any more, but each has a
    /// thread, of which there are only so many in a process, and this cache may never be asked
    /// again.
    pub(in crate::pac) fn retire(&self) {
        // Dropped after the lock, as in `entry`.
        let mut gone = Vec::new();
        let mut cache = self.entries.lock();
        let network = self.network.count();
        cache.retain(|_, entry| {
            let stays = entry.network() == network;
            if !stays {
                gone.push(Arc::clone(entry));
            }
            stays
        });
        drop(cache);
        drop(gone);
    }

    /// Has the script loaded, unless it is there or somebody is at it.
    async fn join<'a>(
        &self,
        entry: &'a CachedScript,
        runner: &Runner,
        time: &mut Allowance,
        load: impl FnOnce(&Cutoff) -> Judged + Send + 'static,
    ) -> std::result::Result<&'a Judged, NotRun> {
        let (script_ttl, failure_ttl) = (self.script_ttl, self.failure_ttl);
        entry
            .join_then(
                runner,
                time,
                move |budget: &Cutoff| (load(budget), ()),
                // By the time of whoever has the load run, also for those who join with more.
                move |judged, budget| match judged.loaded.says() {
                    None => script_ttl,
                    Some(says) => budget.keeps(says, failure_ttl),
                },
                |_, ()| (),
                |()| (),
            )
            .await
    }

    fn entry(&self, source: &Source) -> Result<CachedScript> {
        // The application supplies the clock and can re-enter the resolver.
        let now = straumr_base::time::now(self.runtime.clock.as_ref());
        // What goes is dropped after the lock: a failure can have the error of a TLS policy of
        // the application, which can do anything then, such as ask for this script.
        let mut gone = Vec::new();
        let mut cache = self.entries.lock();
        let network = self.network.count();
        cache.retain(|_, entry| {
            // Whoever runs the load has the entry until the result is there. Asked first: a
            // load can end, and let go, in between.
            let held = Arc::get_mut(entry).is_none();
            let stays = match entry.standing(now, network) {
                Standing::Fresh => true,
                Standing::Over => false,
                // Otherwise every caller gave up before the script was asked for.
                Standing::Pending => held,
            };
            if !stays {
                gone.push(Arc::clone(entry));
            }
            stays
        });
        if let Some(entry) = cache.get(source) {
            return Ok(Arc::clone(entry));
        }
        if cache.len() >= limits::CACHED_SCRIPTS {
            // One that somebody has is of use to them, and a load ends only for who has it.
            // New ones come from here alone, so `get_mut` tells it for sure.
            let oldest = cache
                .iter_mut()
                .filter_map(|(key, entry)| {
                    Some((Arc::get_mut(entry)?.done()?.0.on(now.base())?, key))
                })
                .min_by_key(|(at, _)| *at)
                .map(|(_, key)| key.clone())
                .ok_or_else(|| {
                    source.failure(crate::error::PacFailureCause::Evaluate(
                        crate::error::ScriptFailure::CacheCapacity,
                    ))
                })?;
            gone.extend(cache.remove(&oldest));
        }
        let entry = Arc::new(Flight::new(self.errand.script(source), network));
        cache.insert(source.clone(), Arc::clone(&entry));
        Ok(entry)
    }

    /// As if a search had ended this way: with this failure, or with nothing.
    #[cfg(all(test, not(any(windows, target_os = "macos"))))]
    pub fn searched(&self, failure: Option<Cause>) {
        let entry = self.entry(&Source::Detect).unwrap();
        let mut time = Allowance::new(
            Arc::clone(&self.runtime.clock),
            straumr_base::time::Timeout::Off,
        );
        let loaded = move |_: &Cutoff| Judged {
            generation: Default::default(),
            discovery: crate::error::PacDiscovery::Wpad(None),
            loaded: failure.map_or(Loaded::Absent, Loaded::failed),
        };
        futures_lite::future::block_on(self.join(&entry, &Runner::Caller, &mut time, loaded))
            .unwrap();
    }

    pub async fn evaluate(
        &self,
        source: &Source,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Pac> {
        let entry = self.entry(source)?;
        // Time that was spent before the load says nothing about the script,
        // so it is no failure to keep, nor a network without one.
        if entry.done().is_none() && time.is_spent() {
            return Err(source.failure(crate::error::PacFailureCause::Evaluate(
                crate::error::ScriptFailure::BudgetSpent,
            )));
        }
        let (named, runtime, helpers) =
            (source.clone(), self.runtime.clone(), self.helpers.clone());
        let tls = self.tls.clone();
        let load = move |budget: &Cutoff| load_source(&named, budget, &runtime, &helpers, &tls);
        let joined = self.join(&entry, runner, time, load).await;
        let judged = joined.map_err(|error| {
            error.into_error(|e| {
                let why = crate::error::WorkerFailure::Start(e);
                source.failure(Cause::Evaluate(ScriptFailure::Worker(why)))
            })
        })?;
        match &judged.loaded {
            Loaded::Script(script) => script
                .find_on(target, runner, time)
                .await
                .and_then(|answer| parse_pac_result(&answer))
                .map(Pac::Routes)
                .map_err(|error| match error {
                    Error::Script(why) => judged.discovery.failure(Cause::Evaluate(why)),
                    other => other,
                }),
            Loaded::Absent => Ok(Pac::Absent(judged.generation.clone())),
            Loaded::Unreachable(why) => {
                Ok(Pac::Unreachable(why.clone(), judged.generation.clone()))
            }
            Loaded::Failed(why) => Err(judged.discovery.failure(Arc::clone(why))),
        }
    }
}
#[cfg(test)]
pub(super) mod tests;
#[cfg(test)]
use crate::error::Says;
#[cfg(test)]
use crate::work::Budget;
