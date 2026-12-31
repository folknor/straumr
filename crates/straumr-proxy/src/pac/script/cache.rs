//! One shared load per source with separate lifetimes for scripts and failures.
#[cfg(test)]
use super::load::discovery as fetch;
use super::load::{Judged, Loaded, load_source};

use super::Runtime;
use crate::{
    LookupError as Error, LookupResult as Result, PacFailureCause as Cause, ScriptFailure, Target,
    TlsPolicy,
    pac::{Pac, PortableSource as Source, parse_pac_result},
    system::HelperEnvironment,
    tuning::pac as limits,
    work::{Allowance, Flight, Retention, Runner},
};
use std::{collections::HashMap, sync::Arc};
use straumr_base::time::Cutoff;

type CachedScript = Arc<Flight<Judged>>;
pub(in crate::pac) struct Cache {
    entries: crate::locks::ScriptsLock<HashMap<Source, CachedScript>>,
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
        tuning: crate::PacTuning,
        helpers: HelperEnvironment,
        tls: TlsPolicy,
    ) -> Self {
        let crate::PacTuning {
            script,
            script_ttl,
            failure_ttl,
        } = tuning;
        Self {
            entries: crate::locks::ScriptsLock::default(),
            runtime: Runtime::configured(clock, script),
            script_ttl,
            failure_ttl,
            helpers,
            tls,
        }
    }

    pub(in crate::pac) fn invalidate(&self) {
        // Joined loads only ever publish to their own flight. Dropping the
        // map outside the lock also allows a foreign error to re-enter.
        let expired = std::mem::take(&mut *self.entries.lock());
        drop(expired);
    }

    fn entry(&self, source: &Source) -> Result<CachedScript> {
        // The application supplies the clock and can re-enter the resolver.
        let now = straumr_base::time::now(self.runtime.clock.as_ref());
        // What goes is dropped after the lock: a failure can have the error of a TLS policy of
        // the application, which can do anything then, such as ask for this script.
        let mut gone = Vec::new();
        let mut cache = self.entries.lock();
        cache.retain(|_, entry| {
            // Whoever runs the load has the entry until the result is there. Asked first: a
            // load can end, and let go, in between.
            let held = Arc::get_mut(entry).is_none();
            let stays = match entry.done() {
                Some((_, judged)) if judged.retention == Retention::Retry => false,
                Some((at, judged)) => now.saturating_duration_since(at).is_some_and(|age| {
                    straumr_base::time::Timeout::After(age)
                        < match judged.loaded {
                            Loaded::Script(_) => self.script_ttl,
                            _ => self.failure_ttl,
                        }
                }),
                // Every caller gave up before the script was asked for.
                None => held,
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
                    source.failure(crate::PacFailureCause::Evaluate(
                        crate::ScriptFailure::CacheCapacity,
                    ))
                })?;
            gone.extend(cache.remove(&oldest));
        }
        let entry = CachedScript::default();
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
            retention: Retention::Keep,
            discovery: crate::PacDiscovery::Wpad(None),
            loaded: failure.map_or(Loaded::Absent, Loaded::failed),
        };
        futures_lite::future::block_on(entry.join(&Runner::Caller, &mut time, loaded)).unwrap();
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
            return Err(source.failure(crate::PacFailureCause::Evaluate(
                crate::ScriptFailure::BudgetSpent,
            )));
        }
        let (named, runtime, helpers) =
            (source.clone(), self.runtime.clone(), self.helpers.clone());
        let tls = self.tls.clone();
        // Of whoever has the load run, also for those who join with more time.
        let available = time.available();
        let load = move |budget: &Cutoff| {
            let judged = load_source(&named, budget, &runtime, &helpers, &tls);
            Judged {
                retention: judged.loaded.retention(available),
                ..judged
            }
        };
        let judged = entry.join(runner, time, load).await.map_err(|error| {
            error.into_error(|e| source.failure(Cause::Evaluate(ScriptFailure::WorkerStart(e))))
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
            #[cfg(any(test, not(any(windows, target_os = "macos"))))]
            Loaded::Absent => Ok(Pac::Absent(judged.generation.clone())),
            #[cfg(any(test, not(any(windows, target_os = "macos"))))]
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
use crate::{error::Says, work::Budget};
