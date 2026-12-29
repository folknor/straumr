//! One shared load per source with separate lifetimes for scripts and failures.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
mod fetch;

use super::{Runtime, Shared};
use crate::{
    Error, PacFailureCause as Cause, Result, ScriptFailure, Target, TlsPolicy,
    error::Says,
    pac::{Pac, Source, parse_pac_result},
    system::HelperEnvironment,
    tuning::pac as limits,
    work::{Allowance, Budget, Flight, Retention, Runner},
};
use std::{collections::HashMap, sync::Arc, time::Duration};
use straumr_time::Cutoff;

/// What became of a source, and at which candidate if it was searched for.
struct Judged {
    generation: crate::pac::Generation,
    retention: Retention,
    discovery: crate::PacDiscovery,
    loaded: Loaded,
}

enum Loaded {
    Script(Shared),
    /// A search came to no script.
    #[cfg(any(test, not(any(windows, target_os = "macos"))))]
    Absent,
    /// No way to the script.
    #[cfg(any(test, not(any(windows, target_os = "macos"))))]
    Unreachable(crate::PacUnreachable),
    Failed(Arc<Cause>),
}
impl Cause {
    fn says(&self) -> Says {
        use crate::{PacFetchFailure as Fetch, WpadFailure as Discovery};
        match self {
            Self::Discovery(Discovery::Hostname(e)) if straumr_time::tcp::exhausted(e) => {
                Says::Here
            }
            Self::Discovery(Discovery::Hostname(_)) => Says::Source,
            Self::Discovery(Discovery::Lease(why)) => why.says(),
            Self::Discovery(Discovery::Domain { cause, .. }) | Self::Fetch(Fetch::File(cause)) => {
                cause.says()
            }
            Self::Fetch(Fetch::Deadline) | Self::Evaluate(ScriptFailure::LoadTimeout) => Says::Time,
            Self::Fetch(Fetch::Http(error)) if ran_out(error) => Says::Time,
            // A TLS policy that cannot be used, or a host that lacks something. The server
            // of the script has no part in either.
            Self::Fetch(Fetch::Http(error))
                if matches!(
                    error.kind(),
                    straumr_http::ErrorKind::TlsSetup | straumr_http::ErrorKind::Local(_)
                ) =>
            {
                Says::Here
            }
            Self::Evaluate(
                // A worker can panic during the initial load too.
                ScriptFailure::Engine
                | ScriptFailure::WorkerCapacity
                | ScriptFailure::WorkerStart(_)
                | ScriptFailure::Limit
                | ScriptFailure::BudgetSpent
                | ScriptFailure::CacheCapacity,
            ) => Says::Here,
            Self::Fetch(
                Fetch::Location
                | Fetch::Status(_)
                | Fetch::Redirect { .. }
                | Fetch::ContentCoding
                | Fetch::TooLong
                | Fetch::Http(_),
            )
            | Self::Evaluate(
                ScriptFailure::TooLong
                | ScriptFailure::Quarantined
                | ScriptFailure::NoAnswer
                | ScriptFailure::ExecutionLimit
                | ScriptFailure::DoesNotLoad { .. }
                | ScriptFailure::Threw { .. }
                | ScriptFailure::NotText
                | ScriptFailure::UnusableAnswer,
            )
            | Self::Native(_)
            | Self::Unreachable(_) => Says::Source,
        }
    }
}

/// Whether nobody answered the request for a script in time. Another one with more of
/// it could find an answer, and whoever is silent is not known to be gone.
fn ran_out(error: &straumr_http::Error) -> bool {
    use straumr_http::{ErrorKind, socket::DialError};
    match own_error(error) {
        Some(Error::Timeout { .. }) => true,
        // The system gave up on an address that did not answer.
        Some(Error::Dial { source, .. }) => matches!(source, DialError::Silent(_)),
        _ => error.kind() == ErrorKind::TotalTimeout,
    }
}

/// What this crate's connector has said under an error of the HTTP client.
fn own_error(error: &straumr_http::Error) -> Option<&Error> {
    std::error::Error::source(error)
        .and_then(|source| source.downcast_ref::<crate::ConnectError>())
        .map(crate::ConnectError::error)
}

impl Loaded {
    fn failed(why: Cause) -> Self {
        Self::Failed(Arc::new(why))
    }

    fn retention(&self, budget: Budget) -> Retention {
        match self {
            Self::Failed(why) => why.says().retention(budget),
            _ => Retention::Keep,
        }
    }
}
type CachedScript = Arc<Flight<Judged>>;
pub(in crate::pac) struct Cache {
    entries: crate::locks::ScriptsLock<HashMap<Source, CachedScript>>,
    /// Of each script.
    runtime: Runtime,
    script_ttl: Duration,
    failure_ttl: Duration,
    /// For the lease that a search begins with.
    helpers: HelperEnvironment,
    /// For every script that is fetched. Its clones share the roots once they are loaded.
    tls: TlsPolicy,
}
impl Cache {
    pub fn new(
        clock: Arc<dyn straumr_time::Clock>,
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
        let now = straumr_time::now(self.runtime.clock.as_ref());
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
                Some((at, judged)) => {
                    now.saturating_duration_since(at)
                        < match judged.loaded {
                            Loaded::Script(_) => self.script_ttl,
                            _ => self.failure_ttl,
                        }
                }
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
                .filter_map(|(key, entry)| Some((Arc::get_mut(entry)?.done()?.0, key)))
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
        let mut time = Allowance::new(Arc::clone(&self.runtime.clock), Duration::MAX);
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
        if matches!(source, Source::Text(text) if !crate::pac::inline_fits(text)) {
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
        let judged = entry
            .join(runner, time, load)
            .await
            .map_err(|error| source.failure(Cause::Evaluate(ScriptFailure::WorkerStart(error))))?;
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
fn load_source(
    source: &Source,
    budget: &Cutoff,
    runtime: &Runtime,
    helpers: &HelperEnvironment,
    tls: &TlsPolicy,
) -> Judged {
    let loaded = match source {
        #[cfg(target_os = "macos")]
        Source::Apple(_) => unreachable!("native discovery"),
        Source::Text(text) => load_text(text, budget, runtime),
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
        Source::Location(url) => fetch::load_named(url, budget, runtime, tls),
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
        Source::Detect => {
            let candidates =
                crate::pac::wpad::discover(budget, helpers, runtime.tuning.inputs.host.as_deref());
            return fetch::search(candidates, budget, runtime, tls);
        }
        #[cfg(all(not(test), windows))]
        Source::Location(_) | Source::Detect => {
            let _ = (helpers, tls);
            unreachable!("native PAC handles remote sources")
        }
    };
    Judged {
        generation: Default::default(),
        retention: Retention::Keep,
        discovery: source.discovery(),
        loaded,
    }
}
fn load_text(text: &str, budget: &Cutoff, runtime: &Runtime) -> Loaded {
    match Shared::load(text, budget, runtime.clone()) {
        Ok(script) => Loaded::Script(script),
        Err(Error::Script(why)) => Loaded::failed(Cause::Evaluate(why)),
        Err(_) => Loaded::failed(Cause::Evaluate(ScriptFailure::Engine)),
    }
}

#[cfg(test)]
mod tests;
