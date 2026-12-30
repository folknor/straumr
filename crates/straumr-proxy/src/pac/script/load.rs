//! Interpret a source and decide which failures can be cached.
use super::{Runtime, Shared};
use crate::{
    Error, PacFailureCause as Cause, ScriptFailure, TlsPolicy,
    pac::Source,
    system::HelperEnvironment,
    work::{Budget, Retention},
};
use std::sync::Arc;
use straumr_time::Cutoff;
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
pub(super) mod discovery;
/// What became of a source, and at which candidate if it was searched for.
pub(super) struct Judged {
    #[cfg(any(test, not(any(windows, target_os = "macos"))))]
    pub(super) generation: crate::pac::Generation,
    pub(super) retention: Retention,
    pub(super) discovery: crate::PacDiscovery,
    pub(super) loaded: Loaded,
}

pub(super) enum Loaded {
    Script(Shared),
    /// A search came to no script.
    #[cfg(any(test, not(any(windows, target_os = "macos"))))]
    Absent,
    /// No way to the script.
    #[cfg(any(test, not(any(windows, target_os = "macos"))))]
    Unreachable(crate::PacUnreachable),
    Failed(Arc<Cause>),
}
impl Loaded {
    pub(super) fn failed(why: Cause) -> Self {
        Self::Failed(Arc::new(why))
    }

    pub(super) fn retention(&self, budget: Budget) -> Retention {
        match self {
            Self::Failed(why) => why.says().retention(budget),
            _ => Retention::Keep,
        }
    }
}
pub(super) fn load_source(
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
        Source::Location(url) => discovery::load_named(url, budget, runtime, tls),
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
        Source::Detect => {
            let candidates =
                crate::pac::wpad::discover(budget, helpers, runtime.tuning.inputs.host.as_deref());
            return discovery::search(candidates, budget, runtime, tls);
        }
        #[cfg(all(not(test), windows))]
        Source::Location(_) | Source::Detect => {
            let _ = (helpers, tls);
            unreachable!("native PAC handles remote sources")
        }
    };
    Judged {
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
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
