//! Interpret a source and say what a failure to load it says.
use super::{Runtime, Shared};
use crate::{
    LookupError as Error, PacFailureCause as Cause, ScriptFailure, TlsPolicy, error::Says,
    pac::PortableSource as Source, system::HelperEnvironment,
};
use std::sync::Arc;
use straumr_base::time::Cutoff;
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
pub(super) mod discovery;
/// What became of a source, and at which candidate if it was searched for.
pub(super) struct Judged {
    #[cfg(any(test, not(any(windows, target_os = "macos"))))]
    pub(super) generation: crate::pac::Generation,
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

    /// What it says that there is no script. A search that came to none and a server that
    /// cannot be reached are found out about the network, however little time there was.
    pub(super) fn says(&self) -> Option<Says> {
        match self {
            Self::Script(_) => None,
            #[cfg(any(test, not(any(windows, target_os = "macos"))))]
            Self::Absent | Self::Unreachable(_) => Some(Says::Source),
            Self::Failed(why) => Some(why.says()),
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
        Source::Text(text) => load_text(text, budget, runtime),
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
        Source::Location(url) => discovery::load_named(url, budget, runtime, tls),
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
        Source::Detect => {
            let candidates =
                crate::pac::wpad::discover(budget, helpers, runtime.tuning.inputs.host.as_deref());
            return discovery::search(candidates, budget, runtime, tls);
        }
    };
    #[cfg(all(not(test), windows))]
    let _ = (helpers, tls);
    Judged {
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
        generation: Default::default(),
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
