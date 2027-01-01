//! Interpret a source and say what a failure to load it says.
use super::{Runtime, Shared};
use crate::error::{LookupError as Error, PacFailureCause as Cause, Says, ScriptFailure};
use crate::helpers::HelperEnvironment;
use crate::pac_source::PortableSource as Source;
use std::sync::Arc;
use straumr_base::time::Cutoff;
use straumr_dial::TlsPolicy;
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
pub(super) mod discovery;
/// What became of a source, and at which candidate if it was searched for.
pub(super) struct Judged {
    pub(super) generation: crate::pac::Generation,
    pub(super) discovery: crate::error::PacDiscovery,
    pub(super) loaded: Loaded,
}

#[cfg_attr(
    all(windows, not(test)),
    expect(
        dead_code,
        reason = "a script given as text is neither absent nor out of reach"
    )
)]
pub(super) enum Loaded {
    Script(Shared),
    /// A search came to no script.
    Absent,
    /// No way to the script.
    Unreachable(crate::error::PacUnreachable),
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

#[cfg(test)]
mod tests;

#[cfg(test)]
mod discovery_tests;
