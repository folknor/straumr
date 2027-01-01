//! The engines that run scripts. Each has the same interface, and every build has all three: one
//! that is not for its system is `absent`. Here alone is said which those are.
use crate::error::{LookupError as Error, LookupResult as Result};
use crate::helpers::HelperEnvironment;
use crate::network_change::NetworkChanges;
use crate::pac::Pac;
use crate::pac_source::{BoundSource, Dispatch};
use crate::target::Target;
use crate::work::{Allowance, Runner};
use std::sync::Arc;
use straumr_base::time::{Clock, Timeout};

mod absent;
/// Every script, and with the `pac` feature too: that some other crate
/// turned it on must not change who runs a script and what it sees.
#[cfg(target_os = "macos")]
mod cfnetwork;
#[cfg(any(windows, target_os = "macos"))]
mod native;
#[cfg(all(feature = "pac", not(target_os = "macos")))]
mod portable;
#[cfg(any(target_os = "macos", test))]
mod verdict;
#[cfg(any(windows, test))]
mod windows_verdict;
#[cfg(windows)]
mod winhttp;

#[cfg(not(target_os = "macos"))]
use absent as cfnetwork;
#[cfg(not(all(feature = "pac", not(target_os = "macos"))))]
use absent as portable;
#[cfg(not(windows))]
use absent as winhttp;

/// What the engines are made of. Each takes what it needs.
#[cfg_attr(
    not(all(windows, feature = "pac")),
    expect(
        dead_code,
        reason = "only such a build has the engines that need all of it"
    )
)]
pub(crate) struct Setup<'a> {
    pub timeout: Timeout,
    pub auto_logon: bool,
    pub clock: Arc<dyn Clock>,
    pub helpers: &'a HelperEnvironment,
    pub network: &'a NetworkChanges,
    #[cfg(feature = "pac")]
    pub tuning: crate::tuning::PacTuning,
    #[cfg(feature = "pac")]
    pub tls: straumr_dial::TlsPolicy,
}

pub(crate) struct Engine {
    winhttp: winhttp::Engine,
    cfnetwork: cfnetwork::Engine,
    portable: portable::Engine,
}
impl Engine {
    pub(crate) fn new(setup: &Setup<'_>) -> Self {
        Self {
            winhttp: winhttp::Engine::new(setup),
            cfnetwork: cfnetwork::Engine::new(setup),
            portable: portable::Engine::new(setup),
        }
    }
    #[cfg(all(test, feature = "pac", not(any(windows, target_os = "macos"))))]
    pub(crate) fn searched(&self, failure: Option<crate::error::PacFailureCause>) {
        self.portable.searched(failure);
    }
    #[cfg(all(test, feature = "pac", not(any(windows, target_os = "macos"))))]
    pub(super) fn scripts(&self) -> &super::script::cache::Cache {
        self.portable.scripts()
    }
    /// Lets go of what is of an earlier network, and is used no more in any case.
    pub(crate) fn retire(&self) {
        self.winhttp.retire();
        self.cfnetwork.retire();
        self.portable.retire();
    }

    pub(crate) async fn evaluate(
        &self,
        bound: &BoundSource,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Pac> {
        match bound.dispatch() {
            Dispatch::Missing => Err(Error::MissingEngine),
            Dispatch::WinHttp(asked) => self.winhttp.evaluate(asked, target, runner, time).await,
            Dispatch::CfNetwork => {
                let asked = bound.source();
                self.cfnetwork.evaluate(asked, target, runner, time).await
            }
            Dispatch::Portable(asked) => self.portable.evaluate(asked, target, runner, time).await,
        }
    }
}
