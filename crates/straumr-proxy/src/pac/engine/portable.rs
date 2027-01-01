//! The scripts that this crate fetches and runs itself. On Windows those given as text.
use super::Setup;
use crate::error::LookupResult as Result;
use crate::pac::{Pac, script::cache::Cache};
use crate::pac_source::PortableSource;
use crate::target::Target;
use crate::work::{Allowance, Runner};
use std::sync::Arc;

pub(super) struct Engine(Cache);
impl Engine {
    pub(super) fn new(setup: &Setup<'_>) -> Self {
        Self(Cache::new(
            Arc::clone(&setup.clock),
            setup.tuning.clone(),
            setup.helpers.clone(),
            setup.tls.clone(),
            setup.network.clone(),
        ))
    }
    #[cfg(all(test, not(any(windows, target_os = "macos"))))]
    pub(super) fn searched(&self, failure: Option<crate::error::PacFailureCause>) {
        self.0.searched(failure);
    }
    #[cfg(all(test, not(any(windows, target_os = "macos"))))]
    pub(super) fn scripts(&self) -> &Cache {
        &self.0
    }
    pub(super) fn retire(&self) {
        self.0.retire();
    }
    pub(super) async fn evaluate(
        &self,
        asked: &PortableSource,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Pac> {
        self.0.evaluate(asked, target, runner, time).await
    }
}
