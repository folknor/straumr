//! Refresh, admission and ordered delivery for live settings.
use super::{
    Resolver,
    plan::{Plan, Settings},
    snapshot::Snapshot,
};
use crate::error::{LookupError as Error, LookupResult as Result};
use crate::system::SystemSettings;
use crate::work::{Allowance, Flight, Runner, Standing};
use std::sync::Arc;
use straumr_base::time::Cutoff;

pub(super) type SettingsReader = dyn Fn(&Cutoff) -> Result<Option<SystemSettings>> + Send + Sync;
pub(super) type SettingsRead = Flight<std::result::Result<Option<Arc<Snapshot>>, Arc<Error>>>;

impl Resolver {
    pub(super) async fn settings_with(
        &self,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Option<Arc<Snapshot>>> {
        let Plan::System(system) = &self.0.plan else {
            return Ok(None);
        };
        let (reader, read, news) = match &system.source {
            Settings::Fixed(s) => return Ok(Some(Arc::clone(s))),
            Settings::Live {
                reader, read, news, ..
            } => (Arc::clone(reader), read, news),
        };
        // Join the refresh even when an older snapshot exists. Once its lifetime
        // is over, a direct route in it may bypass a newly required proxy.
        // The last read may have the error of an application's reader, which can do
        // anything when it is dropped: ask for these settings, for one.
        let mut expired = None;
        let entry = {
            let now = straumr_base::time::now(self.0.clock.as_ref());
            let mut read = read.lock();
            let network = self.0.network.count();
            if matches!(read.standing(now, network), Standing::Over) {
                let next = Arc::new(read.successor(network));
                expired = Some(std::mem::replace(&mut *read, next));
            }
            Arc::clone(&read)
        };
        drop(expired);
        let refresh = self.0.options.refresh();
        let failure_ttl = refresh.min(self.0.options.failure_ttl());
        let (seen, told) = (Arc::clone(news), Arc::clone(news));
        let failure = self.0.options.failure.unwrap_or_default();
        let work = move |end: &Cutoff| {
            straumr_diagnostics::gather(|| {
                reader
                    .read(end)
                    .map(|s| s.map(|s| Snapshot::new(s, failure)))
                    .map_err(Arc::new)
            })
        };
        // They go out in the order of the reads, with what there is to say of the result.
        let network = entry.network();
        let read = entry.join_then(
            runner,
            time,
            work,
            move |result, budget| match result {
                Ok(_) => refresh,
                Err(error) => budget.keeps(error.says(), failure_ttl),
            },
            move |result, events| {
                let result = result.as_ref();
                let result = result.map(|s| s.as_deref()).map_err(|e| &**e);
                seen.read(network, &events, result)
            },
            move |read| told.deliver(read),
        );
        match read
            .await
            .map_err(|e| e.into_error(Error::SettingsThread))?
        {
            Ok(settings) => Ok(settings.clone()),
            Err(error) => Err(Error::SystemRead(Arc::clone(error))),
        }
    }
}
