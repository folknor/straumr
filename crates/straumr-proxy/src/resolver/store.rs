//! Refresh, admission and ordered delivery for live settings.
use super::*;
pub(super) type SettingsReader = dyn Fn(&Cutoff) -> Result<Option<SystemSettings>> + Send + Sync;
pub(super) type SettingsRead = Flight<Reading>;

use crate::work::Retention;
pub(super) struct Reading {
    retention: Retention,
    result: std::result::Result<Option<Arc<Snapshot>>, Arc<Error>>,
    ttl: Option<Duration>,
}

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
        // The last read may have the error of an application's reader, which can do
        // anything when it is dropped: ask for these settings, for one.
        let mut expired = None;
        let entry = {
            let now = straumr_time::now(self.0.clock.as_ref());
            let mut read = read.lock();
            if read.done().is_some_and(|(at, reading)| {
                reading.retention == Retention::Retry
                    || reading
                        .ttl
                        .is_some_and(|ttl| now.saturating_duration_since(at) >= ttl)
            }) {
                expired = Some(std::mem::take(&mut *read));
            }
            Arc::clone(&read)
        };
        drop(expired);
        let budget = time.available();
        let refresh = self.0.options.refresh();
        let failure_ttl = self.0.options.failure_ttl();
        let (seen, told) = (Arc::clone(news), Arc::clone(news));
        let failure = self.0.options.failure.unwrap_or_default();
        let work = move |end: &Cutoff| {
            let (result, events) = straumr_diagnostics::gather(|| {
                reader
                    .read(end)
                    .map(|s| s.map(|s| Snapshot::new(s, failure)))
                    .map_err(Arc::new)
            });
            let (retention, ttl) = match &result {
                Ok(_) => (Retention::Keep, straumr_time::limit(refresh)),
                Err(error) => (
                    error.says().retention(budget),
                    Some(refresh.min(failure_ttl)),
                ),
            };
            (
                Reading {
                    result,
                    retention,
                    ttl,
                },
                events,
            )
        };
        // They go out in the order of the reads, with what there is to say of the result.
        let keep = move |reading: &Reading, events| {
            let result = reading.result.as_ref();
            seen.read(&events, result.map(|s| s.as_deref()).map_err(|e| &**e))
        };
        let read = entry.join_then(runner, time, work, keep, move |read| told.deliver(read));
        match &read
            .await
            .map_err(|e| e.into_error(Error::SettingsThread))?
            .result
        {
            Ok(settings) => Ok(settings.clone()),
            Err(error) => Err(Error::SystemRead(Arc::clone(error))),
        }
    }
}
