//! Refresh, admission and ordered delivery for live settings.
use super::*;
pub(super) type SettingsReader = dyn Fn(&Cutoff) -> Result<Option<SystemSettings>> + Send + Sync;
pub(super) type SettingsRead = Flight<Reading>;

use crate::work::{Budget, Retention};
pub(super) struct Reading {
    retention: Retention,
    result: std::result::Result<Option<Snapshot>, Arc<Error>>,
    ttl: Option<Duration>,
}

pub(super) fn cache_settings_error(error: &Error, budget: Budget) -> Retention {
    match error {
        Error::SettingsProgram { cause, .. } => cause.says().retention(budget),
        Error::KdeSettings { cause, .. } => cause.says().retention(budget),
        Error::MacOsSettings(cause) | Error::WinHttpSettings(cause) => {
            cause.says().retention(budget)
        }
        Error::SystemRead(inner) => cache_settings_error(inner, budget),
        // A custom reader can return any other error.
        _ => Retention::Keep,
    }
}

impl Resolver {
    pub(super) async fn settings_with(
        &self,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Option<Snapshot>> {
        let Kind::System(system) = &self.0.kind else {
            return Ok(None);
        };
        let (reader, read, news) = match &system.source {
            Settings::Fixed(s) => return Ok(Some((**s).clone())),
            Settings::Live { reader, read, news } => (Arc::clone(reader), read, news),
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
        let work = move |end: &Cutoff| {
            let (result, events) = straumr_diagnostics::gather(|| {
                reader(end).map(|s| s.map(Snapshot::new)).map_err(Arc::new)
            });
            let (retention, ttl) = match &result {
                Ok(_) => (Retention::Keep, straumr_time::limit(refresh)),
                Err(error) => (
                    cache_settings_error(error, budget),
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
            seen.read(
                &events,
                result
                    .map(|s| s.as_ref().map(|s| &s.settings))
                    .map_err(|e| &**e),
            )
        };
        let read = entry.join_then(runner, time, work, keep, move |read| told.deliver(read));
        match &read
            .await
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::QuotaExceeded {
                    Error::LookupCapacity
                } else {
                    Error::SettingsThread(e)
                }
            })?
            .result
        {
            Ok(settings) => Ok(settings.clone()),
            Err(error) => Err(Error::SystemRead(Arc::clone(error))),
        }
    }
}
