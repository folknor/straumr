//! What there is to tell about the settings that a resolver reads again and again.
use super::Snapshot;
use crate::tuning::news::{CAUSES, QUEUED};
use crate::{LookupError as Error, SystemSettings};
use async_lock::Mutex as Gate;
use std::collections::VecDeque;
use std::sync::Arc;
use straumr_diagnostics::{
    Event, ProxyBypassList, ProxySettingsFailure as Failure, ProxySettingsNews,
    ProxySettingsOrigin, report,
};

#[derive(Default)]
pub(super) struct News {
    known: crate::locks::NewsLock<Known>,
    /// Held by whoever reports. The others leave theirs in the queue for them, so that all
    /// goes out in the order of the reads. It is held while an observer runs, which can come
    /// back here. So it is only ever tried, and nobody waits for it in any way.
    reporting: Gate<()>,
}

#[derive(Default)]
struct Known {
    /// What the last read gave that did not fail.
    settings: Option<Read>,
    /// The ways in which reading them has failed since then.
    failures: Vec<(ProxySettingsOrigin, Failure)>,
    reads: u64,
    /// Up to this read the results are there for everybody.
    published: u64,
    /// Each with its read.
    queue: VecDeque<(u64, Event)>,
}
/// There can be none.
type Read = Option<Arc<SystemSettings>>;

// A summary cannot be published until the last read it counts has finished.
fn enqueue(queue: &mut VecDeque<(u64, Event)>, read: u64, event: Event) {
    if queue.len() < QUEUED {
        queue.push_back((read, event));
        return;
    }
    let add = match event {
        Event::ReportsOmitted { count } => count,
        _ => 1,
    };
    if let Some((last, Event::ReportsOmitted { count })) = queue.back_mut() {
        *last = read;
        *count = count.saturating_add(add);
    } else {
        queue.push_back((read, Event::ReportsOmitted { count: add }));
    }
}

fn summary(settings: Option<&Snapshot>) -> straumr_diagnostics::ProxySettingsState {
    use straumr_diagnostics::{ProxySettingsState as State, ProxySourceProblem as Problem};
    let Some(s) = settings else {
        return State::Absent;
    };
    let origin = s.settings.origin().into();
    if let SystemSettings::Unreadable { cause, .. } = &*s.settings {
        let problem = match cause {
            crate::SettingCause::Encoding => Problem::Encoding,
            crate::SettingCause::Malformed => Problem::Malformed,
            crate::SettingCause::Invalid(_) => Problem::Invalid,
            crate::SettingCause::Unsupported(_) => Problem::Unsupported,
        };
        return State::Unreadable(origin, problem);
    }
    let detect = s.stages.iter().any(super::Stage::automatic);
    let script = s.stages.iter().any(|stage| !stage.automatic());
    let proxies = s.settings.rules().is_ok_and(|r| !r.proxies.is_empty());
    if detect || script || proxies {
        State::Configured {
            origin,
            detect,
            script,
            proxies,
        }
    } else {
        State::Direct(origin)
    }
}

impl News {
    /// By whoever has the turn to read, before anybody else can read again. Nothing is
    /// reported here: that can take long or ask for these settings, as when a logger uses
    /// this resolver. The number is for [`Self::deliver`], once the result is there.
    pub(super) fn read(
        &self,
        events: &straumr_diagnostics::PendingEvents,
        result: Result<Option<&Snapshot>, &Error>,
    ) -> u64 {
        let mut known = self.known.lock();
        let known = &mut *known;
        known.reads += 1;
        let read = known.reads;
        // A helper can fail on every read even when the settings never change.
        for &event in events.iter() {
            enqueue(&mut known.queue, read, event);
        }
        let settings = match result {
            Ok(settings) => settings,
            Err(error) => {
                let failure = error.settings_summary();
                if !known.failures.contains(&failure) {
                    if known.failures.len() == CAUSES {
                        enqueue(&mut known.queue, read, Event::ReportsOmitted { count: 1 });
                        return read;
                    }
                    known.failures.push(failure);
                    let (origin, cause) = failure;
                    let event = Event::ProxySettingsReadFailed { origin, cause };
                    enqueue(&mut known.queue, read, event);
                }
                return read;
            }
        };
        let failed = !std::mem::take(&mut known.failures).is_empty();
        let before = known.settings.as_ref();
        let same = before.is_some_and(|before| before.as_ref() == settings.map(|s| &s.settings));
        let news = match before {
            None => ProxySettingsNews::First,
            Some(_) if !same => ProxySettingsNews::Changed,
            Some(_) if failed => ProxySettingsNews::Recovered,
            Some(_) => return read,
        };
        let event = Event::ProxySettingsRead {
            news,
            state: summary(settings),
        };
        enqueue(&mut known.queue, read, event);
        if same {
            return read;
        }
        if let Some(new) = settings.and_then(|s| s.settings.rules().ok())
            && !new.bypass.skipped().is_empty()
        {
            let old = before.and_then(Option::as_ref).and_then(|s| s.rules().ok());
            if !old.is_some_and(|old| old.origin == new.origin && old.bypass.skips_as(&new.bypass))
            {
                let list = ProxyBypassList::System(new.origin.into());
                for event in new.bypass.skip_events(list) {
                    enqueue(&mut known.queue, read, event);
                }
            }
        }
        known.settings = Some(settings.map(|s| Arc::clone(&s.settings)));
        read
    }

    /// The result of this read is there. Report what there is up to it, or leave that to
    /// whoever is at it. Nobody reports what comes of a read that is not over: a logger that
    /// asks for the settings would wait for that one.
    pub(super) fn deliver(&self, read: u64) {
        {
            let mut known = self.known.lock();
            known.published = known.published.max(read);
        }
        // Again, since something can have come between the last look and the end of the turn.
        while self.known.lock().has_ready() {
            let Some(_turn) = self.reporting.try_lock() else {
                return;
            };
            while let Some(told) = self.next() {
                report!(told);
            }
        }
    }
    /// The lock is not held for what is done with it.
    fn next(&self) -> Option<Event> {
        let mut known = self.known.lock();
        let ready = known.has_ready();
        let (_, told) = ready.then(|| known.queue.pop_front())??;
        Some(told)
    }
}
impl Known {
    fn has_ready(&self) -> bool {
        let next = self.queue.front();
        next.is_some_and(|(read, _)| *read <= self.published)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Origin, SettingsProgramFailure};
    use std::io;

    #[test]
    fn an_unreadable_source_warns_once_until_it_changes() {
        use straumr_diagnostics::{Level, ProxySettingsState as State, ProxySourceProblem};
        let news = News::default();
        let s = Snapshot::new(
            crate::SystemRules::new(Origin::Application).into(),
            Default::default(),
        );
        let origin = s.settings.origin().into();
        assert_eq!(summary(None), State::Absent);
        assert_eq!(summary(Some(&s)), State::Direct(origin));
        let s = Snapshot::new(
            SystemSettings::Unreadable {
                origin: Origin::Application,
                cause: crate::SettingCause::Malformed,
            },
            Default::default(),
        );
        for _ in 0..2 {
            news.read(&Default::default(), Ok(Some(&s)));
        }
        let known = news.known.lock();
        assert_eq!(known.queue.len(), 1);
        let event = known.queue[0].1;
        assert_eq!(event.level(), Level::Warn);
        assert_eq!(
            event,
            Event::ProxySettingsRead {
                news: ProxySettingsNews::First,
                state: State::Unreadable(origin, ProxySourceProblem::Malformed),
            }
        );
    }

    #[test]
    fn nested_read_failures_keep_their_settings_summary() {
        let kind = io::ErrorKind::PermissionDenied;
        let windows = Error::InvalidSystemSettings(crate::SystemProblem {
            origin: Origin::Windows,
            field: crate::SettingField::Source,
            cause: crate::SettingCause::Encoding,
            index: None,
        });
        for (error, origin, cause) in [
            (windows, Origin::Windows, Failure::Unreadable),
            (
                Error::SettingsThread(kind.into()),
                Origin::Application,
                Failure::WorkerStart(kind),
            ),
            (
                Error::LookupCapacity,
                Origin::Application,
                Failure::ReaderCapacity,
            ),
        ] {
            let nested = Error::SystemRead(error.into());
            assert_eq!(nested.settings_summary(), (origin.into(), cause));
        }
    }

    /// The remedy is another one than for a pipe that failed: `SIGCHLD` is not to be ignored.
    #[test]
    fn a_program_that_somebody_else_reaped_is_told_as_that() {
        let gone = || io::Error::from(io::ErrorKind::NotFound);
        let told = |cause| {
            let program = crate::SettingsHelper::Gsettings;
            Error::SettingsProgram { program, cause }
                .settings_summary()
                .1
        };
        let reaped = told(SettingsProgramFailure::Reaped(gone()));
        assert_eq!(reaped, Failure::Reaped(io::ErrorKind::NotFound));
        let waited = told(SettingsProgramFailure::Wait(gone()));
        assert_eq!(waited, Failure::Io(io::ErrorKind::NotFound));
    }

    #[test]
    fn a_stalled_reporter_keeps_bounded_news() {
        let news = News::default();
        let turn = news.reporting.try_lock().unwrap();
        let mut last = 0;
        for _ in 0..1000 {
            let failure = news.read(&Default::default(), Err(&Error::MissingEngine));
            news.deliver(failure);
            last = news.read(&Default::default(), Ok(None));
            news.deliver(last);
        }
        {
            let known = news.known.lock();
            assert_eq!(known.queue.len(), QUEUED + 1);
            assert_eq!(
                known.queue.back(),
                Some(&(
                    last,
                    Event::ReportsOmitted {
                        count: 2000 - QUEUED
                    }
                ))
            );
        }
        drop(turn);
        news.deliver(last);
        assert!(news.known.lock().queue.is_empty());
    }

    /// Whoever reports has nothing to do with a read whose result is not there yet.
    #[test]
    fn a_read_that_is_not_over_is_not_told_of() {
        let news = News::default();
        let waiting = || news.known.lock().queue.len();
        let first = news.read(&Default::default(), Ok(None));
        assert_eq!(waiting(), 1);
        let second = news.read(&Default::default(), Err(&Error::MissingEngine));
        news.deliver(first);
        assert_eq!(waiting(), 1);
        // The one after it is over sooner, and takes it along.
        let third = news.read(&Default::default(), Ok(None));
        news.deliver(third);
        assert_eq!(waiting(), 0);
        news.deliver(second);
        // Somebody else is at it.
        let reporting = news.reporting.try_lock();
        let fourth = news.read(&Default::default(), Err(&Error::MissingEngine));
        news.deliver(fourth);
        assert_eq!(waiting(), 1);
        drop(reporting);
        news.deliver(fourth);
        assert_eq!(waiting(), 0);
    }
}
