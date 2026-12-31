//! What there is to tell about the settings that a resolver reads again and again.
use super::Snapshot;
use crate::model::{
    ProxyBypassList, ProxySettingsFailure as Failure, ProxySettingsNews, ProxySettingsOrigin,
};
use crate::network_change::NetworkCount;
use crate::telemetry::Event;
use crate::tuning::news::{CAUSES, QUEUED};
use crate::{LookupError as Error, SystemSettings};
use async_lock::Mutex as Gate;
use std::sync::Arc;
use straumr_diagnostics::{Event as Report, queue::Queue};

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
    /// Up to this read a logger that hears of it can ask for the settings without waiting for
    /// that one: its result is there, or a change of the network has put another read in its place.
    published: u64,
    /// The last one that settings were read on.
    network: NetworkCount,
    /// Each with its read.
    queue: Inbox,
}
/// There can be none.
type Read = Option<Arc<SystemSettings>>;

struct Inbox(Queue<(u64, Report)>);
impl Default for Inbox {
    fn default() -> Self {
        Self(Queue::new("resolver", QUEUED))
    }
}
fn summary(settings: Option<&Snapshot>) -> crate::model::ProxySettingsState {
    use crate::model::{ProxySettingsState as State, ProxySourceProblem as Problem};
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
    /// By whoever has the turn to read, before anybody else can read again on this network.
    /// Nothing is
    /// reported here: that can take long or ask for these settings, as when a logger uses
    /// this resolver. The number is for [`Self::deliver`], once the result is there.
    ///
    /// A read that a change of the network has overtaken can end after those that came later. It
    /// has no number then: what it found is no news, and that it is over says nothing of theirs.
    /// What happened during it is told all the same.
    pub(super) fn read(
        &self,
        network: NetworkCount,
        events: &straumr_diagnostics::PendingEvents,
        result: Result<Option<&Snapshot>, &Error>,
    ) -> Option<u64> {
        let mut known = self.known.lock();
        let known = &mut *known;
        let overtaken = network < known.network;
        if !overtaken {
            known.network = network;
            known.reads += 1;
        }
        let read = known.reads;
        // A helper can fail on every read even when the settings never change.
        for event in events.iter() {
            known.queue.0.push((read, event.clone()));
        }
        if overtaken {
            return None;
        }
        let settings = match result {
            Ok(settings) => settings,
            Err(error) => {
                let failure = error.settings_summary();
                if !known.failures.contains(&failure) {
                    if known.failures.len() == CAUSES {
                        known.queue.0.omit(straumr_diagnostics::Level::Warn);
                        return Some(read);
                    }
                    known.failures.push(failure);
                    let (origin, cause) = failure;
                    let event = Event::ProxySettingsReadFailed { origin, cause };
                    known.queue.0.push((read, Report::new(event)));
                }
                return Some(read);
            }
        };
        let failed = !std::mem::take(&mut known.failures).is_empty();
        let before = known.settings.as_ref();
        let same = before.is_some_and(|before| before.as_ref() == settings.map(|s| &s.settings));
        let news = match before {
            None => ProxySettingsNews::First,
            Some(_) if !same => ProxySettingsNews::Changed,
            Some(_) if failed => ProxySettingsNews::Recovered,
            Some(_) => return Some(read),
        };
        let event = Event::ProxySettingsRead {
            news,
            state: summary(settings),
        };
        known.queue.0.push((read, Report::new(event)));
        if same {
            return Some(read);
        }
        if let Some(new) = settings.and_then(|s| s.settings.rules().ok())
            && !new.bypass.skipped().is_empty()
        {
            let old = before.and_then(Option::as_ref).and_then(|s| s.rules().ok());
            if !old.is_some_and(|old| old.origin == new.origin && old.bypass.skips_as(&new.bypass))
            {
                let list = ProxyBypassList::System(new.origin.into());
                for event in new.bypass.skip_events(list) {
                    known.queue.0.push((read, Report::new(event)));
                }
            }
        }
        known.settings = Some(settings.map(|s| Arc::clone(&s.settings)));
        Some(read)
    }

    /// The result of this read is there. Report what there is up to it, or leave that to
    /// whoever is at it. Nobody reports what comes of a read that a logger could come to wait for
    /// when it asks for the settings: one that is not over, unless a change of the network has put
    /// another in its place.
    pub(super) fn deliver(&self, read: Option<u64>) {
        if let Some(read) = read {
            let mut known = self.known.lock();
            known.published = known.published.max(read);
        }
        // Again, since something can have come between the last look and the end of the turn.
        while self.known.lock().has_ready() {
            let Some(_turn) = self.reporting.try_lock() else {
                return;
            };
            while let Some(told) = self.next() {
                straumr_diagnostics::dispatch(&told);
            }
        }
    }
    /// The lock is not held for what is done with it.
    fn next(&self) -> Option<Report> {
        let mut known = self.known.lock();
        if !known.has_ready() {
            return None;
        }
        if let Some((_, event)) = known.queue.0.pop() {
            return Some(event);
        }
        known.queue.0.take_loss().map(Report::new)
    }
}
impl Known {
    fn has_ready(&self) -> bool {
        // A summary must wait for publication of the last read it can count.
        match self.queue.0.entries().front() {
            Some((read, _)) => *read <= self.published,
            None => self.queue.0.omitted() != 0 && self.reads <= self.published,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Origin, SettingsProgramFailure};
    use std::io;

    #[test]
    fn an_unreadable_source_warns_once_until_it_changes() {
        use crate::model::{ProxySettingsState as State, ProxySourceProblem};
        use straumr_diagnostics::Level;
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
            news.read(Default::default(), &Default::default(), Ok(Some(&s)));
        }
        let known = news.known.lock();
        assert_eq!(known.queue.0.entries().len(), 1);
        let event = known.queue.0.entries()[0].1.get::<Event>().unwrap();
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
        let mut last = None;
        for _ in 0..1000 {
            let failure = news.read(
                Default::default(),
                &Default::default(),
                Err(&Error::MissingEngine),
            );
            news.deliver(failure);
            last = news.read(Default::default(), &Default::default(), Ok(None));
            news.deliver(last);
        }
        {
            let known = news.known.lock();
            assert_eq!(known.queue.0.entries().len(), QUEUED);
            assert_eq!(known.queue.0.omitted(), 2000 - QUEUED);
            assert_eq!(Some(known.reads), last);
        }
        drop(turn);
        news.deliver(last);
        assert!(news.known.lock().queue.0.entries().is_empty());
    }

    /// Whoever reports has nothing to do with a read whose result is not there yet.
    #[test]
    fn a_read_that_is_not_over_is_not_told_of() {
        let news = News::default();
        let waiting = || news.known.lock().queue.0.entries().len();
        let first = news.read(Default::default(), &Default::default(), Ok(None));
        assert_eq!(waiting(), 1);
        let second = news.read(
            Default::default(),
            &Default::default(),
            Err(&Error::MissingEngine),
        );
        news.deliver(first);
        assert_eq!(waiting(), 1);
        // The one after it is over sooner, and takes it along.
        let third = news.read(Default::default(), &Default::default(), Ok(None));
        news.deliver(third);
        assert_eq!(waiting(), 0);
        news.deliver(second);
        // Somebody else is at it.
        let reporting = news.reporting.try_lock();
        let fourth = news.read(
            Default::default(),
            &Default::default(),
            Err(&Error::MissingEngine),
        );
        news.deliver(fourth);
        assert_eq!(waiting(), 1);
        drop(reporting);
        news.deliver(fourth);
        assert_eq!(waiting(), 0);
    }

    /// It ends last and says what was so on the network before.
    #[test]
    fn a_read_that_was_overtaken_is_no_news() {
        let news = News::default();
        let changes = crate::network_change::NetworkChanges::default();
        let before = changes.count();
        changes.advance();
        let ((), of_reader) = straumr_diagnostics::gather(|| {
            straumr_diagnostics::report!(Event::ProxySettingsReadFailed {
                origin: Origin::Application.into(),
                cause: Failure::ReaderCapacity,
            });
        });
        let latest = news.read(changes.count(), &Default::default(), Ok(None));
        for result in [Err(&Error::MissingEngine), Ok(None)] {
            let late = news.read(before, &of_reader, result);
            assert_eq!(late, None);
            // The later one has no result yet, and nobody is told of it.
            news.deliver(late);
        }
        {
            let known = news.known.lock();
            assert_eq!((known.published, known.queue.0.entries().len()), (0, 3));
            assert!(known.failures.is_empty() && known.settings == Some(None));
        }
        news.deliver(latest);
        let is_empty = || news.known.lock().queue.0.entries().is_empty();
        assert!(is_empty());
        // Nobody may come after it to tell what happened during it.
        let late = news.read(before, &of_reader, Ok(None));
        assert!(!is_empty());
        news.deliver(late);
        assert!(is_empty());
    }
}
