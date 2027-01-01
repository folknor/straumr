//! What is new in the settings, by what was read before.
use super::snapshot::{Snapshot, Stage};
use crate::error::LookupError as Error;
use crate::model::{
    ProxyBypassList, ProxySettingsFailure as Failure, ProxySettingsNews, ProxySettingsOrigin,
    ProxySettingsState as State, ProxySourceProblem as Problem,
};
use crate::routing::SettingCause;
use crate::system::SystemSettings;
use crate::telemetry::Event;
use crate::tuning::news::CAUSES;
use std::sync::Arc;

/// One more way of failing than are remembered, so nobody knows whether it was told before.
#[derive(Debug)]
pub(super) struct TooMany;

#[derive(Default)]
pub(super) struct Changes {
    /// What the last read gave that did not fail. There can be none.
    settings: Option<Option<Arc<SystemSettings>>>,
    /// The ways in which reading them has failed since then.
    failures: Vec<(ProxySettingsOrigin, Failure)>,
}
impl Changes {
    /// What there is to tell of this read, with those before it in mind.
    pub(super) fn read(
        &mut self,
        result: Result<Option<&Snapshot>, &Error>,
    ) -> Result<Vec<Event>, TooMany> {
        match result {
            Ok(settings) => Ok(self.settings(settings)),
            Err(error) => self.failure(error),
        }
    }

    fn failure(&mut self, error: &Error) -> Result<Vec<Event>, TooMany> {
        let (origin, cause) = error.settings_summary();
        // A new system code for the same kind consumes no additional slot.
        let mut group = cause;
        match &mut group {
            Failure::Io(code)
            | Failure::Spawn(code)
            | Failure::WorkerStart(code)
            | Failure::Reaped(code) => code.raw = None,
            Failure::Stopped
            | Failure::ReaderCapacity
            | Failure::Deadline
            | Failure::TooLong
            | Failure::Unreadable
            | Failure::CoreFoundationCopy
            | Failure::Exit(_)
            | Failure::System(_)
            | Failure::Other => {}
        }
        let failure = (origin, group);
        if self.failures.contains(&failure) {
            return Ok(Vec::new());
        }
        if self.failures.len() == CAUSES {
            return Err(TooMany);
        }
        self.failures.push(failure);
        Ok(vec![Event::ProxySettingsReadFailed { origin, cause }])
    }

    fn settings(&mut self, settings: Option<&Snapshot>) -> Vec<Event> {
        let failed = !std::mem::take(&mut self.failures).is_empty();
        let before = self.settings.as_ref();
        let same = before.is_some_and(|before| before.as_ref() == settings.map(|s| &s.settings));
        let news = match before {
            None => ProxySettingsNews::First,
            Some(_) if !same => ProxySettingsNews::Changed,
            Some(_) if failed => ProxySettingsNews::Recovered,
            Some(_) => return Vec::new(),
        };
        let state = summary(settings);
        let mut events = vec![Event::ProxySettingsRead { news, state }];
        if same {
            return events;
        }
        if let Some(new) = settings.and_then(|s| s.settings.rules().ok())
            && !new.bypass.skipped().is_empty()
        {
            let old = before.and_then(Option::as_ref).and_then(|s| s.rules().ok());
            if !old.is_some_and(|old| old.origin == new.origin && old.bypass.skips_as(&new.bypass))
            {
                let list = ProxyBypassList::System(new.origin.into());
                events.extend(new.bypass.skip_events(list));
            }
        }
        self.settings = Some(settings.map(|s| Arc::clone(&s.settings)));
        events
    }
}

fn summary(settings: Option<&Snapshot>) -> State {
    let Some(s) = settings else {
        return State::Absent;
    };
    let origin = s.settings.origin().into();
    if let SystemSettings::Unreadable { cause, .. } = &*s.settings {
        let problem = match cause {
            SettingCause::Encoding => Problem::Encoding,
            SettingCause::Malformed => Problem::Malformed,
            SettingCause::Invalid(_) => Problem::Invalid,
            SettingCause::Unsupported(_) => Problem::Unsupported,
        };
        return State::Unreadable(origin, problem);
    }
    let detect = s.stages.iter().any(Stage::automatic);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Origin, SettingsProgramFailure};
    use std::io;

    #[test]
    fn an_unreadable_source_warns_once_until_it_changes() {
        use straumr_diagnostics::Level;
        let mut changes = Changes::default();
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
                cause: SettingCause::Malformed,
            },
            Default::default(),
        );
        let told = changes.read(Ok(Some(&s))).unwrap();
        assert!(changes.read(Ok(Some(&s))).unwrap().is_empty());
        assert_eq!(told[0].level(), Level::Warn);
        assert_eq!(
            told,
            [Event::ProxySettingsRead {
                news: ProxySettingsNews::First,
                state: State::Unreadable(origin, Problem::Malformed),
            }]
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
                Failure::WorkerStart(kind.into()),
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
        let reaped = told(SettingsProgramFailure::Reaped(gone().into()));
        assert_eq!(reaped, Failure::Reaped(io::ErrorKind::NotFound.into()));
        let waited = told(SettingsProgramFailure::Wait(gone().into()));
        assert_eq!(waited, Failure::Io(io::ErrorKind::NotFound.into()));
    }
}
