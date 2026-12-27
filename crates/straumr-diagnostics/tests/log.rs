#![cfg(feature = "log")]

use std::sync::Mutex;
use straumr_diagnostics::{
    Event, LOG_TARGET, Level, ProxyHelperQuery as Query, ProxyPacShortage as Shortage, SftpPipeOp,
    TlsVerifierLimit, emit, enabled, enabled_for,
};

// Keep the process-wide logger separate from tests that install an observer.
struct OneLevel(Mutex<Option<log::Level>>);

impl log::Log for OneLevel {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.target() == LOG_TARGET && metadata.level() == log::max_level()
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            *self.0.lock().unwrap() = Some(record.level());
        }
    }

    fn flush(&self) {}
}

#[test]
fn each_event_level_can_enable_diagnostics() {
    static LOGGER: OneLevel = OneLevel(Mutex::new(None));
    log::set_logger(&LOGGER).unwrap();
    let failed = |query, code| Event::ProxyHelperFailed { query, code };
    let short = |cause| Event::ProxyPacShortage {
        loading: false,
        cause,
    };
    let pipe = |op| Event::SftpPipeFailed {
        op,
        kind: std::io::ErrorKind::BrokenPipe,
    };
    for (level, event) in [
        (log::Level::Debug, pipe(SftpPipeOp::ReadOutput)),
        (log::Level::Debug, pipe(SftpPipeOp::WriteInput)),
        (log::Level::Warn, pipe(SftpPipeOp::ReadStderr)),
        (log::Level::Warn, pipe(SftpPipeOp::Kill)),
        (log::Level::Warn, failed(Query::GnomeSettings, 8)),
        (log::Level::Warn, failed(Query::NetworkManagerLease, 1)),
        (log::Level::Debug, failed(Query::NetworkManagerLease, 8)),
        (log::Level::Debug, failed(Query::NetworkManagerSettings, 8)),
        (log::Level::Warn, short(Shortage::NameTimeout)),
        (log::Level::Debug, short(Shortage::NamePending)),
        (log::Level::Error, Event::ServerTaskPanicked),
        (
            log::Level::Error,
            Event::HttpInvariant {
                file: file!(),
                line: line!(),
            },
        ),
        (log::Level::Warn, Event::EntropyUnavailable),
        (
            log::Level::Warn,
            Event::TlsVerifierLimitReached {
                limit: TlsVerifierLimit::Abandoned,
                refused: 1,
                since: None,
            },
        ),
        (log::Level::Debug, Event::HttpPingTimeout),
        (log::Level::Debug, Event::ServerDrained { survivors: 0 }),
        (log::Level::Warn, Event::ServerDrained { survivors: 1 }),
    ] {
        log::set_max_level(level.to_level_filter());
        assert!(enabled(), "{level}");
        for other in [Level::Debug, Level::Warn, Level::Error] {
            assert_eq!(enabled_for(other), other == event.level(), "{level}");
        }
        emit(event);
        assert_eq!(LOGGER.0.lock().unwrap().take(), Some(level));
    }
    log::set_max_level(log::LevelFilter::Info);
    assert!(!enabled());
}
