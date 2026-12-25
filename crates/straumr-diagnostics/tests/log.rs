#![cfg(feature = "log")]

use std::sync::Mutex;
use straumr_diagnostics::{Event, emit, enabled};

// Keep the process-wide logger separate from tests that install an observer.
struct OneLevel(Mutex<Option<log::Level>>);

impl log::Log for OneLevel {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.target() == "straumr" && metadata.level() == log::max_level()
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
    for (level, event) in [
        (log::Level::Error, Event::ServerTaskPanicked),
        (
            log::Level::Error,
            Event::HttpInvariant {
                file: file!(),
                line: line!(),
            },
        ),
        (log::Level::Warn, Event::HttpPingTimeout),
        (log::Level::Debug, Event::HttpGoAway),
    ] {
        log::set_max_level(level.to_level_filter());
        assert!(enabled(), "{level}");
        emit(event);
        assert_eq!(LOGGER.0.lock().unwrap().take(), Some(level));
    }
    log::set_max_level(log::LevelFilter::Info);
    assert!(!enabled());
}
