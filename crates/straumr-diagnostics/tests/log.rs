#![cfg(feature = "log")]

use std::sync::Mutex;
use straumr_diagnostics::{
    ClientConnection, ClientPurpose, Event, LOG_TARGET, Level, ProcessOwner, ProcessStopOp,
    ProxyHelperQuery as Query, ProxyPacShortage as Shortage, ServerCause, ServerConnection,
    ServerPhase, ServerStreak, SftpPipeOp, TlsFailure, TlsVerifierLimit, emit, enabled,
    enabled_for, gather,
};

// Keep the process-wide logger separate from tests that install an observer.
static MESSAGE: Mutex<String> = Mutex::new(String::new());
struct OneLevel(Mutex<Option<log::Level>>);

/// How often the logger was asked whether it wants something.
static ASKED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl log::Log for OneLevel {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        ASKED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        metadata.target() == LOG_TARGET && metadata.level() == log::max_level()
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            *self.0.lock().unwrap() = Some(record.level());
            *MESSAGE.lock().unwrap() = record.args().to_string();
        }
    }

    fn flush(&self) {}
}

#[test]
fn each_event_level_can_enable_diagnostics() {
    static LOGGER: OneLevel = OneLevel(Mutex::new(None));
    log::set_logger(&LOGGER).unwrap();
    let failed = |query, code| Event::ProxyHelperFailed {
        helper: straumr_diagnostics::HelperInvocation {
            query,
            number: straumr_diagnostics::HelperId::next(),
        },
        pid: straumr_diagnostics::ProcessId(1),
        code,
    };
    let short = |cause| Event::ProxyPacShortage {
        loading: false,
        cause,
    };
    let session = straumr_diagnostics::SessionId::next();
    let pipe = |op| Event::SftpPipeFailed {
        session,
        op,
        kind: std::io::ErrorKind::BrokenPipe,
    };
    let server = Some(straumr_diagnostics::ServerId::next());
    let connection = ServerConnection {
        server,
        id: Some(straumr_diagnostics::ConnectionId::next()),
        listener: straumr_diagnostics::ListenerId::default(),
    };
    let handshake = |failure| Event::ServerFailed {
        stream: None,
        connection,
        cause: ServerCause::Tls(failure),
        phase: ServerPhase::Handshake,
        kind: std::io::ErrorKind::InvalidData,
    };
    let drained = |survivors| Event::ServerDrained {
        server,
        survivors,
        reason: if survivors == 0 {
            straumr_diagnostics::DrainReason::Clean
        } else {
            straumr_diagnostics::DrainReason::Expired
        },
    };
    let accepting = |fails| {
        let listener = connection.listener;
        if fails {
            let kind = std::io::ErrorKind::Other;
            return Event::ServerAcceptRetry {
                server,
                listener,
                kind,
            };
        }
        Event::ServerRecovered {
            server,
            from: ServerStreak::Accept { listener },
            since_first_failure: std::time::Duration::from_secs(1),
        }
    };
    for (level, event) in [
        (log::Level::Debug, pipe(SftpPipeOp::ReadOutput)),
        (log::Level::Debug, pipe(SftpPipeOp::WriteInput)),
        (log::Level::Warn, pipe(SftpPipeOp::ReadStderr)),
        (log::Level::Warn, pipe(SftpPipeOp::WriteDiagnostics)),
        (log::Level::Warn, pipe(SftpPipeOp::Wait)),
        (
            log::Level::Warn,
            Event::ProcessOutlivesKill {
                refused: None,
                owner: ProcessOwner::ProxyHelper(straumr_diagnostics::HelperInvocation {
                    query: straumr_diagnostics::ProxyHelperQuery::GnomeSettings,
                    number: straumr_diagnostics::HelperId::next(),
                }),
                pid: straumr_diagnostics::ProcessId(7),
                count: 1,
            },
        ),
        (
            log::Level::Warn,
            Event::ProcessStopFailed {
                owner: ProcessOwner::SftpSession(session),
                pid: straumr_diagnostics::ProcessId(7),
                op: ProcessStopOp::Kill,
                kind: std::io::ErrorKind::PermissionDenied,
            },
        ),
        (
            log::Level::Debug,
            Event::SftpShutdownTimedOut {
                session,
                timeout: std::time::Duration::from_secs(5),
            },
        ),
        (
            log::Level::Warn,
            Event::SftpUnsuccessfulExit {
                session,
                code: Some(7),
                signal: None,
            },
        ),
        (
            log::Level::Warn,
            Event::SftpWorkerLost {
                session,
                role: straumr_diagnostics::ThreadRole::Intr,
            },
        ),
        (log::Level::Warn, failed(Query::GnomeSettings, 8)),
        (log::Level::Warn, failed(Query::NetworkManagerLease, 1)),
        (log::Level::Debug, failed(Query::NetworkManagerLease, 8)),
        (log::Level::Debug, failed(Query::NetworkManagerSettings, 8)),
        (log::Level::Warn, short(Shortage::NameTimeout)),
        (log::Level::Debug, short(Shortage::NamePending)),
        (log::Level::Error, Event::ServerTaskPanicked { connection }),
        (log::Level::Error, handshake(TlsFailure::OwnSignature)),
        (log::Level::Warn, handshake(TlsFailure::Signer)),
        (log::Level::Debug, handshake(TlsFailure::NotTls)),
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
        (
            log::Level::Debug,
            Event::HttpGoAway {
                connection: ClientConnection::next(ClientPurpose::Application),
                code: straumr_diagnostics::H2ErrorCode(0),
            },
        ),
        (log::Level::Debug, drained(0)),
        (log::Level::Warn, drained(1)),
        // Whoever has heard that it failed hears this too.
        (log::Level::Warn, accepting(true)),
        (log::Level::Warn, accepting(false)),
    ] {
        log::set_max_level(level.to_level_filter());
        assert!(enabled(), "{level}");
        for other in [Level::Debug, Level::Warn, Level::Error] {
            assert_eq!(enabled_for(other), other == event.level(), "{level}");
        }
        emit(event);
        assert_eq!(LOGGER.0.lock().unwrap().take(), Some(level));
        // While events are gathered no code of the logger runs. It would want no other
        // level, which nobody finds out before it is told.
        let asked = || ASKED.load(std::sync::atomic::Ordering::SeqCst);
        let before = asked();
        let ((), events) = gather(|| {
            assert!(enabled_for(event.level()));
            assert!(enabled_for(Level::Error));
            assert_eq!(enabled_for(Level::Debug), level == log::Level::Debug);
            emit(event);
        });
        assert_eq!((asked(), &events[..]), (before, &[event][..]));
        assert!(LOGGER.0.lock().unwrap().is_none());
    }
    log::set_max_level(log::LevelFilter::Error);
    emit(handshake(TlsFailure::Internal));
    assert!(MESSAGE.lock().unwrap().starts_with(&format!(
        "Connection({}) ServerFailed",
        connection.id.unwrap()
    )));
    emit(Event::HttpInvariant {
        file: concat!("x\n", include_str!("log.rs")),
        line: 7,
    });
    let message = MESSAGE.lock().unwrap().clone();
    assert!(message.len() <= 512 && message.ends_with("..."));
    assert!(!message.contains(['\r', '\n']));
    log::set_max_level(log::LevelFilter::Info);
    assert!(!enabled());
    log::set_max_level(log::LevelFilter::Warn);
    assert!(Event::identity_enabled());
    assert!(!Event::judgement_enabled());
    log::set_max_level(log::LevelFilter::Debug);
    assert!(Event::judgement_enabled());
    assert!(!Event::identity_enabled());
    straumr_diagnostics::set_observer(|event| {
        if event == Event::EntropyUnavailable {
            panic!("observer");
        }
    })
    .unwrap();
    log::set_max_level(log::LevelFilter::Warn);
    assert!(std::panic::catch_unwind(|| emit(Event::EntropyUnavailable)).is_err());
    assert_eq!(LOGGER.0.lock().unwrap().take(), Some(log::Level::Warn));
    log::set_max_level(log::LevelFilter::Debug);
    let before = ASKED.load(std::sync::atomic::Ordering::SeqCst);
    assert!(enabled_for(Level::Warn));
    assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), before);
    emit(pipe(SftpPipeOp::ReadOutput));
    assert_eq!(LOGGER.0.lock().unwrap().take(), Some(log::Level::Debug));
}
