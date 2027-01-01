use std::sync::Mutex;
use straumr_base::ids::{ClientConnection, ClientPurpose};
use straumr_diagnostics::{Event, LOG_TARGET, Level, emit, enabled, enabled_for, gather};
use straumr_host::process::{ProcessOwner, ProcessStopOp};
use straumr_proxy::model::{ProxyHelperQuery as Query, ProxyPacShortage as Shortage};
use straumr_server::FailureCause;
use straumr_server::model::{ServerConnection, ServerPhase, ServerStreak};
use straumr_sftp::PipeOp;
use straumr_tls::model::{TlsFailure, TlsVerifierLimit};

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
    let failed = |query: Query, code| {
        Event::new(straumr_proxy::telemetry::Event::ProxyHelperFailed {
            exit: query.exit(Some(code)),
            helper: straumr_proxy::model::HelperInvocation {
                query,
                number: straumr_base::ids::HelperId::next(),
            },
            pid: straumr_host::process::ProcessId(1),
            code,
        })
    };
    let short = |cause| {
        Event::new(straumr_proxy::telemetry::Event::ProxyPacShortage {
            loading: false,
            cause,
        })
    };
    let session = straumr_base::ids::SessionId::next();
    let pipe = |op| {
        Event::new(straumr_sftp::telemetry::Event::SftpPipeFailed {
            session,
            op,
            kind: std::io::ErrorKind::BrokenPipe.into(),
        })
    };
    let server = Some(straumr_base::ids::ServerId::next());
    let connection = ServerConnection {
        server,
        id: Some(straumr_base::ids::ConnectionId::next()),
        listener: straumr_server::model::ListenerId::default(),
    };
    let handshake = |failure| {
        Event::new(straumr_server::telemetry::Event::ServerFailed {
            stream: None,
            connection,
            cause: FailureCause::Tls(failure),
            phase: ServerPhase::Handshake,
            kind: std::io::ErrorKind::InvalidData.into(),
        })
    };
    let drained = |survivors| {
        Event::new(straumr_server::telemetry::Event::ServerDrained {
            server,
            report: if survivors == 0 {
                straumr_server::DrainReport::Clean
            } else {
                straumr_server::DrainReport::Expired { survivors }
            },
        })
    };
    let accepting = |fails| {
        let listener = connection.listener;
        if fails {
            let kind = (&std::io::Error::from_raw_os_error(24)).into();
            return Event::new(straumr_server::telemetry::Event::ServerAcceptRetry {
                server,
                listener,
                kind,
            });
        }
        Event::new(straumr_server::telemetry::Event::ServerRecovered {
            server,
            from: ServerStreak::Accept { listener },
            since_first_failure: std::time::Duration::from_secs(1),
        })
    };
    for (level, event) in [
        (log::Level::Debug, pipe(PipeOp::ReadOutput)),
        (log::Level::Debug, pipe(PipeOp::WriteInput)),
        (log::Level::Warn, pipe(PipeOp::ReadStderr)),
        (log::Level::Warn, pipe(PipeOp::WriteDiagnostics)),
        (log::Level::Warn, pipe(PipeOp::Wait)),
        (
            log::Level::Warn,
            Event::new(straumr_host::telemetry::Event::ProcessOutlivesKill {
                refused: None,
                owner: ProcessOwner::Helper {
                    number: straumr_base::ids::HelperId::next(),
                    name: "gsettings",
                },
                pid: straumr_host::process::ProcessId(7),
                count: 1,
            }),
        ),
        (
            log::Level::Warn,
            Event::new(straumr_host::telemetry::Event::ProcessStopFailed {
                owner: ProcessOwner::SftpSession(session),
                pid: straumr_host::process::ProcessId(7),
                op: ProcessStopOp::Kill,
                kind: std::io::ErrorKind::PermissionDenied.into(),
            }),
        ),
        (
            log::Level::Debug,
            Event::new(straumr_sftp::telemetry::Event::SftpShutdownTimedOut {
                session,
                timeout: std::time::Duration::from_secs(5),
            }),
        ),
        (
            log::Level::Warn,
            Event::new(straumr_sftp::telemetry::Event::SftpUnsuccessfulExit {
                session,
                code: Some(7),
                signal: None,
            }),
        ),
        (
            log::Level::Warn,
            Event::new(straumr_sftp::telemetry::Event::SftpWorkerLost {
                session,
                role: straumr_host::ThreadRole::Intr,
            }),
        ),
        (log::Level::Warn, failed(Query::GnomeSettings, 8)),
        (log::Level::Warn, failed(Query::NetworkManagerLease, 1)),
        (log::Level::Debug, failed(Query::NetworkManagerLease, 8)),
        (log::Level::Debug, failed(Query::NetworkManagerSettings, 8)),
        (log::Level::Warn, short(Shortage::NameTimeout)),
        (log::Level::Debug, short(Shortage::NamePending)),
        (
            log::Level::Error,
            Event::new(straumr_server::telemetry::Event::ServerTaskPanicked { connection }),
        ),
        (log::Level::Error, handshake(TlsFailure::OwnSignature)),
        (log::Level::Warn, handshake(TlsFailure::Signer)),
        (log::Level::Debug, handshake(TlsFailure::NotTls)),
        (
            log::Level::Error,
            Event::new(straumr_http::telemetry::Event::HttpInvariant {
                file: file!(),
                line: line!(),
            }),
        ),
        (
            log::Level::Warn,
            Event::new(straumr_diagnostics::EntropyEvent::EntropyUnavailable),
        ),
        (
            log::Level::Warn,
            Event::new(straumr_tls::telemetry::Event::TlsVerifierLimitReached {
                limit: TlsVerifierLimit::Abandoned,
                refused: 1,
                since: None,
            }),
        ),
        (
            log::Level::Debug,
            Event::new(straumr_http::telemetry::Event::HttpGoAway {
                connection: ClientConnection::next(ClientPurpose::Application),
                code: straumr_http::model::H2ErrorCode(0),
            }),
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
        straumr_diagnostics::dispatch(&event);
        assert_eq!(LOGGER.0.lock().unwrap().take(), Some(level));
        // While events are gathered no code of the logger runs. It would want no other
        // level, which nobody finds out before it is told.
        let asked = || ASKED.load(std::sync::atomic::Ordering::SeqCst);
        let before = asked();
        let ((), events) = gather(|| {
            assert!(enabled_for(event.level()));
            assert!(enabled_for(Level::Error));
            assert_eq!(enabled_for(Level::Debug), level == log::Level::Debug);
            straumr_diagnostics::dispatch(&event);
        });
        assert_eq!((asked(), &events[..]), (before, &[event][..]));
        assert!(LOGGER.0.lock().unwrap().is_none());
    }
    log::set_max_level(log::LevelFilter::Warn);
    straumr_diagnostics::dispatch(&accepting(true));
    let rendered = MESSAGE.lock().unwrap().clone();
    assert!(
        rendered.contains("ServerAcceptRetry") && rendered.contains("raw: Some(24)"),
        "{rendered}"
    );
    log::set_max_level(log::LevelFilter::Error);
    straumr_diagnostics::dispatch(&handshake(TlsFailure::Internal));
    assert!(MESSAGE.lock().unwrap().starts_with(&format!(
        "Connection({}) ServerFailed",
        connection.id.unwrap()
    )));
    const LONG_FILE: [u8; 1024] = {
        let mut bytes = [b'y'; 1024];
        bytes[1] = b'\r';
        bytes[2] = b'\n';
        bytes
    };
    emit(straumr_http::telemetry::Event::HttpInvariant {
        file: str::from_utf8(&LONG_FILE).unwrap(),
        line: 7,
    });
    let message = MESSAGE.lock().unwrap().clone();
    assert!(message.len() <= 512 && message.ends_with("..."));
    assert!(!message.contains(['\r', '\n']));
    log::set_max_level(log::LevelFilter::Info);
    assert!(!enabled());
    log::set_max_level(log::LevelFilter::Warn);
    assert!(straumr_server::telemetry::Event::identity_enabled());
    assert!(!straumr_pki::telemetry::Event::judgement_enabled());
    log::set_max_level(log::LevelFilter::Debug);
    assert!(straumr_pki::telemetry::Event::judgement_enabled());
    assert!(!straumr_server::telemetry::Event::identity_enabled());
    straumr_diagnostics::set_observer(|event| {
        if event == straumr_diagnostics::EntropyEvent::EntropyUnavailable {
            panic!("observer");
        }
    })
    .unwrap();
    log::set_max_level(log::LevelFilter::Warn);
    assert!(
        std::panic::catch_unwind(|| emit(straumr_diagnostics::EntropyEvent::EntropyUnavailable))
            .is_err()
    );
    assert_eq!(LOGGER.0.lock().unwrap().take(), Some(log::Level::Warn));
    log::set_max_level(log::LevelFilter::Debug);
    let before = ASKED.load(std::sync::atomic::Ordering::SeqCst);
    assert!(enabled_for(Level::Warn));
    assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), before);
    straumr_diagnostics::dispatch(&pipe(PipeOp::ReadOutput));
    assert_eq!(LOGGER.0.lock().unwrap().take(), Some(log::Level::Debug));
}
