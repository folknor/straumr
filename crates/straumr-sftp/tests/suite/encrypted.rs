//! The public drivers over a real encrypted packet stream, with the same
//! short writes and the same clock in both cases.
use std::sync::atomic::Ordering;
use straumr_sftp::{
    Error, Expired, RemotePath, SessionEnd, SessionOptions, Sftp, telemetry::Event,
    tokio::Sftp as Async,
};
use straumr_test_sftp::encrypted::{Case, pair};
use straumr_test_support::HandClock;

#[derive(Clone, Copy, Debug)]
enum Test {
    Retry,
    Early,
    Lost,
    Eof,
    Idle,
    Handshake,
    Late,
    Short,
    Transfer,
}

async fn check(test: Test, tail: usize, asynchronous: bool) {
    let clock = HandClock::new();
    let case = match test {
        Test::Retry => Case::Retry,
        Test::Early => Case::Early,
        Test::Lost => Case::Lost,
        Test::Eof => Case::Eof,
        Test::Idle => Case::Idle,
        Test::Handshake => Case::LateHandshake,
        Test::Late => Case::LateVersion,
        Test::Short => Case::ShortVersion,
        Test::Transfer => Case::Normal,
    };
    let (stream, settings, trace) = pair(case, tail, Some(std::sync::Arc::clone(&clock)));
    let options = SessionOptions {
        clock: Some(clock.handle()),
        ..Default::default()
    };
    let path = RemotePath::new("x").unwrap();
    macro_rules! exercise {
        ($client:ty, $($wait:tt)*) => {{
            let result = <$client>::over_ssh(stream, settings, options) $($wait)*;
            match test {
                Test::Handshake => {
                    let Error::TimedOut { limit: Expired::Connect(_), failure } = result.unwrap_err() else {
                        panic!("expected setup timeout");
                    };
                    assert!(matches!(failure.subsystem.unwrap().error.as_deref(), Some(straumr_ssh::blocking::Error::ConnectionTimeout)));
                }
                Test::Late => assert!(matches!(result, Err(Error::TimedOut {
                    limit: Expired::Connect(_), ..
                })), "{result:?}"),
                Test::Short => assert!(matches!(result, Err(Error::Connect(_))), "{result:?}"),
                Test::Transfer => {
                    let mut client = result.unwrap();
                    let data = vec![42; 160_000];
                    let sent = client.upload(&path, &data[..]) $($wait)* .unwrap();
                    assert_eq!(sent.end.get(), data.len() as u64);
                    let report = client.close_with_report() $($wait)* .unwrap().unwrap().subsystem.unwrap();
                    assert!(report.finished);
                    assert_eq!(report.exit, Some(straumr_ssh::channel::Exit::Status(0)));
                    assert!(trace.closed.load(Ordering::Acquire));
                }
                _ => {
                    let mut client = result.unwrap();
                    let reply = client.remove_file(&path) $($wait)*;
                    assert!(trace.cut.load(Ordering::Acquire), "{test:?}: {reply:?}");
                    check_reply(test, reply);
                }
            }
        }};
    }
    if asynchronous {
        exercise!(Async,.await);
    } else {
        exercise!(Sftp,);
    }
    assert!(trace.dropped.load(Ordering::Acquire));
}

fn check_reply(test: Test, reply: Result<(), Error>) {
    if matches!(test, Test::Retry) {
        return reply.unwrap();
    }
    let Err(Error::Unconfirmed { source, .. }) = reply else {
        panic!("{test:?}: {reply:?}");
    };
    match test {
        Test::Early => assert!(
            matches!(
                *source,
                Error::Protocol {
                    violation: straumr_sftp::Violation::EarlyReply(_),
                    ..
                }
            ),
            "{source:?}"
        ),
        Test::Lost | Test::Eof => assert!(matches!(*source, Error::Closed(_)), "{source:?}"),
        Test::Idle => assert!(
            matches!(
                *source,
                Error::TimedOut {
                    limit: Expired::Idle(_),
                    ..
                }
            ),
            "{source:?}"
        ),
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn encrypted_setup_idle_eof_and_transfer() {
    for asynchronous in [false, true] {
        for test in [
            Test::Handshake,
            Test::Late,
            Test::Short,
            Test::Idle,
            Test::Transfer,
        ] {
            check(test, usize::from(matches!(test, Test::Idle)), asynchronous).await;
        }
    }
}
#[tokio::test]
async fn encrypted_tag_cuts() {
    for tail in 1..=straumr_ssh::limits::TAG {
        for asynchronous in [false, true] {
            for test in [Test::Retry, Test::Early, Test::Lost, Test::Eof] {
                check(test, tail, asynchronous).await;
            }
        }
    }
}

#[tokio::test]
async fn encrypted_cancellation_and_unwind() {
    use std::{
        pin::pin,
        task::{Context, Waker},
    };
    use straumr_sftp::Outcome;
    let path = RemotePath::new("x").unwrap();
    for tail in 1..=straumr_ssh::limits::TAG {
        let (stream, settings, trace) = pair(Case::Interrupted, tail, None);
        let mut client = Sftp::over_ssh(stream, settings, SessionOptions::default()).unwrap();
        let mut returned = false;
        straumr_base::panics::contain(|| {
            let _reply = client.remove_file(&path);
            returned = true;
        });
        assert!(!returned && trace.cut.load(Ordering::Acquire));
        assert!(client.stat(&path).is_err());
        let changes = client.take_dropped_changes();
        assert_eq!(changes.changes.len(), 1);
        assert_eq!(changes.changes[0].outcome(), &Outcome::Unknown);

        let (stream, settings, trace) = pair(Case::Cancel, tail, None);
        let mut client = Async::over_ssh(stream, settings, SessionOptions::default())
            .await
            .unwrap();
        {
            let mut call = pin!(client.remove_file(&path));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..16 {
                assert!(call.as_mut().poll(&mut cx).is_pending());
                if trace.cut.load(Ordering::Acquire) {
                    break;
                }
            }
            assert!(trace.cut.load(Ordering::Acquire));
        }
        client.set_deadline(std::time::Duration::ZERO);
        assert!(client.stat(&path).await.is_err());
        let changes = client.take_dropped_changes();
        assert_eq!(changes.changes.len(), 1);
        assert_eq!(changes.changes[0].outcome(), &Outcome::NotSent);
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn encrypted_opening_checks_endpoint_and_login_before_sftp() {
    let rt = runtime();
    for asynchronous in [false, true] {
        for reason in [SessionEnd::HostKey, SessionEnd::Authentication] {
            let (stream, mut settings, trace) = pair(Case::Denied, 0, None);
            if reason == SessionEnd::HostKey {
                settings.server.host = "other.test".into();
            }
            let (error, events) = straumr_test_events::observed_as::<Event, _>(|| {
                let options = SessionOptions::default();
                if asynchronous {
                    rt.block_on(Async::over_ssh(stream, settings, options))
                        .unwrap_err()
                } else {
                    Sftp::over_ssh(stream, settings, options).unwrap_err()
                }
            });
            let session = error.session().unwrap();
            assert_eq!(events, [Event::SftpEnded { session, reason }]);
            assert!(matches!(
                (reason, error),
                (SessionEnd::HostKey, Error::HostKey(_))
                    | (SessionEnd::Authentication, Error::Authentication(_))
            ));
            assert!(trace.dropped.load(Ordering::Acquire));
        }
    }
}

#[test]
fn encrypted_shutdown_evidence() {
    use straumr_ssh::channel::Exit;
    let rt = runtime();
    for asynchronous in [false, true] {
        for (case, expected) in [
            (Case::NoStatus, None),
            (Case::Nonzero, Some(Exit::Status(7))),
            (
                Case::Signal,
                Some(Exit::Signal {
                    name: "TERM".into(),
                    core_dumped: false,
                    message: b"bye".to_vec(),
                }),
            ),
        ] {
            let (stream, settings, trace) = pair(case, 0, None);
            let options = SessionOptions::default();
            let (failure, events) = straumr_test_events::observed_as::<Event, _>(|| {
                rt.block_on(async {
                    if asynchronous {
                        Async::over_ssh(stream, settings, options)
                            .await
                            .unwrap()
                            .close_with_report()
                            .await
                    } else {
                        Sftp::over_ssh(stream, settings, options)
                            .unwrap()
                            .close_with_report()
                    }
                    .unwrap()
                    .unwrap()
                })
            });
            let session = failure.session().unwrap();
            let mut wanted = vec![Event::SftpStarted { session }];
            if let Some(exit) = &expected {
                let code = match exit {
                    Exit::Status(n) => Some(*n),
                    Exit::Signal { .. } => None,
                };
                wanted.push(Event::SftpUnsuccessfulExit { session, code });
            }
            wanted.push(Event::SftpEnded {
                session,
                reason: SessionEnd::Closed,
            });
            assert_eq!(events, wanted);
            let report = failure.subsystem.as_ref().unwrap();
            assert!(report.finished && report.error.is_none());
            assert_eq!(report.exit, expected);
            assert!(trace.closed.load(Ordering::Acquire));
            let mut bytes = Vec::new();
            failure.write_diagnostics(&mut bytes).unwrap();
            assert_eq!(bytes, report.stderr.as_bytes());
            if matches!(expected, Some(Exit::Signal { .. })) {
                let mut tail = vec![b'x'; straumr_ssh::limits::STDERR_TAIL - 4];
                tail.extend(b"end\n");
                assert_eq!(bytes, tail);
            } else {
                assert!(bytes.is_empty());
            }
        }
    }
}
