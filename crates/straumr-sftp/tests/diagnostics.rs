#![cfg(feature = "tokio")]

#[cfg(unix)]
#[path = "suite/common/shell.rs"]
mod shell;

use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll};
use straumr_sftp::SessionEnd;
use straumr_sftp::telemetry::Event;
use straumr_sftp::{Error, PipeOp, RemotePath, SessionOptions, Sftp, TimeoutKind};
use straumr_test_support::process_events;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

struct Broken(bool);

impl Broken {
    fn failure(&mut self) -> io::Error {
        if std::mem::take(&mut self.0) {
            return ErrorKind::Interrupted.into();
        }
        io::Error::new(ErrorKind::InvalidData, "private detail")
    }
}

impl io::Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(self.failure())
    }
}

impl AsyncRead for Broken {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(self.failure()))
    }
}

fn events() -> Vec<Event> {
    process_events::take()
        .iter()
        .map(|e| e.get().unwrap_or_else(|| panic!("{e:?}")))
        .collect()
}

struct FailedInput(PipeOp);

impl FailedInput {
    fn attempt<T>(&self, op: PipeOp, value: T) -> Poll<io::Result<T>> {
        Poll::Ready(if self.0 == op {
            Err(io::Error::new(ErrorKind::BrokenPipe, "private detail"))
        } else {
            Ok(value)
        })
    }
}

impl AsyncWrite for FailedInput {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.attempt(PipeOp::WriteInput, bytes.len())
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.attempt(PipeOp::FlushInput, ())
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.attempt(PipeOp::ShutdownInput, ())
    }
}

async fn session_events() {
    use straumr_sftp::tokio::Sftp;
    const VERSION: &[u8] = &[0, 0, 0, 5, 2, 0, 0, 0, 3];
    let open = |read| Sftp::from_io(read, tokio::io::sink(), SessionOptions::default());
    let (read, _peer) = tokio::io::duplex(64);
    assert!(matches!(
        open(read).await,
        Err(Error::TimedOut {
            limit: straumr_sftp::Expired::Connect(_),
            ..
        })
    ));
    assert!(matches!(
        events().as_slice(),
        [Event::SftpEnded {
            reason: SessionEnd::TimedOut(TimeoutKind::Connect),
            ..
        }]
    ));

    for reason in [
        SessionEnd::Closed,
        SessionEnd::Dropped,
        SessionEnd::Transport,
        SessionEnd::Protocol,
        SessionEnd::TimedOut(TimeoutKind::Idle),
        SessionEnd::TimedOut(TimeoutKind::Deadline),
    ] {
        let (read, mut peer) = tokio::io::duplex(64);
        peer.write_all(VERSION).await.unwrap();
        let mut client = open(read).await.unwrap();
        match reason {
            SessionEnd::Closed => client.close().await.unwrap(),
            SessionEnd::Dropped => drop(client),
            _ => {
                match reason {
                    SessionEnd::Transport => drop(peer),
                    SessionEnd::Protocol => peer.write_all(VERSION).await.unwrap(),
                    SessionEnd::TimedOut(TimeoutKind::Deadline) => {
                        client.set_deadline(std::time::Duration::ZERO);
                    }
                    _ => {}
                }
                let path = RemotePath::new("/").unwrap();
                let error = client.stat(&path).await.unwrap_err();
                assert_eq!(error.session(), Some(client.session()));
                match error {
                    Error::Closed(_) => assert_eq!(reason, SessionEnd::Transport),
                    Error::Protocol { .. } => assert_eq!(reason, SessionEnd::Protocol),
                    Error::TimedOut { limit, .. } => {
                        assert_eq!(reason, SessionEnd::TimedOut(limit.kind()));
                    }
                    other => panic!("{other:?}"),
                }
                assert!(matches!(client.stat(&path).await, Err(Error::Disconnected)));
                drop(client);
            }
        }
        let seen = events();
        assert!(
            matches!(seen.as_slice(), [
            Event::SftpStarted {session},
            Event::SftpEnded {session: ended, reason: actual}
        ] if session == ended && *actual == reason),
            "{seen:?}"
        );
    }

    for op in [
        PipeOp::WriteInput,
        PipeOp::FlushInput,
        PipeOp::ShutdownInput,
    ] {
        let result = Sftp::from_io(VERSION, FailedInput(op), SessionOptions::default()).await;
        let (known, error) = if op == PipeOp::ShutdownInput {
            let sftp = result.unwrap();
            (Some(sftp.session()), sftp.close().await.unwrap_err())
        } else {
            (None, result.unwrap_err())
        };
        let session = error.session().unwrap();
        assert!(known.is_none_or(|known| known == session));
        let seen = events();
        let failure = Event::SftpPipeFailed {
            session,
            op,
            kind: ErrorKind::BrokenPipe,
        };
        assert_eq!(
            seen.iter().filter(|e| **e == failure).count(),
            1,
            "{seen:?}"
        );
    }
}

/// The system has given the connection up.
struct Dead;
impl io::Read for Dead {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(ErrorKind::TimedOut.into())
    }
}
impl AsyncRead for Dead {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(ErrorKind::TimedOut.into()))
    }
}

/// That is no limit of the session's, and the event says what the system said.
fn check_dead(error: Error) {
    let Error::Connect(failure) = error else {
        panic!("{error:?}")
    };
    assert_eq!(
        failure.io().unwrap().source.kind(),
        ErrorKind::ConnectionAborted
    );
    let told = Event::SftpPipeFailed {
        session: failure.session().unwrap(),
        op: PipeOp::ReadOutput,
        kind: ErrorKind::TimedOut,
    };
    assert!(events().contains(&told));
}

straumr_test_support::isolated_test!(
    both_drivers_report_session_and_pipe_events,
    run_both_drivers_report_session_and_pipe_events
);

fn run_both_drivers_report_session_and_pipe_events() {
    let _capture = process_events::listen();
    let check = |error: straumr_sftp::Error| {
        assert_eq!(
            std::error::Error::source(&error).unwrap().to_string(),
            "private detail"
        );
        assert!(!format!("{error:?}").contains("private detail"));
        assert!(matches!(
            events().as_slice(),
            [
                Event::SftpPipeFailed {
                    session: one,
                    op: PipeOp::ReadOutput,
                    kind: ErrorKind::InvalidData,
                },
                Event::SftpEnded {
                    session: two,
                    reason: SessionEnd::Connect,
                }
            ] if one == two && error.session() == Some(*one)
        ));
    };
    check(Sftp::from_io(Broken(true), io::sink(), None, SessionOptions::default()).unwrap_err());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let invalid = straumr_sftp::SshConfig::new("h").unwrap().program("");
    let options = SessionOptions::default();
    for error in [
        Sftp::connect_with(&invalid, options.clone()).unwrap_err(),
        runtime
            .block_on(straumr_sftp::tokio::Sftp::connect_with(
                &invalid,
                options.clone(),
            ))
            .unwrap_err(),
    ] {
        assert!(matches!(error, Error::InvalidConfig(_)));
        assert_eq!(error.session(), None);
    }
    assert!(process_events::drain().is_empty());

    // A resolved command whose spawn fails is already a transport attempt.
    let scratch = straumr_test_support::Scratch::new("sftp-missing");
    let missing = || std::process::Command::new(scratch.path().join("missing"));
    let check_spawn = |error: Error| {
        assert!(matches!(error, Error::Spawn { .. }));
        let id = error.session().unwrap();
        assert_eq!(
            events(),
            [Event::SftpEnded {
                session: id,
                reason: SessionEnd::Local,
            }]
        );
    };
    check_spawn(Sftp::from_command(missing(), options.clone()).unwrap_err());
    check_spawn(
        runtime
            .block_on(straumr_sftp::tokio::Sftp::from_command(missing(), options))
            .unwrap_err(),
    );

    runtime.block_on(async {
        for interrupted in [false, true] {
            let result = straumr_sftp::tokio::Sftp::from_io(
                Broken(interrupted),
                tokio::io::sink(),
                SessionOptions::default(),
            )
            .await;
            check(result.unwrap_err());
        }
        let dead =
            straumr_sftp::tokio::Sftp::from_io(Dead, tokio::io::sink(), SessionOptions::default());
        check_dead(dead.await.unwrap_err());
    });
    check_dead(Sftp::from_io(Dead, io::sink(), None, SessionOptions::default()).unwrap_err());

    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(session_events());

    #[cfg(unix)]
    {
        let timeout = std::time::Duration::from_millis(100);
        let options = SessionOptions {
            shutdown_timeout: straumr_sftp::SessionTimeout::new(timeout).unwrap(),
            ..SessionOptions::default()
        };
        // Takes the opening message, answers it, and outlives its input.
        let stays = || shell::process("exec sleep 20", std::path::Path::new("."));
        // The process was killed for it, and all that is told has the number of the session.
        let check = |session| {
            let events = events();
            let late = Event::SftpShutdownTimedOut { session, timeout };
            assert_eq!(events.iter().filter(|event| **event == late).count(), 1);
            let killed = |event: &&Event| matches!(event, Event::SftpProcessStopRequested { session: whose, pid: straumr_host::process::ProcessId(1..) } if *whose == session);
            assert_eq!(events.iter().filter(killed).count(), 1, "{events:?}");
        };
        let sftp = Sftp::from_command(stays(), options.clone()).unwrap();
        let session = sftp.session();
        sftp.close().unwrap();
        check(session);
        let session = runtime.block_on(async {
            let sftp = straumr_sftp::tokio::Sftp::from_command(stays(), options);
            let sftp = sftp.await.unwrap();
            let session = sftp.session();
            sftp.close().await.unwrap();
            session
        });
        check(session);

        // Given up while the process is waited for. That its input was closed is no end
        // of the connection by itself.
        runtime.block_on(async {
            let clock = straumr_test_support::HandClock::new();
            let options = SessionOptions {clock: Some(clock.handle()), ..SessionOptions::default()};
            let limit = options.shutdown_timeout.get();
            let sftp = straumr_sftp::tokio::Sftp::from_command(stays(), options).await.unwrap();
            tokio::select! {
                result = straumr_test_support::when_woken(sftp.close()) => panic!("{result:?}"),
                () = straumr_test_support::eventually_async("shutdown wait", async || clock.waiting(straumr_test_support::Wait::One(limit))) => {}
            }
        });
        let mut ends = events();
        ends.retain(|event| matches!(event, Event::SftpEnded { .. }));
        assert!(
            matches!(
                ends.as_slice(),
                [Event::SftpEnded {
                    reason: SessionEnd::Dropped,
                    ..
                }]
            ),
            "{ends:?}"
        );
    }
}
