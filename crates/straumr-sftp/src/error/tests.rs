use super::*;
use std::error::Error as _;

fn failure(message: &str) -> Failure {
    Failure {
        message: ForeignText::new(message),
        ..Failure::default()
    }
}

#[test]
fn unsettled_summarizes_a_thousand_changes() {
    let mut changes = crate::change::Changes::default();
    for _ in 0..1000 {
        changes.push(
            Mutation::RemoveFile {
                path: RemotePath::new("/file").unwrap(),
            },
            crate::change::Purpose::Report,
            crate::change::State::Final(crate::change::Fate::Unknown),
        );
    }
    let dropped = changes.take();
    let error = Error::Unsettled {
        dropped,
        source: None,
    };
    let line = error.to_string();
    assert_eq!(line.matches("/file").count(), 3);
    assert!(line.ends_with("997 more"));
}

#[test]
fn a_message_is_one_line_and_does_not_repeat_its_source() {
    let cause = || IoCause::from(io::Error::other("sent1nel\nsecond line"));
    let path = RemotePath::new("/a\nb").unwrap();
    let closed = || Box::new(Error::Closed(failure("ssh said\nthis")));
    let errors = [
        Error::Spawn {
            program_choice: crate::ProgramChoice::Configured,
            source: cause(),
        },
        Error::Pipes {
            stage: crate::PipeStage::Wake,
            source: cause(),
        },
        Error::WorkerSpawn {
            role: straumr_diagnostics::ThreadRole::Read,
            source: cause(),
        },
        Error::Local {
            operation: LocalOp::ReadSource,
            source: cause(),
        },
        Error::LocalFile {
            path: "/local\nfile".into(),
            operation: LocalOp::OpenSource,
            source: cause(),
        },
        Error::Closed(Failure {
            io: Some(Box::new(PipeFailure::untold(
                PipeOp::ReadOutput,
                io::Error::other("sent1nel\nsecond line"),
            ))),
            ..failure("one\r\ntwo\u{2028}three")
        }),
        Error::Unconfirmed {
            change: Mutation::RemoveFile { path: path.clone() },
            source: closed(),
        },
        Error::PartialWrite {
            confirmed: crate::Confirmed::new(3),
            source: closed(),
        },
        Error::CommitUnknown {
            target: crate::RemotePath::new("/target").unwrap(),
            temporary: path,
            source: closed(),
        },
    ];
    for error in errors {
        let shown = error.to_string();
        assert!(!shown.contains(char::is_control), "{shown}");
        assert!(!shown.contains('\u{2028}'), "{shown}");
        let source = error.source().expect("a cause").to_string();
        assert!(!shown.contains(&source), "{shown}");
        // The cause of a caller's own error is only there for who asks.
        assert!(!format!("{error:?} {error:#?}").contains("sent1nel"));
    }
}

/// It holds numbers and names of ours alone.
#[test]
fn a_local_fault_inside_an_io_error_is_shown() {
    let fault = LocalFault::Count {
        offered: crate::model::Offered::new(3),
        claimed: crate::model::Claimed::new(4),
    };
    let error = Error::Local {
        operation: LocalOp::ReadSource,
        source: io::Error::other(fault).into(),
    };
    assert!(format!("{error:?}").contains(&format!("{fault:?}")));
}

/// The end of a connection is no limit that ran out. A process is no connection.
#[test]
fn a_timeout_of_the_connection_is_its_end() {
    use io::ErrorKind::{ConnectionAborted, TimedOut};
    for (operation, kind) in [
        (PipeOp::ReadOutput, ConnectionAborted),
        (PipeOp::WriteInput, ConnectionAborted),
        (PipeOp::FlushInput, ConnectionAborted),
        (PipeOp::ShutdownInput, ConnectionAborted),
        (PipeOp::ReadStderr, TimedOut),
        (PipeOp::Wait, TimedOut),
    ] {
        let failure = PipeFailure::untold(operation, TimedOut.into());
        assert_eq!(failure.source.kind(), kind, "{operation:?}");
        let original = straumr_time::ended_by(&failure.source);
        assert_eq!(original.is_some(), kind == ConnectionAborted);
    }
}

#[test]
fn no_kind_asks_for_a_retry_of_what_cannot_work_or_may_have_happened() {
    let closed = || Box::new(Error::Closed(Failure::default()));
    let path = RemotePath::new("/a").unwrap();
    for error in [
        Error::Connect(Failure::default()),
        Error::HostKey(Failure::default()),
        Error::Unconfirmed {
            change: Mutation::RemoveFile { path: path.clone() },
            source: closed(),
        },
        Error::CommitUnknown {
            target: crate::RemotePath::new("/target").unwrap(),
            temporary: path,
            source: closed(),
        },
    ] {
        assert_eq!(io::Error::from(error).kind(), io::ErrorKind::Other);
    }
    // `io::copy` and `read_exact` repeat what was interrupted.
    for (local, kind) in [
        (io::ErrorKind::Interrupted, io::ErrorKind::Other),
        (io::ErrorKind::WouldBlock, io::ErrorKind::Other),
        (io::ErrorKind::StorageFull, io::ErrorKind::StorageFull),
    ] {
        let error = Error::Spawn {
            program_choice: crate::ProgramChoice::Configured,
            source: local.into(),
        };
        assert_eq!(io::Error::from(error).kind(), kind);
    }
}

#[test]
fn setup_and_cleanup_retain_separate_causes() {
    for stream in [crate::Stream::Stdout, crate::Stream::Stderr] {
        let stage = crate::PipeStage::Nonblocking(stream);
        assert!(
            matches!(stage.error(io::ErrorKind::Other.into()),Error::Pipes{stage:s,..} if s==stage)
        );
    }
    let f = Failure {
        io: Some(Box::new(PipeFailure::untold(
            PipeOp::ReadOutput,
            io::ErrorKind::BrokenPipe.into(),
        ))),
        cleanup: Some(Box::new(StopFailure {
            operation: StopOp::Kill,
            source: io::Error::from(io::ErrorKind::PermissionDenied).into(),
        })),
        ..Failure::default()
    };
    assert_eq!(
        f.secondary_cause().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        Error::Closed(f)
            .source()
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[test]
fn collected_diagnostics_are_bounded_and_report_sink_errors() {
    let report = failure(&"x".repeat(crate::limits::STDERR_TAIL + 1));
    let mut out = Vec::new();
    report.write_diagnostics(&mut out).unwrap();
    assert_eq!(out.len(), crate::limits::STDERR_TAIL);
    let mut small = [0; 3];
    assert_eq!(
        report.write_diagnostics(&mut small[..]).unwrap_err().kind(),
        io::ErrorKind::WriteZero
    );
    assert_eq!(small, *b"xxx");
    let (read, write) = io::pipe().unwrap();
    drop(read);
    assert!(report.write_diagnostics(write).is_err());
}
