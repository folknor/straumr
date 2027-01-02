use super::*;
use crate::failure::PipeFailure;
use crate::model::PipeOp;
use std::error::Error as _;

fn failure(message: &str) -> Failure {
    Failure {
        subsystem: Some(Box::new(crate::failure::Subsystem {
            stderr: ForeignText::new(message),
            ..Default::default()
        })),
        ..Failure::default()
    }
}

#[test]
fn a_message_is_one_line_and_does_not_repeat_its_source() {
    let cause = || IoCause::from(io::Error::other("sent1nel\nsecond line"));
    let path = RemotePath::new("/a\nb").unwrap();
    let closed = || Box::new(Error::Closed(failure("ssh said\nthis")));
    let errors = [
        Error::WorkerSpawn {
            session: None,
            role: straumr_host::ThreadRole::Read,
            source: cause(),
        },
        Error::Local {
            operation: LocalOp::ReadSource,
            source: LocalFault::Io(cause()),
        },
        Error::LocalFile {
            path: "/local\nfile".into(),
            operation: LocalOp::OpenSource,
            source: LocalFault::Io(cause()),
        },
        Error::Closed(Failure {
            transport: Some(Box::new(PipeFailure::untold(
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
            confirmed: crate::model::Confirmed::new(3),
            source: closed(),
        },
        Error::CommitUnknown {
            target: crate::model::RemotePath::new("/target").unwrap(),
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
        source: fault.clone(),
    };
    assert!(format!("{error:?}").contains(&format!("{fault:?}")));
}

/// The end of a connection is no limit that ran out.
#[test]
fn a_timeout_of_the_connection_is_its_end() {
    use io::ErrorKind::{ConnectionAborted, TimedOut};
    for (operation, kind) in [
        (PipeOp::ReadOutput, ConnectionAborted),
        (PipeOp::WriteInput, ConnectionAborted),
        (PipeOp::FlushInput, ConnectionAborted),
        (PipeOp::ShutdownInput, ConnectionAborted),
    ] {
        let failure = PipeFailure::untold(operation, TimedOut.into());
        assert_eq!(failure.source.kind(), kind, "{operation:?}");
        let original = straumr_host::stream::ended_by(failure.source.as_io().unwrap());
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
            target: crate::model::RemotePath::new("/target").unwrap(),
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
        let error = Error::WorkerSpawn {
            session: None,
            role: straumr_host::ThreadRole::Read,
            source: local.into(),
        };
        assert_eq!(io::Error::from(error).kind(), kind);
    }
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

#[test]
fn metadata_omits_ssh_output() {
    let id = crate::session::next_id();
    let failure = Failure {
        session: Some(id),
        ..failure("user@host")
    };
    let error = Error::Authentication(failure);
    assert!(!error.to_string().contains("user@host"));
    let meta = error.metadata();
    assert_eq!(meta.kind, ErrorKind::Authentication);
    assert_eq!(meta.session, Some(id));
    assert_eq!(meta.status, None);
    assert!(!format!("{meta:?}").contains("user@host"));
    assert_eq!(
        error.metadata().to_string(),
        format!("Authentication session=Some({id}) status=None")
    );
}
