//! What is known about a change whose answer is late, lost or never read.
#![cfg(feature = "tokio")]
#![expect(
    clippy::disallowed_methods,
    reason = "test peers and callers can stall independently of the session clock"
)]

mod common;

#[path = "changes/blocking.rs"]
mod blocking;
#[path = "changes/closes.rs"]
mod closes;
#[path = "changes/pipes.rs"]
mod pipes;
// Its peers are shell scripts.
#[cfg(unix)]
#[path = "changes/process.rs"]
mod process;
#[path = "changes/publication.rs"]
mod publication;
#[path = "changes/transfers.rs"]
mod transfers;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use common::{attrs, data, handle, quick, remote, scripted_async, scripted_async_with, status};
use straumr_sftp::Extension;
use straumr_sftp::proto::StatusCode;
use straumr_sftp::proto::kinds::{
    ATTRS, CLOSE, EXTENDED, EXTENDED_REPLY, FSTAT, MKDIR, OPEN, READ, REMOVE, STAT, WRITE,
};
use straumr_sftp::session::{Session, calls};
use straumr_sftp::tokio::Sftp;
use straumr_sftp::{
    Attrs, DownloadCheckpoint, DownloadOptions, DroppedChange, DroppedChanges, Error, Leftover,
    LocalOp, Mode, Mutation, Op, OpenOptions, Outcome, PathPair, Publication, RemoteFile, Result,
    SessionOptions, SymlinkTarget, Timeout, UploadCheckpoint, UploadMode, UploadOptions, Violation,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

const EXTENSIONS: &[(&str, &str)] = &[
    (Extension::POSIX_RENAME.name, "1"),
    (Extension::HARDLINK.name, "1"),
    (Extension::FSYNC.name, "1"),
];

/// A message of no bytes, which ends every session.
const BROKEN: [u8; 4] = [0; 4];

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(straumr_test_support::patience(), future)
                .await
                .expect("the test hangs")
        })
}

fn done(kind: u8, id: u32) -> Vec<u8> {
    match kind {
        OPEN => handle(id, b"h"),
        STAT => attrs(id, 1, 1),
        FSTAT => status(id, StatusCode::OpUnsupported.as_raw()),
        _ => status(id, 0),
    }
}

/// What the server does with the first request once it is armed.
#[derive(Clone, Copy, Debug)]
enum Act {
    Answer,
    Refuse,
    AnswerAndBreak,
    RefuseAndBreak,
    HangUp,
}

#[derive(Default)]
struct Stage {
    armed: AtomicBool,
    asked: Notify,
    go: Notify,
    requests: AtomicUsize,
}

impl Stage {
    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

/// Answers everything, but for the first request once the stage is armed: it
/// says that this one has come, waits to be let go, and then does `act`.
async fn staged(act: Act) -> (Sftp, Arc<Stage>) {
    let stage = Arc::new(Stage::default());
    let server = Arc::clone(&stage);
    let sftp = scripted_async(EXTENSIONS, move |r| {
        let stage = Arc::clone(&server);
        async move {
            stage.requests.fetch_add(1, Ordering::SeqCst);
            if !stage.armed.swap(false, Ordering::SeqCst) {
                return Some(done(r.kind, r.id));
            }
            stage.asked.notify_one();
            stage.go.notified().await;
            let refused = status(r.id, StatusCode::Failure.as_raw());
            match act {
                Act::Answer => Some(done(r.kind, r.id)),
                Act::Refuse => Some(refused),
                Act::AnswerAndBreak => Some([done(r.kind, r.id), BROKEN.to_vec()].concat()),
                Act::RefuseAndBreak => Some([refused, BROKEN.to_vec()].concat()),
                Act::HangUp => None,
            }
        }
    })
    .await;
    (sftp, stage)
}

const OPS: [Op; 13] = [
    Op::Remove,
    Op::Rmdir,
    Op::Mkdir,
    Op::SetStat,
    Op::Rename,
    Op::PosixRename,
    Op::HardLink,
    Op::Symlink,
    Op::Open,
    Op::Write,
    Op::FsetStat,
    Op::Fsync,
    Op::Close,
];

async fn open_for_writing(sftp: &mut Sftp) -> RemoteFile {
    // This changes nothing by itself.
    sftp.open(remote("/a"), OpenOptions::write(), &Attrs::default())
        .await
        .unwrap()
}

async fn perform(sftp: &mut Sftp, op: Op, file: RemoteFile) -> Result<()> {
    let (a, b) = (remote("/a"), remote("/b"));
    let paths = PathPair { from: &a, to: &b };
    let mode = Mode::new(0o600);
    let some = Attrs::with_permissions(mode);
    match op {
        Op::Remove => sftp.remove_file(&a).await,
        Op::Rmdir => sftp.remove_dir(&a).await,
        Op::Mkdir => sftp.create_dir(&a, Some(mode)).await,
        Op::SetStat => sftp.set_attrs(&a, &some).await,
        Op::Rename => sftp.rename(paths).await,
        Op::PosixRename => sftp.posix_rename(paths).await,
        Op::HardLink => sftp.hard_link(paths).await,
        Op::Symlink => {
            let target = SymlinkTarget::new("t").unwrap();
            sftp.symlink(&target, &a).await
        }
        Op::Open => {
            let new = OpenOptions::write().create_new();
            sftp.open(&a, new, &some).await.map(drop)
        }
        Op::Write => sftp.write_at(&file, 0, b"data").await,
        Op::FsetStat => sftp.set_file_attrs(&file, &some).await,
        Op::Fsync => sftp.sync_file(&file).await,
        Op::Close => sftp.close_file(file).await,
        op => panic!("{op} changes nothing"),
    }
}

/// Start `operation` and drop it once the server has the armed request.
async fn drop_at_request<T: std::fmt::Debug>(stage: &Stage, operation: impl Future<Output = T>) {
    stage.armed.store(true, Ordering::SeqCst);
    tokio::select! {
        biased;
        result = operation => panic!("{result:?}"),
        () = stage.asked.notified() => {}
    }
}

fn only(dropped: DroppedChanges) -> DroppedChange {
    assert_eq!(
        (dropped.uploads.len(), dropped.forgotten),
        (0, 0),
        "{dropped:?}"
    );
    let [change] = dropped.changes.try_into().expect("one change");
    change
}

/// Checks that these are `count` closes of files that were dropped too late for
/// the server to be asked.
fn assert_unsent_closes(dropped: DroppedChanges, count: usize) {
    assert_eq!((dropped.uploads.len(), dropped.forgotten), (0, 0));
    assert_eq!(dropped.changes.len(), count, "{:?}", dropped.changes);
    for change in dropped.changes {
        assert_eq!(change.change, Mutation::CloseFile { path: remote("/a") });
        assert_eq!(change.outcome, Outcome::NotSent);
    }
}

async fn stat(sftp: &mut Sftp) -> Result<()> {
    sftp.stat(remote("/s")).await.map(drop)
}

fn broken<T>(result: Result<T>) -> bool {
    result.is_err_and(|error| is_break(&error))
}

fn is_break(error: &Error) -> bool {
    matches!(
        error,
        Error::Protocol {
            violation: Violation::MessageLength(0),
            ..
        }
    )
}

#[derive(Debug)]
struct Mark(u32);

impl std::fmt::Display for Mark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "mark {}", self.0)
    }
}

impl std::error::Error for Mark {}

/// A source that has `ready` chunks and then waits for ever.
struct Stuck(usize);

impl AsyncRead for Stuck {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.0 == 0 {
            return Poll::Pending;
        }
        self.0 -= 1;
        let room = buf.remaining();
        buf.put_slice(&vec![1; room]);
        Poll::Ready(Ok(()))
    }
}

#[test]
fn a_change_says_what_is_known_when_the_session_ends_under_it() {
    for op in OPS {
        run(async {
            for act in [Act::HangUp, Act::AnswerAndBreak, Act::RefuseAndBreak] {
                let (mut sftp, stage) = staged(act).await;
                let file = open_for_writing(&mut sftp).await;
                stage.armed.store(true, Ordering::SeqCst);
                stage.go.notify_one();
                let result = perform(&mut sftp, op, file).await;
                match (act, result) {
                    (Act::HangUp, Err(Error::Unconfirmed { change, source })) => {
                        assert_eq!(change.operation(), op);
                        assert_eq!(*change.path(), remote("/a"));
                        assert!(matches!(*source, Error::Closed(_)), "{source}");
                    }
                    // The answer was in the same read as the end. It counts, and
                    // the next call is told why there is no session.
                    (Act::AnswerAndBreak, Ok(())) => assert!(broken(stat(&mut sftp).await)),
                    (Act::RefuseAndBreak, Err(Error::Status { operation, .. })) => {
                        assert_eq!(operation, op);
                        assert!(broken(stat(&mut sftp).await));
                    }
                    (act, result) => panic!("{op} {act:?}: {result:?}"),
                }
                assert!(matches!(stat(&mut sftp).await, Err(Error::Disconnected)));
                // `perform` drops its file, and one that it opened.
                let files = match (op, act) {
                    (Op::Close, _) => 0,
                    (Op::Open, Act::AnswerAndBreak) => 2,
                    _ => 1,
                };
                assert_unsent_closes(sftp.take_dropped_changes(), files);
                assert_eq!(sftp.take_dropped_changes(), DroppedChanges::default());
            }
        });
    }
}

#[test]
fn a_change_that_begins_too_late_leaves_no_trace() {
    for op in OPS {
        run(async {
            let (mut sftp, stage) = staged(Act::Answer).await;
            let file = open_for_writing(&mut sftp).await;
            let before = stage.requests();
            sftp.set_deadline(Duration::ZERO);
            let result = perform(&mut sftp, op, file).await;
            assert!(
                matches!(
                    result,
                    Err(Error::TimedOut {
                        limit: Timeout::Deadline,
                        ..
                    })
                ),
                "{op}: {result:?}"
            );
            assert_eq!(stage.requests(), before);
            let files = usize::from(op != Op::Close);
            assert_unsent_closes(sftp.take_dropped_changes(), files);
        });
    }
}

#[test]
fn a_dropped_change_is_told_and_blamed_on_no_other_call() {
    for op in OPS {
        run(async {
            for act in [Act::Answer, Act::Refuse, Act::HangUp] {
                let (mut sftp, stage) = staged(act).await;
                let file = open_for_writing(&mut sftp).await;
                drop_at_request(&stage, perform(&mut sftp, op, file)).await;
                // The file went with the call, and its close is still to come.
                let mut dropped = sftp.take_dropped_changes();
                if op != Op::Close {
                    let close = dropped.changes.pop().unwrap();
                    assert_eq!(close.change, Mutation::CloseFile { path: remote("/a") });
                    assert_eq!(close.outcome, Outcome::Unknown);
                }
                let first = only(dropped);
                assert_eq!(first.change.operation(), op);
                assert_eq!(first.outcome, Outcome::Unknown);

                stage.go.notify_one();
                let next = stat(&mut sftp).await;
                let mut dropped = sftp.take_dropped_changes();
                if op != Op::Close && matches!(act, Act::HangUp) {
                    let close = dropped.changes.pop().unwrap();
                    assert_eq!(close.change.operation(), Op::Close);
                    assert_eq!(close.outcome, Outcome::NotSent);
                }
                let then = only(dropped);
                assert_eq!(then.id, first.id);
                match act {
                    Act::Answer => assert_eq!(then.outcome, Outcome::Done),
                    Act::Refuse => assert!(
                        matches!(then.outcome, Outcome::Refused { code, .. }
                            if code == StatusCode::Failure),
                        "{then:?}"
                    ),
                    _ => assert_eq!(then.outcome, Outcome::Unknown),
                }
                if matches!(act, Act::HangUp) {
                    assert!(matches!(next, Err(Error::Closed(_))), "{next:?}");
                } else {
                    next.unwrap();
                    assert_eq!(sftp.take_dropped_changes(), DroppedChanges::default());
                    sftp.close().await.unwrap();
                }
            }
        });
    }
}

#[test]
fn closing_tells_what_nobody_has_asked_about() {
    run(async {
        for act in [Act::Refuse, Act::HangUp, Act::Answer] {
            let (mut sftp, stage) = staged(act).await;
            drop_at_request(&stage, sftp.create_dir(remote("/d"), None)).await;
            stage.go.notify_one();
            let result = sftp.close().await;
            match (act, result) {
                (Act::Answer, Ok(())) => {}
                (Act::Refuse, Err(Error::Unsettled { dropped, source })) => {
                    assert!(source.is_none(), "{source:?}");
                    let outcome = only(dropped).outcome;
                    assert!(matches!(outcome, Outcome::Refused { .. }));
                }
                (Act::HangUp, Err(Error::Unsettled { dropped, source })) => {
                    assert!(matches!(source.as_deref(), Some(Error::Closed(_))));
                    let change = only(dropped);
                    assert_eq!(change.outcome, Outcome::Unknown);
                    assert_eq!(change.change.operation(), Op::Mkdir);
                }
                (act, result) => panic!("{act:?}: {result:?}"),
            }
        }
    });
}

/// A gateway that lost the server behind it does not know what became of the
/// request, so such a status is no refusal.
#[test]
fn a_status_no_server_may_send_confirms_nothing() {
    run(async {
        for code in [StatusCode::NoConnection, StatusCode::ConnectionLost] {
            let mut sftp =
                scripted_async(
                    &[],
                    move |r| async move { Some(status(r.id, code.as_raw())) },
                )
                .await;
            let error = sftp.remove_file(remote("/a")).await.unwrap_err();
            let Error::Unconfirmed { source, .. } = error else {
                panic!("{error}");
            };
            assert!(matches!(
                *source,
                Error::Protocol { violation: Violation::ClientStatus(Op::Remove, got), .. } if got == code
            ));
            assert!(!sftp.is_usable());
        }
    });
}

#[test]
fn directories_made_before_the_end_do_not_hide_it() {
    run(async {
        let mut sftp = scripted_async(&[], |r| async move {
            Some(match r.kind {
                STAT => status(r.id, StatusCode::NoSuchFile.as_raw()),
                MKDIR => [status(r.id, 0), BROKEN.to_vec()].concat(),
                kind => panic!("request {kind}"),
            })
        })
        .await;
        let result = sftp.create_dir_all(remote("/a/b")).await;
        assert!(broken(result));
        assert!(matches!(stat(&mut sftp).await, Err(Error::Disconnected)));
    });
}

#[test]
fn a_session_that_ends_with_its_first_answer_is_not_connected() {
    run(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, mut server) = tokio::io::duplex(1000);
        let (read, write) = tokio::io::split(client);
        tokio::spawn(async move {
            let mut init = [0; 9];
            server.read_exact(&mut init).await.unwrap();
            let version = common::version(&[(Extension::LIMITS.name, "1")]);
            server.write_all(&version).await.unwrap();
            let mut request = [0; 9];
            server.read_exact(&mut request).await.unwrap();
            let limits = common::fields().u32(0).u64(0).u64(0).u64(0).u64(0);
            let reply = [limits.message(EXTENDED_REPLY), BROKEN.to_vec()].concat();
            server.write_all(&reply).await.unwrap();
            // The client hangs up.
            drop(server.read_to_end(&mut Vec::new()).await);
        });
        let result = Sftp::from_io(read, write, quick()).await;
        assert!(broken(result));
    });
}

#[test]
fn a_session_that_has_not_begun_can_still_begin() {
    let mut session = Session::new();
    session.take_output();
    let path = remote("/a");
    assert!(matches!(
        session.request(calls::stat(&path)),
        Err(Error::NotReady)
    ));
    session.receive(&common::version(&[])).unwrap();
    session.request(calls::stat(&path)).unwrap();
}

/// What a session has still to tell comes before any mistake in the next call.
#[test]
fn the_end_is_told_before_a_mistake_in_the_next_call() {
    run(async {
        let mut sftp = scripted_async(&[], |r| async move {
            Some([done(r.kind, r.id), BROKEN.to_vec()].concat())
        })
        .await;
        stat(&mut sftp).await.unwrap();
        let options = UploadOptions {
            fsync: true,
            ..UploadOptions::default()
        };
        let mut upload = async || {
            let mut checkpoint = UploadCheckpoint::default();
            sftp.upload_with(remote("/a"), &b""[..], &options, &mut checkpoint)
                .await
        };
        assert!(broken(upload().await));
        assert!(matches!(upload().await, Err(Error::Disconnected)));
    });
}
