//! What is known about a change whose answer is late, lost or never read.
#![cfg(feature = "tokio")]
#![expect(
    clippy::disallowed_methods,
    reason = "test peers and callers can stall independently of the session clock"
)]

mod common;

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
            tokio::time::timeout(Duration::from_secs(20), future)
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
fn a_dropped_open_closes_its_file_once() {
    run(async {
        let closes = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&closes);
        let mut sftp = scripted_async(&[], move |r| {
            if r.kind == CLOSE {
                count.fetch_add(1, Ordering::SeqCst);
            }
            async move {
                tokio::time::sleep(Duration::from_millis(5)).await;
                Some(done(r.kind, r.id))
            }
        })
        .await;
        let new = OpenOptions::write().create_new();
        let file = Attrs::default();
        let open = sftp.open(remote("/a"), new, &file);
        tokio::time::timeout(Duration::from_millis(1), open)
            .await
            .unwrap_err();
        stat(&mut sftp).await.unwrap();
        stat(&mut sftp).await.unwrap();
        assert_eq!(closes.load(Ordering::SeqCst), 1);
        assert_eq!(only(sftp.take_dropped_changes()).outcome, Outcome::Done);
    });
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

/// Refuses every close and says how many there were.
async fn refuses_closes() -> (Sftp, Arc<Mutex<Vec<u8>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&log);
    let sftp = scripted_async(&[], move |r| {
        seen.lock().unwrap().push(r.kind);
        async move {
            tokio::time::sleep(Duration::from_millis(1)).await;
            Some(match r.kind {
                CLOSE => status(r.id, StatusCode::Failure.as_raw()),
                kind => done(kind, r.id),
            })
        }
    })
    .await;
    (sftp, log)
}

#[test]
fn closes_dropped_before_they_were_sent_are_made_up_for_and_told() {
    run(async {
        let (mut sftp, log) = refuses_closes().await;
        let one = open_for_writing(&mut sftp).await;
        let two = open_for_writing(&mut sftp).await;
        // Never polled, and polled once.
        drop(sftp.close_file(one));
        let mut polled = Box::pin(sftp.close_file(two));
        let first = std::future::poll_fn(|cx| Poll::Ready(polled.as_mut().poll(cx))).await;
        assert!(first.is_pending());
        drop(polled);
        assert_eq!(sftp.take_dropped_changes().changes.len(), 2);
        let result = sftp.close().await;
        let Err(Error::Unsettled { dropped, source }) = result else {
            panic!("{result:?}");
        };
        assert!(source.is_none(), "{source:?}");
        assert_eq!(dropped.changes.len(), 2);
        assert!(dropped.changes[0].id < dropped.changes[1].id);
        for change in dropped.changes {
            assert_eq!(change.change.operation(), Op::Close);
            assert!(matches!(change.outcome, Outcome::Refused { .. }));
        }
        let closes = log.lock().unwrap().iter().filter(|&&k| k == CLOSE).count();
        assert_eq!(closes, 2);
    });
}

#[test]
fn a_close_on_a_dead_session_is_not_sent() {
    run(async {
        let (mut sftp, stage) = staged(Act::HangUp).await;
        let one = open_for_writing(&mut sftp).await;
        let two = open_for_writing(&mut sftp).await;
        let three = open_for_writing(&mut sftp).await;
        // This one waits for its turn while the session ends.
        drop(sftp.close_file(one));
        stage.armed.store(true, Ordering::SeqCst);
        stage.go.notify_one();
        let result = stat(&mut sftp).await;
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
        // These come too late altogether.
        drop(sftp.close_file(two));
        let result = sftp.close_file(three).await;
        assert!(matches!(result, Err(Error::Disconnected)), "{result:?}");
        let outcomes: Vec<_> = sftp
            .take_dropped_changes()
            .changes
            .into_iter()
            .map(|change| change.outcome)
            .collect();
        // The first was sent: a close is what the server hung up on.
        assert_eq!(outcomes, [Outcome::Unknown, Outcome::NotSent]);
    });
}

/// The refusal of the last close is known, and the upload is dropped while it
/// still cleans up after something else.
#[test]
fn an_outcome_survives_until_its_call_has_returned() {
    run(async {
        let cleaning = Arc::new(Notify::new());
        let at_cleanup = Arc::clone(&cleaning);
        let mut opened = 0;
        let mut sftp = scripted_async(&[], move |r| {
            opened += u32::from(r.kind == OPEN);
            let name = if opened == 1 { b"x" } else { b"y" };
            let of_first = r.kind == CLOSE && r.field().0 == b"x";
            let cleaning = Arc::clone(&cleaning);
            async move {
                if of_first {
                    cleaning.notify_one();
                    std::future::pending::<()>().await;
                }
                Some(match r.kind {
                    OPEN => handle(r.id, name),
                    CLOSE => status(r.id, StatusCode::Failure.as_raw()),
                    kind => done(kind, r.id),
                })
            }
        })
        .await;
        let mut other = Some(open_for_writing(&mut sftp).await);
        // Dropped in the middle of the upload, so that its close is cleaned up
        // at the end of it.
        let source = tokio_fn(move || {
            drop(other.take());
            Vec::new()
        });
        tokio::select! {
            biased;
            result = sftp.upload(remote("/a"), source) => panic!("{result:?}"),
            () = at_cleanup.notified() => {}
        }
        let changes = sftp.take_dropped_changes().changes;
        let outcomes: Vec<_> = changes
            .iter()
            .map(|c| (c.change.operation(), &c.outcome))
            .collect();
        assert!(
            matches!(
                outcomes.as_slice(),
                [
                    (Op::Open, Outcome::Done),
                    (Op::Close, Outcome::Refused { .. }),
                    // Of the other file.
                    (Op::Close, Outcome::Unknown)
                ]
            ),
            "{outcomes:?}"
        );
    });
}

async fn open_named(sftp: &mut Sftp, path: &str) -> RemoteFile {
    let none = Attrs::default();
    let file = sftp.open(remote(path), OpenOptions::write(), &none).await;
    file.unwrap()
}

/// Every file has its path for a handle, and `close` answers for it.
async fn closing(mut close: impl FnMut(u32, &[u8]) -> Option<Vec<u8>> + Send + 'static) -> Sftp {
    scripted_async(&[], move |r| {
        let reply = match r.kind {
            OPEN => Some(handle(r.id, r.field().0)),
            CLOSE => close(r.id, r.field().0),
            kind => Some(done(kind, r.id)),
        };
        async move { reply }
    })
    .await
}

fn closes(dropped: &DroppedChanges) -> Vec<(String, Outcome)> {
    assert_eq!((dropped.uploads.len(), dropped.forgotten), (0, 0));
    let told = |change: &DroppedChange| {
        assert_eq!(change.change.operation(), Op::Close);
        (change.change.path().to_string(), change.outcome.clone())
    };
    dropped.changes.iter().map(told).collect()
}

/// The closes go out together, so the answer to one is known while the server
/// still owes that to another, and stays known if the call that waits for both
/// is dropped or the session ends.
#[test]
fn closes_of_dropped_files_are_told_one_by_one() {
    run(async {
        for last in ["/fine", "/end"] {
            let mut sftp = closing(|id, name| match name {
                b"/late" => Some(Vec::new()),
                b"/refused" => Some(status(id, StatusCode::Failure.as_raw())),
                b"/end" => None,
                _ => Some(status(id, 0)),
            })
            .await;
            let mut files = Vec::new();
            for path in ["/late", "/refused", last] {
                files.push(open_named(&mut sftp, path).await);
            }
            drop(files);
            let waiting = tokio::time::timeout(Duration::from_millis(50), stat(&mut sftp));
            let ends = last == "/end";
            match waiting.await {
                Ok(result) => {
                    assert!(
                        ends && matches!(result, Err(Error::Closed(_))),
                        "{result:?}"
                    );
                }
                Err(_) => assert!(!ends, "the session has not ended"),
            }
            let mut known = closes(&sftp.take_dropped_changes());
            if ends {
                assert_eq!(known.pop(), Some((last.to_owned(), Outcome::Unknown)));
            }
            let [(late, Outcome::Unknown), (refused, Outcome::Refused { .. })] = &known[..] else {
                panic!("{known:?}");
            };
            assert_eq!((late.as_str(), refused.as_str()), ("/late", "/refused"));
            // Told once, but for one that can still get its answer.
            let again = closes(&sftp.take_dropped_changes());
            let open = [("/late".to_owned(), Outcome::Unknown)];
            assert_eq!(again, if ends { &[][..] } else { &open[..] });
        }
    });
}

#[test]
fn a_close_batch_straddles_the_last_byte_sent() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    run(async {
        for shutdown in [false, true] {
            // Each CLOSE has a one-byte handle. Leave the final byte of the
            // fourth in the session when the reader reports EOF.
            let (write, mut requests) = tokio::io::duplex(4 * 14 - 1);
            let (read, mut replies) = tokio::io::duplex(256);
            replies.write_all(&common::version(&[])).await.unwrap();
            let mut sftp = Sftp::from_io(read, write, quick()).await.unwrap();
            requests.read_exact(&mut [0; 9]).await.unwrap();
            let mut files = Vec::new();
            for (id, path) in (0..).zip(["/lost", "/ok", "/no", "/short"]) {
                replies.write_all(&handle(id, b"h")).await.unwrap();
                files.push(open_named(&mut sftp, path).await);
                let len = requests.read_u32().await.unwrap();
                requests
                    .read_exact(&mut vec![0; len as usize])
                    .await
                    .unwrap();
            }
            drop(files);
            replies
                .write_all(&status(6, StatusCode::Failure.as_raw()))
                .await
                .unwrap();
            replies.write_all(&status(5, 0)).await.unwrap();
            drop(replies);
            let dropped = if shutdown {
                let Err(Error::Unsettled { dropped, .. }) = sftp.close().await else {
                    panic!("unsettled closes");
                };
                dropped
            } else {
                assert!(matches!(stat(&mut sftp).await, Err(Error::Closed(_))));
                let dropped = sftp.take_dropped_changes();
                assert_eq!(sftp.take_dropped_changes(), DroppedChanges::default());
                dropped
            };
            let outcomes = closes(&dropped);
            assert!(
                matches!(&outcomes[..], [(a, Outcome::Unknown),
                (b, Outcome::Refused { .. }), (c, Outcome::NotSent)]
                if a == "/lost" && b == "/no" && c == "/short"),
                "{outcomes:?}"
            );
        }
    });
}

#[test]
fn many_files_that_close_well_hide_no_refusal_and_are_no_failure() {
    run(async {
        for refuses in [true, false] {
            let mut sftp = closing(move |id, name| {
                let refused = refuses && name == b"/3";
                let code = if refused {
                    StatusCode::Failure
                } else {
                    StatusCode::Ok
                };
                Some(status(id, code.as_raw()))
            })
            .await;
            let mut files = Vec::new();
            for n in 0..2500 {
                files.push(open_named(&mut sftp, &format!("/{n}")).await);
            }
            drop(files);
            match sftp.close().await {
                Ok(()) => assert!(!refuses),
                Err(Error::Unsettled { dropped, source }) => {
                    assert!(refuses && source.is_none(), "{source:?}");
                    let known = closes(&dropped);
                    assert!(
                        matches!(&known[..], [(path, Outcome::Refused { .. })] if path == "/3"),
                        "{known:?}"
                    );
                }
                Err(error) => panic!("{error}"),
            }
        }
    });
}

/// The other file is dropped after the close of the first was asked for, and its
/// refusal is neither blamed on that nor lost with it.
#[test]
fn a_file_dropped_while_another_is_closed_is_told_by_itself() {
    run(async {
        for refused in ["/one", "/two"] {
            let mut sftp = closing(move |id, name| {
                let code = if name == refused.as_bytes() {
                    StatusCode::Failure
                } else {
                    StatusCode::Ok
                };
                Some(status(id, code.as_raw()))
            })
            .await;
            let one = open_named(&mut sftp, "/one").await;
            let two = open_named(&mut sftp, "/two").await;
            let closing = sftp.close_file(one);
            drop(two);
            let result = closing.await;
            let known = closes(&sftp.take_dropped_changes());
            if refused == "/one" {
                assert_eq!(result.unwrap_err().status(), Some(StatusCode::Failure));
                assert_eq!(known, []);
            } else {
                result.unwrap();
                assert!(
                    matches!(&known[..], [(path, Outcome::Refused { .. })] if path == "/two"),
                    "{known:?}"
                );
            }
            sftp.close().await.unwrap();
        }
    });
}

/// A source that is asked once for all it has.
struct Once<F>(Option<F>);

fn tokio_fn<F: FnMut() -> Vec<u8> + Unpin>(make: F) -> Once<F> {
    Once(Some(make))
}

impl<F: FnMut() -> Vec<u8> + Unpin> AsyncRead for Once<F> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(mut make) = self.0.take() {
            buf.put_slice(&make());
        }
        Poll::Ready(Ok(()))
    }
}

#[test]
fn a_publication_that_was_answered_is_known_whatever_follows() {
    run(async {
        // In one read with the end of the session.
        let mut sftp = scripted_async(EXTENSIONS, |r| async move {
            Some(match r.kind {
                EXTENDED => [done(r.kind, r.id), BROKEN.to_vec()].concat(),
                kind => done(kind, r.id),
            })
        })
        .await;
        let options = UploadOptions::default();
        let sent = sftp.upload_atomic(remote("/a"), &b"x"[..], &options).await;
        assert_eq!(sent.unwrap(), 1);
        assert_eq!(sftp.interrupted_upload(), None);
        assert!(broken(stat(&mut sftp).await));
    });
}

#[test]
fn a_dropped_atomic_upload_outlives_the_next_one() {
    for (code, publication) in [(0, Publication::Published), (4, Publication::NotPublished)] {
        run(async {
            let asked = Arc::new(Notify::new());
            let at_rename = Arc::clone(&asked);
            let mut renames = 0;
            let mut sftp = scripted_async(EXTENSIONS, move |r| {
                renames += u32::from(r.kind == EXTENDED);
                let first = r.kind == EXTENDED && renames == 1;
                let asked = Arc::clone(&asked);
                async move {
                    if first {
                        asked.notify_one();
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        return Some(status(r.id, code));
                    }
                    Some(done(r.kind, r.id))
                }
            })
            .await;
            let options = UploadOptions::default();
            tokio::select! {
                biased;
                result = sftp.upload_atomic(remote("/a"), &b"x"[..], &options) => panic!("{result:?}"),
                () = at_rename.notified() => {}
            }
            let [open] = sftp
                .take_dropped_changes()
                .uploads
                .try_into()
                .expect("one upload");
            assert_eq!(open.publication, Publication::Unknown);
            sftp.upload_atomic(remote("/b"), &b"x"[..], &options)
                .await
                .unwrap();
            let dropped = sftp.take_dropped_changes();
            assert!(dropped.changes.is_empty(), "{dropped:?}");
            let [upload] = dropped.uploads.try_into().expect("one upload");
            assert_eq!(upload.temporary, open.temporary);
            assert_eq!(upload.publication, publication);
            assert_eq!(upload.leftover, Leftover::None);
            sftp.close().await.unwrap();
        });
    }
}

/// The call is dropped while the temporary file is being removed, and that then
/// casts doubt on the refusal of the rename. Only a call that asks the server
/// something brings it out.
#[test]
fn a_refused_rename_can_become_unknown_after_its_call_was_dropped() {
    for asks in [true, false] {
        run(async {
            let asked = Arc::new(Notify::new());
            let gate = Arc::new(Notify::new());
            let (at_removal, go) = (Arc::clone(&asked), Arc::clone(&gate));
            let mut sftp = scripted_async(EXTENSIONS, move |r| {
                let (asked, gate) = (Arc::clone(&asked), Arc::clone(&gate));
                async move {
                    Some(match r.kind {
                        EXTENDED => status(r.id, StatusCode::Failure.as_raw()),
                        REMOVE => {
                            asked.notify_one();
                            gate.notified().await;
                            status(r.id, StatusCode::NoSuchFile.as_raw())
                        }
                        kind => done(kind, r.id),
                    })
                }
            })
            .await;
            let options = UploadOptions::default();
            tokio::select! {
                biased;
                result = sftp.upload_atomic(remote("/a"), &b"x"[..], &options) => panic!("{result:?}"),
                () = at_removal.notified() => {}
            }
            let mut checkpoint = UploadCheckpoint::default();
            let missing = "/there/is/no/such/file";
            let local = sftp.upload_file(missing, remote("/b"), &options, &mut checkpoint);
            let error = local.await.unwrap_err();
            assert!(matches!(error, Error::LocalFile { .. }), "{error}");
            let [open] = sftp
                .take_dropped_changes()
                .uploads
                .try_into()
                .expect("one upload");
            assert_eq!(open.publication, Publication::NotPublished);
            assert_eq!(open.leftover, Leftover::Unknown);

            go.notify_one();
            let uploads = if asks {
                stat(&mut sftp).await.unwrap();
                let uploads = sftp.take_dropped_changes().uploads;
                sftp.close().await.unwrap();
                uploads
            } else {
                let error = sftp.close().await.unwrap_err();
                assert!(error.to_string().contains("atomic upload of /a"), "{error}");
                let Error::Unsettled { dropped, source } = error else {
                    panic!("{error}");
                };
                assert!(source.is_none(), "{source:?}");
                dropped.uploads
            };
            let [upload] = uploads.try_into().expect("one upload");
            assert_eq!(upload.temporary, open.temporary);
            assert_eq!(upload.publication, Publication::Unknown);
            assert_eq!(upload.leftover, Leftover::None);
        });
    }
}

/// An atomic upload that was cleaned up has left nothing to tell, and none that
/// was cut off before anything was sent leaves something behind.
#[test]
fn an_atomic_upload_that_begins_too_late_keeps_the_last_record() {
    run(async {
        let mut sftp = scripted_async(EXTENSIONS, |r| async move {
            Some(match r.kind {
                EXTENDED => status(r.id, StatusCode::Failure.as_raw()),
                kind => done(kind, r.id),
            })
        })
        .await;
        let options = UploadOptions::default();
        let upload = sftp.upload_atomic(remote("/a"), &b"x"[..], &options);
        let error = upload.await.unwrap_err();
        assert!(matches!(&error, Error::Status { path, .. } if *path == remote("/a")));
        let record = sftp.interrupted_upload().unwrap();
        sftp.set_deadline(Duration::ZERO);
        let upload = sftp.upload_atomic(remote("/b"), &b"x"[..], &options);
        assert!(matches!(upload.await, Err(Error::TimedOut { .. })));
        assert_eq!(sftp.interrupted_upload(), Some(record));
        assert_eq!(sftp.take_dropped_changes(), DroppedChanges::default());
    });
}

fn exclusive() -> UploadOptions {
    UploadOptions {
        exclusive: true,
        ..UploadOptions::default()
    }
}

/// Holds back the first exclusive open. The file exists from then on if `made`.
async fn creates(made: bool) -> (Sftp, Arc<Stage>, Arc<Mutex<Vec<(u32, Vec<u8>)>>>) {
    let stage = Arc::new(Stage::default());
    let server = Arc::clone(&stage);
    let opens = Arc::new(Mutex::new(Vec::new()));
    let flags = Arc::clone(&opens);
    let sftp = scripted_async(&[], move |r| {
        let stage = Arc::clone(&server);
        let mut held = false;
        let mut refused = false;
        if r.kind == OPEN {
            let (bits, attrs) = r.field().1.split_at(4);
            let bits = u32::from_be_bytes(bits.try_into().unwrap());
            let mut flags = flags.lock().unwrap();
            held = flags.is_empty();
            refused = bits & 0x20 != 0 && (!made || !held);
            flags.push((bits, attrs.to_vec()));
        }
        async move {
            if held {
                stage.asked.notify_one();
                stage.go.notified().await;
            }
            Some(match r.kind {
                _ if refused => status(r.id, StatusCode::Failure.as_raw()),
                FSTAT => attrs(r.id, 0, 1),
                kind => done(kind, r.id),
            })
        }
    })
    .await;
    (sftp, stage, opens)
}

#[test]
fn an_exclusive_upload_finds_the_file_that_a_dropped_call_made() {
    for made in [true, false] {
        run(async {
            let (mut sftp, stage, opens) = creates(made).await;
            let options = UploadOptions {
                mode: UploadMode::OnCreate(Mode::new(0o640)),
                ..exclusive()
            };
            let creating = (
                0x2a,
                [4_u32.to_be_bytes(), 0o640_u32.to_be_bytes()].concat(),
            );
            let path = remote("/a");
            let before = UploadCheckpoint::default();
            let mut checkpoint = before.clone();
            tokio::select! {
                biased;
                result = sftp.upload_with(&path, &b""[..], &options, &mut checkpoint) =>
                    panic!("{result:?}"),
                () = stage.asked.notified() => {}
            }
            assert!(!checkpoint.created());
            let mut other_path = checkpoint.clone();
            let mut other_policy = checkpoint.clone();

            // Another file, or another idea of what may be overwritten, is
            // refused once the dropped call is settled, and nothing is asked.
            stage.go.notify_one();
            let result = sftp
                .upload_with(remote("/b"), &b""[..], &options, &mut other_path)
                .await;
            assert!(matches!(result, Err(Error::CheckpointMismatch)));
            let replace = UploadOptions {
                exclusive: false,
                ..options.clone()
            };
            let result = sftp
                .upload_with(&path, &b""[..], &replace, &mut other_policy)
                .await;
            assert!(matches!(result, Err(Error::CheckpointMismatch)));

            let result = sftp
                .upload_with(&path, &b""[..], &options, &mut checkpoint)
                .await;
            assert_eq!(checkpoint.created(), made);
            assert_eq!(other_path.created(), made, "a clone made after the open");
            assert!(!before.created(), "a clone made before it");
            if made {
                assert_eq!(result.unwrap(), 0);
                // The second open is an ordinary one that creates nothing, so it
                // has no permissions either.
                let resuming = (0x02, vec![0; 4]);
                assert_eq!(*opens.lock().unwrap(), [creating, resuming]);
            } else {
                assert_eq!(result.unwrap_err().status(), Some(StatusCode::Failure));
                assert_eq!(*opens.lock().unwrap(), [creating.clone(), creating]);
            }

            // One that was never used is free for a file that exists.
            let mut fresh = before;
            let result = sftp
                .upload_with(remote("/c"), &b""[..], &options, &mut fresh)
                .await;
            assert_eq!(result.unwrap_err().status(), Some(StatusCode::Failure));
        });
    }
}

#[test]
fn an_open_creation_on_another_session_permits_no_ordinary_open_and_is_not_forgotten() {
    run(async {
        let (mut one, stage, _) = creates(true).await;
        let options = exclusive();
        let path = remote("/a");
        let mut checkpoint = UploadCheckpoint::default();
        tokio::select! {
            biased;
            result = one.upload_with(&path, &b""[..], &options, &mut checkpoint) =>
                panic!("{result:?}"),
            () = stage.asked.notified() => {}
        }
        let opens = Arc::new(Mutex::new(Vec::new()));
        let flags = Arc::clone(&opens);
        let mut two = scripted_async(&[], move |r| {
            assert_eq!(r.kind, OPEN);
            flags.lock().unwrap().push(r.field().1[3]);
            async move { Some(status(r.id, StatusCode::Failure.as_raw())) }
        })
        .await;
        two.upload_with(&path, &b""[..], &options, &mut checkpoint)
            .await
            .unwrap_err();
        assert_eq!(*opens.lock().unwrap(), [0x2a], "exclusive again");
        assert!(!checkpoint.created());
        stage.go.notify_one();
        stat(&mut one).await.unwrap();
        assert!(checkpoint.created());
    });
}

#[test]
fn a_request_that_is_refused_here_leaves_no_trace() {
    run(async {
        let mut sftp = scripted_async(&[], |r| async move {
            assert_eq!(r.kind, STAT);
            Some(done(r.kind, r.id))
        })
        .await;
        let long = remote(&"x".repeat(300_000));
        let mut checkpoint = UploadCheckpoint::default();
        let result = sftp
            .upload_with(&long, &b""[..], &exclusive(), &mut checkpoint)
            .await;
        assert!(matches!(result, Err(Error::LimitExceeded(_))), "{result:?}");
        assert!(!checkpoint.created());
        let result = sftp.remove_file(&long).await;
        assert!(matches!(result, Err(Error::LimitExceeded(_))), "{result:?}");
        stat(&mut sftp).await.unwrap();
        assert_eq!(sftp.take_dropped_changes(), DroppedChanges::default());
    });
}

/// One byte per write, and the third gets `reply`.
async fn third_write(
    reply: impl Fn(u32) -> Option<Vec<u8>> + Send + Clone + 'static,
) -> (Sftp, Arc<Notify>) {
    let options = SessionOptions {
        chunk_size: straumr_sftp::ChunkSize::new(1).unwrap(),
        ..quick()
    };
    let third = Arc::new(Notify::new());
    let at_third = Arc::clone(&third);
    let mut writes = 0;
    let sftp = scripted_async_with(options, &[], move |r| {
        writes += u32::from(r.kind == WRITE);
        let reply = (r.kind == WRITE && writes == 3).then(|| reply.clone());
        let third = Arc::clone(&third);
        async move {
            match reply {
                Some(reply) => {
                    third.notify_one();
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    reply(r.id)
                }
                None => Some(done(r.kind, r.id)),
            }
        }
    })
    .await;
    (sftp, at_third)
}

#[test]
fn a_write_that_fails_halfway_says_how_far_it_came() {
    run(async {
        let refuse = |id| Some(status(id, StatusCode::PermissionDenied.as_raw()));
        let (mut sftp, _) = third_write(refuse).await;
        let file = open_for_writing(&mut sftp).await;
        let error = sftp.write_at(&file, 7, b"12345").await.unwrap_err();
        assert!(matches!(error, Error::PartialWrite { confirmed: 2, .. }));
        assert!(error.is_permission_denied());
        assert!(sftp.is_usable());

        let (mut sftp, _) = third_write(|_| None).await;
        let file = open_for_writing(&mut sftp).await;
        let error = sftp.write_at(&file, 7, b"12345").await.unwrap_err();
        let Error::Unconfirmed { change, .. } = error else {
            panic!("{error}");
        };
        let expected = Mutation::Write {
            path: remote("/a"),
            append: false,
            offset: 7,
            length: 5,
            submitted: 3,
            confirmed: 2,
        };
        assert_eq!(change, expected);

        // The third is confirmed, and the fourth cannot be sent any more.
        let (mut sftp, _) = third_write(|id| Some([status(id, 0), BROKEN.to_vec()].concat())).await;
        let file = open_for_writing(&mut sftp).await;
        let error = sftp.write_at(&file, 7, b"12345").await.unwrap_err();
        let Error::PartialWrite {
            confirmed: 3,
            source,
        } = error
        else {
            panic!("{error}");
        };
        assert!(is_break(&source));
        // That was the end of the session, and it is told once.
        assert!(matches!(stat(&mut sftp).await, Err(Error::Disconnected)));
    });
}

#[test]
fn a_dropped_write_stops_where_it_was() {
    run(async {
        let (mut sftp, third) = third_write(|id| Some(status(id, 0))).await;
        let append = OpenOptions::write().append();
        let file = sftp.open(remote("/a"), append, &Attrs::default()).await;
        let file = file.unwrap();
        tokio::select! {
            biased;
            result = sftp.write_at(&file, 0, b"12345") => panic!("{result:?}"),
            () = third.notified() => {}
        }
        stat(&mut sftp).await.unwrap();
        let dropped = only(sftp.take_dropped_changes());
        assert_eq!(dropped.outcome, Outcome::Stopped);
        assert!(matches!(
            dropped.change,
            Mutation::Write {
                append: true,
                submitted: 3,
                confirmed: 3,
                ..
            }
        ));
    });
}

/// Fails with an error of its own.
struct Sentinel;

#[derive(Debug)]
struct Mark(u32);

impl std::fmt::Display for Mark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "mark {}", self.0)
    }
}

impl std::error::Error for Mark {}

impl AsyncWrite for Sentinel {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::other(Mark(7))))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Sentinel {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other(Mark(8))))
    }
}

#[test]
fn the_error_of_a_sink_or_source_comes_back_as_it_was() {
    run(async {
        let serve = |r: common::Seen| async move {
            Some(match r.kind {
                FSTAT => attrs(r.id, 3, 1),
                READ => data(r.id, b"abc"),
                kind => done(kind, r.id),
            })
        };
        let mut sftp = scripted_async(&[], serve).await;
        let down = sftp.download(remote("/a"), Sentinel).await.unwrap_err();
        let up = sftp.upload(remote("/a"), Sentinel).await.unwrap_err();
        for (error, on, mark) in [(down, LocalOp::WriteSink, 7), (up, LocalOp::ReadSource, 8)] {
            assert!(!format!("{error} {error:?}").contains("mark"), "{error:?}");
            let Error::Local { operation, source } = error else {
                panic!("{error}");
            };
            assert_eq!(operation, on);
            let own = source.get_ref().and_then(|e| e.downcast_ref::<Mark>());
            assert_eq!(own.expect("the original error").0, mark);
        }
        assert!(sftp.is_usable());
    });
}

/// Everything that came before the end is delivered, also part of a reply that
/// is shorter than asked for.
#[test]
fn a_download_delivers_what_came_before_the_end() {
    run(async {
        let options = SessionOptions {
            chunk_size: straumr_sftp::ChunkSize::new(4).unwrap(),
            ..quick()
        };
        let mut reads = Vec::new();
        let mut sftp = scripted_async_with(options, &[], move |r| {
            let mut reply = Vec::new();
            match r.kind {
                FSTAT => reply = attrs(r.id, 16, 1),
                READ if r.range().0 == 0 => reply = data(r.id, b"abcd"),
                READ => {
                    reads.push(r.id);
                    // The window has grown to two by now. The first is short.
                    if let [first, second] = reads[..] {
                        reply =
                            [data(second, b"ijkl"), data(first, b"ef"), BROKEN.to_vec()].concat();
                    }
                }
                kind => reply = done(kind, r.id),
            }
            async move { Some(reply) }
        })
        .await;
        let mut got = Vec::new();
        let mut checkpoint = DownloadCheckpoint::default();
        let options = DownloadOptions::default();
        let result = sftp
            .download_with(remote("/a"), &mut got, &options, &mut checkpoint)
            .await;
        assert!(broken(result));
        assert_eq!(got, b"abcdef");
        assert_eq!(checkpoint.offset(), 6);
        assert!(matches!(stat(&mut sftp).await, Err(Error::Disconnected)));
    });
}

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

/// The third write is refused, and that is known before the others are
/// answered. The source would never come back.
#[test]
fn a_refused_write_ends_the_wait_for_the_source() {
    for breaks in [false, true] {
        run(async {
            let options = SessionOptions {
                chunk_size: straumr_sftp::ChunkSize::new(4).unwrap(),
                ..quick()
            };
            let mut writes = Vec::new();
            let mut sftp = scripted_async_with(options, &[], move |r| {
                let mut reply = Vec::new();
                if r.kind == WRITE {
                    writes.push(r.id);
                    if let [a, b, c] = writes[..] {
                        reply = [status(b, 0), status(c, 4)].concat();
                        // With the end behind it the first is never answered.
                        reply.extend(if breaks {
                            BROKEN.to_vec()
                        } else {
                            status(a, 0)
                        });
                    }
                } else {
                    reply = done(r.kind, r.id);
                }
                async move { Some(reply) }
            })
            .await;
            let mut checkpoint = UploadCheckpoint::default();
            let options = UploadOptions::default();
            let result = sftp
                .upload_with(remote("/a"), Stuck(3), &options, &mut checkpoint)
                .await;
            assert!(
                matches!(
                    &result,
                    Err(Error::Status {
                        operation: Op::Write,
                        ..
                    })
                ),
                "{result:?}"
            );
            assert_eq!(checkpoint.offset(), if breaks { 0 } else { 8 });
            assert_eq!(broken(stat(&mut sftp).await), breaks);
        });
    }
}

/// The checkpoint counts what is answered while the source is waited for, even
/// if the upload is dropped there.
#[test]
fn a_checkpoint_moves_while_the_source_is_waited_for() {
    run(async {
        let options = SessionOptions {
            chunk_size: straumr_sftp::ChunkSize::new(4).unwrap(),
            ..quick()
        };
        let mut sftp =
            scripted_async_with(options, &[], |r| async move { Some(done(r.kind, r.id)) }).await;
        let mut checkpoint = UploadCheckpoint::default();
        let options = UploadOptions::default();
        let upload = sftp.upload_with(remote("/a"), Stuck(3), &options, &mut checkpoint);
        tokio::time::timeout(Duration::from_millis(200), upload)
            .await
            .unwrap_err();
        assert_eq!(checkpoint.offset(), 12);
    });
}

/// The end comes together with a write that is answered, while the source is
/// waited for: the upload ends at once, and the write counts.
#[test]
fn an_answer_with_the_end_behind_it_moves_the_checkpoint() {
    run(async {
        let options = SessionOptions {
            chunk_size: straumr_sftp::ChunkSize::new(4).unwrap(),
            ..quick()
        };
        let mut sftp = scripted_async_with(options, &[], |r| async move {
            let mut reply = done(r.kind, r.id);
            if r.kind == WRITE {
                reply.extend(BROKEN);
            }
            Some(reply)
        })
        .await;
        let mut checkpoint = UploadCheckpoint::default();
        let options = UploadOptions::default();
        let result = sftp
            .upload_with(remote("/a"), Stuck(1), &options, &mut checkpoint)
            .await;
        assert!(broken(result));
        assert_eq!(checkpoint.offset(), 4);
        assert!(matches!(stat(&mut sftp).await, Err(Error::Disconnected)));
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

#[test]
fn a_temporary_name_is_never_the_target() {
    run(async {
        let settings = SessionOptions {
            entropy: straumr_sftp::straumr_crypto::rng::entropy_source(|bytes| {
                bytes.fill(0);
                Ok(())
            }),
            ..quick()
        };
        let mut sftp = common::scripted_async_with(settings, EXTENSIONS, |r| async move {
            panic!("request {}", r.kind);
            #[expect(unreachable_code, reason = "gives the block its type")]
            None
        })
        .await;
        let name = format!("/d/.straumr-{}.part", "0".repeat(32));
        let options = UploadOptions::default();
        let upload = sftp.upload_atomic(remote(&name), &b"x"[..], &options);
        assert!(matches!(upload.await, Err(Error::TemporaryNameCollision)));
    });
}

/// What a process had said by the end of the time is in the error, for both
/// drivers, and nothing more is waited for.
#[cfg(unix)]
#[test]
fn a_timeout_has_what_was_said_by_then() {
    let options = SessionOptions {
        connect_timeout: straumr_sftp::SessionTimeout::new(Duration::from_millis(700)).unwrap(),
        last_words_timeout: straumr_sftp::SessionTimeout::new(Duration::from_secs(15)).unwrap(),
        ..quick()
    };
    let command = || {
        let mut command = straumr_test_support::require_peer("sh");
        command.args(["-c", "echo waiting for the token >&2; exec sleep 30"]);
        command
    };
    let started = std::time::Instant::now();
    let blocking = straumr_sftp::Sftp::from_command(command(), options.clone()).unwrap_err();
    let on_tokio = run(Sftp::from_command(command(), options)).unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(10));
    for error in [blocking, on_tokio] {
        let shown = error.to_string();
        let Error::TimedOut {
            limit,
            failure,
            duration,
        } = error
        else {
            panic!("{error}");
        };
        assert_eq!(limit, Timeout::Connect);
        assert!(duration.is_some());
        assert_eq!(failure.message, "waiting for the token");
        assert_eq!(failure.exit_code, None);
        assert!(shown.contains("waiting for the token"), "{shown}");
    }
}

#[test]
fn the_blocking_driver_tells_the_same() {
    use common::answering;
    let mut asked = 0;
    let mut sftp = answering(quick(), &[], move |r| {
        asked += 1;
        assert_eq!(r.kind, REMOVE);
        (asked == 1).then(|| [status(r.id, 0), BROKEN.to_vec()].concat())
    });
    sftp.remove_file(remote("/a")).unwrap();
    assert!(broken(sftp.remove_file(remote("/a"))));
    assert!(matches!(
        sftp.remove_file(remote("/a")),
        Err(Error::Disconnected)
    ));

    let mut sftp = answering(quick(), &[], |_| None);
    let error = sftp.remove_file(remote("/a")).unwrap_err();
    assert!(matches!(error, Error::Unconfirmed { .. }), "{error}");
}

/// Takes nothing, ever, and says when it is asked.
struct Full(Arc<Notify>);

impl AsyncWrite for Full {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        self.0.notify_one();
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The session ends under a delivery that never does. The connection is let go
/// all the same, whether the call goes on or is dropped.
#[test]
fn an_endless_delivery_does_not_keep_a_dead_connection() {
    for reply in [BROKEN.to_vec(), Vec::new()] {
        run(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (client, mut server) = tokio::io::duplex(1000);
            let (read, write) = tokio::io::split(client);
            let asked = Arc::new(Notify::new());
            let ended = Arc::new(Notify::new());
            let (at_sink, let_go) = (Arc::clone(&asked), Arc::clone(&ended));
            tokio::spawn(async move {
                let mut request = [0; 100];
                server.read_exact(&mut request[..9]).await.unwrap();
                server.write_all(&common::version(&[])).await.unwrap();
                for answer in [handle(0, b"h"), attrs(1, 3, 1), data(2, b"abc")] {
                    assert_ne!(server.read(&mut request).await.unwrap(), 0);
                    server.write_all(&answer).await.unwrap();
                }
                at_sink.notified().await;
                if reply.is_empty() {
                    // Only our end of the writing: the client sees the end.
                    server.shutdown().await.unwrap();
                } else {
                    server.write_all(&reply).await.unwrap();
                }
                drop(server.read_to_end(&mut Vec::new()).await);
                let_go.notify_one();
            });
            let mut sftp = Sftp::from_io(read, write, quick()).await.unwrap();
            tokio::select! {
                biased;
                result = sftp.download(remote("/a"), Full(asked)) => panic!("{result:?}"),
                () = ended.notified() => {}
            }
            let result = stat(&mut sftp).await;
            assert!(
                matches!(result, Err(Error::Protocol { .. } | Error::Closed(_))),
                "{result:?}"
            );
        });
    }
}

/// What the process has said is not lost with the future that waited for more.
#[cfg(unix)]
#[test]
fn last_words_that_nobody_waits_for_are_kept() {
    run(async {
        let dir = common::Scratch::new();
        let clock = common::HandClock::new();
        let options = SessionOptions {
            last_words_timeout: straumr_sftp::SessionTimeout::new(Duration::from_secs(15)).unwrap(),
            ..common::on(&clock)
        };
        // Closes its outputs and stays.
        let rest = "echo no more space >&2; exec sleep 30 >&- 2>&-";
        let command = common::process(rest, &dir.path("unused"));
        let mut sftp = Sftp::from_command(command, options).await.unwrap();
        // The clock stands still, so no other call can wait to the end.
        let waited_for = async {
            // One task reads the words, and ends when it has them. The other waits for
            // the process, which stays. The same poll that waits on the clock starts it.
            let tasks = tokio::runtime::Handle::current().metrics();
            while !clock.waits(Duration::from_secs(15)) || tasks.num_alive_tasks() != 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            result = stat(&mut sftp) => panic!("{result:?}"),
            () = waited_for => {}
        }
        let result = stat(&mut sftp).await;
        let Err(Error::Closed(failure)) = result else {
            panic!("{result:?}");
        };
        assert_eq!(failure.message, "no more space");
    });
}

/// Takes the first messages and then fails, and hangs up only when it is
/// dropped, as a connection does.
struct Failing(Option<Arc<Notify>>, usize);

impl AsyncWrite for Failing {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.1 == 0 {
            return Poll::Ready(Err(io::Error::other(Mark(9))));
        }
        self.1 -= 1;
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for Failing {
    fn drop(&mut self) {
        if let Some(gone) = self.0.take() {
            gone.notify_one();
        }
    }
}

#[test]
fn a_writer_that_failed_is_let_go_and_its_error_is_kept() {
    run(async {
        use tokio::io::AsyncWriteExt;
        let gone = Arc::new(Notify::new());
        let hung_up = Arc::clone(&gone);
        let (read, mut server) = tokio::io::duplex(1000);
        tokio::spawn(async move {
            server.write_all(&common::version(&[])).await.unwrap();
            hung_up.notified().await;
        });
        let mut sftp = Sftp::from_io(read, Failing(Some(gone), 1), quick())
            .await
            .unwrap();
        // The request was never taken, so nothing can have come of it.
        let error = sftp.remove_file(remote("/a")).await.unwrap_err();
        let Error::Closed(failure) = error else {
            panic!("{error}");
        };
        let source = failure.io.expect("the error of the writer").source;
        let own = source.get_ref().and_then(|e| e.downcast_ref::<Mark>());
        assert_eq!(own.expect("the original error").0, 9);
    });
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

/// A check that could not be made is not a change of the file.
#[test]
fn a_download_that_cannot_be_checked_keeps_its_checkpoint() {
    run(async {
        let mut stats = 0;
        let mut sftp = scripted_async(&[], move |r| {
            stats += u32::from(r.kind == FSTAT);
            let first = stats == 1;
            async move {
                Some(match r.kind {
                    FSTAT if first => attrs(r.id, 3, 1),
                    FSTAT => status(r.id, StatusCode::Failure.as_raw()),
                    READ => data(r.id, b"abc"),
                    kind => done(kind, r.id),
                })
            }
        })
        .await;
        let mut checkpoint = DownloadCheckpoint::default();
        let options = DownloadOptions::default();
        let mut got = Vec::new();
        for _ in 0..2 {
            let result = sftp
                .download_with(remote("/a"), &mut got, &options, &mut checkpoint)
                .await;
            assert!(
                matches!(
                    &result,
                    Err(Error::Status {
                        operation: Op::Fstat,
                        ..
                    })
                ),
                "{result:?}"
            );
            assert_eq!((checkpoint.offset(), got.len()), (3, 3));
        }
    });
}

/// The last bytes are part of a short reply, the end is right behind them, and
/// the process goes on. They are delivered before it is waited for.
#[cfg(unix)]
#[test]
fn a_short_reply_is_delivered_before_the_last_words() {
    let dir = common::Scratch::new();
    let replies = dir.path("replies");
    let bytes = [
        handle(0, b"h"),
        attrs(1, 8, 1),
        data(2, b"abcd"),
        data(3, b"ef"),
    ];
    std::fs::write(&replies, bytes.concat()).unwrap();
    // Each reply once its request has come, then the end of the output.
    let rest = "exec 3<\"$1\"; \
        take 23 >/dev/null; take 14 <&3; take 14 >/dev/null; take 29 <&3; \
        take 26 >/dev/null; take 17 <&3; take 26 >/dev/null; take 15 <&3; \
        exec sleep 30 >&-";
    let options = || SessionOptions {
        chunk_size: straumr_sftp::ChunkSize::new(4).unwrap(),
        last_words_timeout: straumr_sftp::SessionTimeout::new(Duration::from_millis(300)).unwrap(),
        ..quick()
    };
    let command = || common::process(rest, &replies);
    let wants = DownloadOptions::default();
    let check = |result: Result<u64>, got: &[u8], offset| {
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
        assert_eq!((got, offset), (&b"abcdef"[..], 6));
    };

    let mut sftp = straumr_sftp::Sftp::from_command(command(), options()).unwrap();
    let (mut got, mut checkpoint) = (Vec::new(), DownloadCheckpoint::default());
    let result = sftp.download_with(remote("/a"), &mut got, &wants, &mut checkpoint);
    check(result, &got, checkpoint.offset());
    run(async {
        let mut sftp = Sftp::from_command(command(), options()).await.unwrap();
        let (mut got, mut checkpoint) = (Vec::new(), DownloadCheckpoint::default());
        let result = sftp
            .download_with(remote("/a"), &mut got, &wants, &mut checkpoint)
            .await;
        check(result, &got, checkpoint.offset());
    });
}

#[test]
fn a_server_that_begins_to_say_more_has_changed_no_file() {
    run(async {
        let mut sftp = scripted_async(&[], |r| async move {
            Some(match r.kind {
                FSTAT => attrs(r.id, 6, 7),
                READ => data(r.id, b"def"),
                kind => done(kind, r.id),
            })
        })
        .await;
        for size in [None, Some(6)] {
            let mut checkpoint = DownloadCheckpoint::resume(remote("/a"), 3, size, None);
            let options = DownloadOptions::default();
            let mut got = Vec::new();
            let result = sftp
                .download_with(remote("/a"), &mut got, &options, &mut checkpoint)
                .await;
            assert_eq!(result.unwrap(), 6);
            assert_eq!(got, b"def");
            assert_eq!((checkpoint.size(), checkpoint.mtime()), (Some(6), Some(7)));
        }
    });
}

/// The writer fails, and the reader knows nothing of it.
#[test]
fn nothing_waits_for_a_source_whose_data_cannot_be_sent() {
    use tokio::io::AsyncWriteExt;
    run(async {
        let (read, mut server) = tokio::io::duplex(1000);
        server.write_all(&common::version(&[])).await.unwrap();
        let mut sftp = Sftp::from_io(read, Failing(None, 2), quick())
            .await
            .unwrap();
        let answer = async {
            // Once the open has been taken by the writer.
            tokio::time::sleep(Duration::from_millis(20)).await;
            server.write_all(&handle(0, b"h")).await.unwrap();
            std::future::pending::<()>().await;
        };
        let options = UploadOptions::default();
        let mut checkpoint = UploadCheckpoint::default();
        let begun = std::time::Instant::now();
        tokio::select! {
            result = sftp.upload_with(remote("/a"), Stuck(1), &options, &mut checkpoint) => {
                assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
            }
            () = answer => {}
        }
        assert!(begun.elapsed() < Duration::from_secs(3), "the idle timeout");
        assert_eq!(checkpoint.offset(), 0);
    });
}

/// A request that was taken is answered, though the flush behind it failed.
/// The answer counts, and closing says that the session had ended.
#[test]
fn a_failed_flush_is_not_forgotten() {
    struct NoFlush(Failing, bool);
    impl AsyncWrite for NoFlush {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            if std::mem::replace(&mut self.1, true) {
                return Poll::Ready(Err(io::Error::other(Mark(3))));
            }
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    use tokio::io::AsyncWriteExt;
    run(async {
        let gone = Arc::new(Notify::new());
        let at_failure = Arc::clone(&gone);
        let (read, mut server) = tokio::io::duplex(1000);
        tokio::spawn(async move {
            server.write_all(&common::version(&[])).await.unwrap();
            at_failure.notified().await;
            server.write_all(&status(0, 0)).await.unwrap();
            std::future::pending::<()>().await;
        });
        let write = NoFlush(Failing(Some(gone), 9), false);
        let mut sftp = Sftp::from_io(read, write, quick()).await.unwrap();
        sftp.remove_file(remote("/a")).await.unwrap();
        assert!(!sftp.is_usable());
        let result = sftp.close().await;
        let Err(Error::Closed(failure)) = result else {
            panic!("{result:?}");
        };
        assert!(failure.io.is_some());
    });
}

/// Nothing was asked in full, so no reply can come, whatever the reader does.
#[test]
fn nobody_waits_for_the_reply_to_what_was_not_sent() {
    use tokio::io::AsyncWriteExt;
    let begun = std::time::Instant::now();
    run(async {
        let (read, mut server) = tokio::io::duplex(1000);
        server.write_all(&common::version(&[])).await.unwrap();
        let mut sftp = Sftp::from_io(read, Failing(None, 1), quick())
            .await
            .unwrap();
        let result = sftp.remove_file(remote("/a")).await;
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");

        let (read, _server) = tokio::io::duplex(1000);
        let result = Sftp::from_io(read, Failing(None, 0), quick()).await;
        assert!(matches!(result, Err(Error::Connect(_))), "{result:?}");
    });
    assert!(begun.elapsed() < Duration::from_secs(3), "the idle timeout");
}

/// The flush is still going on when the reply comes, and fails while closing.
#[test]
fn a_flush_that_fails_while_closing_is_told() {
    struct SlowFlush(usize);
    impl AsyncWrite for SlowFlush {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.0 += 1;
            match self.0 {
                1 => Poll::Ready(Ok(())),
                2 => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                _ => Poll::Ready(Err(io::Error::other(Mark(4)))),
            }
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    use tokio::io::AsyncWriteExt;
    run(async {
        let (read, mut server) = tokio::io::duplex(1000);
        server.write_all(&common::version(&[])).await.unwrap();
        let mut sftp = Sftp::from_io(read, SlowFlush(0), quick()).await.unwrap();
        // The reply waits already when the request is made.
        server.write_all(&status(0, 0)).await.unwrap();
        sftp.remove_file(remote("/a")).await.unwrap();
        let result = sftp.close().await;
        let Err(Error::Closed(failure)) = result else {
            panic!("{result:?}");
        };
        assert!(failure.io.is_some());
    });
}

/// Tells when it is dropped.
struct Watched(tokio::io::DuplexStream, Arc<Notify>);

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        self.1.notify_one();
    }
}

/// The connection of a download whose missing part cannot be asked for is let go
/// though its sink takes nothing.
#[test]
fn a_mute_connection_is_not_kept_for_a_sink() {
    use tokio::io::AsyncWriteExt;
    run(async {
        let (read, mut server) = tokio::io::duplex(1000);
        let gone = Arc::new(Notify::new());
        // It takes the opening message, an open, an FSTAT and one read.
        let write = Failing(None, 4);
        let read = Watched(read, Arc::clone(&gone));
        server.write_all(&common::version(&[])).await.unwrap();
        let mut sftp = Sftp::from_io(read, write, quick()).await.unwrap();
        let serve = async {
            for reply in [handle(0, b"h"), attrs(1, 4, 1), data(2, b"ab")] {
                tokio::time::sleep(Duration::from_millis(20)).await;
                server.write_all(&reply).await.unwrap();
            }
            gone.notified().await;
        };
        tokio::select! {
            result = sftp.download(remote("/a"), Full(Arc::default())) => panic!("{result:?}"),
            () = serve => {}
        }
        let result = stat(&mut sftp).await;
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
    });
}

/// Takes what it is given, and its first flush lasts until it is let go. Then
/// that fails.
struct Clogged {
    flushing: std::sync::mpsc::Sender<()>,
    released: std::sync::mpsc::Receiver<()>,
}

impl io::Write for Clogged {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        // Errors too: the test is over then.
        let _heard = self.flushing.send(());
        let _released = self.released.recv();
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

impl Drop for Clogged {
    fn drop(&mut self) {
        // Until the session is over, which drops the other end.
        let _over = self.released.recv();
    }
}

/// What a blocking writer was handed and never came to was not sent, and its
/// failure is noticed before it is gone.
#[test]
fn a_blocking_writer_that_fails_says_what_it_did_not_send() {
    let begun = std::time::Instant::now();
    for close in [false, true] {
        let (read, mut server) = io::pipe().unwrap();
        io::Write::write_all(&mut server, &common::version(&[])).unwrap();
        let (flushing, in_flush) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let held = release.clone();
        let interrupt = Box::new(move || drop(held));
        let writer = Clogged { flushing, released };
        let mut sftp = straumr_sftp::Sftp::from_io(read, writer, Some(interrupt), quick()).unwrap();
        // The server's first message is there from the start, so the session can
        // be ready before the writer has begun. It would then take the request
        // together with the opening message, and that is a request sent.
        in_flush.recv().unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            release.send(()).unwrap();
        });
        let result = if close {
            sftp.close()
        } else {
            sftp.remove_file(remote("/a"))
        };
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
        drop(server);
    }
    assert!(begun.elapsed() < Duration::from_secs(4), "a time limit");
}

/// A blocking writer took all of a request, and only the flush behind it failed.
/// The server may have it, so its answer is waited for, and counts.
#[test]
fn a_blocking_session_waits_for_the_answer_to_what_was_written() {
    /// The flush fails that has a request behind it, with the opening message in
    /// the same write or in one before.
    struct Written(usize, std::sync::mpsc::Sender<()>);
    impl io::Write for Written {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.0 <= straumr_sftp::proto::init().len() {
                return Ok(());
            }
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
    impl Drop for Written {
        /// The session has been told of the failure by then.
        fn drop(&mut self) {
            let _heard = self.1.send(());
        }
    }
    let (read, mut server) = io::pipe().unwrap();
    io::Write::write_all(&mut server, &common::version(&[])).unwrap();
    let (failing, failed) = std::sync::mpsc::channel();
    let answer = std::thread::spawn(move || {
        failed.recv().unwrap();
        io::Write::write_all(&mut server, &status(0, 0)).unwrap();
        server
    });
    let mut sftp = straumr_sftp::Sftp::from_io(read, Written(0, failing), None, quick()).unwrap();
    sftp.remove_file(remote("/a")).unwrap();
    let _server = answer.join().unwrap();
    let result = sftp.close();
    assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
}

/// The server says one thing more in the end and leaves out another. What it
/// said counts for the next attempt.
#[test]
fn a_checkpoint_learns_from_an_incomplete_answer() {
    run(async {
        let mut stats = 0;
        let mut sftp = scripted_async(&[], move |r| {
            stats += u32::from(r.kind == FSTAT);
            let only_size = common::fields().u32(r.id).u32(1).u64(3);
            let only_time = common::fields().u32(r.id).u32(8).u32(0).u32(7);
            let answer = match stats {
                1 => only_size.message(ATTRS),
                2 => only_time.message(ATTRS),
                _ => attrs(r.id, 3, 8),
            };
            async move {
                Some(match r.kind {
                    FSTAT => answer,
                    READ => data(r.id, b"abc"),
                    kind => done(kind, r.id),
                })
            }
        })
        .await;
        let mut checkpoint = DownloadCheckpoint::default();
        let options = DownloadOptions::default();
        let mut got = Vec::new();
        let result = sftp
            .download_with(remote("/a"), &mut got, &options, &mut checkpoint)
            .await;
        assert!(matches!(result, Err(Error::Unsupported(_))), "{result:?}");
        assert_eq!((checkpoint.size(), checkpoint.mtime()), (Some(3), Some(7)));
        let result = sftp
            .download_with(remote("/a"), &mut got, &options, &mut checkpoint)
            .await;
        assert!(matches!(result, Err(Error::Changed(_))), "{result:?}");
    });
}

/// Tells when it is dropped. The blocking driver drops its reader after it has
/// noted the end.
struct TellsEnd<R>(R, std::sync::mpsc::Sender<()>);

impl<R: io::Read> io::Read for TellsEnd<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl<R> Drop for TellsEnd<R> {
    fn drop(&mut self) {
        // The test can be over.
        let _heard = self.1.send(());
    }
}

/// The server hangs up right behind its first message. The blocking
/// driver has seen both when it takes them.
#[test]
fn a_blocking_session_is_not_usable_behind_a_known_end() {
    /// Stands still. Its first reading is made before the reader begins, and the
    /// next one lasts until the reader is gone.
    struct Late {
        time: std::time::Instant,
        begun: AtomicBool,
        gone: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }
    impl straumr_sftp::Clock for Late {
        fn now(&self) -> std::time::Instant {
            if self.begun.swap(true, Ordering::SeqCst)
                && let Some(gone) = self.gone.lock().unwrap().take()
            {
                gone.recv_timeout(Duration::from_secs(10)).unwrap();
            }
            self.time
        }
        fn sleep_until(&self, _: std::time::Instant) -> straumr_sftp::Sleep {
            Box::pin(std::future::pending())
        }
    }
    let (reader, gone) = std::sync::mpsc::channel();
    let options = SessionOptions {
        clock: Some(Arc::new(Late {
            time: std::time::Instant::now(),
            begun: AtomicBool::new(false),
            gone: Mutex::new(Some(gone)),
        })),
        ..quick()
    };
    let read = TellsEnd(io::Cursor::new(common::version(&[])), reader);
    let result = straumr_sftp::Sftp::from_io(read, io::sink(), None, options);
    assert!(matches!(result, Err(Error::Connect(_))), "{result:?}");
}

/// The answer to a write and the end are both there when the first is taken. The
/// next part is then known to be useless, and is not sent.
#[test]
fn a_blocking_session_sends_nothing_behind_a_known_end() {
    use std::sync::mpsc::{Receiver, Sender, channel};
    const PATIENCE: Duration = Duration::from_secs(10);

    /// Gives the answers once what they answer has been written, and the last one
    /// once the caller waits for it. With that comes the end.
    struct Answers {
        written: Receiver<()>,
        waited_for: Receiver<()>,
        answers: Vec<Vec<u8>>,
    }
    impl io::Read for Answers {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.answers.is_empty() {
                return Ok(0);
            }
            self.written.recv().map_err(io::Error::other)?;
            if self.answers.len() == 1 {
                self.waited_for.recv().map_err(io::Error::other)?;
            }
            let answer = self.answers.remove(0);
            buf[..answer.len()].copy_from_slice(&answer);
            Ok(answer.len())
        }
    }
    struct Counted {
        written: Sender<()>,
        writes: Arc<AtomicUsize>,
        gone: Sender<()>,
    }
    impl io::Write for Counted {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            // Nobody listens any more after the last answer.
            let _sent = self.written.send(());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Drop for Counted {
        fn drop(&mut self) {
            let _heard = self.gone.send(());
        }
    }
    /// Stands still. Once it has a gate, the next sleep lets the last answer go,
    /// and holds the caller until the reader is gone.
    struct Gated {
        time: std::time::Instant,
        gate: Mutex<Option<(Sender<()>, Receiver<()>)>>,
    }
    impl straumr_sftp::Clock for Gated {
        fn now(&self) -> std::time::Instant {
            self.time
        }
        fn sleep_until(&self, _: std::time::Instant) -> straumr_sftp::Sleep {
            if let Some((waits, ended)) = self.gate.lock().unwrap().take() {
                waits.send(()).unwrap();
                ended.recv_timeout(PATIENCE).unwrap();
            }
            Box::pin(std::future::pending())
        }
    }
    let clock = Arc::new(Gated {
        time: std::time::Instant::now(),
        gate: Mutex::new(None),
    });
    let options = SessionOptions {
        clock: Some(Arc::<Gated>::clone(&clock)),
        chunk_size: straumr_sftp::ChunkSize::new(2).unwrap(),
        ..quick()
    };
    let (writer_wrote, written) = channel();
    let (waits, waited_for) = channel();
    let (reader_gone, ended) = channel();
    let (writer_gone, finished) = channel();
    let reader = Answers {
        written,
        waited_for,
        answers: vec![common::version(&[]), handle(0, b"h"), status(1, 0)],
    };
    let writes = Arc::new(AtomicUsize::new(0));
    let writer = Counted {
        written: writer_wrote,
        writes: Arc::clone(&writes),
        gone: writer_gone,
    };
    let reader = TellsEnd(reader, reader_gone);
    let mut sftp = straumr_sftp::Sftp::from_io(reader, writer, None, options).unwrap();
    let file = sftp
        .open(remote("/a"), OpenOptions::write(), &Attrs::default())
        .unwrap();
    assert!(sftp.is_usable());
    *clock.gate.lock().unwrap() = Some((waits, ended));
    let result = sftp.write_at(&file, 0, b"abcd");
    let Err(Error::PartialWrite {
        confirmed: 2,
        source,
    }) = result
    else {
        panic!("{result:?}");
    };
    assert!(matches!(*source, Error::Closed(_)), "{source}");
    assert!(!sftp.is_usable());
    finished.recv_timeout(PATIENCE).unwrap();
    // The opening message, the open and the first part.
    assert_eq!(writes.load(Ordering::SeqCst), 3);
}

/// The server hangs up between two calls.
#[test]
fn an_end_between_two_calls_is_told_before_a_local_mistake() {
    let mut sftp = common::scripted(quick(), |read, write| {
        io::Write::write_all(write, &common::version(&[]))?;
        let request = common::read_request(read)?;
        io::Write::write_all(write, &attrs(request.id, 1, 1))
    })
    .unwrap();
    sftp.stat(remote("/a")).unwrap();
    let begun = std::time::Instant::now();
    while sftp.is_usable() {
        assert!(begun.elapsed() < Duration::from_secs(10), "never noticed");
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut upload = || {
        sftp.upload_file(
            "/there/is/no/such/file",
            remote("/a"),
            &UploadOptions::default(),
            &mut UploadCheckpoint::default(),
        )
    };
    assert!(matches!(upload(), Err(Error::Closed(_))));
    assert!(matches!(upload(), Err(Error::Disconnected)));
}

#[test]
fn interrupted_writes_flushes_and_shutdowns_are_retried() {
    struct Writer {
        attempts: Arc<Mutex<[usize; 3]>>,
        version: Option<tokio::sync::oneshot::Sender<()>>,
    }
    impl Writer {
        fn attempt(&self, operation: usize) -> io::Result<()> {
            let mut attempts = self
                .attempts
                .lock()
                .map_err(|_| io::Error::other("test writer panicked"))?;
            attempts[operation] += 1;
            if attempts[operation] == 1 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(())
        }
    }
    impl AsyncWrite for Writer {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.attempt(0)?;
            assert_eq!(buf, [0, 0, 0, 5, 1, 0, 0, 0, 3]);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.attempt(1)?;
            self.version.take().unwrap().send(()).unwrap();
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(self.attempt(2))
        }
    }

    run(async {
        use tokio::io::AsyncWriteExt;
        let attempts = Arc::new(Mutex::new([0; 3]));
        let (send, receive) = tokio::sync::oneshot::channel();
        let writer = Writer {
            attempts: Arc::clone(&attempts),
            version: Some(send),
        };
        let (read, mut peer) = tokio::io::duplex(64);
        let answer = async {
            receive.await.unwrap();
            peer.write_all(&common::version(&[])).await.unwrap();
        };
        let (_, result) = tokio::join!(answer, Sftp::from_io(read, writer, quick()));
        result.unwrap().close().await.unwrap();
        assert_eq!(*attempts.lock().unwrap(), [2, 2, 2]);
    });
}

#[test]
fn close_respects_the_writers_shutdown_result() {
    struct BadShutdown;
    impl AsyncWrite for BadShutdown {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other(Mark(9))))
        }
    }

    run(async {
        let sftp = Sftp::from_io(io::Cursor::new(common::version(&[])), BadShutdown, quick())
            .await
            .unwrap();
        let result = sftp.close().await;
        let Err(Error::Closed(failure)) = result else {
            panic!("{result:?}");
        };
        let failure = failure.io.unwrap();
        assert_eq!(failure.operation, straumr_sftp::PipeOp::ShutdownInput);
        let source = failure.source;
        assert_eq!(
            source.get_ref().unwrap().downcast_ref::<Mark>().unwrap().0,
            9
        );
    });
}

#[test]
fn each_driver_respects_the_write_count_for_the_opening_message() {
    struct Count(usize);
    impl io::Write for Count {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Ok(self.0)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl AsyncWrite for Count {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(self.0))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    for (count, kind) in [(0, io::ErrorKind::WriteZero), (10, io::ErrorKind::Other)] {
        let (reader, _server) = io::pipe().unwrap();
        let blocking =
            straumr_sftp::Sftp::from_io(reader, Count(count), None, quick()).unwrap_err();
        let on_tokio = run(async {
            let (read, _server) = tokio::io::duplex(100);
            Sftp::from_io(read, Count(count), quick())
                .await
                .unwrap_err()
        });
        for error in [blocking, on_tokio] {
            let Error::Connect(failure) = error else {
                panic!("{error:?}");
            };
            let failure = failure.io.unwrap();
            assert_eq!(failure.operation, straumr_sftp::PipeOp::WriteInput);
            assert_eq!(failure.source.kind(), kind);
        }
    }
}
