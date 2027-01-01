//! Both drivers of straumr-sftp over a process, on every platform. The crate's
//! own process tests need a Unix shell or an OpenSSH server, so they say nothing
//! about Windows, where each driver watches stderr in a way of its own. The
//! process is `src/bin/sftp_peer/main.rs`, which a published crate could not carry.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use straumr_sftp::{
    Error, RemotePath, SessionOptions, SessionTimeout, Sftp, TimeoutKind, tokio as driver,
};
use straumr_test_base::Scratch;
use straumr_test_host::Peer;
use straumr_test_support::HandClock;
use straumr_test_wait::patience;

use straumr_family_tests::sftp_contract::*;

/// Delay before the SFTP test descendant checks its inherited stderr.
const HEIR_PAUSE: Duration = Duration::from_millis(500);

#[test]
fn sftp_peer_waits_longer_than_a_session_pauses() {
    assert!(HEIR_PAUSE >= 4 * straumr_host::process::LIVE_POLL_MAX);
}

const LOG: &str = "log";

#[test]
fn sftp_peer_reports_usage_errors() {
    for args in [
        &[][..],
        &["unknown", "1"],
        &["Parent", "1"],
        &["Fail", "bad"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_sftp_peer"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
    }
}

fn peer(role: Role) -> Command {
    Invocation {
        role,
        life: whole_test(),
    }
    .command(env!("CARGO_BIN_EXE_sftp_peer"))
}

/// The longest that one session of these tests takes with all that belongs to it: it may use up
/// both of its time limits, and then the test waits for a descendant. The rest is for the times
/// that are the same however patient the tests are, such as [`HEIR_PAUSE`] and the idle timeout.
///
/// The peer and what it starts live as long each, from a later start, so none of them ends before
/// the test has failed.
fn whole_test() -> Duration {
    patience() * 6 + Duration::from_secs(10)
}

/// How a descendant of the peer and the test hear of each other. Nobody can wait for the end of
/// such a process, since its parent is gone, so it has no part in a directory of the test:
/// Windows removes none that is the working directory of a process.
#[derive(Clone)]
struct Line(Arc<TcpListener>);

impl Line {
    fn new() -> Self {
        Self(Arc::new(TcpListener::bind("127.0.0.1:0").unwrap()))
    }
    /// A peer whose descendant calls here.
    fn peer(&self, role: fn(Callback) -> Role) -> Command {
        peer(role(Callback {
            addr: self.0.local_addr().unwrap(),
            pause: HEIR_PAUSE,
        }))
    }
    /// Lets the descendant that has called go on, and waits for all that it has to say.
    fn release(&self) -> String {
        let mut descendant = Peer::accept_within(&self.0, patience());
        descendant.write_all(b"g").unwrap();
        let mut words = String::new();
        descendant.read_to_string(&mut words).unwrap();
        words
    }
}

fn limit(time: Duration) -> SessionTimeout {
    SessionTimeout::new(time).unwrap()
}

/// The longest that a session takes for a limit.
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Long enough for a busy machine to start a process.
fn patient() -> SessionOptions {
    let time = limit((patience() * 2).min(DAY));
    SessionOptions {
        connect_timeout: time,
        last_words_timeout: time,
        ..SessionOptions::default()
    }
}

fn run<T>(test: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(test)
}

/// Why a session with `role` did not come about, by each driver.
fn refusals(role: Role, options: &SessionOptions) -> [Error; 2] {
    timed_refusals(role, options).map(|(error, _)| error)
}

/// The same, and how long each took.
fn timed_refusals(role: Role, options: &SessionOptions) -> [(Error, Duration); 2] {
    let timed = |refusal: &dyn Fn() -> Error| {
        let started = Instant::now();
        (refusal(), started.elapsed())
    };
    [
        timed(&|| Sftp::from_command(peer(role), options.clone()).unwrap_err()),
        timed(&|| run(driver::Sftp::from_command(peer(role), options.clone())).unwrap_err()),
    ]
}

/// With so much time to connect, a session by each driver ends by that limit and soon after it. It
/// does not wait for the last words as well, which it could for longer than is allowed here, nor
/// for the peer to end by itself.
fn given_up(role: Role, time: Duration) -> [Error; 2] {
    let options = SessionOptions {
        connect_timeout: limit(time),
        ..patient()
    };
    timed_refusals(role, &options).map(|(error, took)| {
        let Error::TimedOut { limit, .. } = &error else {
            panic!("{error}");
        };
        assert_eq!(
            (limit.kind(), limit.duration()),
            (TimeoutKind::Connect, Some(time))
        );
        assert!(took < time + patience().min(DAY / 2), "{took:?}");
        error
    })
}

#[test]
fn a_process_that_fails_says_why() {
    for error in refusals(Role::Fail, &patient()) {
        let Error::Connect(failure) = error else {
            panic!("{error}");
        };
        assert_eq!(failure.message(), FAILURE);
        assert!(failure.exit_code().map(straumr_sftp::ExitCode::get) == Some(i32::from(EXIT)));
    }
}

#[test]
fn the_end_of_a_long_complaint_is_kept() {
    for error in refusals(Role::Flood, &patient()) {
        let Error::Connect(failure) = error else {
            panic!("{error}");
        };
        assert_eq!(failure.message(), FINAL);
        assert!(failure.exit_code().map(straumr_sftp::ExitCode::get) == Some(i32::from(EXIT)));
    }
}

#[test]
fn a_silent_process_is_given_up_on_time() {
    given_up(Role::Silent, Duration::from_millis(300));
}

/// Neither driver may be so busy with what the process says that it misses the
/// time.
#[test]
fn a_process_that_never_stops_writing_is_given_up_on_time() {
    // The process has to have started by then.
    for error in given_up(Role::Babble, Duration::from_secs(2)) {
        let Error::TimedOut { failure, .. } = error else {
            unreachable!();
        };
        assert!(failure.message().to_string().contains(STILL_HERE));
    }
}

/// Real time ends the test if a session whose clock stands still never does.
fn watch_session(test: impl FnOnce() + Send + 'static) {
    straumr_test_wait::watched(whole_test(), test);
}

/// Both drivers, with the standard error of the process in the file `log`.
fn logged(
    peer: impl Fn() -> Command,
    scratch: &Scratch,
    options: &SessionOptions,
    check: impl FnOnce(Result<Sftp, Error>) + Send + 'static,
    check_async: impl AsyncFnOnce(Result<driver::Sftp, Error>) + Send + 'static,
) {
    let start = || {
        let file = std::fs::File::create(scratch.path().join(LOG)).unwrap();
        (peer(), file, options.clone())
    };
    let (command, file, still) = start();
    watch_session(move || check(Sftp::from_command_with_stderr(command, file, still)));
    let (command, file, options) = start();
    watch_session(move || {
        run(async move {
            let result = driver::Sftp::from_command_with_stderr(command, file, options).await;
            check_async(result).await;
        });
    });
}

fn is_flood(path: &std::path::Path) {
    let mut whole = vec![b'x'; CHUNKS * WIDTH];
    whole.extend_from_slice(format!("\r\n{FINAL}\r\n").as_bytes());
    assert!(std::fs::read(path).unwrap() == whole);
}

/// Exit code 7 and no message, before any time limit: the clock stands still.
fn failed_without_words(error: &Error) {
    let Error::Connect(failure) = error else {
        panic!("{error}");
    };
    assert!(failure.message().is_empty(), "{}", failure.message());
    assert_eq!(
        failure.exit_code().map(straumr_sftp::ExitCode::get),
        Some(i32::from(EXIT))
    );
}

fn still() -> SessionOptions {
    SessionOptions {
        clock: Some(HandClock::new().handle()),
        ..patient()
    }
}

#[test]
fn a_file_gets_all_that_a_failing_process_says() {
    let scratch = Scratch::new("sftp-log");
    let (log, same) = (scratch.path().join(LOG), scratch.path().join(LOG));
    logged(
        || peer(Role::Flood),
        &scratch,
        &still(),
        move |result| {
            failed_without_words(&result.unwrap_err());
            is_flood(&log);
        },
        async move |result| {
            failed_without_words(&result.unwrap_err());
            is_flood(&same);
        },
    );
}

#[test]
fn a_file_gets_all_that_a_working_process_says() {
    let scratch = Scratch::new("sftp-log");
    let (log, same) = (scratch.path().join(LOG), scratch.path().join(LOG));
    let missing = || RemotePath::new("/missing").unwrap();
    logged(
        || peer(Role::Chatty),
        &scratch,
        &patient(),
        move |result| {
            let mut sftp = result.unwrap();
            assert!(sftp.stat(missing()).unwrap_err().is_not_found());
            is_flood(&log);
            assert!(sftp.is_usable());
            sftp.close().unwrap();
            is_flood(&log);
        },
        async move |result| {
            let mut sftp = result.unwrap();
            assert!(sftp.stat(missing()).await.unwrap_err().is_not_found());
            is_flood(&same);
            assert!(sftp.is_usable());
            sftp.close().await.unwrap();
            is_flood(&same);
        },
    );
}

/// A descendant that has the file too is not waited for, and can still write.
///
/// Not on Windows, where it would get the standard output of the peer as well,
/// whatever it was told to use, and the session waits for the end of that.
#[cfg(unix)]
#[test]
fn a_file_that_a_descendant_holds_delays_nothing() {
    fn check(log: &std::path::Path, line: &Line, result: Result<(), Error>) {
        failed_without_words(&result.unwrap_err());
        let log = || std::fs::read_to_string(log).unwrap();
        assert_eq!(log(), format!("{FAILURE}\n"));
        assert_eq!(line.release(), LATE);
        assert_eq!(log(), format!("{FAILURE}\n{LATE}\n"));
    }
    let scratch = Scratch::new("sftp-log");
    let (log, same) = (scratch.path().join(LOG), scratch.path().join(LOG));
    let line = Line::new();
    let (first, second) = (line.clone(), line.clone());
    logged(
        || line.peer(Role::Bequeath),
        &scratch,
        &still(),
        move |result| check(&log, &first, result.map(drop)),
        async move |result| check(&same, &second, result.map(drop)),
    );
}

/// For a session that is over while a descendant of its process lives on and holds
/// the pipes, as one that a `ProxyCommand` started does.
///
/// Only the descendant answers, so a session that comes about shows that it
/// has the pipes. It answers nothing more. The idle timeout begins with the session, so
/// however long both processes take to start, that counts against the connect timeout.
fn orphaned() -> SessionOptions {
    SessionOptions {
        idle_timeout: limit(Duration::from_secs(3)),
        ..patient()
    }
}

fn is_idle(error: &Error) {
    let Error::TimedOut { limit, .. } = error else {
        panic!("{error}");
    };
    assert_eq!(limit.kind(), TimeoutKind::Idle);
}

#[test]
fn stderr_is_let_go_while_a_descendant_holds_it() {
    let line = Line::new();
    let mut sftp = Sftp::from_command(line.peer(Role::Parent), orphaned()).unwrap();
    is_idle(&sftp.stat(RemotePath::new("/").unwrap()).unwrap_err());
    assert_eq!(line.release(), CLOSED);
    // The time limit alone has to do it, not the drop.
    drop(sftp);
}

#[test]
fn stderr_is_let_go_while_a_descendant_holds_it_on_tokio() {
    let line = Line::new();
    // All of it inside the runtime: one that is not driven never drops the
    // cancelled task, and one that is shut down drops any. So the test may not
    // block it either while the descendant looks.
    run(async {
        let mut sftp = driver::Sftp::from_command(line.peer(Role::Parent), orphaned())
            .await
            .unwrap();
        is_idle(&sftp.stat(RemotePath::new("/").unwrap()).await.unwrap_err());
        let words = tokio::task::spawn_blocking(move || line.release()).await;
        assert_eq!(words.unwrap(), CLOSED);
        drop(sftp);
    });
}
