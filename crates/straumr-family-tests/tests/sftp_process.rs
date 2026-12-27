//! Both drivers of straumr-sftp over a process, on every platform. The crate's
//! own process tests need a Unix shell or an OpenSSH server, so they say nothing
//! about Windows, where each driver watches stderr in a way of its own. The
//! process is `src/bin/sftp_peer.rs`, which a published crate could not carry.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use straumr_sftp::{
    Error, RemotePath, SessionOptions, SessionTimeout, Sftp, Timeout, tokio as driver,
};
use straumr_test_support::{HandClock, Peer, Scratch, patience};

#[path = "../src/sftp_contract.rs"]
#[expect(
    dead_code,
    reason = "the peer alone parses roles and sends the version packet"
)]
mod contract;
use contract::*;

const LOG: &str = "log";

/// The longest pause is private to straumr-sftp, so it is read from the source.
#[test]
fn the_heir_waits_longer_than_a_session_pauses() {
    let limits = include_str!("../../straumr-sftp/src/limits.rs");
    let name = "REAP_BACKOFF_MAX: Duration = Duration::from_millis(";
    let (_, value) = limits.split_once(name).expect("the constant was renamed");
    let pause = value.split(')').next().unwrap().parse().unwrap();
    assert!(HEIR_PAUSE >= 4 * Duration::from_millis(pause));
}

fn peer(role: Role) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sftp_peer"));
    command.arg(role.argument());
    command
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
    fn peer(&self, role: Role) -> Command {
        let mut command = peer(role);
        command.arg(self.0.local_addr().unwrap().to_string());
        command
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

/// Long enough for a busy machine to start a process.
fn patient() -> SessionOptions {
    SessionOptions {
        connect_timeout: limit(Duration::from_secs(15)),
        last_words_timeout: limit(Duration::from_secs(15)),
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
    [
        Sftp::from_command(peer(role), options.clone()).unwrap_err(),
        run(driver::Sftp::from_command(peer(role), options.clone())).unwrap_err(),
    ]
}

#[test]
fn a_process_that_fails_says_why() {
    for error in refusals(Role::Fail, &patient()) {
        let Error::Connect(failure) = error else {
            panic!("{error}");
        };
        assert_eq!(failure.message, FAILURE);
        assert!(failure.exit_code == Some(i32::from(EXIT)));
    }
}

#[test]
fn the_end_of_a_long_complaint_is_kept() {
    for error in refusals(Role::Flood, &patient()) {
        let Error::Connect(failure) = error else {
            panic!("{error}");
        };
        assert_eq!(failure.message, FINAL);
        assert!(failure.exit_code == Some(i32::from(EXIT)));
    }
}

#[test]
fn a_silent_process_is_given_up_on_time() {
    let started = Instant::now();
    let options = SessionOptions {
        connect_timeout: limit(Duration::from_millis(300)),
        ..patient()
    };
    for error in refusals(Role::Silent, &options) {
        assert!(matches!(error, Error::TimedOut { .. }), "{error}");
    }
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// Neither driver may be so busy with what the process says that it misses the
/// time. The peer ends by itself long after the limit here.
#[test]
fn a_process_that_never_stops_writing_is_given_up_on_time() {
    let started = Instant::now();
    let options = SessionOptions {
        // The process has to have started by then.
        connect_timeout: limit(Duration::from_secs(2)),
        ..patient()
    };
    for error in refusals(Role::Babble, &options) {
        let Error::TimedOut { limit, failure, .. } = error else {
            panic!("{error}");
        };
        assert_eq!(limit, Timeout::Connect);
        assert!(failure.message.to_string().contains(STILL_HERE));
    }
    assert!(started.elapsed() < Duration::from_secs(12));
}

/// Real time ends the test if a session whose clock stands still never does. That is
/// longer than a session of these tests may take in real time.
fn watched(test: impl FnOnce() + Send + 'static) {
    straumr_test_support::watched(patience() * 4, test);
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
    watched(move || check(Sftp::from_command_with_stderr(command, file, still)));
    let (command, file, options) = start();
    watched(move || {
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
    assert!(failure.message.is_empty(), "{}", failure.message);
    assert_eq!(failure.exit_code, Some(i32::from(EXIT)));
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
    assert_eq!(*limit, Timeout::Idle);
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
