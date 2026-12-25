//! Both drivers of straumr-sftp over a process, on every platform. The crate's
//! own process tests need a Unix shell or an OpenSSH server, so they say nothing
//! about Windows, where each driver watches stderr in a way of its own. The
//! process is `src/bin/sftp_peer.rs`, which a published crate could not carry.

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use straumr_sftp::{
    Error, RemotePath, SessionOptions, SessionTimeout, Sftp, Timeout, tokio as driver,
};
use straumr_test_support::{HandClock, Scratch};

fn peer(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sftp_peer"));
    command.args(args);
    command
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
fn refusals(role: &str, options: &SessionOptions) -> [Error; 2] {
    [
        Sftp::from_command(peer(&[role]), options.clone()).unwrap_err(),
        run(driver::Sftp::from_command(peer(&[role]), options.clone())).unwrap_err(),
    ]
}

#[test]
fn a_process_that_fails_says_why() {
    for error in refusals("fail", &patient()) {
        let Error::Connect(failure) = error else {
            panic!("{error}");
        };
        assert_eq!(failure.message, "went wrong");
        assert!(failure.exit_code == Some(7));
    }
}

#[test]
fn the_end_of_a_long_complaint_is_kept() {
    for error in refusals("flood", &patient()) {
        let Error::Connect(failure) = error else {
            panic!("{error}");
        };
        assert_eq!(failure.message, "final");
        assert!(failure.exit_code == Some(7));
    }
}

#[test]
fn a_silent_process_is_given_up_on_time() {
    let started = Instant::now();
    let options = SessionOptions {
        connect_timeout: limit(Duration::from_millis(300)),
        ..patient()
    };
    for error in refusals("silent", &options) {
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
    for error in refusals("babble", &options) {
        let Error::TimedOut { limit, failure, .. } = error else {
            panic!("{error}");
        };
        assert_eq!(limit, Timeout::Connect);
        assert!(failure.message.to_string().contains("still here"));
    }
    assert!(started.elapsed() < Duration::from_secs(12));
}

/// Real time ends the test if a session whose clock stands still never does.
fn watched(test: impl FnOnce() + Send + 'static) {
    let (done, wait) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        test();
        done.send(()).unwrap();
    });
    let waited = wait.recv_timeout(Duration::from_secs(40));
    assert_ne!(
        waited,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout),
        "it hangs"
    );
    thread.join().unwrap();
}

/// Both drivers, with the standard error of the process in the file `log`.
fn logged(
    role: &'static str,
    scratch: &Scratch,
    options: &SessionOptions,
    check: impl FnOnce(Result<Sftp, Error>) + Send + 'static,
    check_async: impl AsyncFnOnce(Result<driver::Sftp, Error>) + Send + 'static,
) {
    let start = || {
        let mut command = peer(&[role]);
        command.current_dir(scratch.path());
        let file = std::fs::File::create(scratch.path().join("log")).unwrap();
        (command, file, options.clone())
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
    let mut whole = vec![b'x'; 500_000];
    whole.extend_from_slice(b"\r\nfinal\r\n");
    assert!(std::fs::read(path).unwrap() == whole);
}

/// Exit code 7 and no message, before any time limit: the clock stands still.
fn failed_without_words(error: &Error) {
    let Error::Connect(failure) = error else {
        panic!("{error}");
    };
    assert!(failure.message.is_empty(), "{}", failure.message);
    assert_eq!(failure.exit_code, Some(7));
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
    let (log, same) = (scratch.path().join("log"), scratch.path().join("log"));
    logged(
        "flood",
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
    let (log, same) = (scratch.path().join("log"), scratch.path().join("log"));
    let missing = || RemotePath::new("/missing").unwrap();
    logged(
        "chatty",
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
    fn check(directory: &std::path::Path, result: Result<(), Error>) {
        failed_without_words(&result.unwrap_err());
        let log = || std::fs::read_to_string(directory.join("log")).unwrap();
        assert_eq!(log(), "went wrong\n");
        std::fs::write(directory.join("go"), "").unwrap();
        let started = Instant::now();
        while log() != "went wrong\nlate\n" {
            assert!(started.elapsed() < Duration::from_secs(15), "{}", log());
            std::thread::sleep(PAUSE);
        }
        std::fs::remove_file(directory.join("go")).unwrap();
    }
    let scratch = Scratch::new("sftp-log");
    let (directory, same) = (scratch.path().to_owned(), scratch.path().to_owned());
    logged(
        "bequeath",
        &scratch,
        &still(),
        move |result| check(&directory, result.map(drop)),
        async move |result| check(&same, result.map(drop)),
    );
}

/// A session that is over while a descendant of its process lives on and holds
/// the pipes, as one that a `ProxyCommand` started does.
struct Orphan {
    scratch: Scratch,
    started: Instant,
}

impl Orphan {
    fn new() -> Self {
        Self {
            scratch: Scratch::new("sftp-orphan"),
            started: Instant::now(),
        }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.scratch.path().join(name)
    }
    fn command(&self) -> Command {
        let mut command = peer(&["parent"]);
        command.current_dir(self.scratch.path());
        command
    }
    /// Only the descendant answers, so a session that comes about shows that it
    /// has the pipes. It answers nothing more. The idle timeout counts from the
    /// first message on, so both processes have to start within it.
    fn options() -> SessionOptions {
        SessionOptions {
            idle_timeout: limit(Duration::from_secs(3)),
            ..patient()
        }
    }
    /// The session has given up: let the descendant look.
    fn release(&self) {
        std::fs::write(self.path("go"), "").unwrap();
    }
    fn judged(&self) -> bool {
        assert!(
            self.started.elapsed() < Duration::from_secs(30),
            "the descendant never looked"
        );
        let Ok(verdict) = std::fs::read_to_string(self.path("verdict")) else {
            return false;
        };
        assert_eq!(verdict, "closed");
        true
    }
}

const PAUSE: Duration = Duration::from_millis(20);

#[test]
fn stderr_is_let_go_while_a_descendant_holds_it() {
    let orphan = Orphan::new();
    let mut sftp = Sftp::from_command(orphan.command(), Orphan::options()).unwrap();
    let error = sftp.stat(RemotePath::new("/").unwrap()).unwrap_err();
    assert!(matches!(error, Error::TimedOut { .. }), "{error}");
    orphan.release();
    while !orphan.judged() {
        std::thread::sleep(PAUSE);
    }
    // The time limit alone has to do it, not the drop.
    drop(sftp);
}

#[test]
fn stderr_is_let_go_while_a_descendant_holds_it_on_tokio() {
    let orphan = Orphan::new();
    // All of it inside the runtime: one that is not driven never drops the
    // cancelled task, and one that is shut down drops any.
    run(async {
        let mut sftp = driver::Sftp::from_command(orphan.command(), Orphan::options())
            .await
            .unwrap();
        let error = sftp.stat(RemotePath::new("/").unwrap()).await.unwrap_err();
        assert!(matches!(error, Error::TimedOut { .. }), "{error}");
        orphan.release();
        while !orphan.judged() {
            tokio::time::sleep(PAUSE).await;
        }
        drop(sftp);
    });
}
