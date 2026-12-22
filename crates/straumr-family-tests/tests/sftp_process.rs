//! Both drivers of straumr-sftp over a process, on every platform. The crate's
//! own process tests need a Unix shell or an OpenSSH server, so they say nothing
//! about Windows, where each driver watches stderr in a way of its own. The
//! process is `src/bin/sftp_peer.rs`, which a published crate could not carry.

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use straumr_sftp::{Error, RemotePath, SessionOptions, SessionTimeout, Sftp, tokio as driver};
use straumr_test_support::Scratch;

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
