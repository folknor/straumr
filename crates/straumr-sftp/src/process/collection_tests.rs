//! Observe the collector belonging to this session, even on a busy runtime.
use crate::client::Error;
use crate::model::TimeoutKind;
use crate::settings::SessionOptions;
use crate::tokio::Sftp;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering::Acquire},
};
use straumr_test_support::HandClock;
use straumr_test_wait::{eventually_async, when_woken};

thread_local! {
    pub(super) static NEXT: std::cell::Cell<Option<Arc<AtomicBool>>> = const { std::cell::Cell::new(None) };
}

fn observe() -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    NEXT.set(Some(std::sync::Arc::clone(&flag)));
    flag
}

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            straumr_test_wait::woken_within(straumr_test_wait::patience(), future)
                .await
                .expect("the test hangs")
        })
}

/// What a process had said by the end of the time is in the error, for both
/// drivers, and nothing more is waited for.
#[test]
fn a_timeout_has_what_was_said_by_then() {
    for blocking in [true, false] {
        let clock = HandClock::new();
        let collected = observe();
        let options = SessionOptions {
            clock: Some(clock.handle()),
            ..SessionOptions::default()
        };
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(options.connect_timeout.get()),
            move || collected.load(Acquire),
        );
        let mut command = straumr_test_base::HostTool::Sh.command();
        command.args(["-c", "echo waiting for the token >&2; exec sleep 30 2>&-"]);
        let error = if blocking {
            crate::Sftp::from_command(command, options).unwrap_err()
        } else {
            run(Sftp::from_command(command, options)).unwrap_err()
        };
        let shown = error.to_string();
        let Error::TimedOut { limit, failure } = error else {
            panic!("{error}");
        };
        assert_eq!(limit.kind(), TimeoutKind::Connect);
        assert!(limit.duration().is_some());
        assert_eq!(failure.message(), "waiting for the token");
        assert_eq!(failure.exit_code(), None);
        assert!(shown.contains("waiting for the token"), "{shown}");
    }
}

/// What the process has said is not lost with the future that waited for more.
#[test]
fn last_words_that_nobody_waits_for_are_kept() {
    run(async {
        let clock = HandClock::new();
        let collected = observe();
        let options = SessionOptions {
            clock: Some(clock.handle()),
            ..SessionOptions::default()
        };
        let limit = options.last_words_timeout.get();
        let mut command = straumr_test_base::HostTool::Sh.command();
        command.args(["-c", "dd bs=1 count=9 >/dev/null 2>&1; cat \"$1\"; echo no more space >&2; exec sleep 30 >&- 2>&-", "sh"]);
        let dir = straumr_test_base::Scratch::new("sftp-collection");
        let opening = dir.path().join("version");
        std::fs::write(&opening, crate::driver::VERSION).unwrap();
        command.arg(opening);
        let mut sftp = Sftp::from_command(command, options).await.unwrap();
        let path = crate::model::RemotePath::new("/s").unwrap();
        let waited_for = eventually_async("stderr collected and process wait armed", async || {
            clock.waiting(straumr_test_support::Wait::One(limit)) && collected.load(Acquire)
        });
        tokio::select! {
            // By its own wakes, and not whenever the other one looks.
            result = when_woken(sftp.stat(path.clone())) => panic!("{result:?}"),
            () = waited_for => {}
        }
        let result = sftp.stat(path.clone()).await;
        let Err(Error::Closed(failure)) = result else {
            panic!("{result:?}");
        };
        assert_eq!(failure.message(), "no more space");
    });
}
