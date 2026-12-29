use super::*;

#[test]
fn a_process_that_fails_says_why() {
    run(async {
        common::check_failure(
            Sftp::from_command(common::failure_command(), quick())
                .await
                .unwrap_err(),
        );
    });
}

/// The process ID is there before anything is read, and the verdict when the process
/// has ended.
#[cfg(unix)]
#[test]
fn only_the_process_started_here_says_how_the_login_went() {
    run(async {
        let dir = Scratch::new();
        for (pid, refused) in [("$$", true), ("1$$", false)] {
            let line =
                format!("sshconnect2.c:userauth():1 (pid={pid}): u@h: Permission denied (x).");
            let program = dir.path(&format!("ssh-{refused}"));
            common::script(
                &program,
                &format!("#!/bin/sh\necho \"{line}\" >&2\nexit 255\n"),
            );
            let config = straumr_sftp::SshConfig::new("h.invalid").program(&program);
            let error = Sftp::connect_with(&config, quick()).await.unwrap_err();
            match error {
                Error::Authentication(failure) if refused => {
                    assert_eq!(failure.message, "u@h: Permission denied (x).");
                }
                Error::Connect(_) if !refused => {}
                error => panic!("{pid}: {error}"),
            }
        }
    });
}

#[test]
fn the_process_is_killed_even_if_its_last_words_are_not_awaited() {
    run(async {
        let dir = Scratch::new();
        let command = common::process(
            "echo $$ > \"$1\"; take 1 >/dev/null; exec sleep 30 >&-",
            &dir.path("pid"),
        );
        let clock = HandClock::new();
        let options = on(&clock);
        let last = options.last_words_timeout.get();
        let mut sftp = Sftp::from_command(command, options).await.unwrap();
        eventually_async("the child PID", async || {
            fs::read_to_string(dir.path("pid")).is_ok_and(|s| s.ends_with('\n'))
        })
        .await;
        let pid = fs::read_to_string(dir.path("pid")).unwrap();
        let pid = rustix::process::Pid::from_raw(pid.trim().parse().unwrap()).unwrap();
        // A process that has ended can still be asked for until it is reaped.
        let alive = || match rustix::process::test_kill_process(pid) {
            Ok(()) => true,
            Err(rustix::io::Errno::SRCH) => false,
            Err(error) => panic!("{error}"),
        };
        assert!(alive());
        tokio::select! {
            result = straumr_test_support::when_woken(sftp.stat(common::remote("/"))) => panic!("{result:?}"),
            () = eventually_async("the last words wait", async || clock.waits(last)) => {}
        }
        eventually_async("the process to be killed and reaped", async || !alive()).await;
        // Nobody has been told yet that the session has ended.
        assert!(matches!(
            sftp.stat(common::remote("/")).await,
            Err(Error::Closed(_))
        ));
        assert!(matches!(
            sftp.stat(common::remote("/")).await,
            Err(Error::Disconnected)
        ));
    });
}

#[test]
fn inherited_stderr_does_not_delay_process_failure() {
    common::inherited_stderr(|command, options| {
        run(async { Sftp::from_command(command, options).await.unwrap_err() })
    });
}

/// As the test of the same name in `interop.rs`.
#[test]
fn the_file_for_stderr_is_not_kept() {
    let (scratch, mut stderr, command, file) = common::closes_stderr();
    let marker = scratch.path("closed");
    let _seen = common::Peer::start(move || {
        assert_eq!(io::Read::read(&mut stderr, &mut [0])?, 0);
        fs::write(marker, "")
    });
    run(async {
        let sftp = Sftp::from_command_with_stderr(command, file, quick()).await;
        sftp.unwrap().close().await.unwrap();
    });
}

/// An executor that polls its one task inside `wake`.
struct Inline {
    task: std::sync::Mutex<Option<Pin<Box<dyn Future<Output = ()> + Send>>>>,
    woken: std::sync::atomic::AtomicBool,
}

impl std::task::Wake for Inline {
    fn wake(self: Arc<Self>) {
        self.woken.store(true, Ordering::SeqCst);
        let waker = Waker::from(Arc::clone(&self));
        // Asked again after the lock is gone: a wake that found it taken left
        // its poll to whoever had it.
        while self.woken.load(Ordering::SeqCst) {
            let Ok(mut task) = self.task.try_lock() else {
                return;
            };
            while self.woken.swap(false, Ordering::SeqCst) {
                if let Some(running) = &mut *task
                    && running
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_ready()
                {
                    *task = None;
                }
            }
        }
    }
}

#[test]
fn an_executor_that_polls_while_it_is_woken_gets_the_last_words() {
    // What this looks for can stop the thread of the runtime for good.
    straumr_test_support::watched(straumr_test_support::patience(), || {
        run(last_words_inline());
    });
}

async fn last_words_inline() {
    let dir = Scratch::new();
    let marker = dir.path("marker");
    // The end of stderr completes the last words, once the marker is there. It
    // goes only when it is asked something: until then there is a session.
    let rest = "take 1 >/dev/null; exec >&-; \
            (n=0; while [ ! -e \"$1\" ] && [ $n -lt 1000 ]; do sleep 0.01; n=$((n+1)); done; \
            echo bye >&2) & exit 7";
    let command = common::process(rest, &marker);
    // On a clock that stands still, so that time cannot end the wait.
    let clock = HandClock::new();
    let mut sftp = Sftp::from_command(command, on(&clock)).await.unwrap();
    let (send, result) = tokio::sync::oneshot::channel();
    let task = Arc::new(Inline {
        task: std::sync::Mutex::new(Some(Box::pin(async move {
            let _sent = send.send(sftp.stat(common::remote("/a")).await);
        }))),
        woken: std::sync::atomic::AtomicBool::new(false),
    });
    Waker::from(task).wake();
    eventually_async("the wait for the last words", async || {
        clock.waits(Duration::from_secs(2))
    })
    .await;
    fs::write(&marker, "").unwrap();
    let result = straumr_test_support::woken_within(straumr_test_support::patience(), result).await;
    match result.expect("woken by the end of stderr").unwrap() {
        Err(Error::Closed(failure)) => {
            assert_eq!(
                (&*failure.message.to_string_lossy(), failure.exit_code()),
                ("bye", Some(7))
            );
        }
        other => panic!("{other:?}"),
    }
}
