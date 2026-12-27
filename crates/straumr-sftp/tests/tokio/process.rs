use super::*;

#[test]
fn a_process_that_fails_says_why() {
    run(async {
        let mut command = straumr_test_support::require_peer("sh");
        command.args(["-c", "echo went wrong >&2; exit 7"]);
        match Sftp::from_command(command, quick()).await.unwrap_err() {
            Error::Connect(failure) => {
                assert_eq!(failure.message, "went wrong");
                assert!(failure.exit_code == Some(7));
            }
            error => panic!("{error}"),
        }
    });
}

/// The process ID is there before anything is read, and the verdict when the process
/// has ended.
#[cfg(unix)]
#[test]
fn only_the_process_started_here_says_how_the_login_went() {
    use std::os::unix::fs::PermissionsExt;
    run(async {
        let dir = Scratch::new();
        let program = dir.path("ssh");
        for (pid, refused) in [("$$", true), ("1$$", false)] {
            let line =
                format!("sshconnect2.c:userauth():1 (pid={pid}): u@h: Permission denied (x).");
            fs::write(
                &program,
                format!("#!/bin/sh\necho \"{line}\" >&2\nexit 255\n"),
            )
            .unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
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
        let mut command = straumr_test_support::require_peer("sh");
        // Speaks SFTP, then closes its output and stays.
        command
            .args([
                "-c",
                "echo $$ > \"$1\"; printf '\\0\\0\\0\\5\\2\\0\\0\\0\\3'; exec sleep 30 >&-",
                "sh",
            ])
            .arg(dir.path("pid"));
        let mut sftp = Sftp::from_command(command, quick()).await.unwrap();
        let pid = fs::read_to_string(dir.path("pid")).unwrap();
        let pid = rustix::process::Pid::from_raw(pid.trim().parse().unwrap()).unwrap();
        // A process that has ended can still be asked for until it is reaped.
        let alive = || match rustix::process::test_kill_process(pid) {
            Ok(()) => true,
            Err(rustix::io::Errno::SRCH) => false,
            Err(error) => panic!("{error}"),
        };
        assert!(alive());
        let stat = tokio::time::timeout(Duration::from_millis(200), sftp.stat(common::remote("/")));
        assert!(stat.await.is_err(), "still waiting for the process to end");
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if !alive() {
                break;
            }
        }
        assert!(!alive(), "neither killed nor reaped");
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
    run(async {
        let scratch = Scratch::new();
        let marker = scratch.path("stderr-probe");
        let command = common::inherited_pipe_command(&marker, 2);
        let started = Instant::now();
        let error = Sftp::from_command(
            command,
            SessionOptions {
                last_words_timeout: straumr_sftp::SessionTimeout::new(Duration::from_millis(100))
                    .unwrap(),
                ..quick()
            },
        )
        .await
        .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(matches!(error, Error::Connect(failure) if failure.message == "final"));
        loop {
            let status = fs::read_to_string(&marker).unwrap_or_default();
            if !status.is_empty() {
                assert_eq!(status, "closed");
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "stderr probe did not run"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
}

/// As the test of the same name in `interop.rs`.
#[test]
fn the_file_for_stderr_is_not_kept() {
    let (scratch, mut stderr, command, file) = common::closes_stderr();
    let marker = scratch.path("closed");
    let seen = std::thread::spawn(move || {
        assert_eq!(io::Read::read(&mut stderr, &mut [0]).unwrap(), 0);
        fs::write(marker, "").unwrap();
    });
    run(async {
        let sftp = Sftp::from_command_with_stderr(command, file, quick()).await;
        sftp.unwrap().close().await.unwrap();
    });
    seen.join().unwrap();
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
    let (done, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        run(last_words_inline());
        done.send(()).unwrap();
    });
    ended
        .recv_timeout(straumr_test_support::patience())
        .expect("a deadlock, or a failure said above");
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
    let started = Instant::now();
    while !clock.waits(Duration::from_secs(2)) {
        assert!(
            started.elapsed() < straumr_test_support::patience(),
            "no last words"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    fs::write(&marker, "").unwrap();
    let result = tokio::time::timeout(straumr_test_support::patience(), result).await;
    match result.expect("woken by the end of stderr").unwrap() {
        Err(Error::Closed(failure)) => {
            assert_eq!(
                (&*failure.message.to_string_lossy(), failure.exit_code),
                ("bye", Some(7))
            );
        }
        other => panic!("{other:?}"),
    }
}
