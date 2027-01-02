use super::*;
use crate::driver::opened;
use std::fs::File;
use std::process::Command;
use std::thread;

/// Without the thread for it the process is not even started, and with it
/// one that ends late is reaped, whatever the system refuses by then.
#[test]
fn a_process_is_reaped_without_another_thread() {
    watch_driver(reaped_without_another_thread);
}

fn reaped_without_another_thread() {
    let scratch = straumr_test_base::Scratch::new("sftp-reap");
    for name in [STDERR_THREAD, READ_THREAD, WRITE_THREAD] {
        faults::refuse(name);
        // This program is missing, which nobody finds out.
        let result = Sftp::from_command(
            Command::new(scratch.path().join("missing")),
            SessionOptions::default(),
        );
        assert!(
            matches!(&result, Err(Error::WorkerSpawn { role, .. }) if role.name() == name),
            "{result:?}"
        );
    }
    faults::refuse("none");

    // Collected, left to a file, and stopped before the pipe was handed over.
    for (piped, given) in [(true, true), (false, false), (true, false)] {
        let tail = Arc::new(KnownLock::new(ProcessRecord::new(
            crate::session::next_id(),
            if piped {
                crate::process::Stderr::Collect(None)
            } else {
                crate::process::Stderr::Redirected
            },
        )));
        let mut pipes = Pipes::new(BlockingClock::system(), opened().1);
        let collector = piped.then(|| pipes.start_collector(&tail).unwrap());
        let file = (!piped).then(|| File::create(scratch.path().join("log")).unwrap());
        let mut command = straumr_test_base::HostTool::Sleep.command();
        command.arg("30");
        crate::process::prepare_process(&mut command, file);
        let (child, _streams) = crate::process::reaper()
            .unwrap()
            .spawn(
                &mut command,
                straumr_host::process::ProcessOwner::SftpSession(pipes.shared.session),
                None,
            )
            .unwrap();
        let pid = rustix::process::Pid::from_raw(child.id().0.cast_signed()).unwrap();
        let (wake, writer) = io::pipe().unwrap();
        pipes.wake = Some(writer);
        // Open until the process is reaped, as a descendant can hold it.
        let (stderr, _held) = io::pipe().unwrap();
        if let Some(collector) = collector.filter(|_| given) {
            let stderr = std::os::fd::OwnedFd::from(stderr).into();
            let stderr = ChildPipe::new(stderr, &Arc::new(wake)).unwrap();
            give(&collector, stderr).unwrap();
        }
        pipes.process = Some(Process {
            child,
            stderr: tail,
        });
        faults::asked();
        assert!(pipes.stop().is_none());
        assert_eq!(faults::asked(), [""; 0]);
        // A process that has ended can still be asked for until it is reaped.
        straumr_test_wait::eventually("the process to be reaped", || {
            rustix::process::test_kill_process(pid) == Err(rustix::io::Errno::SRCH)
        });
    }
}

/// The far ends stay open, as a descendant of the process can keep them.
#[test]
fn a_stop_ends_every_wait_on_a_pipe_that_stays_open() {
    let (near_reader, mut far_writer) = io::pipe().unwrap();
    let (far_reader, near_writer) = io::pipe().unwrap();
    let (wake, stop) = io::pipe().unwrap();
    let wake = Arc::new(wake);
    let mut reader = ChildPipe::new(near_reader, &wake).unwrap();
    let mut writer = ChildPipe::new(near_writer, &wake).unwrap();
    far_writer.write_all(b"x").unwrap();
    assert_eq!(reader.read_pipe(&mut [0; 4]).unwrap(), 1);
    let reading = thread::spawn(move || reader.read_pipe(&mut [0; 4]));
    let writing = thread::spawn(move || {
        loop {
            match writer.write_pipe(&[0; 4096]) {
                Ok(count) => assert_ne!(count, 0),
                Err(error) => return error.kind(),
            }
        }
    });
    drop(stop);
    assert_eq!(reading.join().unwrap().unwrap(), 0);
    assert_eq!(writing.join().unwrap(), io::ErrorKind::Interrupted);
    drop((far_reader, far_writer));
}

/// The process, which ends with its input, and the thread that reads what it says from
/// `stderr`, without a session.
fn pipes_of(
    stderr: Option<std::os::fd::OwnedFd>,
) -> (Pipes, io::PipeReader, std::process::ChildStdin) {
    let tail = Arc::new(KnownLock::new(ProcessRecord::new(
        crate::session::next_id(),
        if stderr.is_some() {
            crate::process::Stderr::Collect(None)
        } else {
            crate::process::Stderr::Redirected
        },
    )));
    let mut pipes = Pipes::new(BlockingClock::system(), opened().1);
    let (wake, writer) = io::pipe().unwrap();
    pipes.wake = Some(writer);
    if let Some(stderr) = stderr {
        let stderr = ChildPipe::new(stderr.into(), &Arc::new(wake.try_clone().unwrap())).unwrap();
        give(&pipes.start_collector(&tail).unwrap(), stderr).unwrap();
    }
    let mut command = straumr_test_base::HostTool::Cat.command();
    command.stdin(std::process::Stdio::piped());
    let (child, streams) = crate::process::reaper()
        .unwrap()
        .spawn(
            &mut command,
            straumr_host::process::ProcessOwner::SftpSession(pipes.shared.session),
            None,
        )
        .unwrap();
    pipes.process = Some(Process {
        child,
        stderr: tail,
    });
    (pipes, wake, streams.stdin.unwrap())
}

/// Drops `held` long after the caller has begun to wait. Asking by pauses it would look about
/// eight times until then.
fn drop_later<T: Send + 'static>(held: T) {
    thread::spawn(move || {
        #[expect(
            clippy::disallowed_methods,
            reason = "an end that is asked for shows by the number of looks in a time"
        )]
        thread::sleep(Duration::from_millis(200));
        drop(held);
    });
}

/// How often it looks at the process until it is `enough`, if `held` goes after the first look.
fn looks<T: Send + 'static>(pipes: &mut Pipes, held: T, enough: crate::process::WaitFor) -> usize {
    let (looks, held) = (std::cell::Cell::new(0), std::cell::Cell::new(Some(held)));
    assert!(matches!(
        pipes.wait_for_process(Deadline::Never, |_| {
            looks.set(looks.get() + 1);
            if let Some(held) = held.take() {
                drop_later(held);
            }
            enough
        }),
        Wait::Done
    ));
    looks.get()
}

/// The writer has nothing to write and goes on to wait for the end of the process.
#[cfg(target_os = "linux")]
fn end_of_input(pipes: &Pipes, wake: io::PipeReader) {
    straumr_test_base::require_process_descriptors();
    let (_, writer) = pipes.start_io::<io::Empty, io::Sink>().unwrap();
    let process = pipes.process.as_ref().unwrap().child.id();
    let wake = Arc::new(wake);
    pipes.shared.lock().close(&mut opened().0.link());
    give(&writer, (io::sink(), Some(ProcessEnd { process, wake }))).unwrap();
    straumr_test_wait::eventually("the writer to wait", || pipes.shared.lock().end_is_told());
}

#[cfg(target_os = "linux")]
fn gives_up(pipes: &Pipes) {
    straumr_test_wait::eventually("the writer to go", || !pipes.shared.lock().end_is_told());
}

#[cfg(target_os = "linux")]
#[test]
fn an_end_that_is_told_is_not_asked_for() {
    watch_driver(|| {
        let (mut pipes, wake, input) = pipes_of(None);
        end_of_input(&pipes, wake);

        // At first, and when it is told.
        assert_eq!(looks(&mut pipes, input, crate::process::WaitFor::Exit), 2);
        gives_up(&pipes);
    });
}

/// The process goes on, as one that nobody can kill would.
#[cfg(target_os = "linux")]
#[test]
fn a_stop_ends_the_wait_for_a_process() {
    watch_driver(|| {
        let (mut pipes, wake, _input) = pipes_of(None);
        end_of_input(&pipes, wake);
        drop(pipes.wake.take());
        gives_up(&pipes);
        assert!(!pipes.process.as_mut().unwrap().observe().has_ended());
    });
}

#[cfg(target_os = "linux")]
#[test]
fn the_writer_of_a_session_goes_on_to_wait_for_the_process() {
    straumr_test_base::require_process_descriptors();
    watch_driver(|| {
        let mut command = straumr_test_base::HostTool::Sh.command();
        // The version packet in answer to INIT, since one before that is refused, and nothing
        // else for as long as it takes.
        let version = r"dd bs=1 count=9 >/dev/null 2>&1
            printf '\000\000\000\005\002\000\000\000\003'; exec sleep 30";
        command.args(["-c", version]);
        let sftp = Sftp::from_command(command, SessionOptions::default()).unwrap();
        let shared = Arc::clone(
            &sftp
                .client
                .transport()
                .downcast_ref::<Pipes>()
                .unwrap()
                .shared,
        );
        shared.lock().close(&mut opened().0.link());
        shared.changed.notify_all();
        straumr_test_wait::eventually("the writer to wait", || shared.lock().end_is_told());
        drop(sftp);
        straumr_test_wait::eventually("the writer to go", || !shared.lock().end_is_told());
    });
}

/// A descendant can keep standard error open. Nothing else is missing then, and its end is told.
#[test]
fn the_last_words_of_a_process_that_has_ended_are_not_asked_for() {
    watch_driver(|| {
        let (stderr, mut held) = io::pipe().unwrap();
        let (mut pipes, _wake, input) = pipes_of(Some(stderr.into()));
        drop(input);
        assert!(matches!(
            pipes.wait_for_process(Deadline::Never, |_| crate::process::WaitFor::Exit),
            Wait::Done
        ));
        held.write_all(b"the end").unwrap();
        assert_eq!(
            looks(&mut pipes, held, crate::process::WaitFor::Complete),
            2
        );
        assert_eq!(pipes.known_failure().message(), "the end");
    });
}

#[test]
fn an_earlier_stderr_error_survives_a_broken_input_pipe() {
    let (reader, _held) = io::pipe().unwrap();
    let (mut pipes, _wake, _input) = pipes_of(Some(reader.into()));
    let process = pipes.process.as_ref().unwrap();
    assert_eq!(
        crate::process::record(&process.stderr, &[], Err(io::ErrorKind::Other.into()),),
        straumr_host::process::output::CollectionStep::Stop
    );
    let write = PipeFailure::untold(PipeOp::WriteInput, io::ErrorKind::BrokenPipe.into());
    pipes.shared.fail(Some(write), |_| {});
    let report = pipes.known_failure();
    let first = report.io().unwrap();
    assert_eq!(first.operation, PipeOp::ReadStderr);
}

#[test]
fn lost_workers_publish_failure_and_preserve_possible_bytes() {
    struct Broken(bool);
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("read")
        }
    }
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("write")
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Drop for Broken {
        fn drop(&mut self) {
            if self.0 {
                panic!("drop")
            }
        }
    }
    let pipes = || {
        let (session, log) = opened();
        (session, Pipes::new(BlockingClock::system(), log))
    };
    let (_, reading) = pipes();
    let shared = &reading.shared;
    shared.guarded(IoWorker::Reader, || shared.read_loop(Broken(false)));
    assert!(shared.lock().is_broken() && shared.lock().has_news());
    for destructor in [false, true] {
        let (mut session, writing) = pipes();
        let shared = &writing.shared;
        let path = crate::model::RemotePath::new("p").unwrap();
        let ticket = (!destructor).then(|| {
            session
                .request(crate::session::calls::remove(&path))
                .unwrap()
        });
        let before = shared.lock().written();
        shared.lock().close(&mut session.link());
        shared.guarded(IoWorker::Writer, || {
            shared.write_loop(Broken(destructor), None);
        });
        let mut state = shared.lock();
        assert!(state.has_news() && state.failure().is_some());
        assert_eq!(state.flushed(&session.link()), Flushed::Failed);
        assert_eq!(state.written(), before);
        // Whoever panics in a write may have delivered it, and nobody waits for the answer.
        assert!(state.has_ended(&mut session.link()));
        drop(state);
        if let Some(ticket) = ticket {
            assert_eq!(
                session.delivery(ticket),
                Some(crate::session::Delivery::MaybeSent)
            );
        }
    }
    let (send, receive) = mpsc::sync_channel(1);
    drop(receive);
    assert!(give(&send, ()).is_err());
}
