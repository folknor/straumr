use super::*;
use std::thread;

/// Without the thread for it the process is not even started, and with it
/// one that ends late is reaped, whatever the system refuses by then.
#[test]
fn a_process_is_reaped_without_another_thread() {
    watched(reaped_without_another_thread);
}

fn reaped_without_another_thread() {
    let scratch = straumr_test_support::Scratch::new("sftp-reap");
    for name in [STDERR_THREAD, READ_THREAD, WRITE_THREAD] {
        faults::refuse(name);
        // This program is missing, which nobody finds out.
        let result = Sftp::from_command(Command::new("/nonexistent"), SessionOptions::default());
        assert!(
            matches!(&result, Err(Error::WorkerSpawn { name: refused, .. }) if *refused == name),
            "{result:?}"
        );
    }
    faults::refuse("none");

    // Collected, left to a file, and stopped before the pipe was handed over.
    for (piped, given) in [(true, true), (false, false), (true, false)] {
        let tail = Arc::new(KnownLock::new(ProcessFailure::new(1, piped, None)));
        let mut pipes = Pipes::new(Arc::new(SystemClock), 1);
        let collector = piped.then(|| pipes.start_collector(&tail).unwrap());
        let file = (!piped).then(|| File::create(scratch.path().join("log")).unwrap());
        let mut command = straumr_test_support::require_peer("sleep");
        command.arg("30");
        crate::process::prepare_process(&mut command, file);
        let child = command.spawn().unwrap();
        let pid = rustix::process::Pid::from_child(&child);
        let (wake, writer) = io::pipe().unwrap();
        pipes.wake = Some(writer);
        // Open until the process is reaped, as a descendant can hold it.
        let (stderr, _held) = io::pipe().unwrap();
        if let Some(collector) = collector.filter(|_| given) {
            let stderr = std::os::fd::OwnedFd::from(stderr).into();
            let stderr = ChildPipe::new(stderr, &Arc::new(wake)).unwrap();
            give(&collector, stderr);
        }
        pipes.process = Some(Process {
            child,
            stderr: tail,
            reaper: crate::process::reaper().unwrap(),
        });
        faults::asked();
        assert!(pipes.stop().is_none());
        assert_eq!(faults::asked(), [""; 0]);
        // A process that has ended can still be asked for until it is reaped.
        straumr_test_support::eventually("the process to be reaped", || {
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
    assert_eq!(reader.read(&mut [0; 4]).unwrap(), 1);
    let reading = thread::spawn(move || reader.read(&mut [0; 4]));
    let writing = thread::spawn(move || {
        loop {
            match writer.write(&[0; 4096]) {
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
