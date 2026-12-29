use super::*;

/// The reader has run ahead to the end, and left bytes that answer nothing.
#[test]
fn what_came_before_a_known_end_is_looked_at() {
    use crate::driver::VERSION;
    for (rest, broken, mute) in [
        (VERSION, true, false),
        (VERSION, true, true),
        (&[0], false, false),
        (&[], false, false),
    ] {
        let mut session = Session::new();
        session.take_output();
        assert!(session.receive_input(VERSION).is_ok());
        let mut pipes = Pipes::new(Arc::new(SystemClock), next_id());
        pipes.shared.lock().received = rest.to_vec();
        assert!(pipes.take_end(&mut session).is_none());
        pipes.shared.lock().read_ended = true;
        pipes.shared.lock().write_failed = mute;
        let end = pipes.take_end(&mut session);
        assert!(match end {
            Some(TransportEnd::Session(_)) => broken,
            Some(TransportEnd::Ended) => !broken,
            None => false,
        });
    }
}

/// Blocks in every call but a first read, and when it is dropped, until the
/// other end of `free` is gone.
struct Stuck {
    first: &'static [u8],
    blocked: mpsc::Sender<()>,
    free: mpsc::Receiver<()>,
}

impl Stuck {
    fn block(&self) {
        // Nobody may be listening any more.
        let _heard = self.blocked.send(());
        assert!(self.free.recv().is_err());
    }
}

impl Read for Stuck {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.first.is_empty() {
            self.block();
        }
        self.first.read(buf)
    }
}

impl Write for Stuck {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        self.block();
        Err(io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Stuck {
    fn drop(&mut self) {
        assert!(self.free.recv().is_err());
    }
}

struct Ends {
    read: Stuck,
    write: Stuck,
    /// Hears of each call that blocks, until both are gone.
    blocked: mpsc::Receiver<()>,
    interrupt: Interrupt,
    called: mpsc::Receiver<()>,
}

/// Only a call of `interrupt` lets go of the two. That it is dropped does not.
fn ends() -> Ends {
    let (one, first) = mpsc::channel::<()>();
    let (two, second) = mpsc::channel::<()>();
    let (call, called) = mpsc::channel();
    let (blocks, blocked) = mpsc::channel();
    let held = std::mem::ManuallyDrop::new((one, two));
    let interrupt = move || {
        call.send(()).unwrap();
        drop(std::mem::ManuallyDrop::into_inner(held));
    };
    Ends {
        read: Stuck {
            // The server's opening message.
            first: crate::driver::VERSION,
            blocked: blocks.clone(),
            free: first,
        },
        write: Stuck {
            first: &[],
            blocked: blocks,
            free: second,
        },
        blocked,
        interrupt: Box::new(interrupt),
        called,
    }
}

#[test]
fn the_interrupt_is_called_however_few_threads_there_are_left() {
    for refused in [READ_THREAD, WRITE_THREAD] {
        watched(move || {
            faults::refuse(refused);
            let ends = ends();
            let (result, events) = straumr_test_support::observed(|| {
                Sftp::from_io(
                    ends.read,
                    ends.write,
                    Some(ends.interrupt),
                    SessionOptions::default(),
                )
            });
            let id = result.as_ref().unwrap_err().session().unwrap();
            let ended: Vec<_> = events
                .iter()
                .filter_map(|e| match e {
                    straumr_diagnostics::Event::SftpEnded { session, reason } => {
                        Some((*session, *reason))
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(ended, [(id, straumr_diagnostics::SftpEnd::Local)]);
            assert!(
                matches!(&result, Err(Error::WorkerSpawn { role, .. }) if role.name() == refused),
                "{result:?}"
            );
            ends.called.recv().unwrap();
            assert!(ends.called.recv().is_err(), "called once");
            assert!(ends.blocked.recv().is_err(), "never used");
            assert_eq!(faults::asked()[0], INTERRUPT_THREAD);
        });
    }
    // Both threads are blocked when the session ends.
    watched(|| {
        let ends = ends();
        let options = SessionOptions::default();
        let sftp = Sftp::from_io(ends.read, ends.write, Some(ends.interrupt), options).unwrap();
        assert_eq!(
            faults::asked(),
            [INTERRUPT_THREAD, READ_THREAD, WRITE_THREAD]
        );
        ends.blocked.recv().unwrap();
        ends.blocked.recv().unwrap();
        faults::refuse("");
        drop(sftp);
        ends.called.recv().unwrap();
        assert!(ends.blocked.recv().is_err(), "both are gone");
        assert_eq!(faults::asked(), [""; 0], "the end starts none");
    });
}

#[test]
fn nothing_is_used_if_the_interrupt_has_no_thread() {
    watched(|| {
        faults::refuse(INTERRUPT_THREAD);
        let (sender, called) = mpsc::channel::<()>();
        let interrupt = Box::new(move || sender.send(()).unwrap());
        let result = Sftp::from_io(
            io::empty(),
            io::sink(),
            Some(interrupt),
            SessionOptions::default(),
        );
        assert!(
            matches!(&result, Err(Error::WorkerSpawn { role, .. }) if role.name() == INTERRUPT_THREAD),
            "{result:?}"
        );
        assert!(called.recv().is_err(), "dropped and not called");
        assert_eq!(faults::asked(), [INTERRUPT_THREAD]);
    });
}

/// The interrupt can hang for ever, and only its own thread does.
#[test]
fn nobody_waits_for_the_interrupt() {
    watched(|| {
        let (_open, never) = mpsc::channel::<()>();
        let (call, called) = mpsc::channel();
        let interrupt = Box::new(move || {
            call.send(()).unwrap();
            assert!(never.recv().is_err());
        });
        let (read, _far) = io::pipe().unwrap();
        let clock = straumr_test_support::HandClock::new();
        let options = SessionOptions {
            clock: Some(clock.handle()),
            ..SessionOptions::default()
        };
        clock.run_out(options.connect_timeout.get(), || true);
        let result = Sftp::from_io(read, io::sink(), Some(interrupt), options);
        assert!(matches!(result, Err(Error::TimedOut { .. })), "{result:?}");
        called.recv().unwrap();
    });
}

/// An interruption is no reason to call again once the session is over.
#[test]
fn an_interrupted_call_is_not_repeated_after_the_end() {
    let shared = Shared::default();
    let mut calls = 0;
    let read = shared.attempt(
        |state| state.stop,
        || {
            calls += 1;
            if calls == 3 {
                shared.lock().stop = true;
            }
            Err::<(), _>(io::ErrorKind::Interrupted.into())
        },
    );
    assert!(read.is_none());
    assert_eq!(calls, 3);
}

/// The first worker can be preempted before taking the lock.
#[test]
fn pipe_failures_count_in_observation_order() {
    let mut pipes = Pipes::new(Arc::new(SystemClock), next_id());
    let read = PipeFailure::untold(PipeOp::ReadOutput, io::ErrorKind::ConnectionReset.into());
    let write = PipeFailure::untold(PipeOp::WriteInput, io::ErrorKind::BrokenPipe.into());
    pipes.shared.fail(Some(write), |_| {});
    pipes.shared.fail(Some(read), |_| {});
    let first = pipes.known_failure().io.unwrap();
    assert_eq!(first.operation, PipeOp::ReadOutput);
    assert_eq!(first.source.kind(), io::ErrorKind::ConnectionReset);
}

#[test]
fn a_failed_write_is_known_before_its_observer_runs() {
    use std::cell::Cell;
    use std::rc::Rc;

    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            unreachable!()
        }
    }

    let shared = Arc::new(Shared::default());
    shared.lock().outgoing.push(1);
    let seen = Rc::new(Cell::new(false));
    let (pipes, observed) = (Arc::clone(&shared), Rc::clone(&seen));
    straumr_test_support::observe(
        move |_| {
            let state = pipes.state.try_lock().expect("observer runs unlocked");
            observed.set(state.write_failed && state.writing == 0 && state.failure.is_some());
        },
        || shared.write_loop(Broken, None),
    );
    assert!(seen.get());
}

#[test]
fn a_full_receive_buffer_does_not_delay_the_end_of_input() {
    watched(|| {
        let shared = Shared::default();
        shared.lock().received.resize(RECEIVE_BUFFER, 1);
        shared.read_loop(io::empty());
        let state = shared.lock();
        assert!(state.read_ended);
        assert_eq!(state.received.len(), RECEIVE_BUFFER);
    });
}

#[test]
fn settings_worker_buffers() {
    watched(|| {
        let shared = Shared::default();
        shared.lock().received.resize(RECEIVE_BUFFER - 1, 1);
        shared.read_loop(&[2u8; 7][..]);
        assert_eq!(shared.lock().received.len(), RECEIVE_BUFFER + 6);

        struct Held<'a>(&'a Shared);
        impl Write for Held<'_> {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                let mut state = self.0.lock();
                assert!(state.outgoing.is_empty());
                assert_eq!(state.writing, data.len());
                state.outgoing.resize(SEND_BUFFER, 2);
                state.stop = true;
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        shared.lock().outgoing.resize(SEND_BUFFER, 1);
        shared.write_loop(Held(&shared), None);
        assert_eq!(shared.lock().outgoing.len(), SEND_BUFFER);
    });
}
