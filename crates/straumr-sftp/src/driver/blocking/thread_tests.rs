use super::*;
use crate::driver::opened;
use crate::limits::{RECEIVE_BUFFER, SEND_BUFFER};
use crate::process::PipeFailure;

fn log() -> OutputLog {
    opened().1
}

fn shared() -> Shared {
    let log = log();
    Shared {
        session: log.session(),
        state: PipesLock::new(State::new(log)),
        changed: Signal::new(),
    }
}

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
        let (mut session, log) = opened();
        let mut pipes = Pipes::new(straumr_base::Shared::new(Arc::new(SystemClock)), log);
        let mut state = pipes.shared.lock();
        let arrival = state.arrival();
        state.append(rest, arrival);
        drop(state);
        assert!(pipes.take_end(&mut session.link()).is_none());
        let mut state = pipes.shared.lock();
        state.end_input();
        if mute {
            state.writer_has_failed();
        }
        drop(state);
        let end = pipes.take_end(&mut session.link());
        assert!(match end {
            Some(TransportEnd::Session(_)) => broken,
            Some(TransportEnd::Ended) => !broken,
            None => false,
        });
    }
}

/// Blocks after the opening read and write, and when dropped, until the
/// other end of `free` is gone.
struct Stuck {
    first: &'static [u8],
    init: Option<mpsc::Receiver<()>>,
    sent: Option<mpsc::Sender<()>>,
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
        if let Some(init) = self.init.take() {
            init.recv().map_err(io::Error::other)?;
        }
        if self.first.is_empty() {
            self.block();
        }
        self.first.read(buf)
    }
}

impl Write for Stuck {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.sent
            .take()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .send(())
            .map_err(io::Error::other)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.block();
        Err(io::ErrorKind::BrokenPipe.into())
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
    let (sent, init) = mpsc::channel();
    Ends {
        read: Stuck {
            // The server's opening message.
            first: crate::driver::VERSION,
            init: Some(init),
            sent: None,
            blocked: blocks.clone(),
            free: first,
        },
        write: Stuck {
            first: &[],
            init: None,
            sent: Some(sent),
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
        watch_driver(move || {
            faults::refuse(refused);
            let ends = ends();
            let (result, events) = straumr_test_events::observed(|| {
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
                .filter_map(|e| match e.downcast_ref::<crate::telemetry::Event>()? {
                    crate::telemetry::Event::SftpEnded { session, reason } => {
                        Some((*session, *reason))
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(ended, [(id, crate::model::SessionEnd::Local)]);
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
    watch_driver(|| {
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
    watch_driver(|| {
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
    watch_driver(|| {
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
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(options.connect_timeout.get()),
            || true,
        );
        let result = Sftp::from_io(read, io::sink(), Some(interrupt), options);
        assert!(matches!(result, Err(Error::TimedOut { .. })), "{result:?}");
        called.recv().unwrap();
    });
}

/// An interruption is no reason to call again once the session is over.
#[test]
fn an_interrupted_call_is_not_repeated_after_the_end() {
    let shared = shared();
    let mut calls = 0;
    let read = shared.attempt(State::is_stopped, || {
        calls += 1;
        if calls == 3 {
            shared.lock().stop();
        }
        Err::<(), _>(io::ErrorKind::Interrupted.into())
    });
    assert!(read.is_none());
    assert_eq!(calls, 3);
}

/// The first worker can be preempted before taking the lock.
#[test]
fn pipe_failures_count_in_observation_order() {
    let mut pipes = Pipes::new(straumr_base::Shared::new(Arc::new(SystemClock)), log());
    let read = PipeFailure::untold(PipeOp::ReadOutput, io::ErrorKind::ConnectionReset.into());
    let write = PipeFailure::untold(PipeOp::WriteInput, io::ErrorKind::BrokenPipe.into());
    pipes.shared.fail(Some(write), |_| {});
    pipes.shared.fail(Some(read), |_| {});
    let report = pipes.known_failure();
    let first = report.io().unwrap();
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

    let (mut session, log) = opened();
    let shared = Arc::new(Shared {
        session: log.session(),
        state: PipesLock::new(State::new(log)),
        changed: Signal::new(),
    });
    queue_request(&mut session, &shared);
    let seen = Rc::new(Cell::new(false));
    let (pipes, observed) = (Arc::clone(&shared), Rc::clone(&seen));
    straumr_test_events::observe(
        move |_| {
            let state = pipes.state.try_lock().expect("observer runs unlocked");
            observed.set(state.is_broken() && state.failure().is_some());
        },
        || shared.write_loop(Broken, None),
    );
    assert!(seen.get());
}

/// The caller sees at once that the pipe is broken, but has the failure to tell of only when
/// the observer has heard of it, or has panicked.
#[test]
fn a_failure_is_not_handed_out_before_its_observer_returns() {
    for panics in [false, true] {
        watch_driver(move || {
            let pipes = Pipes::new(straumr_base::Shared::new(Arc::new(SystemClock)), log());
            let shared = Arc::clone(&pipes.shared);
            let (called, call) = mpsc::channel();
            let (go, wait) = mpsc::channel::<()>();
            let worker = std::thread::spawn(move || {
                straumr_test_events::observe(
                    move |_| {
                        called.send(()).unwrap();
                        wait.recv().unwrap();
                        assert!(!panics, "observer");
                    },
                    || {
                        let read = PipeFailure::untold(
                            PipeOp::ReadOutput,
                            io::ErrorKind::ConnectionReset.into(),
                        );
                        straumr_base::panics::contain(|| {
                            shared.fail(Some(read), State::end_input);
                        });
                    },
                );
            });
            call.recv().unwrap();
            assert!(pipes.is_broken());
            let (asks, asked) = mpsc::channel();
            let (told, tells) = mpsc::channel();
            let caller = std::thread::spawn(move || {
                asks.send(()).unwrap();
                let mut pipes = pipes;
                told.send(pipes.known_failure().io().unwrap().operation)
                    .unwrap();
            });
            asked.recv().unwrap();
            assert_eq!(tells.try_recv(), Err(mpsc::TryRecvError::Empty));
            go.send(()).unwrap();
            assert_eq!(tells.recv(), Ok(PipeOp::ReadOutput));
            for thread in [worker, caller] {
                straumr_test_wait::joined("failure report", straumr_test_wait::patience(), thread);
            }
        });
    }
}

/// As many bytes as the reader may have left for the caller.
fn fill(shared: &Shared, count: usize) {
    let mut state = shared.lock();
    let arrival = state.arrival();
    state.append(&vec![1; count], arrival);
}

#[test]
fn a_full_receive_buffer_does_not_delay_the_end_of_input() {
    watch_driver(|| {
        let shared = shared();
        fill(&shared, RECEIVE_BUFFER);
        shared.read_loop(io::empty());
        let state = shared.lock();
        assert!(state.is_broken() && state.is_full());
    });
}

/// A read that began with room is added whole.
#[test]
fn a_read_can_pass_the_threshold_once() {
    watch_driver(|| {
        let shared = shared();
        fill(&shared, RECEIVE_BUFFER - 1);
        shared.read_loop(&[2u8; 7][..]);
        assert!(shared.lock().is_full());
    });
}

/// The session refills the queue as soon as the writer has taken a batch from it.
#[test]
fn a_batch_under_way_leaves_room_for_the_next() {
    struct Held<'a>(
        &'a Shared,
        std::cell::RefCell<&'a mut crate::session::Session>,
        usize,
    );
    impl Write for Held<'_> {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.2 += data.len();
            if self.2 == data.len() {
                assert!(self.0.lock().hand_over(&mut self.1.borrow_mut().link()));
                self.0.lock().stop();
            }
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    watch_driver(|| {
        let (mut session, log) = opened();
        let shared = Shared {
            session: log.session(),
            state: PipesLock::new(State::new(log)),
            changed: Signal::new(),
        };
        let file = crate::session::FileHandle::fixture(session.id());
        let data = vec![0; crate::limits::DEFAULT_CHUNK as usize];
        while session.output().len() <= SEND_BUFFER {
            let write = crate::session::calls::write(&file, crate::model::Offset::new(0), &data);
            session.request(write).unwrap();
        }
        assert!(shared.lock().hand_over(&mut session.link()));
        assert!(!session.output().is_empty(), "the queue is full");
        assert!(!shared.lock().hand_over(&mut session.link()));
        let held = Held(&shared, std::cell::RefCell::new(&mut session), 0);
        shared.write_loop(held, None);
        assert!(session.output().is_empty());
    });
}

fn queue_request(session: &mut crate::session::Session, shared: &Shared) {
    let path = crate::model::RemotePath::new("p").unwrap();
    session
        .request(crate::session::calls::remove(&path))
        .unwrap();
    assert!(shared.lock().hand_over(&mut session.link()));
}

/// The writer has the whole request and then says something impossible, so nobody may tell the
/// caller that it was not sent.
#[test]
fn a_writer_that_claims_too_much_may_have_taken_all() {
    use crate::session::Delivery;
    struct Writer(usize);
    impl Write for Writer {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            Ok(if self.0 == 0 { 0 } else { data.len() + self.0 })
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    for (surplus, expected) in [(1, Delivery::MaybeSent), (0, Delivery::NotSent)] {
        let (mut session, log) = opened();
        let pipes = Pipes::new(straumr_base::Shared::new(Arc::new(SystemClock)), log);
        let path = crate::model::RemotePath::new("p").unwrap();
        let ticket = session
            .request(crate::session::calls::remove(&path))
            .unwrap();
        pipes.shared.lock().hand_over(&mut session.link());
        pipes.shared.write_loop(Writer(surplus), None);
        assert!(pipes.shared.lock().has_ended(&mut session.link()));
        assert_eq!(session.delivery(ticket), Some(expected));
    }
}

#[test]
fn final_input_precedes_a_failed_writer_in_every_driver_entry() {
    use crate::driver::VERSION;
    for mode in [Drive::Pump, Drive::Inspect, Drive::Step] {
        let (mut session, log) = opened();
        let mut pipes = Pipes::new(straumr_base::Shared::new(Arc::new(SystemClock)), log);
        let mut state = pipes.shared.lock();
        let arrival = state.arrival();
        state.writer_has_failed();
        state.append(VERSION, arrival);
        drop(state);
        assert!(matches!(
            pipes.drive(&mut session.link(), mode),
            Err(TransportEnd::Session(_))
        ));
    }
}

#[test]
fn shutdown_observations_at_the_deadline() {
    let clock = straumr_test_support::HandClock::new();
    let deadline = Deadline::after(clock.time(), Duration::ZERO);
    for (failed, gone, read_ended) in [
        (true, true, false),
        (false, true, false),
        (false, false, false),
        (false, false, true),
    ] {
        let (mut session, log) = opened();
        let mut pipes = Pipes::new(clock.handle(), log);
        if read_ended {
            let path = crate::model::RemotePath::new("p").unwrap();
            session
                .request(crate::session::calls::remove(&path))
                .unwrap();
        }
        let mut state = pipes.shared.lock();
        if failed {
            state.writer_has_failed();
        }
        if gone {
            state.writer_has_gone(false);
        }
        if read_ended {
            state.end_input();
        }
        drop(state);
        match pipes.close(&mut session.link(), deadline) {
            Err(TransportEnd::Ended) => assert!(failed || read_ended),
            Ok(Wait::Done) => assert!(gone && !failed),
            Ok(Wait::Expired) => assert!(!gone && !failed && !read_ended),
            _ => panic!("unexpected close"),
        }
    }
}
