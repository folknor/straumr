//! Sessions on a clock of their own: it alone ends their waits.

use crate::common;

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use common::{
    Driver, HandClock, Served, attrs, expect_request, on, quick, remote, scripted, silent, version,
};
#[cfg(unix)]
use common::{HANGS_UP, NEVER_SPEAKS, STAYS, process, shell};
use straumr_sftp::{
    Clock, Error, SessionOptions, SessionTimeout, Sftp, Sleep, TimeoutKind, UploadCheckpoint,
    UploadOptions,
};

const SECOND: Duration = Duration::from_secs(1);

/// Says its version and answers nothing.
fn mute(options: SessionOptions) -> Served {
    scripted(Driver::Blocking, options, |read, write| {
        write.write_all(&version(&[]))?;
        read.read_to_end(&mut Vec::new()).map(drop)
    })
    .unwrap()
}

#[test]
fn a_moved_clock_ends_every_blocking_wait_for_a_reply() {
    straumr_test_wait::watched(straumr_test_wait::patience(), || {
        let started = Instant::now();

        let clock = HandClock::new();
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(quick().connect_timeout.get()),
            || true,
        );
        let error = silent(Driver::Blocking, on(&clock)).unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: straumr_sftp::Expired::Connect(_),
                    ..
                }
            ),
            "{error}"
        );

        for (deadline, expected) in [
            (straumr_base::time::Timeout::Off, TimeoutKind::Idle),
            (
                straumr_base::time::Timeout::After(Duration::MAX),
                TimeoutKind::Idle,
            ),
            (
                straumr_base::time::Timeout::After(4 * SECOND),
                TimeoutKind::Deadline,
            ),
        ] {
            let clock = HandClock::new();
            let mut sftp = mute(on(&clock));
            sftp.set_deadline(deadline);
            let _mover = clock.run_out(
                straumr_test_support::Wait::One(
                    deadline.budget().capped(quick().idle_timeout.get()),
                ),
                || true,
            );
            let error = sftp.stat(remote("/a")).unwrap_err();
            assert!(
                matches!(error, Error::TimedOut { limit, .. } if limit.kind() == expected),
                "{error}"
            );
            assert_eq!(clock.pending().len(), 0);
        }
        assert!(started.elapsed() < 4 * SECOND, "real time ended a wait");
    });
}

#[test]
fn a_clock_that_stands_still_ends_nothing() {
    let clock = HandClock::new();
    let options = SessionOptions {
        idle_timeout: SessionTimeout::new(Duration::from_nanos(1)).unwrap(),
        ..on(&clock)
    };
    let mut sftp = scripted(Driver::Blocking, options, |read, write| {
        write.write_all(&version(&[]))?;
        let request = expect_request(read)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the test peer stalls while the session clock stands still"
        )]
        std::thread::sleep(Duration::from_millis(50));
        write.write_all(&attrs(request.id, 1, 1))
    })
    .unwrap();
    sftp.set_deadline(Duration::from_nanos(1));
    assert_eq!(
        sftp.stat(remote("/a"))
            .unwrap()
            .size
            .map(straumr_sftp::ByteCount::get),
        Some(1)
    );
    assert_eq!(clock.pending().len(), 0, "the wait is over");
}

/// Every deadline is then the last instant of the clock.
#[test]
fn a_session_can_begin_at_the_end_of_the_clock() {
    straumr_test_wait::watched(straumr_test_wait::patience(), || {
        let nearly = Duration::MAX - Duration::from_nanos(1);
        let last =
            straumr_base::time::Deadline::after(straumr_base::time::Reading::system(), nearly)
                .expect("finite deadline");
        let clock = HandClock::at(last.on(straumr_base::time::TimeBase::System).unwrap() - SECOND);
        let mut sftp = scripted(Driver::Blocking, on(&clock), |read, write| {
            write.write_all(&version(&[]))?;
            let request = expect_request(read)?;
            write.write_all(&attrs(request.id, 1, 1))?;
            read.read_to_end(&mut Vec::new()).map(drop)
        })
        .unwrap();
        sftp.stat(remote("/a")).unwrap();
        let _mover = clock.run_out(straumr_test_support::Wait::One(SECOND), || true);
        assert!(matches!(
            sftp.stat(remote("/a")),
            Err(Error::TimedOut {
                limit: straumr_sftp::Expired::Idle(_),
                ..
            })
        ));
    });
}

/// Says its version, and answers the first request once the time is up. The
/// clock wakes nobody then: only the reply does.
struct TooLate {
    clock: Arc<HandClock>,
    written: mpsc::Receiver<Option<straumr_test_support::SleepMark>>,
    first: bool,
}

impl Read for TooLate {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let before = self.written.recv().map_err(io::Error::other)?;
        let part = if std::mem::take(&mut self.first) {
            // By the flush the driver has counted the write, which is then no
            // news any more when the next one is waited for.
            self.written.recv().map_err(io::Error::other)?;
            version(&[])
        } else {
            // The caller has noticed the write and waits again, for the reply.
            self.clock
                .sleep_after(Some(before.expect("write before reply")))
                .unwrap();
            self.clock.slip(SECOND);
            attrs(0, 1, 1)
        };
        buf[..part.len()].copy_from_slice(&part);
        Ok(part.len())
    }
}

/// Takes a message once the caller waits, and passes on in which sleep. Then
/// says that it was flushed.
struct WhileWaiting(
    Arc<HandClock>,
    mpsc::Sender<Option<straumr_test_support::SleepMark>>,
);

impl Write for WhileWaiting {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let sleep = self.0.sleep_after(None);
        self.1.send(sleep).map_err(io::Error::other)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        // Nobody listens any more after the last one.
        let _flushed = self.1.send(None);
        Ok(())
    }
}

#[test]
fn a_blocking_wait_is_judged_again_before_what_woke_it_counts() {
    let clock = HandClock::new();
    let (writes, written) = mpsc::channel();
    let read = TooLate {
        clock: Arc::clone(&clock),
        written,
        first: true,
    };
    let write = WhileWaiting(Arc::clone(&clock), writes);
    let mut sftp = Sftp::from_io(read, write, None, on(&clock)).unwrap();
    sftp.set_deadline(SECOND);
    let error = sftp.stat(remote("/a")).unwrap_err();
    assert!(
        matches!(
            error,
            Error::TimedOut {
                limit: straumr_sftp::Expired::Deadline,
                ..
            }
        ),
        "{error}"
    );
}

#[test]
fn no_local_file_is_opened_once_the_deadline_has_passed() {
    let mut sftp = mute(quick());
    sftp.set_deadline(Duration::ZERO);
    let mut upload = || {
        sftp.upload_file(
            &common::local("/there/is/no/such/file"),
            remote("/a"),
            &UploadOptions::default(),
            &mut UploadCheckpoint::default(),
        )
    };
    assert!(matches!(
        upload(),
        Err(Error::TimedOut {
            limit: straumr_sftp::Expired::Deadline,
            ..
        })
    ));
    assert!(matches!(upload(), Err(Error::Disconnected)));
}

/// What a clock may do while a sleep is made or polled.
#[derive(Clone, Copy, Debug)]
enum Trick {
    /// Every sleep is over at once.
    Leaps,
    /// The time passes while the sleep is made, and nothing wakes.
    PassesUnseen,
    /// Asking a sleep takes a second, and it wakes before it says that it is
    /// not over. There is no other wake.
    WakesInside,
}

struct Tricky(Arc<straumr_base::time::TimeSource<Mutex<Instant>>>, Trick);

// own clock: the tricks are of its sleeps.
impl Clock for Tricky {
    fn base(&self) -> straumr_base::time::TimeBase {
        self.0.base()
    }
    fn now(&self) -> Instant {
        *self.0.lock().unwrap()
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        match self.1 {
            Trick::Leaps => {
                *self.0.lock().unwrap() = at;
                Box::pin(std::future::ready(()))
            }
            Trick::PassesUnseen => {
                *self.0.lock().unwrap() = at;
                Box::pin(std::future::pending())
            }
            Trick::WakesInside => {
                let now = Arc::clone(&self.0);
                Box::pin(std::future::poll_fn(move |cx| {
                    *now.lock().unwrap() += SECOND;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }))
            }
        }
    }
}

#[test]
fn clocks_with_sleeps_of_every_kind_end_a_blocking_wait() {
    for trick in [Trick::Leaps, Trick::PassesUnseen, Trick::WakesInside] {
        let now = Arc::new(straumr_base::time::TimeSource::new(Mutex::new(
            Instant::now(),
        )));
        let options = SessionOptions {
            clock: Some(straumr_base::Shared::new(Arc::new(Tricky(now, trick)))),
            ..quick()
        };
        let error = silent(Driver::Blocking, options).unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: straumr_sftp::Expired::Connect(_),
                    ..
                }
            ),
            "{trick:?}: {error}"
        );
    }
}

/// Takes the first message, and then blocks until it is let go.
struct Stuck(mpsc::Receiver<()>, io::PipeWriter);

impl Write for Stuck {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.1.write_all(&version(&[]))?;
        // An error too: the test is over then.
        let _released = self.0.recv();
        Ok(())
    }
}

#[test]
fn a_moved_clock_ends_the_wait_for_a_writer_that_is_stuck() {
    straumr_test_wait::watched(straumr_test_wait::patience(), || {
        let clock = HandClock::new();
        let (client_read, server_write) = io::pipe().unwrap();
        let (release, stuck) = mpsc::channel();
        let interrupt = Box::new(move || drop(release));
        let sftp = Sftp::from_io(
            client_read,
            Stuck(stuck, server_write),
            Some(interrupt),
            on(&clock),
        )
        .unwrap();
        let (started, begun) = (Instant::now(), clock.time());
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(quick().idle_timeout.get()),
            || true,
        );
        sftp.close().unwrap();
        assert_eq!((clock.time() - begun).unwrap(), quick().idle_timeout.get());
        assert!(started.elapsed() < 30 * SECOND);
        assert_eq!(clock.pending().len(), 0);
    });
}

#[cfg(unix)]
#[test]
fn a_moved_clock_ends_the_wait_for_a_process() {
    straumr_test_wait::watched(straumr_test_wait::patience(), || {
        let dir = common::Scratch::new();
        let marker = dir.path("marker");
        let started = Instant::now();
        // It ignores the end of its input. The time runs out only after that.
        let clock = HandClock::new();
        let sftp = Sftp::from_command(process(STAYS, &marker), on(&clock)).unwrap();
        let begun = clock.time();
        let input_ended = marker.clone();
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(quick().shutdown_timeout.get()),
            move || input_ended.exists(),
        );
        sftp.close().unwrap();
        assert!(marker.exists());
        assert_eq!(
            (clock.time() - begun).unwrap(),
            quick().shutdown_timeout.get()
        );

        // It closes its output and stays, so its last words do not end.
        let clock = HandClock::new();
        let command = process(HANGS_UP, &marker);
        let mut sftp = Sftp::from_command(command, on(&clock)).unwrap();
        let begun = clock.time();
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(quick().last_words_timeout.get()),
            || true,
        );
        let error = sftp.stat(remote("/a")).unwrap_err();
        assert!(matches!(error, Error::Closed(_)), "{error}");
        assert_eq!(
            (clock.time() - begun).unwrap(),
            quick().last_words_timeout.get()
        );
        assert_eq!(clock.pending().len(), 0);

        // The same while connecting.
        let clock = HandClock::new();
        let begun = clock.time();
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(quick().last_words_timeout.get()),
            || true,
        );
        let error = Sftp::from_command(shell(NEVER_SPEAKS, &marker), on(&clock)).unwrap_err();
        assert!(
            matches!(&error, Error::Connect(failure) if failure.exit_code().is_none()),
            "{error}"
        );
        assert_eq!(
            (clock.time() - begun).unwrap(),
            quick().last_words_timeout.get()
        );
        assert_eq!(clock.pending().len(), 0);
        assert!(started.elapsed() < 20 * SECOND);
    });
}
