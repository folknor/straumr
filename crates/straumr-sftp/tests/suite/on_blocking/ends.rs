//! Ends that race the threads which read and write.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::common::{self, BROKEN, Driver, attrs, broken, handle, quick, remote, status};
use straumr_sftp::proto::kinds::REMOVE;
use straumr_sftp::{
    AttrPatch, Error, OpenOptions, SessionOptions, StatusCode, UploadCheckpoint, UploadOptions,
};
use straumr_test_wait::eventually;

#[test]
fn the_blocking_driver_tells_the_same() {
    use common::answering;
    let mut asked = 0;
    let mut sftp = answering(Driver::Blocking, quick(), &[], move |r| {
        asked += 1;
        assert_eq!(r.kind, REMOVE);
        (asked == 1).then(|| [status(r.id, StatusCode::Ok), BROKEN.to_vec()].concat())
    });
    sftp.remove_file(remote("/a")).unwrap();
    assert!(broken(sftp.remove_file(remote("/a"))));
    assert!(matches!(
        sftp.remove_file(remote("/a")),
        Err(Error::Disconnected)
    ));

    let mut sftp = answering(Driver::Blocking, quick(), &[], |_| None);
    let error = sftp.remove_file(remote("/a")).unwrap_err();
    assert!(matches!(error, Error::Unconfirmed { .. }), "{error}");
}

/// Takes what it is given, and its first flush lasts until it is let go. Then
/// that fails.
struct Clogged {
    server: io::PipeWriter,
    flushing: std::sync::mpsc::Sender<()>,
    released: std::sync::mpsc::Receiver<()>,
}

impl io::Write for Clogged {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        io::Write::write_all(&mut self.server, &common::version(&[]))?;
        // Errors too: the test is over then.
        let _heard = self.flushing.send(());
        let _released = self.released.recv();
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

impl Drop for Clogged {
    fn drop(&mut self) {
        // Until the session is over, which drops the other end.
        let _over = self.released.recv();
    }
}

/// What a blocking writer was handed and never came to was not sent, and its
/// failure is noticed before it is gone.
#[test]
fn a_blocking_writer_that_fails_says_what_it_did_not_send() {
    let begun = std::time::Instant::now();
    for close in [false, true] {
        let (read, server) = io::pipe().unwrap();
        let (flushing, in_flush) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let held = release.clone();
        let interrupt = Box::new(move || drop(held));
        let writer = Clogged {
            server,
            flushing,
            released,
        };
        let mut sftp =
            straumr_sftp::test_peer::blocking(read, writer, Some(interrupt), quick()).unwrap();
        in_flush.recv().unwrap();
        let _releases = common::Peer::start(move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "nothing tells that the caller waits for the session"
            )]
            std::thread::sleep(Duration::from_millis(50));
            release.send(()).map_err(io::Error::other)
        });
        let result = if close {
            sftp.close()
        } else {
            sftp.remove_file(remote("/a"))
        };
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
    }
    assert!(begun.elapsed() < Duration::from_secs(4), "a time limit");
}

/// A blocking writer took all of a request, and only the flush behind it failed.
/// The server may have it, so its answer is waited for, and counts.
#[test]
fn a_blocking_session_waits_for_the_answer_to_what_was_written() {
    /// The first flush returns VERSION. The flush following the request fails.
    struct Written(Option<io::PipeWriter>, std::sync::mpsc::Sender<()>);
    impl io::Write for Written {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            if let Some(mut server) = self.0.take() {
                return io::Write::write_all(&mut server, &common::version(&[]));
            }
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
    impl Drop for Written {
        /// The session has been told of the failure by then.
        fn drop(&mut self) {
            let _heard = self.1.send(());
        }
    }
    let (read, mut server) = io::pipe().unwrap();
    let first = server.try_clone().unwrap();
    let (failing, failed) = std::sync::mpsc::channel();
    // joined: below, where it gives the pipe back.
    let answer = std::thread::spawn(move || {
        failed.recv().unwrap();
        io::Write::write_all(&mut server, &status(0, StatusCode::Ok)).unwrap();
        server
    });
    let mut sftp =
        straumr_sftp::test_peer::blocking(read, Written(Some(first), failing), None, quick())
            .unwrap();
    sftp.remove_file(remote("/a")).unwrap();
    let _server = answer.join().unwrap();
    let result = sftp.close();
    assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
}

/// Tells when it is dropped. The blocking driver drops its reader after it has
/// noted the end.
struct TellsEnd<R>(R, std::sync::mpsc::Sender<()>);

impl<R: io::Read> io::Read for TellsEnd<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl<R> Drop for TellsEnd<R> {
    fn drop(&mut self) {
        // The test can be over.
        let _heard = self.1.send(());
    }
}

/// The server hangs up right behind its first message. The blocking
/// driver has seen both when it takes them.
#[test]
fn a_blocking_session_is_not_usable_behind_a_known_end() {
    let (reader, gone) = std::sync::mpsc::channel();
    // Hold the write result until the reader has published both VERSION
    // and EOF. The reply can only be accepted once the write completes.
    struct Opening(Option<io::PipeWriter>, std::sync::mpsc::Receiver<()>);
    impl io::Write for Opening {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            io::Write::write_all(
                &mut self.0.take().ok_or(io::ErrorKind::BrokenPipe)?,
                &common::version(&[]),
            )?;
            self.1
                .recv_timeout(straumr_test_wait::patience())
                .map_err(io::Error::other)?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let (read, server) = io::pipe().unwrap();
    let result = straumr_sftp::test_peer::blocking(
        TellsEnd(read, reader),
        Opening(Some(server), gone),
        None,
        quick(),
    );
    assert!(matches!(result, Err(Error::Connect(_))), "{result:?}");
}

/// The answer to a write and the end are both there when the first is taken. The
/// next part is then known to be useless, and is not sent.
#[test]
fn a_blocking_session_sends_nothing_behind_a_known_end() {
    use std::sync::mpsc::{Receiver, Sender, channel};

    /// Gives the answers once what they answer has been written, and the last one
    /// once the caller waits for it. With that comes the end.
    struct Answers {
        written: Receiver<()>,
        waited_for: Receiver<()>,
        answers: Vec<Vec<u8>>,
    }
    impl io::Read for Answers {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.answers.is_empty() {
                return Ok(0);
            }
            self.written.recv().map_err(io::Error::other)?;
            if self.answers.len() == 1 {
                self.waited_for.recv().map_err(io::Error::other)?;
            }
            let answer = self.answers.remove(0);
            buf[..answer.len()].copy_from_slice(&answer);
            Ok(answer.len())
        }
    }
    struct Counted {
        written: Sender<()>,
        writes: Arc<AtomicUsize>,
        gone: Sender<()>,
    }
    impl io::Write for Counted {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            // Nobody listens any more after the last answer.
            let _sent = self.written.send(());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Drop for Counted {
        fn drop(&mut self) {
            let _heard = self.gone.send(());
        }
    }
    /// Stands still. Once it has a gate, the next sleep lets the last answer go,
    /// and holds the caller until the reader is gone.
    struct Gated {
        time: straumr_base::time::TimeSource<std::time::Instant>,
        gate: Mutex<Option<(Sender<()>, Receiver<()>)>>,
    }
    // own clock: making a sleep on it lets others go on and waits for them.
    impl straumr_sftp::Clock for Gated {
        fn base(&self) -> straumr_base::time::TimeBase {
            self.time.base()
        }
        fn now(&self) -> std::time::Instant {
            *self.time
        }
        fn sleep_until(&self, _: std::time::Instant) -> straumr_sftp::Sleep {
            if let Some((waits, ended)) = self.gate.lock().unwrap().take() {
                waits.send(()).unwrap();
                ended.recv_timeout(straumr_test_wait::patience()).unwrap();
            }
            Box::pin(std::future::pending())
        }
    }
    let clock = Arc::new(Gated {
        time: straumr_base::time::TimeSource::new(std::time::Instant::now()),
        gate: Mutex::new(None),
    });
    let options = SessionOptions {
        clock: Some(straumr_base::Shared::new(Arc::<Gated>::clone(&clock))),
        chunk_size: straumr_sftp::ChunkSize::new(2).unwrap(),
        ..quick()
    };
    let (writer_wrote, written) = channel();
    let (waits, waited_for) = channel();
    let (reader_gone, ended) = channel();
    let (writer_gone, finished) = channel();
    let reader = Answers {
        written,
        waited_for,
        answers: vec![
            common::version(&[]),
            handle(0, b"h"),
            status(1, StatusCode::Ok),
        ],
    };
    let writes = Arc::new(AtomicUsize::new(0));
    let writer = Counted {
        written: writer_wrote,
        writes: Arc::clone(&writes),
        gone: writer_gone,
    };
    let reader = TellsEnd(reader, reader_gone);
    let mut sftp = straumr_sftp::test_peer::blocking(reader, writer, None, options).unwrap();
    let file = sftp
        .open(remote("/a"), OpenOptions::write(), &AttrPatch::default())
        .unwrap();
    assert!(sftp.is_usable());
    *clock.gate.lock().unwrap() = Some((waits, ended));
    let result = sftp.write_at(&file, straumr_sftp::Offset::new(0), b"abcd");
    let Err(Error::PartialWrite { confirmed, source }) = result else {
        panic!("{result:?}");
    };
    assert_eq!(confirmed.get(), 2);
    assert!(matches!(*source, Error::Closed(_)), "{source}");
    assert!(!sftp.is_usable());
    finished
        .recv_timeout(straumr_test_wait::patience())
        .unwrap();
    // The opening message, the open and the first part.
    assert_eq!(writes.load(Ordering::SeqCst), 3);
}

/// The server hangs up between two calls.
#[test]
fn an_end_between_two_calls_is_told_before_a_local_mistake() {
    let mut sftp = common::scripted(Driver::Blocking, quick(), |read, write| {
        common::send(write, &common::version(&[]))?;
        let request = common::expect_request(read)?;
        common::send(write, &attrs(request.id, 1, 1)).map(drop)
    })
    .unwrap();
    sftp.stat(remote("/a")).unwrap();
    eventually("the end to be noticed", || !sftp.is_usable());
    let mut upload = || {
        sftp.upload_file(
            &common::local("/there/is/no/such/file"),
            remote("/a"),
            &UploadOptions::default(),
            &mut UploadCheckpoint::default(),
        )
    };
    assert!(matches!(upload(), Err(Error::Closed(_))));
    assert!(matches!(upload(), Err(Error::Disconnected)));
}
