use super::*;

#[test]
fn the_blocking_driver_tells_the_same() {
    use common::answering;
    let mut asked = 0;
    let mut sftp = answering(quick(), &[], move |r| {
        asked += 1;
        assert_eq!(r.kind, REMOVE);
        (asked == 1).then(|| [status(r.id, 0), BROKEN.to_vec()].concat())
    });
    sftp.remove_file(remote("/a")).unwrap();
    assert!(broken(sftp.remove_file(remote("/a"))));
    assert!(matches!(
        sftp.remove_file(remote("/a")),
        Err(Error::Disconnected)
    ));

    let mut sftp = answering(quick(), &[], |_| None);
    let error = sftp.remove_file(remote("/a")).unwrap_err();
    assert!(matches!(error, Error::Unconfirmed { .. }), "{error}");
}

/// Takes what it is given, and its first flush lasts until it is let go. Then
/// that fails.
struct Clogged {
    flushing: std::sync::mpsc::Sender<()>,
    released: std::sync::mpsc::Receiver<()>,
}

impl io::Write for Clogged {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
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
        let (read, mut server) = io::pipe().unwrap();
        io::Write::write_all(&mut server, &common::version(&[])).unwrap();
        let (flushing, in_flush) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let held = release.clone();
        let interrupt = Box::new(move || drop(held));
        let writer = Clogged { flushing, released };
        let mut sftp = straumr_sftp::Sftp::from_io(read, writer, Some(interrupt), quick()).unwrap();
        // The server's first message is there from the start, so the session can
        // be ready before the writer has begun. It would then take the request
        // together with the opening message, and that is a request sent.
        in_flush.recv().unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            release.send(()).unwrap();
        });
        let result = if close {
            sftp.close()
        } else {
            sftp.remove_file(remote("/a"))
        };
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
        drop(server);
    }
    assert!(begun.elapsed() < Duration::from_secs(4), "a time limit");
}

/// A blocking writer took all of a request, and only the flush behind it failed.
/// The server may have it, so its answer is waited for, and counts.
#[test]
fn a_blocking_session_waits_for_the_answer_to_what_was_written() {
    /// The flush fails that has a request behind it, with the opening message in
    /// the same write or in one before.
    struct Written(usize, std::sync::mpsc::Sender<()>);
    impl io::Write for Written {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.0 <= straumr_sftp::proto::init().len() {
                return Ok(());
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
    io::Write::write_all(&mut server, &common::version(&[])).unwrap();
    let (failing, failed) = std::sync::mpsc::channel();
    let answer = std::thread::spawn(move || {
        failed.recv().unwrap();
        io::Write::write_all(&mut server, &status(0, 0)).unwrap();
        server
    });
    let mut sftp = straumr_sftp::Sftp::from_io(read, Written(0, failing), None, quick()).unwrap();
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
    /// Stands still. Its first reading is made before the reader begins, and the
    /// next one lasts until the reader is gone.
    struct Late {
        time: std::time::Instant,
        begun: AtomicBool,
        gone: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }
    impl straumr_sftp::Clock for Late {
        fn now(&self) -> std::time::Instant {
            if self.begun.swap(true, Ordering::SeqCst)
                && let Some(gone) = self.gone.lock().unwrap().take()
            {
                gone.recv_timeout(Duration::from_secs(10)).unwrap();
            }
            self.time
        }
        fn sleep_until(&self, _: std::time::Instant) -> straumr_sftp::Sleep {
            Box::pin(std::future::pending())
        }
    }
    let (reader, gone) = std::sync::mpsc::channel();
    let options = SessionOptions {
        clock: Some(Arc::new(Late {
            time: std::time::Instant::now(),
            begun: AtomicBool::new(false),
            gone: Mutex::new(Some(gone)),
        })),
        ..quick()
    };
    let read = TellsEnd(io::Cursor::new(common::version(&[])), reader);
    let result = straumr_sftp::Sftp::from_io(read, io::sink(), None, options);
    assert!(matches!(result, Err(Error::Connect(_))), "{result:?}");
}

/// The answer to a write and the end are both there when the first is taken. The
/// next part is then known to be useless, and is not sent.
#[test]
fn a_blocking_session_sends_nothing_behind_a_known_end() {
    use std::sync::mpsc::{Receiver, Sender, channel};
    const PATIENCE: Duration = Duration::from_secs(10);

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
        time: std::time::Instant,
        gate: Mutex<Option<(Sender<()>, Receiver<()>)>>,
    }
    impl straumr_sftp::Clock for Gated {
        fn now(&self) -> std::time::Instant {
            self.time
        }
        fn sleep_until(&self, _: std::time::Instant) -> straumr_sftp::Sleep {
            if let Some((waits, ended)) = self.gate.lock().unwrap().take() {
                waits.send(()).unwrap();
                ended.recv_timeout(PATIENCE).unwrap();
            }
            Box::pin(std::future::pending())
        }
    }
    let clock = Arc::new(Gated {
        time: std::time::Instant::now(),
        gate: Mutex::new(None),
    });
    let options = SessionOptions {
        clock: Some(Arc::<Gated>::clone(&clock)),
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
        answers: vec![common::version(&[]), handle(0, b"h"), status(1, 0)],
    };
    let writes = Arc::new(AtomicUsize::new(0));
    let writer = Counted {
        written: writer_wrote,
        writes: Arc::clone(&writes),
        gone: writer_gone,
    };
    let reader = TellsEnd(reader, reader_gone);
    let mut sftp = straumr_sftp::Sftp::from_io(reader, writer, None, options).unwrap();
    let file = sftp
        .open(remote("/a"), OpenOptions::write(), &Attrs::default())
        .unwrap();
    assert!(sftp.is_usable());
    *clock.gate.lock().unwrap() = Some((waits, ended));
    let result = sftp.write_at(&file, 0, b"abcd");
    let Err(Error::PartialWrite {
        confirmed: 2,
        source,
    }) = result
    else {
        panic!("{result:?}");
    };
    assert!(matches!(*source, Error::Closed(_)), "{source}");
    assert!(!sftp.is_usable());
    finished.recv_timeout(PATIENCE).unwrap();
    // The opening message, the open and the first part.
    assert_eq!(writes.load(Ordering::SeqCst), 3);
}

/// The server hangs up between two calls.
#[test]
fn an_end_between_two_calls_is_told_before_a_local_mistake() {
    let mut sftp = common::scripted(quick(), |read, write| {
        io::Write::write_all(write, &common::version(&[]))?;
        let request = common::read_request(read)?;
        io::Write::write_all(write, &attrs(request.id, 1, 1))
    })
    .unwrap();
    sftp.stat(remote("/a")).unwrap();
    let begun = std::time::Instant::now();
    while sftp.is_usable() {
        assert!(begun.elapsed() < Duration::from_secs(10), "never noticed");
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut upload = || {
        sftp.upload_file(
            "/there/is/no/such/file",
            remote("/a"),
            &UploadOptions::default(),
            &mut UploadCheckpoint::default(),
        )
    };
    assert!(matches!(upload(), Err(Error::Closed(_))));
    assert!(matches!(upload(), Err(Error::Disconnected)));
}
