use super::*;
use straumr_test_wait::when_woken;

/// Takes nothing, ever, and says when it is asked.
struct Full(Arc<Notify>);

impl AsyncWrite for Full {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        self.0.notify_one();
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The session ends under a delivery that never does. The connection is let go
/// all the same, whether the call goes on or is dropped.
#[test]
fn an_endless_delivery_does_not_keep_a_dead_connection() {
    for reply in [BROKEN.to_vec(), Vec::new()] {
        with_peers(async |peers| {
            use tokio::io::AsyncWriteExt;
            let (client, mut server) = tokio::io::duplex(1000);
            let (read, write) = tokio::io::split(client);
            let asked = Arc::new(Notify::new());
            let ended = Arc::new(Notify::new());
            let (at_sink, let_go) = (Arc::clone(&asked), Arc::clone(&ended));
            peers.start(async move {
                common::take_opening_async(&mut server).await?;
                server.write_all(&common::version(&[])).await?;
                for (kind, answer) in [
                    (OPEN, handle(0, b"h")),
                    (FSTAT, attrs(1, 3, 1)),
                    (READ, data(2, b"abc")),
                ] {
                    let request = common::read_request_async(&mut server).await?;
                    assert_eq!(request.map(|r| r.kind), Some(kind));
                    server.write_all(&answer).await?;
                }
                at_sink.notified().await;
                if reply.is_empty() {
                    // Only our end of the writing: the client sees the end.
                    server.shutdown().await?;
                } else {
                    server.write_all(&reply).await?;
                }
                common::until_gone(&mut server).await?;
                let_go.notify_one();
                Ok(())
            });
            let mut sftp = straumr_sftp::test_peer::tokio(read, write, quick())
                .await
                .unwrap();
            tokio::select! {
                biased;
                result = sftp.download(remote("/a"), Full(asked)) => panic!("{result:?}"),
                () = ended.notified() => {}
            }
            let result = stat(&mut sftp).await;
            assert!(
                matches!(result, Err(Error::Protocol { .. } | Error::Closed(_))),
                "{result:?}"
            );
        });
    }
}

/// Takes the first messages and then fails, and hangs up only when it is
/// dropped, as a connection does.
struct Failing {
    /// How many more it takes.
    takes: usize,
    /// Hears of each that was taken.
    taken: Option<mpsc::UnboundedSender<()>>,
    /// Hears that it was dropped.
    gone: Option<Arc<Notify>>,
}

impl Failing {
    fn after(takes: usize) -> Self {
        Self {
            takes,
            taken: None,
            gone: None,
        }
    }

    fn telling(takes: usize) -> (Self, mpsc::UnboundedReceiver<()>) {
        let (taken, messages) = mpsc::unbounded_channel();
        let mut failing = Self::after(takes);
        failing.taken = Some(taken);
        (failing, messages)
    }

    fn saying_when_gone(mut self, gone: Arc<Notify>) -> Self {
        self.gone = Some(gone);
        self
    }
}

impl AsyncWrite for Failing {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.takes == 0 {
            return Poll::Ready(Err(io::Error::other(Mark(9))));
        }
        self.takes -= 1;
        if let Some(taken) = &self.taken {
            let _told = taken.send(());
        }
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for Failing {
    fn drop(&mut self) {
        if let Some(gone) = self.gone.take() {
            gone.notify_one();
        }
    }
}

#[test]
fn a_writer_that_failed_is_let_go_and_its_error_is_kept() {
    with_peers(async |peers| {
        use tokio::io::AsyncWriteExt;
        let gone = Arc::new(Notify::new());
        let hung_up = Arc::clone(&gone);
        let (read, mut server) = tokio::io::duplex(1000);
        peers.start(async move {
            server.write_all(&common::version(&[])).await?;
            hung_up.notified().await;
            Ok(())
        });
        let write = Failing::after(1).saying_when_gone(gone);
        let mut sftp = straumr_sftp::test_peer::tokio(read, write, quick())
            .await
            .unwrap();
        // The request was never taken, so nothing can have come of it.
        let error = sftp.remove_file(remote("/a")).await.unwrap_err();
        let Error::Closed(failure) = error else {
            panic!("{error}");
        };
        let source = failure
            .io()
            .expect("the error of the writer")
            .source
            .as_io()
            .unwrap();
        let own = source.get_ref().and_then(|e| e.downcast_ref::<Mark>());
        assert_eq!(own.expect("the original error").0, 9);
    });
}

/// The writer fails, and the reader knows nothing of it.
#[test]
fn nothing_waits_for_a_source_whose_data_cannot_be_sent() {
    use tokio::io::AsyncWriteExt;
    paused::run(|| async {
        let (read, mut server) = tokio::io::duplex(1000);
        server.write_all(&common::version(&[])).await.unwrap();
        // It takes the opening message and the open.
        let (write, mut taken) = Failing::telling(2);
        let mut sftp = straumr_sftp::test_peer::tokio(read, write, quick())
            .await
            .unwrap();
        taken.recv().await.unwrap();
        let answer = async {
            taken.recv().await.unwrap();
            server.write_all(&handle(0, b"h")).await.unwrap();
            std::future::pending::<()>().await;
        };
        let options = UploadOptions::default();
        let mut checkpoint = UploadCheckpoint::default();
        let begun = tokio::time::Instant::now();
        // By its own wakes, and not by those of the server.
        let upload = sftp.upload_with(remote("/a"), Stuck(1), &options, &mut checkpoint);
        tokio::select! {
            result = when_woken(upload) => {
                assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
            }
            () = answer => {}
        }
        assert_eq!(begun.elapsed(), Duration::ZERO, "the idle timeout");
        assert_eq!(checkpoint.offset().get(), 0);
    });
}

/// A request that was taken is answered, though the flush behind it failed.
/// The answer counts, and closing says that the session had ended.
#[test]
fn a_failed_flush_is_not_forgotten() {
    struct NoFlush(Failing, bool);
    impl AsyncWrite for NoFlush {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            if std::mem::replace(&mut self.1, true) {
                return Poll::Ready(Err(io::Error::other(Mark(3))));
            }
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    use tokio::io::AsyncWriteExt;
    with_peers(async |peers| {
        let gone = Arc::new(Notify::new());
        let at_failure = Arc::clone(&gone);
        let (read, mut server) = tokio::io::duplex(1000);
        peers.start(async move {
            server.write_all(&common::version(&[])).await?;
            at_failure.notified().await;
            server.write_all(&status(0, StatusCode::Ok)).await?;
            // It does not hang up before the client does.
            common::until_gone(&mut server).await
        });
        let write = NoFlush(Failing::after(9).saying_when_gone(gone), false);
        let mut sftp = straumr_sftp::test_peer::tokio(read, write, quick())
            .await
            .unwrap();
        sftp.remove_file(remote("/a")).await.unwrap();
        assert!(!sftp.is_usable());
        let result = sftp.close().await;
        let Err(Error::Closed(failure)) = result else {
            panic!("{result:?}");
        };
        assert!(failure.io().is_some());
    });
}

/// Nothing was asked in full, so no reply can come, whatever the reader does.
#[test]
fn nobody_waits_for_the_reply_to_what_was_not_sent() {
    use tokio::io::AsyncWriteExt;
    paused::run(|| async {
        let begun = tokio::time::Instant::now();
        let (read, mut server) = tokio::io::duplex(1000);
        server.write_all(&common::version(&[])).await.unwrap();
        let mut sftp = straumr_sftp::test_peer::tokio(read, Failing::after(1), quick())
            .await
            .unwrap();
        let result = sftp.remove_file(remote("/a")).await;
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");

        let (read, _server) = tokio::io::duplex(1000);
        let result = straumr_sftp::test_peer::tokio(read, Failing::after(0), quick()).await;
        assert!(matches!(result, Err(Error::Connect(_))), "{result:?}");
        assert_eq!(begun.elapsed(), Duration::ZERO, "the idle timeout");
    });
}

/// The flush is still going on when the reply comes, and fails while closing.
#[test]
fn a_flush_that_fails_while_closing_is_told() {
    /// How often it was flushed, and the end of the server, which answers what is written
    /// behind the opening message.
    struct SlowFlush(usize, tokio::io::DuplexStream);
    impl AsyncWrite for SlowFlush {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.0 > 0 {
                let reply = status(0, StatusCode::Ok);
                let sent = Pin::new(&mut self.1).poll_write(cx, &reply);
                assert!(matches!(sent, Poll::Ready(Ok(count)) if count == reply.len()));
            }
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.0 += 1;
            match self.0 {
                1 => Poll::Ready(Ok(())),
                2 => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                _ => Poll::Ready(Err(io::Error::other(Mark(4)))),
            }
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    use tokio::io::AsyncWriteExt;
    run(async {
        let (read, mut server) = tokio::io::duplex(1000);
        server.write_all(&common::version(&[])).await.unwrap();
        let writer = SlowFlush(0, server);
        let mut sftp = straumr_sftp::test_peer::tokio(read, writer, quick())
            .await
            .unwrap();
        sftp.remove_file(remote("/a")).await.unwrap();
        let result = sftp.close().await;
        let Err(Error::Closed(failure)) = result else {
            panic!("{result:?}");
        };
        assert!(failure.io().is_some());
    });
}

/// Tells when it is dropped.
struct Watched(tokio::io::DuplexStream, Arc<Notify>);

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        self.1.notify_one();
    }
}

/// The connection of a download whose missing part cannot be asked for is let go
/// though its sink takes nothing.
#[test]
fn a_mute_connection_is_not_kept_for_a_sink() {
    use tokio::io::AsyncWriteExt;
    run(async {
        let (read, mut server) = tokio::io::duplex(1000);
        let gone = Arc::new(Notify::new());
        // It takes the opening message, an open, an FSTAT and one read.
        let (write, mut taken) = Failing::telling(4);
        let read = Watched(read, Arc::clone(&gone));
        server.write_all(&common::version(&[])).await.unwrap();
        let mut sftp = straumr_sftp::test_peer::tokio(read, write, quick())
            .await
            .unwrap();
        taken.recv().await.unwrap();
        let serve = async {
            for reply in [handle(0, b"h"), attrs(1, 4, 1), data(2, b"ab")] {
                taken.recv().await.unwrap();
                server.write_all(&reply).await.unwrap();
            }
            gone.notified().await;
        };
        let download = when_woken(sftp.download(remote("/a"), Full(Arc::default())));
        tokio::select! {
            result = download => panic!("{result:?}"),
            () = serve => {}
        }
        let result = stat(&mut sftp).await;
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
    });
}

#[test]
fn interrupted_writes_flushes_and_shutdowns_are_retried() {
    struct Writer {
        attempts: Arc<Mutex<[usize; 3]>>,
        version: Option<tokio::sync::oneshot::Sender<()>>,
    }
    impl Writer {
        fn attempt(&self, operation: usize) -> io::Result<()> {
            let mut attempts = self
                .attempts
                .lock()
                .map_err(|_| io::Error::other("test writer panicked"))?;
            attempts[operation] += 1;
            if attempts[operation] == 1 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(())
        }
    }
    impl AsyncWrite for Writer {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.attempt(0)?;
            assert_eq!(buf, [0, 0, 0, 5, 1, 0, 0, 0, 3]);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.attempt(1)?;
            self.version.take().unwrap().send(()).unwrap();
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(self.attempt(2))
        }
    }

    run(async {
        use tokio::io::AsyncWriteExt;
        let attempts = Arc::new(Mutex::new([0; 3]));
        let (send, receive) = tokio::sync::oneshot::channel();
        let writer = Writer {
            attempts: Arc::clone(&attempts),
            version: Some(send),
        };
        let (read, mut peer) = tokio::io::duplex(64);
        let answer = async {
            receive.await.unwrap();
            peer.write_all(&common::version(&[])).await.unwrap();
        };
        let (_, result) = straumr_test_wait::join_woken!(
            answer,
            straumr_sftp::test_peer::tokio(read, writer, quick())
        );
        result.unwrap().close().await.unwrap();
        assert_eq!(*attempts.lock().unwrap(), [2, 2, 2]);
    });
}

#[test]
fn close_respects_the_writers_shutdown_result() {
    struct BadShutdown;
    impl AsyncWrite for BadShutdown {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other(Mark(9))))
        }
    }

    run(async {
        let sftp = straumr_sftp::test_peer::tokio(
            io::Cursor::new(common::version(&[])),
            BadShutdown,
            quick(),
        )
        .await
        .unwrap();
        let result = sftp.close().await;
        let Err(Error::Closed(failure)) = result else {
            panic!("{result:?}");
        };
        let failure = failure.io().unwrap();
        assert_eq!(failure.operation, straumr_sftp::PipeOp::ShutdownInput);
        let source = failure.source.as_io().unwrap();
        assert_eq!(
            source.get_ref().unwrap().downcast_ref::<Mark>().unwrap().0,
            9
        );
    });
}

#[test]
fn each_driver_respects_the_write_count_for_the_opening_message() {
    struct Count(usize);
    impl io::Write for Count {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Ok(self.0)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl AsyncWrite for Count {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(self.0))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    for (count, kind) in [(0, io::ErrorKind::WriteZero), (10, io::ErrorKind::Other)] {
        let (reader, _server) = io::pipe().unwrap();
        let blocking =
            straumr_sftp::test_peer::blocking(reader, Count(count), None, quick()).unwrap_err();
        let on_tokio = run(async {
            let (read, _server) = tokio::io::duplex(100);
            straumr_sftp::test_peer::tokio(read, Count(count), quick())
                .await
                .unwrap_err()
        });
        for error in [blocking, on_tokio] {
            let Error::Connect(failure) = error else {
                panic!("{error:?}");
            };
            let failure = failure.io().unwrap();
            assert_eq!(failure.operation, straumr_sftp::PipeOp::WriteInput);
            assert_eq!(failure.source.kind(), kind);
            if count > 0 {
                assert!(
                    matches!(failure.source,straumr_sftp::LocalFault::Count{offered,claimed} if offered.get()==9 && claimed.get()==count)
                );
            }
        }
    }
}
