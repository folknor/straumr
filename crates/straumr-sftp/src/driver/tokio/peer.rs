//! Tokio streams for repository peers.
use super::*;
use crate::failure::Wait;
use crate::failure::{Failure, PipeFailure};
use crate::model::OutputBytes;
use crate::model::PipeOp;
use crate::session::{Arrival, Link, OutputLog, OutputPosition};
use crate::transport::{StepError, Transport, TransportEnd};
#[cfg(test)]
use std::io;
#[cfg(test)]
use std::time::Duration;

type Output = Pin<Box<dyn AsyncWrite + Send>>;
enum Writer {
    Open { stream: Output, dirty: bool },
    Closing(Output),
    Finished,
    Stopped,
}

struct Pipes {
    /// The number of the session.
    session: crate::session::SessionId,
    timer: Alarm,
    /// Both are dropped when the session ends, which closes them, and the writer
    /// as soon as it fails.
    read: Option<Pin<Box<dyn AsyncRead + Send>>>,
    write: Writer,
    buf: Vec<u8>,
    /// So many bytes at the front of `buf` are still to be given to the session, and came when
    /// the writer had done this. They can have waited there since before the next request was
    /// made, and are no answer to that then.
    unread: Option<(usize, Arrival)>,
    /// The account of the writer, which each write goes through.
    log: OutputLog,
    /// What was written when `poll_step` last returned.
    reported: OutputPosition,
    failure: Option<PipeFailure>,
    untold: Option<Failure>,
}

impl Pipes {
    fn record(&mut self, failure: PipeFailure) {
        crate::failure::reports::Report::begin(&failure, self.session).tell();
        drop(PipeFailure::record(&mut self.failure, Some(failure)));
    }

    /// Reads once, if nothing is left of the last read. Whatever ends the input ends it for good.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportEnd>> {
        if self.unread.is_some() {
            return Poll::Ready(Ok(()));
        }
        let Some(read) = &mut self.read else {
            return Poll::Ready(Err(TransportEnd::Ended));
        };
        let mut buf = ReadBuf::new(&mut self.buf);
        match ready!(poll_again(read.as_mut().poll_read(cx, &mut buf), cx)) {
            Ok(()) if !buf.filled().is_empty() => {
                self.unread = Some((buf.filled().len(), self.log.arrival()));
                return Poll::Ready(Ok(()));
            }
            Ok(()) => {}
            Err(error) => {
                self.record(PipeFailure::untold(PipeOp::ReadOutput, error));
            }
        }
        self.read = None;
        Poll::Ready(Err(TransportEnd::Ended))
    }

    fn deliver(&mut self, session: &mut Link<'_>) -> Result<(), TransportEnd> {
        let Some((count, arrival)) = self.unread.take() else {
            return Ok(());
        };
        // No write is under way between two polls, so all of it is used.
        session.receive(&mut &self.buf[..count], &arrival)?;
        Ok(())
    }

    fn poll_input(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Link<'_>,
    ) -> Poll<Result<(), TransportEnd>> {
        ready!(self.poll_fill(cx))?;
        Poll::Ready(self.deliver(session))
    }

    /// Nothing more is written, so what the session says of its requests is final.
    fn stop_writing(&mut self, session: &mut Link<'_>) {
        self.write = Writer::Stopped;
        session.end_output(&mut self.log);
    }

    /// Try one write so the caller can check its deadline between short writes.
    /// Ready when all is written and flushed, or cannot be.
    fn poll_output(&mut self, cx: &mut Context<'_>, session: &mut Link<'_>) -> Poll<()> {
        // If a foreign writer unwinds, it may already have taken the entire
        // offer. Seal it before a later operation can retry or read a reply.
        struct Writing<'a, 's> {
            pipes: &'a mut Pipes,
            session: &'a mut Link<'s>,
            returned: bool,
        }
        impl Drop for Writing<'_, '_> {
            fn drop(&mut self) {
                if !self.returned {
                    self.pipes.log.lose();
                    self.session.end_output(&mut self.pipes.log);
                    straumr_base::panics::discard(std::mem::replace(
                        &mut self.pipes.write,
                        Writer::Stopped,
                    ));
                }
            }
        }
        let mut guard = Writing {
            pipes: self,
            session,
            returned: false,
        };
        let result = guard.pipes.write_and_flush(cx, guard.session);
        guard.returned = true;
        result
    }

    fn write_and_flush(&mut self, cx: &mut Context<'_>, session: &mut Link<'_>) -> Poll<()> {
        if let Writer::Open {
            stream: write,
            dirty,
        } = &mut self.write
            && !session.output().is_empty()
        {
            let output = session.output();
            let chunk = &output[..output.len().min(crate::limits::IO_BUFFER)];
            let offered = chunk.len();
            self.log
                .offer(OutputBytes::new(offered))
                .expect("each write is settled in the poll that made it");
            let result = poll_again(write.as_mut().poll_write(cx, chunk), cx);
            // A writer that is not ready, or fails, has taken nothing: that is what
            // `AsyncWrite` promises. Of one that claims the impossible nothing is known any more.
            let taken = match &result {
                Poll::Ready(Ok(taken)) => *taken,
                Poll::Ready(Err(_)) | Poll::Pending => 0,
            };
            if self.log.settle(OutputBytes::new(taken)).is_err() {
                self.log.lose();
            }
            match ready!(result)
                .map_err(crate::local::LocalFault::transport)
                .and_then(|n| crate::local::checked_write(n, offered))
            {
                Ok(count) => {
                    session.consume(count);
                    *dirty = true;
                    if !session.output().is_empty() {
                        // Neither a ready writer nor a pending local source has
                        // promised to wake us for the rest of this output.
                        return straumr_host::stream::come_again(cx);
                    }
                }
                // Replies to earlier requests may still come, and then the end
                // of the other pipe. Closing this one lets the server get there.
                Err(error) => {
                    self.record(PipeFailure::from_fault(PipeOp::WriteInput, error));
                    self.stop_writing(session);
                }
            }
        }
        if let Writer::Open {
            stream: write,
            dirty,
        } = &mut self.write
            && *dirty
        {
            if let Err(error) = ready!(poll_again(write.as_mut().poll_flush(cx), cx)) {
                self.record(PipeFailure::untold(PipeOp::FlushInput, error));
                self.stop_writing(session);
            } else {
                *dirty = false;
            }
        }
        Poll::Ready(())
    }
}

impl Transport for Pipes {
    fn messages(&self) -> crate::text::ForeignText {
        Default::default()
    }

    fn now(&self) -> straumr_base::time::Reading {
        self.timer.reading()
    }

    fn disarm(&mut self) {
        self.timer.disarm();
    }

    fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Link<'_>,
        deadline: Deadline,
    ) -> Poll<Result<(), StepError>> {
        if deadline.passed(self.now()).expect("one transport clock") {
            return Poll::Ready(Err(StepError::Deadline));
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the write side's progress is read from the log, not from this poll"
        )]
        let _ = self.poll_output(cx, session);
        let written = self.log.confirmed();
        let wrote = std::mem::replace(&mut self.reported, written) != written;
        if let Poll::Ready(result) = self.poll_input(cx, session) {
            return Poll::Ready(result.map_err(StepError::End));
        }
        if self.is_over(session) {
            return Poll::Ready(Err(StepError::End(TransportEnd::Ended)));
        }
        if wrote {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_deadline(cx, deadline));
        Poll::Ready(Err(StepError::Deadline))
    }

    fn pump(&mut self, cx: &mut Context<'_>, session: &mut Link<'_>) -> Result<(), TransportEnd> {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the write side's progress is read from the log, not from this poll"
        )]
        let _ = self.poll_output(cx, session);
        // Ends soon: there are only so many replies to wait for, and one too
        // many is an error.
        while let Poll::Ready(read) = self.poll_input(cx, session) {
            read?;
        }
        if self.is_over(session) {
            return Err(TransportEnd::Ended);
        }
        Ok(())
    }

    fn poll_deadline(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<()> {
        self.timer.poll_until(cx, deadline)
    }

    fn stop_output(&mut self, session: &mut Link<'_>) {
        self.stop_writing(session);
    }

    fn is_broken(&self) -> bool {
        self.read.is_none() || matches!(self.write, Writer::Stopped | Writer::Finished)
    }

    fn take_end(&mut self, session: &mut Link<'_>) -> Option<TransportEnd> {
        self.is_over(session).then_some(TransportEnd::Ended)
    }

    /// Nothing reads between two calls. A server can have closed its output and go on taking
    /// changes, which nobody would confirm.
    fn look_ahead(&mut self, session: &mut Link<'_>) -> Option<TransportEnd> {
        if let Some(end) = self.take_end(session) {
            return Some(end);
        }
        let mut cx = Context::from_waker(std::task::Waker::noop());
        while let Poll::Ready(filled) = self.poll_fill(&mut cx) {
            if let Err(end) = filled {
                return Some(end);
            }
            // What answers nothing that was sent waits for the next read, which judges it.
            if !session.awaits_reply() {
                break;
            }
            if let Err(end) = self.deliver(session) {
                return Some(end);
            }
        }
        None
    }

    fn bytes_written(&self) -> OutputPosition {
        self.log.confirmed()
    }

    fn known_failure(&mut self) -> Failure {
        self.untold.take().unwrap_or_else(|| self.last_words())
    }

    fn poll_told(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        crate::failure::reports::poll_told(self.session, cx)
    }

    fn poll_failure(&mut self, cx: &mut Context<'_>, _: Deadline) -> Poll<Failure> {
        if self.untold.is_none() {
            self.untold = Some(self.last_words());
        }
        ready!(self.poll_told(cx));
        Poll::Ready(self.known_failure())
    }

    fn poll_close(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Link<'_>,
        deadline: Deadline,
    ) -> Poll<Result<Wait, TransportEnd>> {
        let late = self.poll_deadline(cx, deadline);
        use crate::transport::Output as Status;
        let status = match self.write {
            Writer::Stopped => Status::Failed,
            Writer::Finished => Status::Finished,
            Writer::Open { .. } | Writer::Closing(_) => Status::Pending,
        };
        if status.check(late)?.is_break() {
            return Poll::Ready(Ok(Wait::Expired));
        }
        ready!(self.poll_output(cx, session));
        self.write = match std::mem::replace(&mut self.write, Writer::Stopped) {
            Writer::Stopped => return Poll::Ready(Err(TransportEnd::Ended)),
            Writer::Open { stream, .. } => Writer::Closing(stream),
            other => other,
        };
        if let Writer::Closing(write) = &mut self.write {
            if let Err(error) = ready!(poll_again(write.as_mut().poll_shutdown(cx), cx)) {
                self.record(PipeFailure::untold(PipeOp::ShutdownInput, error));
                self.stop_writing(session);
                return Poll::Ready(Err(TransportEnd::Ended));
            }
            self.write = Writer::Finished;
        }
        Poll::Ready(Ok(Wait::Done))
    }

    fn abort(&mut self) {
        self.stop();
    }
}

impl Pipes {
    /// Whether nothing can be sent any more and nothing is unanswered.
    fn is_over(&self, session: &Link<'_>) -> bool {
        // Output that `poll_close` has closed has not failed.
        matches!(self.write, Writer::Stopped) && !session.awaits_reply()
    }

    fn last_words(&mut self) -> Failure {
        let mut f = Failure::of(self.session);
        f.transport = self.failure.clone().map(Box::new);
        self.stop();
        f
    }
    fn stop(&mut self) {
        self.timer.disarm();
        self.read = None;
        self.write = Writer::Stopped;
    }
}

impl Drop for Pipes {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Sftp {
    pub(crate) async fn peer(
        read: impl AsyncRead + Send + 'static,
        write: impl AsyncWrite + Send + 'static,
        options: SessionOptions,
    ) -> Result<Self> {
        let (timer, deadline) = begin(&options)?;
        let (attempt, log) = Opening::new(deadline, options.connect_timeout);
        let session = attempt.id();
        let pipes = Pipes {
            session,
            timer,
            read: Some(Box::pin(read)),
            write: Writer::Open {
                stream: Box::pin(write),
                dirty: false,
            },
            buf: vec![0; crate::limits::IO_BUFFER],
            unread: None,
            log,
            reported: Default::default(),
            failure: None,
            untold: None,
        };
        let client = Client::start(Box::new(pipes), options, attempt).await?;
        Ok(Self { client })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Error;
    use crate::driver::opened;
    use crate::model::RemotePath;
    use ::tokio::io::AsyncWriteExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use straumr_test_support::HandClock;

    #[::tokio::test]
    async fn shutdown_observations_at_the_deadline() {
        use Wait;
        let clock = HandClock::new();
        let deadline = Deadline::after(clock.time(), Duration::ZERO);
        let (mut session, log) = opened();
        let mut pipes = Pipes {
            session: session.id(),
            timer: Alarm::off(clock.handle()),
            read: None,
            write: Writer::Open {
                stream: Box::pin(::tokio::io::sink()),
                dirty: false,
            },
            buf: Vec::new(),
            unread: None,
            log,
            reported: Default::default(),
            failure: None,
            untold: None,
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            pipes.poll_close(&mut cx, &mut session.link(), deadline),
            Poll::Ready(Ok(Wait::Expired))
        ));
        pipes.write = Writer::Finished;
        assert!(matches!(
            pipes.poll_close(&mut cx, &mut session.link(), deadline),
            Poll::Ready(Ok(Wait::Done))
        ));
        pipes.write = Writer::Stopped;
        assert!(matches!(
            pipes.poll_close(&mut cx, &mut session.link(), deadline),
            Poll::Ready(Err(TransportEnd::Ended))
        ));
    }

    #[::tokio::test]
    async fn an_idle_eof_prevents_the_next_change() {
        let (reader, mut server) = ::tokio::io::duplex(32);
        let (writer, mut requests) = ::tokio::io::duplex(64);
        server.write_all(crate::driver::VERSION).await.unwrap();
        let mut sftp = Sftp::peer(reader, writer, SessionOptions::default())
            .await
            .unwrap();
        drop(server);
        let result = sftp.remove_file(RemotePath::new("/file").unwrap()).await;
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
        drop(sftp);
        let mut bytes = Vec::new();
        ::tokio::io::AsyncReadExt::read_to_end(&mut requests, &mut bytes)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 9); // INIT only
    }

    /// What was read before a request went out is no answer to it, whenever it is looked at.
    #[::tokio::test]
    async fn an_answer_that_came_before_its_request_confirms_nothing() {
        use crate::proto::Violation;
        for code in [0, 4] {
            // All of it, and its first byte with the rest behind the request.
            for early in [21, 1] {
                let (reader, mut server) = ::tokio::io::duplex(64);
                let (writer, mut requests) = ::tokio::io::duplex(64);
                server.write_all(crate::driver::VERSION).await.unwrap();
                let mut sftp = Sftp::peer(reader, writer, SessionOptions::default())
                    .await
                    .unwrap();
                let mut status = [0; 21];
                (status[3], status[4], status[12]) = (17, 101, code);
                server.write_all(&status[..early]).await.unwrap();
                let rest = async {
                    // INIT and the REMOVE.
                    let mut asked = [0; 9 + 15];
                    let came = ::tokio::io::AsyncReadExt::read_exact(&mut requests, &mut asked);
                    if early < status.len() {
                        came.await.unwrap();
                        server.write_all(&status[early..]).await.unwrap();
                    }
                };
                let removal = sftp.remove_file(RemotePath::new("/a").unwrap());
                let (result, ()) = straumr_test_wait::join_woken!(removal, rest);
                let violation = match result {
                    Err(Error::Unconfirmed { source, .. }) => match *source {
                        Error::Protocol { violation, .. } => violation,
                        other => panic!("{other:?}"),
                    },
                    Err(Error::Protocol { violation, .. }) => violation,
                    other => panic!("{other:?}"),
                };
                assert!(
                    matches!(violation, Violation::EarlyReply(crate::proto::Op::Remove)),
                    "{violation}"
                );
            }
        }
    }

    /// With a clock of its own, and streams that want no runtime either.
    #[test]
    fn a_session_over_streams_needs_no_runtime() {
        use ::tokio::io::AsyncReadExt;

        /// An executor that only asks again.
        fn by_hand<T>(future: impl Future<Output = T>) -> T {
            assert!(::tokio::runtime::Handle::try_current().is_err());
            let mut future = std::pin::pin!(future);
            let mut cx = Context::from_waker(std::task::Waker::noop());
            for _ in 0..10_000 {
                if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
                    return value;
                }
            }
            panic!("it does not end");
        }

        let clock = HandClock::new();
        let connect = || {
            let (reader, mut server) = ::tokio::io::duplex(64);
            let (writer, requests) = ::tokio::io::duplex(64);
            let options = SessionOptions {
                clock: Some(clock.handle()),
                ..SessionOptions::default()
            };
            let sftp = by_hand(async {
                server.write_all(crate::driver::VERSION).await.unwrap();
                Sftp::peer(reader, writer, options).await.unwrap()
            });
            (sftp, server, requests)
        };
        let path = |name| RemotePath::new(name).unwrap();
        let dropped = |sftp: &mut Sftp, name| {
            let removal = std::pin::pin!(sftp.remove_file(path(name)));
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(removal.poll(&mut cx).is_pending());
        };

        let (mut sftp, mut server, mut requests) = connect();
        dropped(&mut sftp, "/a");
        let serve = async {
            requests.read_exact(&mut [0; 9]).await.unwrap();
            for id in [0, 1] {
                requests.read_exact(&mut [0; 15]).await.unwrap();
                let mut done = [0; 21];
                (done[3], done[4], done[8]) = (17, 101, id);
                server.write_all(&done).await.unwrap();
            }
        };
        let (second, ()) =
            by_hand(async { straumr_test_wait::join_woken!(sftp.remove_file(path("/b")), serve) });
        second.unwrap();
        let changes = sftp.take_dropped_changes().changes;
        assert!(
            matches!(&changes[..], [change] if change.outcome() == &crate::client::Outcome::Done)
        );
        // A transfer that the server does not answer ends with its time.
        sftp.set_deadline(Duration::from_secs(1));
        let (source, _held) = ::tokio::io::duplex(1);
        {
            let mut upload = std::pin::pin!(sftp.upload(path("/c"), source));
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(upload.as_mut().poll(&mut cx).is_pending());
            clock.advance(Duration::from_secs(1));
            let result = by_hand(upload);
            // The open of it would create the file.
            let Err(Error::Unconfirmed { source, .. }) = result else {
                panic!("{result:?}");
            };
            assert!(matches!(*source, Error::TimedOut { .. }), "{source:?}");
        }

        let (sftp, _server, _requests) = connect();
        by_hand(sftp.close()).unwrap();
    }

    /// The reply counts, and the end behind it is seen before the next change goes out.
    #[::tokio::test]
    async fn an_eof_behind_the_reply_to_a_dropped_call_prevents_the_next_change() {
        let (reader, mut server) = ::tokio::io::duplex(64);
        let (writer, mut requests) = ::tokio::io::duplex(64);
        server.write_all(crate::driver::VERSION).await.unwrap();
        let mut sftp = Sftp::peer(reader, writer, SessionOptions::default())
            .await
            .unwrap();
        {
            let first = std::pin::pin!(sftp.remove_file(RemotePath::new("/a").unwrap()));
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(first.poll(&mut cx).is_pending());
        }
        let mut done = [0; 21];
        (done[3], done[4]) = (17, 101); // STATUS of request 0: OK
        server.write_all(&done).await.unwrap();
        drop(server);
        let result = sftp.remove_file(RemotePath::new("/b").unwrap()).await;
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
        let dropped = sftp.take_dropped_changes().changes;
        assert!(
            matches!(&dropped[..], [change] if change.outcome() == &crate::client::Outcome::Done)
        );
        drop(sftp);
        let mut bytes = Vec::new();
        ::tokio::io::AsyncReadExt::read_to_end(&mut requests, &mut bytes)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 9 + 15); // INIT and the first REMOVE
    }

    #[::tokio::test]
    async fn unwinding_a_peer_write_ends_output_without_retrying() {
        struct Once(bool);
        impl AsyncWrite for Once {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                assert!(!self.0, "lost write");
                self.0 = true;
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                unreachable!()
            }
        }
        let (reader, mut server) = ::tokio::io::duplex(32);
        server.write_all(crate::driver::VERSION).await.unwrap();
        let mut sftp = Sftp::peer(reader, Once(false), SessionOptions::default())
            .await
            .unwrap();
        let path = RemotePath::new("/a").unwrap();
        let mut returned = false;
        straumr_base::panics::contain(|| {
            let mut call = std::pin::pin!(sftp.remove_file(&path));
            drop(
                call.as_mut()
                    .poll(&mut Context::from_waker(std::task::Waker::noop())),
            );
            returned = true;
        });
        assert!(!returned);
        assert!(!sftp.is_usable());
        assert!(sftp.stat(&path).await.is_err());
        let changes = sftp.take_dropped_changes();
        assert_eq!(changes.changes.len(), 1);
        assert_eq!(
            changes.changes[0].outcome(),
            &crate::client::Outcome::Unknown
        );
    }

    /// Accept INIT in full, then take a second for each byte of REMOVE.
    struct SlowWriter {
        clock: Arc<HandClock>,
        writes: Arc<AtomicUsize>,
    }

    impl AsyncWrite for SlowWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.writes.fetch_add(1, Ordering::Relaxed) == 0 {
                return Poll::Ready(Ok(buf.len()));
            }
            self.clock.slip(Duration::from_secs(1));
            Poll::Ready(Ok(1))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[::tokio::test]
    async fn a_short_write_does_not_send_the_rest_after_the_deadline() {
        let clock = HandClock::new();
        let options = SessionOptions {
            clock: Some(clock.handle()),
            ..SessionOptions::default()
        };
        let writes = Arc::new(AtomicUsize::new(0));
        let writer = SlowWriter {
            clock,
            writes: Arc::clone(&writes),
        };
        let (reader, mut server) = ::tokio::io::duplex(32);
        server.write_all(crate::driver::VERSION).await.unwrap();
        let mut sftp = Sftp::peer(reader, writer, options).await.unwrap();
        sftp.set_deadline(Duration::from_secs(1));
        let result = sftp.remove_file(RemotePath::new("/file").unwrap()).await;
        assert_eq!(writes.load(Ordering::Relaxed), 2);
        assert!(matches!(
            result,
            Err(Error::TimedOut {
                limit: crate::client::Expired::Deadline,
                ..
            })
        ));
    }
}
