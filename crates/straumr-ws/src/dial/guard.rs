use super::*;
use straumr_base::panics::{contain, discard};

/// The stream until the connection on it is open. If the dial comes to nothing, whichever way,
/// the drop of this makes one attempt to close it: a TLS peer can tell by the `close_notify` that
/// the end was meant (RFC 8446 section 6.1).
///
/// There is no attempt while a part of the request may still wait in the stream, since a
/// close can send that, and it can hold a password. Nor is there one after a failure, also
/// where the server's refusal was found behind that. What TLS itself still owes, such as the
/// answer to a key update, may go out.
pub(super) struct DialIo {
    connection: straumr_base::ids::ConnectionId,
    stream: Option<Box<dyn Duplex>>,
    session: crate::driver::Session<opening::Opening<opening::Client>>,
}

impl DialIo {
    pub(super) fn new(
        io: Box<dyn Duplex>,
        connection: straumr_base::ids::ConnectionId,
        client: ClientOpening,
        deadline: &Cutoff,
    ) -> Self {
        Self {
            connection,
            stream: Some(io),
            session: crate::driver::Session::opening(opening::Client::new(client), deadline.end()),
        }
    }
    pub(super) async fn open(
        &mut self,
        deadline: &Cutoff,
    ) -> Result<
        (crate::driver::Session, Option<crate::opening::Subprotocol>),
        crate::driver::opening::AnswerError,
    > {
        opening::drive_polled(
            &mut self.session,
            deadline,
            self.stream.as_mut().expect("stream held until transfer"),
        )
        .await
    }
    pub(super) fn into_inner(mut self) -> Box<dyn Duplex> {
        self.stream.take().expect("stream held until transfer")
    }
}
impl Drop for DialIo {
    fn drop(&mut self) {
        let Some(mut io) = self.stream.take() else {
            return;
        };
        let clean = self.session.phase.clean;
        // It can be a stream of the caller's. If it panics, that must not take the place of the
        // error that is being returned, nor come out of the drop of a future. While this thread
        // unwinds the stream is only dropped.
        if clean && !std::thread::panicking() {
            contain(|| {
                let mut cx = Context::from_waker(Waker::noop());
                // Pending is ordinary cancellation. Only a completed failure is reported.
                if let Poll::Ready(Err(e)) = Pin::new(&mut io).poll_close(&mut cx) {
                    crate::reports::Report::Cleanup(crate::model::WsCleanup::DialClose(
                        straumr_host::failure::io_code(&e),
                    ))
                    .send(self.connection);
                }
            });
        }
        discard(io);
    }
}

impl crate::driver::port::Stream for &mut Box<dyn Duplex> {
    fn read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut **self).poll_read(cx, buf)
    }
    fn write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut **self).poll_write(cx, buf)
    }
    fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut **self).poll_flush(cx)
    }
    fn end(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut **self).poll_close(cx)
    }
}
