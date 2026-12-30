//! Transport adapters supply only single reads, writes and flushes. Both sides
//! stop on a complete head before asking the transport for another byte.

#[cfg(test)]
use std::time::Duration;
use std::{
    future::poll_fn,
    io,
    task::{Context, Poll, ready},
};

use straumr_time::{
    Asked, Cutoff, LAST_ANSWER_TIME, ask, is_news_of_loss, over, put_off, read_past_loss,
    read_until_loss,
};

use crate::IoOperation;
use crate::{
    AcceptPolicy, Accepted, ClientOpening, ClientOptions, Connection, Error, RequestRefusal,
    error::{is_timeout, peer_explained},
};

/// The time that `accept`, `accept_with`, `connect` and `connect_with` have for the whole
/// opening handshake, in both drivers. Their `_until` forms take any other.
pub const OPENING_TIMEOUT: std::time::Duration = crate::tuning::OPENING_TIMEOUT;

pub(crate) trait OpeningIo {
    /// Pollable adapters keep the same allowance across all opening phases.
    /// A blocking adapter must complete in its first poll.
    fn allowance(&mut self) -> Option<&mut straumr_time::Budget> {
        None
    }

    fn poll_read(&mut self, cx: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>>;
    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>>;
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Pollable transports run under this cutoff. Blocking sockets enforce
    /// their own deadline at each call and must complete in a single poll.
    fn cutoff(&self) -> Option<&Cutoff> {
        None
    }

    /// From here on everything has `time` at most, and never more than it had. What is polled has
    /// to be [raced](within) against the cutoff that this gives.
    fn cap(&mut self, time: straumr_time::Timeout) -> Option<Cutoff>;

    /// Whether the time that [`cap`](Self::cap) gave is over, if no cutoff sees to that. A blocking
    /// read looks once more behind its end, so what it has found can have come too late.
    fn expired(&self) -> bool {
        false
    }

    /// Output was lost or the stream broke its byte count contract.
    fn lost(&mut self) {}

    /// Whether a read ends when the time does. If not, none is made that the opening could do
    /// without.
    fn bounded(&self) -> bool {
        true
    }

    /// The timeout, if the time of the whole opening is over and there is no [`cutoff`](Self::cutoff).
    fn in_time(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Waits for `work` until the end that [`cap`](OpeningIo::cap) gave. None if it came too late. A
/// blocking stream keeps to it by itself.
async fn within<T>(end: Option<Cutoff>, work: impl Future<Output = T>) -> Option<T> {
    match end {
        Some(end) => end.race(async { Ok(work.await) }, ()).await.ok(),
        None => Some(work.await),
    }
}

/// What a server needs besides to end a connection that it has refused.
pub(crate) trait RefusingIo: OpeningIo {
    fn goodbye(&mut self) -> io::Result<()> {
        Ok(())
    }
    /// Ends the output. Reading goes on.
    fn poll_end_output(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    /// Reads what nobody wants. Zero is the end.
    fn poll_discard(&mut self, cx: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>>;
}

/// Why there is no connection for a request.
pub(crate) enum Unopened {
    /// The response is still to be [sent](refuse).
    Refused(RequestRefusal),
    Failed(Error),
}

impl From<io::Error> for Unopened {
    fn from(error: io::Error) -> Self {
        Self::Failed(Error::opening(IoOperation::Read, error))
    }
}

/// Return control to the enclosing cutoff race before starting another
/// operation after expiry, and periodically even on a stream that always
/// returns Interrupted. The race owns the timeout and its error type.
fn permit(io: &mut impl OpeningIo, cx: &Context<'_>) -> Poll<()> {
    if io.cutoff().is_some_and(Cutoff::expired) {
        straumr_time::repoll(cx.waker());
        return Poll::Pending;
    }
    if let Some(remaining) = io.allowance()
        && !remaining.spend()
    {
        *remaining = straumr_time::Budget::default();
        return straumr_time::come_again(cx);
    }
    Poll::Ready(())
}

/// What a read is to do about output that is lost.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Listen {
    /// Nothing. The stream ends the read if it finds out.
    No,
    /// Tell of it, so that the search for an answer can begin.
    UntilLoss,
    /// Go on. It is known, and the search has a time of its own.
    PastLoss,
}

/// Why there was no head.
enum Cut {
    /// Nothing more comes. If the output is lost too, this is the error of that.
    Failed(io::Error),
    /// The stream can send nothing any more, and all that was read has been parsed. More can come.
    Lost(io::Error),
}

/// Gives what `parse` made of the input, and a loss that was found out with it.
///
/// What is read is parsed before the poll ends, so the buffer is on the stack
/// and not in the future. A task that opens a connection and then serves it
/// would keep that room for as long as it runs.
async fn receive<T>(
    io: &mut impl OpeningIo,
    listen: Listen,
    mut parse: impl FnMut(&[u8]) -> Option<T>,
) -> Result<(T, Option<io::Error>), Cut> {
    poll_fn(|cx| {
        let mut chunk = [0; crate::tuning::STACK_READ];
        loop {
            ready!(permit(io, cx));
            let mut read = || ask(cx, |cx| io.poll_read(cx, &mut chunk));
            let (read, loss) = match listen {
                Listen::No => (read(), None),
                Listen::UntilLoss => read_until_loss(read),
                Listen::PastLoss => {
                    let (read, repeated) = read_past_loss(read);
                    straumr_base::panics::discard(repeated);
                    (read, None)
                }
            };
            // What the stream calls a timeout is its end, and not that of the time for the opening.
            let failure = match &read {
                Asked::Ready(Err(e)) => Some(e),
                _ => None,
            };
            let loss = straumr_time::simultaneous_loss(loss, failure).map(over);
            if loss.is_some() {
                io.lost();
            }
            let failed = match read {
                Asked::Ready(Ok(n)) if n > 0 => {
                    if let Err(error) = straumr_base::Transfer::Read.check(chunk.len(), n) {
                        io.lost();
                        return Poll::Ready(Err(Cut::Failed(error.into())));
                    }
                    if let Some(result) = parse(&chunk[..n]) {
                        return Poll::Ready(Ok((result, loss)));
                    }
                    None
                }
                // With the output lost as well there is nobody left who could say why.
                Asked::Ready(Ok(_)) => {
                    let ended = loss.unwrap_or_else(|| io::ErrorKind::UnexpectedEof.into());
                    return Poll::Ready(Err(Cut::Failed(ended)));
                }
                Asked::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                    straumr_base::panics::discard(e);
                    None
                }
                Asked::Ready(Err(e)) if is_news_of_loss(&e) => Some(e),
                // It says itself what it was.
                Asked::Ready(Err(e)) => return Poll::Ready(Err(Cut::Failed(e))),
                Asked::Nothing if loss.is_none() => return Poll::Pending,
                Asked::PutOff if loss.is_none() => {
                    put_off();
                    return Poll::Pending;
                }
                Asked::Nothing | Asked::PutOff => None,
            };
            if let Some(loss) = loss {
                straumr_base::panics::discard(failed);
                return Poll::Ready(Err(Cut::Lost(loss)));
            }
            if let Some(error) = failed {
                return Poll::Ready(Err(Cut::Failed(error)));
            }
        }
    })
    .await
}

pub(crate) async fn accept(
    io: &mut impl OpeningIo,
    policy: &AcceptPolicy,
    connection: crate::conn::Id,
) -> Result<Accepted<'static>, Unopened> {
    let mut opening = crate::server::ServerOpening::numbered(policy.clone(), connection);
    let answer = receive(io, Listen::No, |chunk| opening.reply(chunk));
    let answer = match answer.await {
        Ok((answer, _)) => answer,
        Err(Cut::Failed(error) | Cut::Lost(error)) => return Err(error.into()),
    };
    match answer {
        Ok(accepted) => {
            send(io, &accepted.response)
                .await
                .map_err(|(op, e)| Unopened::Failed(Error::opening(op, e)))?;
            Ok(accepted)
        }
        Err(refused) => Err(Unopened::Refused(refused)),
    }
}

// The opening may already have failed to reserve storage. Do not allocate
// another buffer just to tell the peer. Keep the bytes tied to the HTTP
// writer in the test below.
const UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";

#[test]
fn allocation_failure_has_the_same_response_without_allocating() {
    let mut response = Vec::new();
    RequestRefusal::AllocationFailed.write_response(&mut response);
    assert_eq!(UNAVAILABLE, response.as_slice());
}

/// Decide the outcome after the adapter's deadline race. A refusal
/// survives any later timeout or cleanup failure.
pub(crate) async fn complete_accept(
    io: &mut impl RefusingIo,
    connection: crate::conn::Id,
    opened: Result<Accepted<'static>, Unopened>,
) -> Result<Accepted<'static>, Error> {
    match opened {
        Ok(accepted) => Ok(accepted),
        Err(Unopened::Failed(error)) => Err(error),
        Err(Unopened::Refused(refused)) => {
            let mut bytes = Vec::new();
            let response = if refused == RequestRefusal::AllocationFailed {
                UNAVAILABLE
            } else {
                refused.write_response(&mut bytes);
                bytes.as_slice()
            };
            refuse(
                io,
                response,
                connection,
                straumr_http_core::RefusalDrain::DEFAULT,
            )
            .await;
            Err(Error::Request(refused))
        }
    }
}
/// Whether a refusal went out. The refusal is the error that matters, so a failure to say
/// it is only reported.
fn told(sent: &io::Result<()>, connection: crate::conn::Id) -> bool {
    if let Err(error) = sent {
        crate::reports::Report::RefusalWriteFailed(error.kind()).send(connection);
    }
    sent.is_ok()
}

/// Sends a refusal, and [ends](goodbye) the connection behind it if it went out.
pub(crate) async fn refuse(
    io: &mut impl RefusingIo,
    response: &[u8],
    connection: crate::conn::Id,
    drain: straumr_http_core::RefusalDrain,
) {
    let end = io.cap(straumr_time::Timeout::Off);
    let sent = within(end, send(io, response)).await;
    let sent = sent
        .filter(|_| !io.expired())
        .map(|result| result.map_err(|(_, e)| e));
    let sent = sent.unwrap_or_else(|| Err(io::ErrorKind::TimedOut.into()));
    if told(&sent, connection) {
        let end = io.cap(drain.timeout.into());
        use straumr_diagnostics::WsCleanup;
        let report = |outcome| crate::reports::Report::Cleanup(outcome).send(connection);
        if let Err(e) = io.goodbye() {
            report(WsCleanup::Goodbye(e.kind()));
        }
        let result = within(end, goodbye(io, drain.bytes, connection)).await;
        match result {
            None => report(WsCleanup::Expired),
            Some(Some(outcome)) => report(outcome),
            Some(None) => {}
        }
    }
}

/// Ends a connection behind a refusal that went out in full. If input is left when a socket
/// is closed, or still comes after that, the system answers with a reset, and the client may
/// not get to read the refusal. So the output ends first, and what comes is thrown away
/// until the client closes too.
///
/// It follows every refusal: that nothing was left by the last read says nothing about what is
/// on its way. After a failed write it must not run, since the end of the output can
/// send what a stream still holds.
async fn goodbye(
    io: &mut impl RefusingIo,
    mut left: usize,
    connection: crate::conn::Id,
) -> Option<straumr_diagnostics::WsCleanup> {
    use straumr_diagnostics::WsCleanup;
    // Whether or not the client hears of the end, it can have the refusal.
    let ended = poll_fn(|cx| {
        loop {
            ready!(permit(io, cx));
            match ready!(io.poll_end_output(cx)) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                result => return Poll::Ready(result),
            }
        }
    })
    .await;
    if let Err(e) = ended {
        crate::reports::Report::Cleanup(WsCleanup::Shutdown(e.kind())).send(connection);
    }
    poll_fn(|cx| {
        let mut chunk = [0; crate::tuning::STACK_READ];
        while left > 0 {
            ready!(permit(io, cx));
            let room = left.min(chunk.len());
            let read = ready!(io.poll_discard(cx, &mut chunk[..room]));
            match straumr_base::Transfer::Read.count(room, read) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(0) => return Poll::Ready(None),
                Err(e) => return Poll::Ready(Some(WsCleanup::Discard(e.kind()))),
                Ok(n) => left = left.saturating_sub(n),
            }
        }
        Poll::Ready(Some(WsCleanup::DrainLimit))
    })
    .await
}

use crate::client::AnswerError;

pub(crate) async fn connect(
    io: &mut impl OpeningIo,
    destination: crate::Destination<'_>,
    handshake: &ClientOptions,
) -> Result<(Connection, Option<crate::SelectedProtocol>), Error> {
    let opening = ClientOpening::numbered(
        handshake,
        destination,
        // budget: fixed
        std::sync::Arc::new(straumr_crypto::rng::OsRng),
        crate::conn::fresh_id(),
    )?;
    drive_client(io, opening).await.map_err(Into::into)
}

/// Sends the request and reads the answer.
///
/// The server may have answered and closed before the request was out, or refuse it and read no
/// more of it. After a transport write failure, the answer has
/// [`LAST_ANSWER_TIME`] to be complete, and never more than the opening has. That time is
/// fixed, or a server could put off the word of the failure with interim responses. It takes a
/// stream that ends a read in time.
///
/// If the time of the whole opening is over when nothing was found, that is what is told, and not
/// the failure. The adapter maps expiry to its opening timeout.
pub(crate) async fn drive_client(
    io: &mut impl OpeningIo,
    mut opening: ClientOpening,
) -> Result<(Connection, Option<crate::SelectedProtocol>), AnswerError> {
    let whole = io.cutoff().cloned();
    let sent = send(io, opening.request()).await;
    let mut parse = |chunk: &[u8]| {
        let answer = opening.answer(chunk).transpose()?;
        Some(answer.map(|mut opened| {
            opened.connection.feed_all(opened.leftover);
            (opened.connection, opened.protocol)
        }))
    };
    let (operation, lost) = match sent {
        Ok(()) => {
            let listen = if io.bounded() {
                Listen::UntilLoss
            } else {
                Listen::No
            };
            match receive(io, listen, &mut parse).await {
                Ok((reply, None)) => return reply,
                Ok((reply, Some(lost))) => {
                    return Err(refusal(reply).unwrap_or(AnswerError::Io(IoOperation::Write, lost)));
                }
                Err(Cut::Failed(error)) => return Err(error.into()),
                Err(Cut::Lost(lost)) => (IoOperation::Write, lost),
            }
        }
        // Neither a yield nor a broken local count contract is a failure
        // the peer could explain. Do not ask that stream for more bytes.
        Err((op, e))
            if straumr_time::is_deferred(&e)
                || e.get_ref().is_some_and(
                    <dyn std::error::Error + Send + Sync>::is::<straumr_base::BadCount>,
                ) =>
        {
            return Err(AnswerError::Io(op, e));
        }
        // To a blocking stream that is the end of the time, and no failure.
        Err((op, e)) if io.cutoff().is_none() && is_timeout(&e) => {
            return Err(AnswerError::Io(op, e));
        }
        Err((op, e)) if !io.bounded() => return Err(AnswerError::Io(op, e)),
        Err(e) => e,
    };
    let end = io.cap(LAST_ANSWER_TIME.into());
    let heard = within(end, receive(io, Listen::PastLoss, &mut parse)).await;
    let explained = match heard.filter(|_| !io.expired()) {
        Some(Ok((reply, _))) => refusal(reply),
        Some(Err(Cut::Failed(read))) if peer_explained(&read) => {
            Some(AnswerError::Io(IoOperation::Read, read))
        }
        Some(Err(Cut::Failed(read))) => {
            straumr_base::panics::discard(read);
            None
        }
        _ => None,
    };
    if let Some(explained) = explained {
        straumr_base::panics::discard(lost);
        return Err(explained);
    }
    if whole.is_some_and(|end| end.expired()) {
        return Err(AnswerError::Expired);
    }
    io.in_time()
        .map_err(|e| AnswerError::Io(IoOperation::Opening, e))?;
    Err(AnswerError::Io(operation, lost))
}

/// What an answer says of a failed write. Even a verified 101 cannot make the stream writable
/// again, and what breaks the rules explains nothing.
fn refusal<T>(reply: Result<T, AnswerError>) -> Option<AnswerError> {
    reply
        .err()
        .filter(|error| matches!(error, AnswerError::Refused(_)))
}

pub(crate) async fn send(
    io: &mut impl OpeningIo,
    mut bytes: &[u8],
) -> Result<(), (IoOperation, io::Error)> {
    use io::ErrorKind;

    poll_fn(|cx| {
        loop {
            ready!(permit(io, cx));
            if bytes.is_empty() {
                match io.poll_flush(cx) {
                    Poll::Ready(Err(e)) if e.kind() == ErrorKind::Interrupted => continue,
                    result => return result,
                }
            }
            match ready!(io.poll_write(cx, bytes)) {
                Ok(0) => return Poll::Ready(Err(ErrorKind::WriteZero.into())),
                Ok(n) => {
                    if let Err(error) = straumr_base::Transfer::Write.check(bytes.len(), n) {
                        io.lost();
                        return Poll::Ready(Err(error.into()));
                    }
                    bytes = &bytes[n..];
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    })
    .await
    .map_err(|e| {
        (
            if bytes.is_empty() {
                IoOperation::Flush
            } else {
                IoOperation::Write
            },
            e,
        )
    })
}

#[test]
fn settings_refusal_stops_at_the_injected_allowance() {
    use std::{pin::pin, task::Waker};
    use straumr_http_core::RefusalDrain;

    #[derive(Default)]
    struct Peer {
        caps: Vec<straumr_time::Timeout>,
        ended: bool,
        discarded: usize,
        response: Vec<u8>,
        eof: bool,
    }
    impl OpeningIo for Peer {
        fn cap(&mut self, time: straumr_time::Timeout) -> Option<Cutoff> {
            self.caps.push(time);
            None
        }
        fn poll_write(&mut self, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
            self.response.extend_from_slice(bytes);
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
            unreachable!()
        }
        fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl RefusingIo for Peer {
        fn poll_end_output(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.ended = true;
            Poll::Ready(Ok(()))
        }
        fn poll_discard(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            assert!(self.ended);
            if self.eof {
                return Poll::Ready(Ok(0));
            }
            let n = buf.len().min(3);
            self.discarded += n;
            assert!(self.discarded <= 7);
            Poll::Ready(Ok(n))
        }
    }
    let mut peer = Peer::default();
    let drain = RefusalDrain {
        timeout: Duration::from_millis(31),
        bytes: 7,
    };
    let mut cx = Context::from_waker(Waker::noop());
    let id = crate::conn::fresh_id();
    let (result, events) =
        straumr_test_support::observed(|| pin!(refuse(&mut peer, b"no", id, drain)).poll(&mut cx));
    assert!(result.is_ready());
    assert_eq!(
        events,
        [straumr_diagnostics::Event::WsCleanupIncomplete {
            connection: id,
            outcome: straumr_diagnostics::WsCleanup::DrainLimit
        }]
    );
    assert_eq!(
        peer.caps,
        [
            straumr_time::Timeout::Off,
            straumr_time::Timeout::After(drain.timeout)
        ]
    );
    assert_eq!(peer.discarded, drain.bytes);

    let mut peer = Peer {
        eof: true,
        ..Peer::default()
    };
    let refused = RequestRefusal::AllocationFailed;
    let opened = Err(Unopened::Refused(refused));
    let result = pin!(complete_accept(&mut peer, id, opened)).poll(&mut cx);
    assert!(matches!(result, Poll::Ready(Err(Error::Request(error))) if error == refused));
    assert_eq!(peer.response, UNAVAILABLE);
    assert!(peer.ended);
}
