//! Transport adapters supply only single reads, writes and flushes. Both sides
//! stop on a complete head before asking the transport for another byte.

use std::{
    future::poll_fn,
    io,
    task::{Context, Poll, ready},
};

use straumr_time::{Asked, Cutoff, ask, put_off};

use crate::{
    AcceptPolicy, Accepted, Acceptor, ClientHandshake, ClientOpening, Connection, Error,
    RequestRefusal,
};

/// The time that `accept`, `accept_with`, `connect` and `connect_with` have for the whole
/// opening handshake, in both drivers. Their `_until` forms take any other.
pub const OPENING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub(crate) trait OpeningIo {
    fn poll_read(&mut self, cx: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>>;
    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>>;
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Pollable transports run under this cutoff. Blocking sockets enforce
    /// their own deadline at each call and must complete in a single poll.
    fn cutoff(&self) -> Option<&Cutoff> {
        None
    }

    /// Whether the stream may have a socket of tokio's below it. A read of one
    /// is pending until the runtime has polled its reactor and heard of input,
    /// although the system has it already.
    #[cfg(feature = "tokio")]
    fn on_tokio(&self) -> bool {
        false
    }
}

/// What a server needs besides to end a connection that it has refused.
pub(crate) trait RefusingIo: OpeningIo {
    /// Ends the output. Reading goes on.
    fn poll_end_output(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    /// Reads what nobody wants. Zero is the end.
    fn poll_discard(&mut self, cx: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>>;
}

/// Why there is no connection for a request.
pub(crate) enum Unopened {
    /// With the response that is still to be [sent](send).
    Refused(RequestRefusal, Vec<u8>),
    Failed(io::Error),
}

impl From<io::Error> for Unopened {
    fn from(error: io::Error) -> Self {
        Self::Failed(error)
    }
}

/// Return control to the enclosing cutoff race before starting another
/// operation after expiry, and periodically even on a stream that always
/// returns Interrupted. The race owns the timeout and its error type.
fn permit(io: &impl OpeningIo, cx: &Context<'_>, calls: &mut usize) -> Poll<()> {
    if let Some(end) = io.cutoff() {
        if *calls >= crate::tuning::TURN || end.expired() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        *calls += 1;
    }
    Poll::Ready(())
}

enum ReadMode {
    Wait,
    /// Only for what is there already. A read that was put off or interrupted has not said that
    /// there is nothing, so the search goes on, but only so often, since it has to end by itself.
    AfterWriteFailure(io::Error),
}

/// What is read is parsed before the poll ends, so the buffer is on the stack
/// and not in the future. A task that opens a connection and then serves it
/// would keep that room for as long as it runs.
async fn receive<T>(
    io: &mut impl OpeningIo,
    mode: &ReadMode,
    mut parse: impl FnMut(&[u8]) -> Option<T>,
) -> io::Result<T> {
    let searching = matches!(mode, ReadMode::AfterWriteFailure(_));
    let over = || Poll::Ready(Err(io::ErrorKind::WouldBlock.into()));
    // Reads of a search that said nothing, across polls.
    let mut unheard = 0;
    poll_fn(|cx| {
        let mut chunk = [0; crate::tuning::STACK_READ];
        let mut calls = 0;
        loop {
            ready!(permit(io, cx, &mut calls));
            let read = ask(cx, |cx| io.poll_read(cx, &mut chunk));
            let interrupted =
                matches!(&read, Asked::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted);
            if searching && (interrupted || matches!(read, Asked::PutOff)) {
                unheard += 1;
                if unheard >= crate::tuning::TURN {
                    return over();
                }
            }
            let n = match read {
                Asked::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                Asked::Ready(Ok(n)) => n,
                Asked::Ready(Err(_)) if interrupted => continue,
                Asked::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Asked::Nothing if searching => return over(),
                Asked::Nothing => return Poll::Pending,
                Asked::PutOff => {
                    put_off();
                    return Poll::Pending;
                }
            };
            if let Some(result) = parse(chunk.get(..n).ok_or(io::ErrorKind::InvalidData)?) {
                return Poll::Ready(Ok(result));
            }
        }
    })
    .await
}

pub(crate) async fn accept(
    io: &mut impl OpeningIo,
    policy: &AcceptPolicy,
    connection: u64,
) -> Result<Accepted, Unopened> {
    let mut acceptor = Acceptor::numbered(policy.clone(), connection);
    let mut bytes = crate::conn::memory::WipedVec::default();
    let answer = receive(io, &ReadMode::Wait, |chunk| {
        // budget: max_head: at most one read beyond the head.
        let needed = bytes.len() + chunk.len();
        if needed > bytes.capacity() {
            let cap = (bytes.capacity() * 2)
                .min(policy.max_request_head() + crate::tuning::STACK_READ)
                .max(needed);
            bytes.move_to(Vec::with_capacity(cap));
        }
        bytes.extend_from_slice(chunk);
        acceptor.reply(&bytes).transpose()
    })
    .await?;
    match answer {
        Ok(accepted) => {
            send(io, &accepted.response).await?;
            Ok(accepted)
        }
        Err((refused, response)) => Err(Unopened::Refused(refused, response)),
    }
}

/// Whether a refusal went out. The refusal is the error that matters, so a failure to say
/// it is only reported.
pub(crate) fn told(sent: &io::Result<()>, connection: u64) -> bool {
    if let Err(error) = sent {
        straumr_diagnostics::report!(straumr_diagnostics::Event::WsRefusalWriteFailed {
            connection,
            kind: error.kind()
        });
    }
    sent.is_ok()
}

/// Ends a connection behind a refusal that went out in full. If input is left when a socket
/// is closed, or still comes after that, the system answers with a reset, and the client may
/// not get to read the refusal. So the output ends first, and what comes is thrown away
/// until the client closes too.
///
/// It follows every refusal: that nothing was left by the last read says nothing about what is
/// on its way. After a failed write it must not run, since the end of the output can
/// send what a stream still holds.
pub(crate) async fn goodbye(io: &mut impl RefusingIo) {
    // Whether or not the client hears of the end, it can have the refusal.
    let _ended = poll_fn(|cx| {
        let mut calls = 0;
        loop {
            ready!(permit(io, cx, &mut calls));
            match ready!(io.poll_end_output(cx)) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                result => return Poll::Ready(result),
            }
        }
    })
    .await;
    let mut left = crate::tuning::GOODBYE_BYTES;
    poll_fn(|cx| {
        let mut chunk = [0; crate::tuning::STACK_READ];
        let mut calls = 0;
        while left > 0 {
            ready!(permit(io, cx, &mut calls));
            let room = left.min(chunk.len());
            match ready!(io.poll_discard(cx, &mut chunk[..room])) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(0) | Err(_) => break,
                Ok(n) => left = left.saturating_sub(n),
            }
        }
        Poll::Ready(())
    })
    .await;
}

pub(crate) async fn connect(
    io: &mut impl OpeningIo,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
) -> Result<(Connection, Option<String>), Error> {
    drive_client(io, ClientOpening::new(handshake.clone(), host, path)?).await
}

pub(crate) async fn drive_client(
    io: &mut impl OpeningIo,
    mut opening: ClientOpening,
) -> Result<(Connection, Option<String>), Error> {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};

    // The server may have answered and closed before the request went out.
    // An unrelated failure gives no reason to attempt a blocking read. The kind decides
    // alone: a `TlsStream` gives a failure of its own TLS none of these three.
    let sent = send(io, opening.request()).await;
    let mode = match sent {
        Ok(()) => ReadMode::Wait,
        Err(e) if !matches!(e.kind(), BrokenPipe | ConnectionReset | ConnectionAborted) => {
            return Err(e.into());
        }
        Err(e) => {
            // The write heard of the end from the system, most likely before
            // the reactor did. Give it a turn before checking for a reply.
            #[cfg(feature = "tokio")]
            if io.on_tokio() {
                ::tokio::task::yield_now().await;
            }
            ReadMode::AfterWriteFailure(e)
        }
    };
    let reply = receive(io, &mode, |chunk| {
        let answer = opening.feed(chunk).transpose()?;
        Some(answer.map(|mut opened| {
            opened.connection.feed_all(opened.leftover);
            (opened.connection, opened.protocol)
        }))
    })
    .await;

    // Even a verified 101 cannot make the stream writable again. Keep the
    // original cause unless the peer explains why the connection ended.
    match (mode, reply) {
        (ReadMode::Wait, reply) => reply?,
        (_, Ok(Err(refusal @ Error::Refused(_)))) => Err(refusal),
        (_, Err(read)) if ended_by_peer(&read) => Err(read.into()),
        (ReadMode::AfterWriteFailure(write), _) => Err(write.into()),
    }
}

/// Whether the stream says that the peer gave the reason, as a `TlsStream` does of an alert.
/// It is asked without naming its type, since anybody may bring one, whatever features this
/// crate has. The payload itself has to say so. A cause below it can be about another connection.
fn ended_by_peer(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|payload| straumr_base::SaidByPeer::marks(payload))
}

pub(crate) async fn send(io: &mut impl OpeningIo, mut bytes: &[u8]) -> io::Result<()> {
    use io::ErrorKind;

    poll_fn(|cx| {
        let mut calls = 0;
        loop {
            ready!(permit(io, cx, &mut calls));
            if bytes.is_empty() {
                match io.poll_flush(cx) {
                    Poll::Ready(Err(e)) if e.kind() == ErrorKind::Interrupted => continue,
                    result => return result,
                }
            }
            match ready!(io.poll_write(cx, bytes)) {
                Ok(0) => return Poll::Ready(Err(ErrorKind::WriteZero.into())),
                Ok(n) => bytes = bytes.get(n..).ok_or(ErrorKind::InvalidData)?,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    })
    .await
}
