//! Transport adapters supply only single reads, writes and flushes. Both sides
//! stop on a complete head before asking the transport for another byte.

use std::{
    future::poll_fn,
    io,
    task::{Context, Poll, ready},
};

use straumr_time::Cutoff;

use crate::{AcceptPolicy, Accepted, Acceptor, ClientHandshake, ClientOpening, Connection, Error};

pub(crate) trait OpeningIo {
    fn poll_read(&mut self, cx: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>>;
    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>>;
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Pollable transports run under this cutoff. Blocking sockets enforce
    /// their own deadline at each call and must complete in a single poll.
    fn cutoff(&self) -> Option<&Cutoff> {
        None
    }
}

/// Return control to the enclosing cutoff race before starting another
/// operation after expiry, and periodically even on a stream that always
/// returns Interrupted. The race owns the timeout and its error type.
fn permit(io: &impl OpeningIo, cx: &Context<'_>, calls: &mut usize) -> Poll<()> {
    if let Some(end) = io.cutoff() {
        if *calls >= 64 || end.expired() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        *calls += 1;
    }
    Poll::Ready(())
}

/// What is read is parsed before the poll ends, so the buffer is on the stack
/// and not in the future. A task that opens a connection and then serves it
/// would keep that room for as long as it runs.
async fn receive<T>(
    io: &mut impl OpeningIo,
    mut parse: impl FnMut(&[u8]) -> Option<T>,
) -> io::Result<T> {
    poll_fn(|cx| {
        let mut chunk = [0; 4096];
        let mut calls = 0;
        loop {
            ready!(permit(io, cx, &mut calls));
            let n = match ready!(io.poll_read(cx, &mut chunk)) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Poll::Ready(Err(e)),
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
) -> Result<Accepted, Error> {
    let mut acceptor = Acceptor::with_policy(policy.clone());
    let mut bytes = Vec::new();
    let answer = receive(io, |chunk| {
        // budget: max_head: at most one read beyond the head.
        bytes.extend_from_slice(chunk);
        acceptor.reply(&bytes).transpose()
    })
    .await?;
    match answer {
        Ok(accepted) => {
            send(io, &accepted.response).await?;
            Ok(accepted)
        }
        Err((refused, response)) => {
            // The refusal takes precedence over a failed best-effort write.
            if let Err(error) = send(io, &response).await {
                straumr_diagnostics::report!(straumr_diagnostics::Event::WsRefusalWriteFailed {
                    kind: error.kind()
                });
            }
            Err(Error::Request(refused))
        }
    }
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
    send(io, opening.request()).await?;
    receive(io, |chunk| {
        let answer = opening.feed(chunk).transpose()?;
        Some(answer.map(|mut opened| {
            opened.connection.feed_all(opened.leftover);
            (opened.connection, opened.protocol)
        }))
    })
    .await?
}

async fn send(io: &mut impl OpeningIo, mut bytes: &[u8]) -> io::Result<()> {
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
