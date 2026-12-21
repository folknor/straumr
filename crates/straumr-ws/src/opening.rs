//! Transport adapters supply only a read and a flushed write. Both sides
//! stop on a complete head before asking the transport for another byte.

use std::io;

use crate::{AcceptPolicy, Accepted, Acceptor, ClientHandshake, ClientOpening, Connection, Error};

#[cfg(feature = "dial")]
use crate::{OpeningResponse, Refusal, ResponseRejected, client::ResponseBuffer};

pub(crate) trait OpeningIo {
    async fn read(&mut self, chunk: &mut [u8]) -> io::Result<usize>;
    async fn send(&mut self, bytes: &[u8]) -> io::Result<()>;
}

async fn receive<T>(
    io: &mut impl OpeningIo,
    mut parse: impl FnMut(&[u8]) -> Option<T>,
) -> io::Result<T> {
    let mut chunk = [0; 4096];
    loop {
        let n = match io.read(&mut chunk).await {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if let Some(result) = parse(chunk.get(..n).ok_or(io::ErrorKind::InvalidData)?) {
            return Ok(result);
        }
    }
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
            io.send(&accepted.response).await?;
            Ok(accepted)
        }
        Err((refused, response)) => {
            // The refusal takes precedence over a failed best-effort write.
            if let Err(error) = io.send(&response).await {
                straumr_diagnostics::report!(straumr_diagnostics::Event::WsRefusalWriteFailed {
                    kind: error.kind()
                });
            }
            Err(Error::Request(refused))
        }
    }
}

#[cfg(feature = "dial")]
pub(crate) enum ClientError {
    Io(io::Error),
    Refused(Refusal),
    Rejected(ResponseRejected),
}

#[cfg(feature = "dial")]
pub(crate) struct Opened {
    pub(crate) protocol: Option<String>,
    pub(crate) leftover: Vec<u8>,
}

pub(crate) async fn connect(
    io: &mut impl OpeningIo,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
) -> Result<(Connection, Option<String>), Error> {
    let mut opening = ClientOpening::new(handshake.clone(), host, path)?;
    io.send(opening.request()).await?;
    receive(io, |chunk| {
        let answer = opening.feed(chunk).transpose()?;
        Some(answer.map(|mut opened| {
            opened.connection.feed_all(opened.leftover);
            (opened.connection, opened.protocol)
        }))
    })
    .await?
}

/// Dialers validate and serialize before making a network connection.
#[cfg(feature = "dial")]
pub(crate) async fn upgrade(
    io: &mut impl OpeningIo,
    request: &[u8],
    handshake: &ClientHandshake,
) -> Result<Opened, ClientError> {
    io.send(request).await.map_err(ClientError::Io)?;
    let mut response = ResponseBuffer::default();
    receive(io, |chunk| {
        let answer = response.feed(handshake, chunk).transpose()?;
        Some(match answer {
            Err(e) => Err(ClientError::Rejected(e)),
            Ok((OpeningResponse::Refused(r), _)) => Err(ClientError::Refused(r)),
            // budget: max_head: the selected protocol and at most one read of frames.
            Ok((OpeningResponse::Opened { protocol }, leftover)) => Ok(Opened {
                protocol: protocol.map(str::to_owned),
                leftover: leftover.to_vec(),
            }),
        })
    })
    .await
    .map_err(ClientError::Io)?
}

#[cfg(any(feature = "dial", feature = "tokio"))]
pub(crate) async fn send<S>(
    stream: &mut S,
    mut bytes: &[u8],
    mut write: impl FnMut(
        &mut S,
        &mut core::task::Context<'_>,
        &[u8],
    ) -> core::task::Poll<std::io::Result<usize>>,
    mut flush: impl FnMut(&mut S, &mut core::task::Context<'_>) -> core::task::Poll<std::io::Result<()>>,
) -> std::io::Result<()> {
    use core::{
        future::poll_fn,
        task::{Poll, ready},
    };
    use std::io::ErrorKind;

    poll_fn(|cx| {
        while !bytes.is_empty() {
            match ready!(write(stream, cx, bytes)) {
                Ok(0) => return Poll::Ready(Err(ErrorKind::WriteZero.into())),
                Ok(n) => bytes = bytes.get(n..).unwrap_or_default(),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        flush(stream, cx)
    })
    .await
}
