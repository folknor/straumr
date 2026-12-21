//! Transport adapters supply only a read and a flushed write. Both sides
//! stop on a complete head before asking the transport for another byte.

use std::io;

use crate::{
    AcceptPolicy, Accepted, Acceptor, ClientHandshake, Connection, Error, HeadReader,
    OpeningResponse, Refusal, ResponseRejected,
};

pub(crate) trait OpeningIo {
    async fn read(&mut self, chunk: &mut [u8]) -> io::Result<usize>;
    async fn send(&mut self, bytes: &[u8]) -> io::Result<()>;
}

async fn receive<T>(
    io: &mut impl OpeningIo,
    mut parse: impl FnMut(&[u8]) -> Option<T>,
) -> io::Result<(T, Vec<u8>)> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let n = match io.read(&mut chunk).await {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        // budget: max_head: parsing stops at MAX_HEAD plus at most one read.
        bytes.extend_from_slice(chunk.get(..n).ok_or(io::ErrorKind::InvalidData)?);
        if let Some(result) = parse(&bytes) {
            return Ok((result, bytes));
        }
    }
}

pub(crate) async fn accept(
    io: &mut impl OpeningIo,
    policy: &AcceptPolicy,
) -> Result<Accepted, Error> {
    let mut acceptor = Acceptor::with_policy(policy.clone());
    let (answer, _) = receive(io, |bytes| acceptor.reply(bytes).transpose()).await?;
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

pub(crate) enum ClientError {
    Io(io::Error),
    Refused(Refusal),
    Rejected(ResponseRejected),
}

impl From<ClientError> for Error {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::Io(e) => Self::Io(e),
            ClientError::Refused(r) => Self::Refused(r),
            ClientError::Rejected(e) => Self::Response(e),
        }
    }
}

pub(crate) struct Opened {
    pub(crate) protocol: Option<String>,
    pub(crate) leftover: Vec<u8>,
}

pub(crate) async fn connect(
    io: &mut impl OpeningIo,
    host: &str,
    path: &str,
    handshake: &ClientHandshake,
) -> Result<(Opened, Connection), Error> {
    let mut request = Vec::new();
    handshake.write_request(host, path, &mut request)?;
    let opened = upgrade(io, &request, handshake).await?;
    Ok((opened, handshake.connection()?))
}

/// Dialers must validate and serialize before making a network connection.
pub(crate) async fn upgrade(
    io: &mut impl OpeningIo,
    request: &[u8],
    handshake: &ClientHandshake,
) -> Result<Opened, ClientError> {
    io.send(request).await.map_err(ClientError::Io)?;
    let mut reader = HeadReader::new();
    let (answer, mut bytes) = receive(io, |bytes| reader.read_client(handshake, bytes).transpose())
        .await
        .map_err(ClientError::Io)?;
    let (answer, consumed) = answer.map_err(ClientError::Rejected)?;
    match answer {
        OpeningResponse::Refused(r) => Err(ClientError::Refused(r)),
        OpeningResponse::Opened { protocol } => {
            // budget: max_head: the selected protocol and at most one read of frames.
            let protocol = protocol.map(str::to_owned);
            bytes.drain(..consumed);
            Ok(Opened {
                protocol,
                leftover: bytes,
            })
        }
    }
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
