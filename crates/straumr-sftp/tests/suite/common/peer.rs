//! This peer speaks the SFTP crate's own test protocol. Family process tests instead need an executable and inherited descriptors.
//! The server's end of a session, played by a test.
//!
//! Such a server belongs to its test, which cannot pass if it panics or returns an error,
//! also after its last answer. That a client has gone is no error by itself: [`read_request`]
//! then finds nothing, and [`send`] says so. A request that is cut is one, and so is a client
//! that goes without the opening message. An operation may be given up at any point, but a test
//! that gives up the connection in the middle of a request brings pipes of its own.

use std::io::{self, Read, Write};
use std::thread::{self, JoinHandle};

use straumr_sftp::proto::{MAX_PACKET, kinds as kind};
use straumr_sftp::{Result, SessionOptions};
use straumr_test_wait::{joined, patience};

#[cfg(feature = "tokio")]
use super::quick;
use super::{split, version};

#[cfg(feature = "tokio")]
pub use on_tokio::*;

#[cfg(unix)]
pub mod filesystem;
mod served;
mod tests;

pub(crate) use served::on_both;
pub use served::{Driver, Served};

/// The kind of a request and its ID.
const SHORTEST: usize = 1 + 4;

/// A request as the server sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub kind: u8,
    pub id: u32,
    pub body: Vec<u8>,
}

impl Seen {
    /// From a whole packet, with its length in front.
    pub fn parse(packet: &[u8]) -> io::Result<Self> {
        let Some((length, body)) = packet.split_first_chunk() else {
            return Err(cut(packet.len(), 4));
        };
        let length = body_length(*length)?;
        if body.len() > length {
            return Err(invalid(format!("more than a request of {length} bytes")));
        }
        match body.split_first_chunk() {
            Some((&[kind, a, b, c, d], rest)) if body.len() == length => Ok(Self {
                kind,
                id: u32::from_be_bytes([a, b, c, d]),
                body: rest.to_vec(),
            }),
            _ => Err(cut(body.len(), length)),
        }
    }

    /// The length-prefixed field at the start of `body`, and the rest.
    pub fn field(&self) -> (&[u8], &[u8]) {
        split(&self.body)
    }

    /// Offset and length of a READ, or offset and data length of a WRITE.
    pub fn range(&self) -> (u64, u32) {
        let rest = self.field().1;
        (
            u64::from_be_bytes(rest[..8].try_into().unwrap()),
            u32::from_be_bytes(rest[8..12].try_into().unwrap()),
        )
    }

    pub fn written(&self) -> &[u8] {
        split(&self.field().1[8..]).0
    }
}

fn invalid(what: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn cut(got: usize, of: usize) -> io::Error {
    let what = format!("a request was cut: {got} of {of} bytes");
    io::Error::new(io::ErrorKind::UnexpectedEof, what)
}

/// How much comes behind this length of a request.
pub fn body_length(length: [u8; 4]) -> io::Result<usize> {
    let length = u32::from_be_bytes(length) as usize;
    if (SHORTEST..=MAX_PACKET).contains(&length) {
        Ok(length)
    } else {
        Err(invalid(format!("a request of {length} bytes")))
    }
}

/// The opening message has its version where a request has its ID.
fn check_opening(first: Option<Seen>) -> io::Result<()> {
    match first {
        Some(Seen {
            kind: kind::INIT,
            id: kind::PROTOCOL_VERSION,
            body,
        }) if body.is_empty() => Ok(()),
        first => Err(invalid(format!("no opening message: {first:?}"))),
    }
}

/// `false` if nobody reads any more.
fn unless_gone(written: io::Result<()>) -> io::Result<bool> {
    match written {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(error) => Err(error),
    }
}

/// The next request, or nothing if the client has gone.
pub fn read_request(from: &mut (impl Read + ?Sized)) -> io::Result<Option<Seen>> {
    let mut packet = Vec::new();
    Read::take(&mut *from, 4).read_to_end(&mut packet)?;
    if packet.is_empty() {
        return Ok(None);
    }
    if let Some(length) = packet.first_chunk() {
        let length = body_length(*length)?;
        Read::take(&mut *from, length as u64).read_to_end(&mut packet)?;
    }
    Seen::parse(&packet).map(Some)
}

/// The next request, from a client that has to make one.
pub fn expect_request(from: &mut (impl Read + ?Sized)) -> io::Result<Seen> {
    read_request(from)?.ok_or_else(|| invalid("the client has gone without a request".to_owned()))
}

/// Whether the client still reads.
pub fn send(to: &mut (impl Write + ?Sized), bytes: &[u8]) -> io::Result<bool> {
    unless_gone(to.write_all(bytes))
}

/// The server, or some other end of a connection, on a thread of its own. Dropping this waits
/// for its end, and passes its panic on. So what it waits for has to be gone or done before.
/// While the test fails already nothing is waited for, and the thread can go on.
pub struct Peer(Option<JoinHandle<()>>);

impl Peer {
    pub fn start(server: impl FnOnce() -> io::Result<()> + Send + 'static) -> Self {
        Self(Some(thread::spawn(move || finish(server()))))
    }
}

/// An error is told where it is made: the test may fail first, and then nobody asks for it.
fn finish(result: io::Result<()>) {
    if let Err(error) = result {
        panic!("the server of this test failed: {error}");
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        if !thread::panicking()
            && let Some(thread) = self.0.take()
        {
            joined("the server of this test", patience(), thread);
        }
    }
}

/// Connect to a server that runs `script` after reading the opening message.
pub fn scripted(
    driver: Driver,
    options: SessionOptions,
    script: impl FnOnce(&mut dyn Read, &mut dyn Write) -> io::Result<()> + Send + 'static,
) -> Result<Served> {
    Served::connect(driver, options, |read, write| {
        check_opening(read_request(read)?)?;
        script(read, write)
    })
}

/// Connect to a server that says nothing at all. The client may give up before it has said
/// anything either.
pub fn silent(driver: Driver, options: SessionOptions) -> Result<Served> {
    Served::connect(driver, options, |read, _| {
        let first = read_request(read)?;
        if first.is_some() {
            check_opening(first)?;
        }
        while read_request(read)?.is_some() {}
        Ok(())
    })
}

/// Connect to a server that answers each request with what `answer` returns, until that is
/// `None`. An empty answer says nothing, and the next request is read. Those that the client had
/// sent when it went are put to `answer` as well.
pub fn answering(
    driver: Driver,
    options: SessionOptions,
    extensions: &'static [straumr_sftp::Extension],
    answer: impl FnMut(&Seen) -> Option<Vec<u8>> + Send + 'static,
) -> Served {
    scripted(driver, options, move |read, write| {
        answers(read, write, extensions, answer)
    })
    .unwrap()
}

fn answers(
    read: &mut dyn Read,
    write: &mut dyn Write,
    extensions: &[straumr_sftp::Extension],
    mut answer: impl FnMut(&Seen) -> Option<Vec<u8>>,
) -> io::Result<()> {
    let mut heard = send(write, &version(extensions))?;
    while let Some(request) = read_request(read)? {
        let Some(reply) = answer(&request) else {
            break;
        };
        heard = heard && send(write, &reply)?;
    }
    Ok(())
}

/// The same on Tokio, where the servers of a test are tasks of its runtime.
#[cfg(feature = "tokio")]
mod on_tokio {
    use straumr_sftp::tokio::Sftp;
    use straumr_test_wait::{Supervised, paused, supervised};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};

    use super::{
        Seen, SessionOptions, body_length, check_opening, finish, io, quick, unless_gone, version,
    };

    /// The servers of one test. Only [`with_peers`] and [`with_peers_paused`] make this, and they
    /// wait for the end of every one once the test is done and its clients are gone.
    pub struct Peers(Supervised);

    impl Peers {
        pub fn start(&self, server: impl Future<Output = io::Result<()>> + Send + 'static) {
            self.0.start(async { finish(server.await) });
        }
    }

    /// Runs a test on a runtime of its own. A server that does not end is a hang as well: if it
    /// waits for something, the test has to give it that.
    pub fn with_peers<T>(test: impl AsyncFnOnce(&Peers) -> T) -> T {
        let test = async |peers| test(&Peers(peers)).await;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(straumr_test_wait::with_peers(test))
    }

    /// The same where the time of the runtime stands still.
    pub fn with_peers_paused<T: Send + 'static>(
        test: impl AsyncFnOnce(&Peers) -> T + Send + 'static,
    ) -> T {
        paused::run(|| supervised(async |peers| test(&Peers(peers)).await))
    }

    /// As [`read_request`](super::read_request).
    pub async fn read_request_async(
        from: &mut (impl AsyncRead + Unpin),
    ) -> io::Result<Option<Seen>> {
        let mut packet = Vec::new();
        from.take(4).read_to_end(&mut packet).await?;
        if packet.is_empty() {
            return Ok(None);
        }
        if let Some(length) = packet.first_chunk() {
            let length = body_length(*length)?;
            from.take(length as u64).read_to_end(&mut packet).await?;
        }
        Seen::parse(&packet).map(Some)
    }

    /// As [`send`](super::send).
    pub async fn send_async(to: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<bool> {
        unless_gone(to.write_all(bytes).await)
    }

    pub async fn take_opening_async(from: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
        check_opening(read_request_async(from).await?)
    }

    /// Reads what still comes, until the client has gone.
    pub async fn until_gone(from: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
        while read_request_async(from).await?.is_some() {}
        Ok(())
    }

    /// Connect to a server on the other end of a small in-memory pipe, which goes on as that of
    /// [`answering`](super::answering) does. A request that is never to be answered gets an empty
    /// answer: one that waits for ever keeps the test from ending.
    pub async fn scripted_async<F: Future<Output = Option<Vec<u8>>> + Send + 'static>(
        peers: &Peers,
        extensions: &'static [straumr_sftp::Extension],
        answer: impl FnMut(Seen) -> F + Send + 'static,
    ) -> Sftp {
        scripted_async_with(peers, quick(), extensions, answer).await
    }

    pub async fn scripted_async_with<F: Future<Output = Option<Vec<u8>>> + Send + 'static>(
        peers: &Peers,
        options: SessionOptions,
        extensions: &'static [straumr_sftp::Extension],
        answer: impl FnMut(Seen) -> F + Send + 'static,
    ) -> Sftp {
        let (client, server) = tokio::io::duplex(100);
        let (read, write) = tokio::io::split(client);
        peers.start(answers(server, extensions, answer));
        Sftp::from_io(read, write, options).await.unwrap()
    }

    pub(super) async fn answers<F: Future<Output = Option<Vec<u8>>> + Send>(
        mut server: DuplexStream,
        extensions: &[straumr_sftp::Extension],
        mut answer: impl FnMut(Seen) -> F + Send,
    ) -> io::Result<()> {
        take_opening_async(&mut server).await?;
        let mut heard = send_async(&mut server, &version(extensions)).await?;
        while let Some(request) = read_request_async(&mut server).await? {
            let Some(reply) = answer(request).await else {
                break;
            };
            heard = heard && send_async(&mut server, &reply).await?;
        }
        Ok(())
    }
}
