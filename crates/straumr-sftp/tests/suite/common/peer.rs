//! The server's end of a session, played by a test.
//!
//! Such a server belongs to its test, which cannot pass if it panics or returns an error,
//! also after its last answer. That a client has gone is no error by itself: [`read_request`]
//! then finds nothing, and [`send`] says so. A request that is cut is one, and so is a client
//! that goes without the opening message. An operation may be given up at any point, but a test
//! that gives up the connection in the middle of a request brings pipes of its own.

use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use straumr_sftp::proto::{MAX_PACKET, kinds as kind};
use straumr_sftp::{Result, SessionOptions, Sftp};
use straumr_test_support::patience;

#[cfg(feature = "tokio")]
use super::quick;
use super::{split, version};

#[cfg(feature = "tokio")]
pub use on_tokio::*;

mod tests;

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
pub fn read_request(from: &mut impl Read) -> io::Result<Option<Seen>> {
    let mut packet = Vec::new();
    from.by_ref().take(4).read_to_end(&mut packet)?;
    if packet.is_empty() {
        return Ok(None);
    }
    if let Some(length) = packet.first_chunk() {
        let length = body_length(*length)?;
        from.by_ref().take(length as u64).read_to_end(&mut packet)?;
    }
    Seen::parse(&packet).map(Some)
}

/// The next request, from a client that has to make one.
pub fn expect_request(from: &mut impl Read) -> io::Result<Seen> {
    read_request(from)?.ok_or_else(|| invalid("the client has gone without a request".to_owned()))
}

/// Whether the client still reads.
pub fn send(to: &mut impl Write, bytes: &[u8]) -> io::Result<bool> {
    unless_gone(to.write_all(bytes))
}

/// The server, or some other end of a connection, on a thread of its own. Dropping this waits
/// for its end, and passes its panic on. So what it waits for has to be gone or done before.
/// While the test fails already nothing is waited for, and the thread can go on.
pub struct Peer {
    /// Nothing is sent, but it is closed as the thread ends.
    running: mpsc::Receiver<()>,
    thread: Option<JoinHandle<()>>,
}

impl Peer {
    pub fn start(server: impl FnOnce() -> io::Result<()> + Send + 'static) -> Self {
        let (ends, running) = mpsc::channel();
        let thread = thread::spawn(move || {
            let _ends = ends;
            finish(server());
        });
        Self {
            running,
            thread: Some(thread),
        }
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
        if thread::panicking() {
            return;
        }
        let end = self.running.recv_timeout(patience());
        assert_ne!(
            end,
            Err(mpsc::RecvTimeoutError::Timeout),
            "the server of this test does not end"
        );
        if let Some(Err(panic)) = self.thread.take().map(JoinHandle::join) {
            std::panic::resume_unwind(panic);
        }
    }
}

/// A session and the server that a test plays for it, which ends with it.
pub struct Served {
    // In this order: the server waits for the client to go.
    client: Sftp,
    _server: Peer,
}

impl Served {
    pub fn close(self) -> Result<()> {
        self.client.close()
    }
}

impl std::ops::Deref for Served {
    type Target = Sftp;

    fn deref(&self) -> &Sftp {
        &self.client
    }
}

impl std::ops::DerefMut for Served {
    fn deref_mut(&mut self) -> &mut Sftp {
        &mut self.client
    }
}

impl std::fmt::Debug for Served {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.client.fmt(f)
    }
}

/// Who plays the server at one end of two pipes, and the other ends. Variables are dropped from
/// the last to the first, so the server comes first: it waits for the others to go.
fn play(
    server: impl FnOnce(&mut PipeReader, &mut PipeWriter) -> io::Result<()> + Send + 'static,
) -> (Peer, PipeReader, PipeWriter) {
    let (mut server_read, client_write) = io::pipe().unwrap();
    let (client_read, mut server_write) = io::pipe().unwrap();
    let peer = Peer::start(move || server(&mut server_read, &mut server_write));
    (peer, client_read, client_write)
}

fn connect(
    options: SessionOptions,
    server: impl FnOnce(&mut PipeReader, &mut PipeWriter) -> io::Result<()> + Send + 'static,
) -> Result<Served> {
    let (peer, read, write) = play(server);
    // If no session comes about, the server is waited for here.
    let client = Sftp::from_io(read, write, None, options)?;
    Ok(Served {
        client,
        _server: peer,
    })
}

/// Connect to a server that runs `script` after reading the opening message.
pub fn scripted(
    options: SessionOptions,
    script: impl FnOnce(&mut PipeReader, &mut PipeWriter) -> io::Result<()> + Send + 'static,
) -> Result<Served> {
    connect(options, |read, write| {
        check_opening(read_request(read)?)?;
        script(read, write)
    })
}

/// Connect to a server that says nothing at all. The client may give up before it has said
/// anything either.
pub fn silent(options: SessionOptions) -> Result<Served> {
    connect(options, |read, _| {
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
    options: SessionOptions,
    extensions: &'static [straumr_sftp::Extension],
    answer: impl FnMut(&Seen) -> Option<Vec<u8>> + Send + 'static,
) -> Served {
    scripted(options, move |read, write| {
        answers(read, write, extensions, answer)
    })
    .unwrap()
}

fn answers(
    read: &mut PipeReader,
    write: &mut PipeWriter,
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
    use std::cell::RefCell;

    use straumr_sftp::tokio::Sftp;
    use straumr_test_support::{paused, woken_within};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
    use tokio::task::JoinHandle;

    use super::{
        Seen, SessionOptions, body_length, check_opening, finish, io, patience, quick, unless_gone,
        version,
    };

    /// The servers of one test. Only [`with_peers`] and [`with_peers_paused`] make this, and they
    /// wait for the end of every one once the test is done and its clients are gone.
    pub struct Peers(RefCell<Vec<JoinHandle<()>>>);

    impl Peers {
        pub fn start(&self, server: impl Future<Output = io::Result<()>> + Send + 'static) {
            let task = tokio::spawn(async { finish(server.await) });
            self.0.borrow_mut().push(task);
        }

        async fn settle(self) {
            for task in self.0.into_inner() {
                if let Err(error) = task.await {
                    std::panic::resume_unwind(error.into_panic());
                }
            }
        }
    }

    async fn supervised<T>(test: impl AsyncFnOnce(&Peers) -> T) -> T {
        let peers = Peers(RefCell::default());
        let result = test(&peers).await;
        peers.settle().await;
        result
    }

    /// Runs a test on a runtime of its own. A server that does not end is a hang as well: if it
    /// waits for something, the test has to give it that.
    pub fn with_peers<T>(test: impl AsyncFnOnce(&Peers) -> T) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async { woken_within(patience(), supervised(test)).await })
            .expect("the test or a server of it hangs")
    }

    /// The same where the time of the runtime stands still.
    pub fn with_peers_paused<T: Send + 'static>(
        test: impl AsyncFnOnce(&Peers) -> T + Send + 'static,
    ) -> T {
        paused::run(|| supervised(test))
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
