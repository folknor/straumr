//! The protocol as a state machine, with no I/O and no clock.
//!
//! A driver moves bytes: it writes what [`Session::output`] holds and passes
//! what it reads to [`Session::receive`]. Many requests can be outstanding at
//! once. Everything that must survive a cancelled operation is kept here: the
//! half-written output, the requests that still await a reply, and replies
//! nobody has collected.

use std::collections::HashMap;

use crate::error::{Capability, Error, Limit, Op, Result};
use crate::wire::{
    self, Decoder, Extension, Extensions, Handle, Limits, Message, Reply, Request, StatVfs,
    StatusCode, protocol,
};

/// How many requests may await a reply.
pub const MAX_OUTSTANDING: usize = 1024;

/// How many more may be outstanding to close handles during cleanup.
pub(crate) const CLOSE_RESERVE: usize = 1024;

/// Compact the consumed prefix when another maximum-size frame would cross this threshold.
/// Outstanding request slots and the per-frame encoder bound the queued bytes.
const OUTPUT_COMPACT_AT: usize =
    MAX_OUTSTANDING * (wire::MAX_PACKET + 4) + CLOSE_RESERVE * (wire::MAX_HANDLE + 13);

/// Names one request of one [`Session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestId {
    number: u32,
    pub(crate) operation: Op,
}

/// The reply a request may get, besides a status that reports a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Status,
    Handle,
    Data(u32),
    Name,
    OneName,
    Attrs,
    StatVfs,
    Limits,
}

#[derive(Debug)]
struct Pending {
    expect: Expect,
    abandoned: bool,
    close: bool,
    /// Where the request ends in all the bytes ever queued.
    end: u64,
}

/// The client side of one SFTP connection.
#[derive(Debug)]
pub struct Session {
    decoder: Decoder,
    output: Vec<u8>,
    written: usize,
    /// All bytes ever handed to the driver from `output`.
    sent: u64,
    next_id: u32,
    pending: HashMap<u32, Pending>,
    replies: HashMap<u32, Reply>,
    extensions: Option<Extensions>,
    completed: u64,
    ended: bool,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    /// A session whose opening message waits in [`Session::output`].
    pub fn new() -> Self {
        Self {
            decoder: Decoder::default(),
            output: wire::init(),
            written: 0,
            sent: 0,
            next_id: 0,
            pending: HashMap::new(),
            replies: HashMap::new(),
            extensions: None,
            completed: 0,
            ended: false,
        }
    }

    /// Whether this session can continue exchanging messages.
    pub fn is_usable(&self) -> bool {
        !self.ended
    }

    pub(crate) fn end(&mut self) {
        self.ended = true;
    }

    /// Whether the server has answered the opening message.
    pub fn is_ready(&self) -> bool {
        self.extensions.is_some()
    }

    /// The extensions the server listed, as name and data.
    pub fn extensions(&self) -> &Extensions {
        static EMPTY: Extensions = Extensions::new();
        self.extensions.as_ref().unwrap_or(&EMPTY)
    }

    /// Bytes to send to the server.
    pub fn output(&self) -> &[u8] {
        &self.output[self.written..]
    }

    /// Say that the first `count` bytes of [`Session::output`] were sent.
    pub fn consume_output(&mut self, count: usize) {
        let count = count.min(self.output().len());
        self.written += count;
        self.sent += count as u64;
        if self.written == self.output.len() {
            self.output.clear();
            self.written = 0;
        }
    }

    /// Take all of [`Session::output`]. The taker must send every byte.
    pub fn take_output(&mut self) -> Vec<u8> {
        self.sent += self.output().len() as u64;
        self.output.drain(..self.written);
        self.written = 0;
        std::mem::take(&mut self.output)
    }

    /// Requests that still await a reply.
    pub fn outstanding(&self) -> usize {
        self.pending.len()
    }

    /// Messages received so far. A driver can tell progress by it.
    pub fn completed(&self) -> u64 {
        self.completed
    }

    pub(crate) fn require_extension(&self, extension: Extension) -> Result<()> {
        if !self.extensions().supports(extension) {
            return Err(Error::Unsupported(Capability::Extension(extension)));
        }
        Ok(())
    }

    /// Queue a request. Replies that nobody has taken count against the limit
    /// of [`MAX_OUTSTANDING`] too.
    pub fn request(&mut self, request: &Request<'_>) -> Result<RequestId> {
        if self.ended {
            return Err(Error::Disconnected);
        }
        if !self.is_ready() {
            return Err(protocol("a request before the server's version"));
        }
        if let Some(extension) = request.extension() {
            self.require_extension(extension)?;
        }
        if self.pending.len() + self.replies.len() >= MAX_OUTSTANDING {
            return Err(Error::LimitExceeded(Limit::Outstanding));
        }
        self.queue(request, false)
    }

    /// Queue the close of a handle whose owner is gone.
    pub fn close_abandoned(&mut self, handle: &Handle) -> Result<()> {
        if self.ended {
            return Err(Error::Disconnected);
        }
        if self.pending.len() >= MAX_OUTSTANDING + CLOSE_RESERVE {
            return Err(Error::LimitExceeded(Limit::Cleanup));
        }
        self.queue(&Request::Close { handle }, true).map(drop)
    }

    fn queue(&mut self, request: &Request<'_>, abandoned: bool) -> Result<RequestId> {
        // Keep consumed bytes from accumulating if writes and requests interleave.
        if self.output.len() + wire::MAX_PACKET + 4 > OUTPUT_COMPACT_AT {
            self.output.drain(..self.written);
            self.written = 0;
        }
        let id = self.free_id();
        request.encode(id, &mut self.output)?;
        let expect = match request {
            Request::Open { .. } | Request::OpenDir { .. } => Expect::Handle,
            Request::Read { len, .. } => Expect::Data(*len),
            Request::ReadDir { .. } => Expect::Name,
            Request::RealPath { .. } | Request::ReadLink { .. } => Expect::OneName,
            Request::Stat { .. } | Request::Lstat { .. } | Request::Fstat { .. } => Expect::Attrs,
            Request::StatVfs { .. } => Expect::StatVfs,
            Request::Limits => Expect::Limits,
            _ => Expect::Status,
        };
        let end = self.sent + self.output().len() as u64;
        let pending = Pending {
            expect,
            abandoned,
            close: matches!(request, Request::Close { .. }),
            end,
        };
        self.pending.insert(id, pending);
        Ok(RequestId {
            number: id,
            operation: request.operation(),
        })
    }

    /// Ids wrap around on a long connection, so skip any still in use.
    fn free_id(&mut self) -> u32 {
        loop {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            if !self.pending.contains_key(&id) && !self.replies.contains_key(&id) {
                return id;
            }
        }
    }

    /// Process bytes from the server.
    ///
    /// After an error the two sides no longer agree on the state of the
    /// connection, and the session refuses further input and requests.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<()> {
        if self.ended {
            return Err(Error::Disconnected);
        }
        let result = self.receive_inner(bytes);
        self.ended = result.is_err();
        result
    }

    fn receive_inner(&mut self, bytes: &[u8]) -> Result<()> {
        self.decoder.feed(bytes);
        while let Some(message) = self.decoder.next_message()? {
            self.completed += 1;
            match message {
                Message::Version {
                    version,
                    extensions,
                } => {
                    if self.is_ready() {
                        return Err(protocol("a second version message"));
                    }
                    if version != wire::VERSION {
                        return Err(protocol(format!(
                            "the server speaks SFTP version {version}, not 3"
                        )));
                    }
                    self.extensions = Some(extensions);
                }
                Message::Reply { id, reply } => self.accept(id, reply)?,
            }
        }
        Ok(())
    }

    fn accept(&mut self, id: u32, reply: Reply) -> Result<()> {
        let Some(pending) = self.pending.get(&id) else {
            return Err(protocol(format!("a reply to unknown request {id}")));
        };
        // What was handed over may still be on its way out, so this does not
        // prove that the server has the request. It keeps a server that answers
        // ahead from making the output grow without end.
        if pending.end > self.sent {
            return Err(protocol(format!("a reply to request {id}, not yet sent")));
        }
        let fits = match (&reply, pending.expect) {
            (Reply::Status(_), Expect::Status) => true,
            // Success without the thing that was asked for is no answer.
            (Reply::Status(s), _) => s.code != StatusCode::Ok,
            (Reply::Handle(_), Expect::Handle)
            | (Reply::Name(_), Expect::Name)
            | (Reply::Attrs(_), Expect::Attrs) => true,
            (Reply::Name(names), Expect::OneName) => names.len() == 1,
            (Reply::Extended(payload), Expect::StatVfs) => StatVfs::decode(payload).is_ok(),
            (Reply::Extended(payload), Expect::Limits) => Limits::decode(payload).is_ok(),
            (Reply::Data(data), Expect::Data(asked)) => {
                !data.is_empty() && data.len() <= asked as usize
            }
            _ => false,
        };
        if !fits {
            return Err(protocol(format!("a reply that does not fit request {id}")));
        }
        let abandoned = pending.abandoned;
        if pending.close
            && let Reply::Status(status) = &reply
            && status.code != StatusCode::Ok
        {
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpCloseRefused);
        }
        self.pending.remove(&id);
        if abandoned {
            self.discard(reply)?;
        } else {
            self.replies.insert(id, reply);
        }
        Ok(())
    }

    fn discard(&mut self, reply: Reply) -> Result<()> {
        match reply {
            Reply::Handle(handle) => self.close_abandoned(&handle),
            _ => Ok(()),
        }
    }

    /// Hand back the buffer of a [`Reply::Data`] once its bytes are used, so
    /// a later read reply is decoded into it rather than into a new one.
    pub fn recycle(&mut self, data: Vec<u8>) {
        self.decoder.recycle(data);
    }

    /// The reply to `id`, once it has arrived. It is handed out once.
    pub fn take_reply(&mut self, id: RequestId) -> Option<Reply> {
        self.replies.remove(&id.number)
    }

    /// Give up on every request made so far.
    ///
    /// The server still carries them out, and their replies are still checked.
    /// A handle that comes back is closed.
    pub fn abandon_all(&mut self) -> Result<()> {
        for pending in self.pending.values_mut() {
            pending.abandoned = true;
        }
        for (_, reply) in std::mem::take(&mut self.replies) {
            self.discard(reply)?;
        }
        Ok(())
    }
}
