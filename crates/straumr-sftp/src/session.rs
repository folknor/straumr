//! The protocol as a state machine, with no I/O and no clock.
//!
//! A driver moves bytes: it writes what [`Session::output`] holds and passes
//! what it reads to [`Session::receive`]. Many requests can be outstanding at
//! once. Everything that must survive a cancelled operation is kept here: the
//! half-written output, the requests that still await a reply, and replies
//! nobody has collected.

use crate::error::protocol;
use crate::model::{Attrs, Handle, Limits, StatVfs};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{Capability, Error, Limit, Op, Result, Violation};
use crate::proto::{
    self, Decoder, Extension, Extensions, Hidden, Message, Name, Reply, Request, Status, StatusCode,
};
use std::fmt;

/// How many requests may await a reply.
pub const MAX_OUTSTANDING: usize = 1024;

/// How many more may be outstanding to close handles during cleanup.
pub(crate) const CLOSE_RESERVE: usize = 1024;

/// Compact the consumed prefix when another maximum-size frame would cross this threshold.
/// Outstanding request slots and the per-frame encoder bound the queued bytes.
const OUTPUT_COMPACT_AT: usize =
    MAX_OUTSTANDING * proto::frame_len(proto::MAX_PACKET) + CLOSE_RESERVE * proto::MAX_CLOSE_FRAME;

/// Names one request and its response type.
#[derive(Debug)]
pub struct Ticket<R> {
    number: u32,
    session: u64,
    end: u64,
    pub(crate) operation: Op,
    extract: fn(Answer) -> std::result::Result<R, Status>,
}
impl<R> Copy for Ticket<R> {}
impl<R> Clone for Ticket<R> {
    fn clone(&self) -> Self {
        *self
    }
}

/// A reply checked against the original request.
#[derive(PartialEq, Eq)]
pub enum Answer {
    /// A status, including success for requests with no response body.
    Status(Status),
    /// An opened file or directory.
    Handle(Handle),
    /// Bytes returned for a read.
    Data(Vec<u8>),
    /// A directory listing batch.
    Name(Vec<Name>),
    /// A single pathname returned by realpath or readlink.
    OneName(Vec<u8>),
    /// File metadata.
    Attrs(Attrs),
    /// Filesystem statistics.
    StatVfs(StatVfs),
    /// Server limits.
    Limits(Limits),
}

/// With the length alone of data.
impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(status) => f.debug_tuple("Status").field(status).finish(),
            Self::Handle(handle) => f.debug_tuple("Handle").field(handle).finish(),
            Self::Data(data) => f.debug_tuple("Data").field(&Hidden(data.len())).finish(),
            Self::Name(names) => f.debug_tuple("Name").field(names).finish(),
            Self::OneName(name) => f.debug_tuple("OneName").field(name).finish(),
            Self::Attrs(attrs) => f.debug_tuple("Attrs").field(attrs).finish(),
            Self::StatVfs(stats) => f.debug_tuple("StatVfs").field(stats).finish(),
            Self::Limits(limits) => f.debug_tuple("Limits").field(limits).finish(),
        }
    }
}

/// A request paired with the type of its successful reply.
#[derive(Debug)]
pub struct Call<'a, R> {
    request: Request<'a>,
    expect: Expect,
    extract: fn(Answer) -> std::result::Result<R, Status>,
}

impl<R> Copy for Call<'_, R> {}
impl<R> Clone for Call<'_, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, R> Call<'a, R> {
    /// Erase the result type for collections of different operations.
    pub fn erase(self) -> Call<'a, Answer> {
        Call {
            request: self.request,
            expect: self.expect,
            extract: |answer| match answer {
                Answer::Status(status) if status.code != StatusCode::Ok => Err(status),
                answer => Ok(answer),
            },
        }
    }

    /// The advertised extension needed by this call, if any.
    pub fn extension(&self) -> Option<Extension> {
        self.request.extension()
    }
}

pub mod calls {
    //! Constructors for typed session requests.
    use super::*;
    use crate::{OpenOptions, PathPair, RemotePath, SymlinkTarget};
    macro_rules! define_calls {
        ($(
            #[$doc:meta]
            fn $name:ident $(<$lifetime:lifetime>)? ($($arg:ident: $ty:ty),* $(,)?)
            -> $call:ty; $request:expr, $expect:expr, $extract:ident;
        )*) => {$(
            #[$doc]
            pub fn $name $(<$lifetime>)? ($($arg: $ty),*) -> $call {
                Call { request: $request, expect: $expect, extract: $extract }
            }
        )*};
    }

    define_calls! {
        /// Queue the open operation.
        fn open<'a>(path: &'a RemotePath, options: OpenOptions, attrs: &'a Attrs) -> Call<'a, Handle>;
            Request::Open { path, options, attrs }, Expect::Handle, extract_handle;

        /// Queue the close operation.
        fn close<'a>(handle: &'a Handle) -> Call<'a, ()>;
            Request::Close { handle }, Expect::Status, extract_status;

        /// Queue the read operation.
        fn read<'a>(handle: &'a Handle, offset: u64, len: u32) -> Call<'a, Vec<u8>>;
            Request::Read { handle, offset, len }, Expect::Data(len), extract_data;

        /// Queue the write operation.
        fn write<'a>(handle: &'a Handle, offset: u64, data: &'a [u8]) -> Call<'a, ()>;
            Request::Write { handle, offset, data }, Expect::Status, extract_status;

        /// Queue the lstat operation.
        fn lstat<'a>(path: &'a RemotePath) -> Call<'a, Attrs>;
            Request::Lstat { path }, Expect::Attrs, extract_attrs;

        /// Queue the fstat operation.
        fn fstat<'a>(handle: &'a Handle) -> Call<'a, Attrs>;
            Request::Fstat { handle }, Expect::Attrs, extract_attrs;

        /// Queue the set stat operation.
        fn set_stat<'a>(path: &'a RemotePath, attrs: &'a Attrs) -> Call<'a, ()>;
            Request::SetStat { path, attrs }, Expect::Status, extract_status;

        /// Queue the fset stat operation.
        fn fset_stat<'a>(handle: &'a Handle, attrs: &'a Attrs) -> Call<'a, ()>;
            Request::FsetStat { handle, attrs }, Expect::Status, extract_status;

        /// Queue the open dir operation.
        fn open_dir<'a>(path: &'a RemotePath) -> Call<'a, Handle>;
            Request::OpenDir { path }, Expect::Handle, extract_handle;

        /// Queue the read dir operation.
        fn read_dir<'a>(handle: &'a Handle) -> Call<'a, Vec<Name>>;
            Request::ReadDir { handle }, Expect::Name, extract_name;

        /// Queue the remove operation.
        fn remove<'a>(path: &'a RemotePath) -> Call<'a, ()>;
            Request::Remove { path }, Expect::Status, extract_status;

        /// Queue the mkdir operation.
        fn mkdir<'a>(path: &'a RemotePath, attrs: &'a Attrs) -> Call<'a, ()>;
            Request::Mkdir { path, attrs }, Expect::Status, extract_status;

        /// Queue the rmdir operation.
        fn rmdir<'a>(path: &'a RemotePath) -> Call<'a, ()>;
            Request::Rmdir { path }, Expect::Status, extract_status;

        /// Queue the real path operation.
        fn real_path<'a>(path: &'a RemotePath) -> Call<'a, Vec<u8>>;
            Request::RealPath { path }, Expect::OneName, extract_one_name;

        /// Queue the stat operation.
        fn stat<'a>(path: &'a RemotePath) -> Call<'a, Attrs>;
            Request::Stat { path }, Expect::Attrs, extract_attrs;

        /// Queue the rename operation.
        fn rename<'a>(paths: PathPair<'a>) -> Call<'a, ()>;
            Request::Rename(paths), Expect::Status, extract_status;

        /// Queue the read link operation.
        fn read_link<'a>(path: &'a RemotePath) -> Call<'a, Vec<u8>>;
            Request::ReadLink { path }, Expect::OneName, extract_one_name;

        /// Queue the symlink operation.
        fn symlink<'a>(target: &'a SymlinkTarget, link: &'a RemotePath) -> Call<'a, ()>;
            Request::Symlink { target, link }, Expect::Status, extract_status;

        /// Queue the posix rename operation.
        fn posix_rename<'a>(paths: PathPair<'a>) -> Call<'a, ()>;
            Request::PosixRename(paths), Expect::Status, extract_status;

        /// Queue the fsync operation.
        fn fsync<'a>(handle: &'a Handle) -> Call<'a, ()>;
            Request::Fsync { handle }, Expect::Status, extract_status;

        /// Queue the stat vfs operation.
        fn stat_vfs<'a>(path: &'a RemotePath) -> Call<'a, StatVfs>;
            Request::StatVfs { path }, Expect::StatVfs, extract_stat_vfs;

        /// Queue the hard link operation.
        fn hard_link<'a>(paths: PathPair<'a>) -> Call<'a, ()>;
            Request::HardLink(paths), Expect::Status, extract_status;

        /// Queue the limits operation.
        fn limits() -> Call<'static, Limits>;
            Request::Limits, Expect::Limits, extract_limits;
    }
}
fn extract_attrs(answer: Answer) -> std::result::Result<Attrs, Status> {
    match answer {
        Answer::Attrs(value) => Ok(value),
        Answer::Status(status) => Err(status),
        _ => unreachable!("validated reply and ticket disagree"),
    }
}
fn extract_handle(answer: Answer) -> std::result::Result<Handle, Status> {
    match answer {
        Answer::Handle(value) => Ok(value),
        Answer::Status(status) => Err(status),
        _ => unreachable!("validated reply and ticket disagree"),
    }
}
fn extract_limits(answer: Answer) -> std::result::Result<Limits, Status> {
    match answer {
        Answer::Limits(value) => Ok(value),
        Answer::Status(status) => Err(status),
        _ => unreachable!("validated reply and ticket disagree"),
    }
}
fn extract_stat_vfs(answer: Answer) -> std::result::Result<StatVfs, Status> {
    match answer {
        Answer::StatVfs(value) => Ok(value),
        Answer::Status(status) => Err(status),
        _ => unreachable!("validated reply and ticket disagree"),
    }
}
fn extract_name(answer: Answer) -> std::result::Result<Vec<Name>, Status> {
    match answer {
        Answer::Name(value) => Ok(value),
        Answer::Status(status) => Err(status),
        _ => unreachable!("validated reply and ticket disagree"),
    }
}
fn extract_data(answer: Answer) -> std::result::Result<Vec<u8>, Status> {
    match answer {
        Answer::Data(value) => Ok(value),
        Answer::Status(status) => Err(status),
        _ => unreachable!("validated reply and ticket disagree"),
    }
}
fn extract_one_name(answer: Answer) -> std::result::Result<Vec<u8>, Status> {
    match answer {
        Answer::OneName(value) => Ok(value),
        Answer::Status(status) => Err(status),
        _ => unreachable!("validated reply and ticket disagree"),
    }
}
fn extract_status(answer: Answer) -> std::result::Result<(), Status> {
    match answer {
        Answer::Status(status) if status.code == StatusCode::Ok => Ok(()),
        Answer::Status(status) => Err(status),
        _ => unreachable!("validated reply and ticket disagree"),
    }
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
    operation: Op,
    /// Where the request ends in all the bytes ever queued.
    end: u64,
}

/// The client side of one SFTP connection.
pub struct Session {
    identity: u64,
    decoder: Decoder,
    output: Vec<u8>,
    written: usize,
    /// All bytes ever handed to the driver from `output`.
    sent: u64,
    next_id: u32,
    pending: HashMap<u32, Pending>,
    replies: HashMap<u32, (u64, Answer)>,
    extensions: Option<Extensions>,
    completed: u64,
    ended: bool,
    /// The bytes of the opening message.
    opening: u64,
}

/// Without what is on its way in either direction.
impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("output", &Hidden(self.output.len()))
            .field("written", &self.written)
            .field("sent", &self.sent)
            .field("pending", &self.pending.len())
            .field("replies", &self.replies.len())
            .field("completed", &self.completed)
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    /// A session whose opening message waits in [`Session::output`].
    pub fn new() -> Self {
        static NEXT_IDENTITY: AtomicU64 = AtomicU64::new(0);
        let output = proto::init();
        Self {
            opening: output.len() as u64,
            identity: NEXT_IDENTITY.fetch_add(1, Ordering::Relaxed),
            decoder: Decoder::default(),
            output,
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
    pub fn request<R>(&mut self, call: Call<'_, R>) -> Result<Ticket<R>> {
        if self.ended {
            return Err(Error::Disconnected);
        }
        if !self.is_ready() {
            return Err(Error::NotReady);
        }
        if let Some(extension) = call.extension() {
            self.require_extension(extension)?;
        }
        if self.pending.len() + self.replies.len() >= MAX_OUTSTANDING {
            return Err(Error::LimitExceeded(Limit::Outstanding));
        }
        let (number, end) = self.queue(&call.request, call.expect, false)?;
        Ok(Ticket {
            number,
            session: self.identity,
            end,
            operation: call.request.operation(),
            extract: call.extract,
        })
    }

    /// Queue the close of a handle whose owner is gone.
    pub fn close_abandoned(&mut self, handle: &Handle) -> Result<()> {
        if self.ended {
            return Err(Error::Disconnected);
        }
        if !self.is_ready() {
            return Err(Error::NotReady);
        }
        // An uncollected reply can itself be a handle. Keep its slot until
        // it is taken or converted to a close by abandon_all.
        if self.pending.len() + self.replies.len() >= MAX_OUTSTANDING + CLOSE_RESERVE {
            return Err(Error::LimitExceeded(Limit::Cleanup));
        }
        self.queue(&Request::Close { handle }, Expect::Status, true)
            .map(drop)
    }

    fn queue(
        &mut self,
        request: &Request<'_>,
        expect: Expect,
        abandoned: bool,
    ) -> Result<(u32, u64)> {
        // Keep consumed bytes from accumulating if writes and requests interleave.
        if self.output.len() + proto::frame_len(proto::MAX_PACKET) > OUTPUT_COMPACT_AT {
            self.output.drain(..self.written);
            self.written = 0;
        }
        let id = self.free_id();
        request.encode(id, &mut self.output)?;
        let end = self.sent + self.output().len() as u64;
        let pending = Pending {
            expect,
            abandoned,
            operation: request.operation(),
            end,
        };
        self.pending.insert(id, pending);
        Ok((id, end))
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

    fn receive_inner(&mut self, mut bytes: &[u8]) -> Result<()> {
        while let Some(message) = self.decoder.next_message(&mut bytes)? {
            self.completed += 1;
            match message {
                Message::Version {
                    version,
                    extensions,
                } => {
                    if self.is_ready() {
                        return Err(protocol(Violation::SecondVersion));
                    }
                    if version != proto::kinds::PROTOCOL_VERSION {
                        return Err(protocol(Violation::Version(version)));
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
            return Err(protocol(Violation::UnknownReply(id)));
        };
        let operation = pending.operation;
        // What was handed over may still be on its way out, so this does not
        // prove that the server has the request. It keeps a server that answers
        // ahead from making the output grow without end.
        if pending.end > self.sent {
            return Err(protocol(Violation::EarlyReply(operation)));
        }
        // The draft forbids servers to send these two. One that lost what is
        // behind it has not said what became of the request.
        if let Reply::Status(status) = &reply
            && matches!(
                status.code,
                StatusCode::NoConnection | StatusCode::ConnectionLost
            )
        {
            return Err(protocol(Violation::ClientStatus(operation, status.code)));
        }
        let mismatch = || protocol(Violation::UnfitReply(operation));
        let answer = match (reply, pending.expect) {
            (Reply::Status(status), expect)
                if expect == Expect::Status || status.code != StatusCode::Ok =>
            {
                Answer::Status(status)
            }
            (Reply::Handle(handle), Expect::Handle) => Answer::Handle(handle),
            (Reply::Name(names), Expect::Name) => Answer::Name(names),
            (Reply::Attrs(attrs), Expect::Attrs) => Answer::Attrs(attrs),
            (Reply::Name(mut names), Expect::OneName) if names.len() == 1 => {
                Answer::OneName(names.remove(0).filename)
            }
            (Reply::Extended(payload), Expect::StatVfs) => {
                Answer::StatVfs(StatVfs::decode(&payload).map_err(|_| mismatch())?)
            }
            (Reply::Extended(payload), Expect::Limits) => {
                Answer::Limits(Limits::decode(&payload).map_err(|_| mismatch())?)
            }
            (Reply::Data(data), Expect::Data(asked))
                if !data.is_empty() && data.len() <= asked as usize =>
            {
                Answer::Data(data)
            }
            _ => return Err(mismatch()),
        };
        let abandoned = pending.abandoned;
        let end = pending.end;
        if operation == Op::Close
            && let Answer::Status(status) = &answer
            && status.code != StatusCode::Ok
        {
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpCloseRefused);
        }
        self.pending.remove(&id);
        if abandoned {
            self.discard(answer)?;
        } else {
            self.replies.insert(id, (end, answer));
        }
        Ok(())
    }

    fn discard(&mut self, reply: Answer) -> Result<()> {
        match reply {
            Answer::Handle(handle) => self.close_abandoned(&handle),
            _ => Ok(()),
        }
    }

    /// Hand back the buffer of a [`Answer::Data`] once its bytes are used, so
    /// a later read reply is decoded into it rather than into a new one.
    pub fn recycle(&mut self, data: Vec<u8>) {
        self.decoder.recycle(data);
    }

    /// The reply to `id`, once it has arrived. It is handed out once.
    /// Tickets from other sessions return `None`.
    pub fn take_reply<R>(&mut self, id: Ticket<R>) -> Option<std::result::Result<R, Status>> {
        if id.session != self.identity || self.replies.get(&id.number)?.0 != id.end {
            return None;
        }
        self.replies
            .remove(&id.number)
            .map(|(_, answer)| (id.extract)(answer))
    }

    /// Say that no more than the first `count` bytes of all output can have
    /// reached the server, whatever was handed over.
    pub(crate) fn retract_sent(&mut self, count: u64) {
        self.sent = self.sent.min(count);
    }

    /// Whether the driver was handed the last byte of a request. Without that
    /// byte no server can have acted on it.
    pub(crate) fn was_sent<R>(&self, id: Ticket<R>) -> bool {
        id.end <= self.sent
    }

    /// Whether the server has been asked for something, in full, that it has not
    /// answered.
    pub(crate) fn awaits_reply(&self) -> bool {
        !self.is_ready() && self.opening <= self.sent
            || self
                .pending
                .values()
                .any(|pending| pending.end <= self.sent)
    }

    /// Whether the reply to `id` is here and is a refusal.
    pub(crate) fn was_refused<R>(&self, id: Ticket<R>) -> bool {
        matches!(
            self.replies.get(&id.number),
            Some((end, Answer::Status(status))) if *end == id.end && status.code != StatusCode::Ok
        )
    }

    /// Give up on every request made so far.
    ///
    /// The server still carries them out, and their replies are still checked.
    /// A handle that comes back is closed.
    pub fn abandon_all(&mut self) -> Result<()> {
        for pending in self.pending.values_mut() {
            pending.abandoned = true;
        }
        for (_, (_, reply)) in std::mem::take(&mut self.replies) {
            self.discard(reply)?;
        }
        Ok(())
    }
}
