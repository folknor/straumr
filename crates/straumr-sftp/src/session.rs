//! The protocol as a state machine, with no I/O and no clock.
//!
//! A driver moves bytes: it writes what [`Session::output`] holds and passes
//! what it reads to [`Session::receive`]. Many requests can be outstanding at
//! once. Everything that must survive a cancelled operation is kept here: the
//! half-written output, the requests that still await a reply, and replies
//! nobody has collected.

use crate::error::protocol;
use crate::limits::{CLOSE_RESERVE, OUTPUT_COMPACT_AT};
pub use crate::limits::{MAX_OPEN_FILES, MAX_OUTSTANDING, REPLY_BYTES};
use crate::model::{Attrs, Handle, Limits, StatVfs};
use std::collections::HashMap;
use std::sync::atomic::AtomicU64;

use crate::error::{Capability, Error, Limit, Op, Result, Violation};
use crate::proto::{
    self, Decoder, Extension, Extensions, Hidden, Message, Name, Reply, Request, Status, StatusCode,
};
use std::fmt;

/// The writer can have handed the peer up to one more slice than it confirmed.
#[derive(Clone, Copy)]
pub(crate) struct WriterPosition {
    pub(crate) confirmed: u64,
    pub(crate) possible: u64,
}

/// Names one request and its response type.
#[derive(Debug)]
pub struct Ticket<R> {
    number: u32,
    session: u64,
    end: u64,
    pub(crate) operation: Op,
    project: fn(Answer) -> Option<R>,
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
    /// Successful completion with no response body.
    Done,
    /// An opened file or directory.
    Handle(Handle),
    /// Bytes returned for a read, or the end of the file.
    Data(Option<Vec<u8>>),
    /// A directory listing batch, or the end of the directory.
    Name(Option<Vec<Name>>),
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
            Self::Done => f.write_str("Done"),
            Self::Handle(handle) => f.debug_tuple("Handle").field(handle).finish(),
            Self::Data(data) => f
                .debug_tuple("Data")
                .field(&data.as_ref().map(|bytes| Hidden(bytes.len())))
                .finish(),
            Self::Name(names) => f.debug_tuple("Name").field(names).finish(),
            Self::OneName(name) => f.debug_tuple("OneName").field(&Hidden(name.len())).finish(),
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
    project: fn(Answer) -> Option<R>,
}

impl<R> Copy for Call<'_, R> {}
impl<R> Clone for Call<'_, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, R> Call<'a, R> {
    pub(crate) fn check_size(&self) -> Result<()> {
        self.request.encode(0, &mut Vec::new())
    }

    /// Erase the result type for collections of different operations.
    pub fn erase(self) -> Call<'a, Answer> {
        Call {
            request: self.request,
            expect: self.expect,
            project: Some,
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
    // The same kind selects both the wire check and the successful projection.
    // Only Read carries a bound, taken from the argument encoded in that request.
    macro_rules! typed {
        (Read { $handle:ident, $offset:ident, $len:ident }) => {
            typed!(@make Request::Read { $handle, $offset, $len }, Data($len))
        };
        ($request:expr, Status) => {
            Call {
                request: $request,
                expect: Expect::Status,
                project: |answer| match answer {
                    Answer::Done => Some(()),
                    _ => None,
                },
            }
        };
        ($request:expr, $kind:ident) => { typed!(@make $request, $kind) };
        (@make $request:expr, $kind:ident $(($bound:ident))?) => {
            Call {
                request: $request,
                expect: Expect::$kind $(($bound))?,
                project: |answer| match answer {
                    Answer::$kind(value) => Some(value),
                    _ => None,
                },
            }
        };
    }

    macro_rules! define_calls {
        ($(
            #[$doc:meta]
            fn $name:ident $(<$lifetime:lifetime>)? ($($arg:ident: $ty:ty),* $(,)?)
            -> $call:ty; $variant:ident $fields:tt => $kind:ident;
        )*) => {$(
            #[$doc]
            pub fn $name $(<$lifetime>)? ($($arg: $ty),*) -> $call {
                define_calls!(@call $variant $fields => $kind)
            }
        )*};
        (@call Read $fields:tt => Data) => { typed!(Read $fields) };
        (@call Read $fields:tt => $kind:ident) => { compile_error!("Read requires bounded data") };
        (@call $variant:ident $fields:tt => $kind:ident) => {
            typed!(Request::$variant $fields, $kind)
        };
    }

    define_calls! {
        /// Build the open operation.
        fn open<'a>(path: &'a RemotePath, options: OpenOptions, attrs: &'a Attrs) -> Call<'a, Handle>;
            Open { path, options, attrs } => Handle;

        /// Build the close operation.
        fn close<'a>(handle: &'a Handle) -> Call<'a, ()>;
            Close { handle } => Status;

        /// Read a nonempty chunk. EOF yields `None`.
        fn read<'a>(handle: &'a Handle, offset: u64, len: u32) -> Call<'a, Option<Vec<u8>>>;
            Read { handle, offset, len } => Data;

        /// Build the write operation.
        fn write<'a>(handle: &'a Handle, offset: u64, data: &'a [u8]) -> Call<'a, ()>;
            Write { handle, offset, data } => Status;

        /// Build the lstat operation.
        fn lstat<'a>(path: &'a RemotePath) -> Call<'a, Attrs>;
            Lstat { path } => Attrs;

        /// Build the fstat operation.
        fn fstat<'a>(handle: &'a Handle) -> Call<'a, Attrs>;
            Fstat { handle } => Attrs;

        /// Build the set stat operation.
        fn set_stat<'a>(path: &'a RemotePath, attrs: &'a Attrs) -> Call<'a, ()>;
            SetStat { path, attrs } => Status;

        /// Build the fset stat operation.
        fn fset_stat<'a>(handle: &'a Handle, attrs: &'a Attrs) -> Call<'a, ()>;
            FsetStat { handle, attrs } => Status;

        /// Build the open dir operation.
        fn open_dir<'a>(path: &'a RemotePath) -> Call<'a, Handle>;
            OpenDir { path } => Handle;

        /// Read a batch. EOF and an empty batch both yield `None`.
        fn read_dir<'a>(handle: &'a Handle) -> Call<'a, Option<Vec<Name>>>;
            ReadDir { handle } => Name;

        /// Build the remove operation.
        fn remove<'a>(path: &'a RemotePath) -> Call<'a, ()>;
            Remove { path } => Status;

        /// Build the mkdir operation.
        fn mkdir<'a>(path: &'a RemotePath, attrs: &'a Attrs) -> Call<'a, ()>;
            Mkdir { path, attrs } => Status;

        /// Build the rmdir operation.
        fn rmdir<'a>(path: &'a RemotePath) -> Call<'a, ()>;
            Rmdir { path } => Status;

        /// Build the real path operation.
        fn real_path<'a>(path: &'a RemotePath) -> Call<'a, Vec<u8>>;
            RealPath { path } => OneName;

        /// Build the stat operation.
        fn stat<'a>(path: &'a RemotePath) -> Call<'a, Attrs>;
            Stat { path } => Attrs;

        /// Build the rename operation.
        fn rename<'a>(paths: PathPair<'a>) -> Call<'a, ()>;
            Rename(paths) => Status;

        /// Build the read link operation.
        fn read_link<'a>(path: &'a RemotePath) -> Call<'a, Vec<u8>>;
            ReadLink { path } => OneName;

        /// Build the symlink operation.
        fn symlink<'a>(target: &'a SymlinkTarget, link: &'a RemotePath) -> Call<'a, ()>;
            Symlink { target, link } => Status;

        /// Build the posix rename operation.
        fn posix_rename<'a>(paths: PathPair<'a>) -> Call<'a, ()>;
            PosixRename(paths) => Status;

        /// Build the fsync operation.
        fn fsync<'a>(handle: &'a Handle) -> Call<'a, ()>;
            Fsync { handle } => Status;

        /// Build the stat vfs operation.
        fn stat_vfs<'a>(path: &'a RemotePath) -> Call<'a, StatVfs>;
            StatVfs { path } => StatVfs;

        /// Build the hard link operation.
        fn hard_link<'a>(paths: PathPair<'a>) -> Call<'a, ()>;
            HardLink(paths) => Status;

        /// Build the limits operation.
        fn limits() -> Call<'static, Limits>;
            Limits {} => Limits;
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

struct Completion {
    end: u64,
    outcome: std::result::Result<Answer, Status>,
}

impl Completion {
    fn bytes(&self) -> usize {
        size_of::<Self>()
            + match &self.outcome {
                Err(status) => status.message.len(),
                Ok(Answer::Handle(handle)) => handle.as_bytes().len(),
                Ok(Answer::Data(Some(data)) | Answer::OneName(data)) => data.len(),
                Ok(Answer::Name(Some(names))) => names
                    .iter()
                    .map(|n| size_of_val(n) + n.filename.len() + n.attrs.extended_bytes())
                    .sum(),
                Ok(Answer::Attrs(attrs)) => attrs.extended_bytes(),
                Ok(
                    Answer::Done
                    | Answer::Data(None)
                    | Answer::Name(None)
                    | Answer::StatVfs(_)
                    | Answer::Limits(_),
                ) => 0,
            }
    }
}

/// The client side of one SFTP connection.
pub struct Session {
    id: u64,
    decoder: Decoder,
    /// Output handed over when the first byte of an unfinished frame arrived.
    partial_sent: Option<u64>,
    output: Vec<u8>,
    written: usize,
    /// All bytes ever handed to the driver from `output`.
    sent: u64,
    next_id: u32,
    pending: HashMap<u32, Pending>,
    replies: HashMap<u32, Completion>,
    reply_bytes: usize,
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
            .field("id", &self.id)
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

/// The number for one more session. The first is one, and zero is none.
pub(crate) fn next_id() -> u64 {
    static LAST: AtomicU64 = AtomicU64::new(0);
    straumr_diagnostics::allocate(&LAST).get()
}

/// Only a failed receive can supply the session error of a transport.
pub(crate) struct ReceiveError(Error);

impl ReceiveError {
    pub(crate) fn into_error(self) -> Error {
        self.0
    }
}

impl Session {
    /// A session whose opening message waits in [`Session::output`].
    pub fn new() -> Self {
        Self::numbered(next_id())
    }

    /// The same for a session whose number is known already, from [`next_id`].
    pub(crate) fn numbered(id: u64) -> Self {
        let output = proto::init();
        Self {
            opening: output.len() as u64,
            id,
            decoder: Decoder::default(),
            partial_sent: None,
            output,
            written: 0,
            sent: 0,
            next_id: 0,
            pending: HashMap::new(),
            replies: HashMap::new(),
            reply_bytes: 0,
            extensions: None,
            completed: 0,
            ended: false,
        }
    }

    /// The number of this session, which no other in the process has. The diagnostic events
    /// about it have the same, and so does [`Error::session`].
    pub fn id(&self) -> u64 {
        self.id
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
    /// An excessive count is a driver error and leaves the output unchanged.
    pub fn consume_output(&mut self, count: usize) -> Result<()> {
        if count > self.output().len() {
            return Err(Error::Internal(crate::InternalFault::OutputCount));
        }
        self.advance_output(count);
        Ok(())
    }

    // Drivers already bound the count to the slice copied or successfully written.
    pub(crate) fn advance_output(&mut self, count: usize) {
        assert!(count <= self.output().len());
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

    /// Free ordinary request slots. Retained replies occupy slots until taken
    /// or abandoned. The cleanup reserve is unavailable to ordinary requests.
    pub fn remaining_capacity(&self) -> usize {
        MAX_OUTSTANDING.saturating_sub(self.used_slots())
    }

    fn used_slots(&self) -> usize {
        self.pending.len() + self.replies.len()
    }

    /// Whether a reply is here that nobody has taken.
    pub(crate) fn has_replies(&self) -> bool {
        !self.replies.is_empty()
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
        if self.remaining_capacity() == 0 {
            return Err(Error::LimitExceeded(Limit::Outstanding));
        }
        let (number, end) = self.queue(&call.request, call.expect, false)?;
        Ok(Ticket {
            number,
            session: self.id,
            end,
            operation: call.request.operation(),
            project: call.project,
        })
    }

    /// Build the close of a handle whose owner is gone.
    pub fn close_abandoned(&mut self, handle: &Handle) -> Result<()> {
        if self.ended {
            return Err(Error::Disconnected);
        }
        if !self.is_ready() {
            return Err(Error::NotReady);
        }
        // An uncollected reply can itself be a handle. Keep its slot until
        // it is taken or converted to a close by abandon_all.
        if self.used_slots() >= MAX_OUTSTANDING + CLOSE_RESERVE {
            return Err(Error::LimitExceeded(Limit::Cleanup));
        }
        let close = calls::close(handle);
        self.queue(&close.request, close.expect, true).map(drop)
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
        let result = self
            .receive_inner(bytes)
            .map_err(|error| error.in_session(self.id));
        self.ended = result.is_err();
        result
    }

    pub(crate) fn receive_input(&mut self, bytes: &[u8]) -> std::result::Result<(), ReceiveError> {
        self.receive(bytes).map_err(ReceiveError)
    }

    fn receive_inner(&mut self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            // Sending more between fragments cannot legitimize an early reply.
            // A driver can also retract output that never reached its writer.
            let sent = self.partial_sent.take().unwrap_or(self.sent).min(self.sent);
            let Some(message) = self.decoder.next_message(&mut bytes)? else {
                self.partial_sent = Some(sent);
                break;
            };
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
                Message::Reply { id, reply } => self.accept(id, reply, sent)?,
            }
        }
        Ok(())
    }

    fn accept(&mut self, id: u32, reply: Reply, sent: u64) -> Result<()> {
        let Some(pending) = self.pending.get(&id) else {
            return Err(protocol(Violation::UnknownReply(id)));
        };
        let operation = pending.operation;
        // What was handed over may still be on its way out, so this does not
        // prove that the server has the request. It keeps a server that answers
        // ahead from making the output grow without end.
        if pending.end > sent {
            return Err(protocol(Violation::EarlyReply(operation)));
        }
        use crate::Mismatch;
        let mismatch = |why| protocol(Violation::UnfitReply(operation, why));
        let extension = |error| match error {
            Error::Protocol { violation, .. } => mismatch(Mismatch::Extension(Box::new(violation))),
            other => other,
        };
        let outcome = match reply {
            Reply::Status(status) => match (status.code, pending.expect) {
                (code, _) if code.client_only() => {
                    return Err(protocol(Violation::ClientStatus(operation, code)));
                }
                (StatusCode::Ok, Expect::Status) => Ok(Answer::Done),
                (StatusCode::Ok, _) => return Err(mismatch(Mismatch::Kind)),
                (StatusCode::Eof, Expect::Data(_)) => Ok(Answer::Data(None)),
                (StatusCode::Eof, Expect::Name) => Ok(Answer::Name(None)),
                _ => Err(status),
            },
            reply => Ok(match (reply, pending.expect) {
                (Reply::Handle(handle), Expect::Handle) => Answer::Handle(handle),
                // OpenSSH also takes an empty READDIR batch as the end.
                (Reply::Name(names), Expect::Name) => {
                    Answer::Name((!names.is_empty()).then_some(names))
                }
                (Reply::Attrs(attrs), Expect::Attrs) => Answer::Attrs(attrs),
                (Reply::Name(mut names), Expect::OneName) if names.len() == 1 => {
                    Answer::OneName(names.remove(0).filename)
                }
                (Reply::Extended(payload), Expect::StatVfs) => {
                    Answer::StatVfs(StatVfs::decode(&payload).map_err(extension)?)
                }
                (Reply::Extended(payload), Expect::Limits) => {
                    Answer::Limits(Limits::decode(&payload).map_err(extension)?)
                }
                (Reply::Data(data), Expect::Data(asked))
                    if !data.is_empty() && data.len() <= asked as usize =>
                {
                    Answer::Data(Some(data))
                }
                (Reply::Name(names), Expect::OneName) => {
                    return Err(mismatch(Mismatch::Names(names.len())));
                }
                (Reply::Data(data), Expect::Data(asked)) => {
                    return Err(mismatch(Mismatch::Data {
                        asked,
                        received: data.len(),
                    }));
                }
                _ => return Err(mismatch(Mismatch::Kind)),
            }),
        };
        let abandoned = pending.abandoned;
        let completion = Completion {
            end: pending.end,
            outcome,
        };
        if operation == Op::Close && completion.outcome.is_err() {
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpCloseRefused {
                session: self.id
            });
        }
        if !abandoned {
            let bytes = completion.bytes();
            if bytes > REPLY_BYTES - self.reply_bytes {
                return Err(Error::LimitExceeded(Limit::ReplyBytes));
            }
            self.reply_bytes += bytes;
        }
        self.pending.remove(&id);
        if abandoned {
            self.discard(completion)?;
        } else {
            self.replies.insert(id, completion);
        }
        Ok(())
    }

    fn discard(&mut self, reply: Completion) -> Result<()> {
        match reply.outcome {
            Ok(Answer::Handle(handle)) => self.close_abandoned(&handle),
            _ => Ok(()),
        }
    }

    /// Hand back the buffer of a [`Answer::Data`] once its bytes are used, so
    /// a later read reply is decoded into it rather than into a new one.
    pub fn recycle(&mut self, data: Vec<u8>) {
        self.decoder.recycle(data);
    }

    fn remove_reply<R>(&mut self, id: Ticket<R>) -> Option<std::result::Result<Answer, Status>> {
        if id.session != self.id || self.replies.get(&id.number)?.end != id.end {
            return None;
        }
        let reply = self.replies.remove(&id.number)?;
        self.reply_bytes -= reply.bytes();
        Some(reply.outcome)
    }

    /// An erased change keeps the entire answer, including any refusal.
    pub(crate) fn take_answer(
        &mut self,
        id: Ticket<Answer>,
    ) -> Option<std::result::Result<Answer, Status>> {
        self.remove_reply(id)
    }

    /// Take the reply once. A foreign, outstanding, abandoned or already collected ticket
    /// gives `Ok(None)`. The inner result distinguishes success from a server
    /// refusal. Only a disagreement inside the client fails the outer result.
    pub fn take_reply<R>(
        &mut self,
        id: Ticket<R>,
    ) -> Result<Option<std::result::Result<R, Status>>> {
        let answer = match self.remove_reply(id) {
            None => return Ok(None),
            Some(Err(status)) => return Ok(Some(Err(status))),
            Some(Ok(answer)) => answer,
        };
        let value = (id.project)(answer).ok_or(Error::Internal(crate::InternalFault::ReplyType))?;
        Ok(Some(Ok(value)))
    }

    /// Say that no more than the first `count` bytes of all output can have
    /// reached the server, whatever was handed over.
    pub(crate) fn retract_sent(&mut self, writer: WriterPosition) {
        self.sent = self.sent.min(writer.possible);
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
        id.session == self.id
            && self
                .replies
                .get(&id.number)
                .is_some_and(|reply| reply.end == id.end && reply.outcome.is_err())
    }

    /// Give up on every request made so far.
    ///
    /// The server still carries them out, and their replies are still checked.
    /// A handle that comes back is closed.
    pub fn abandon_all(&mut self) -> Result<()> {
        for pending in self.pending.values_mut() {
            pending.abandoned = true;
        }
        self.reply_bytes = 0;
        for (_, reply) in std::mem::take(&mut self.replies) {
            self.discard(reply)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_storage_is_charged_until_collection() {
        let mut session = Session::new();
        session.take_output();
        session.receive(&[0, 0, 0, 5, 2, 0, 0, 0, 3]).unwrap();
        let path = crate::RemotePath::new("p").unwrap();
        let ticket = session.request(calls::remove(&path)).unwrap();
        session.take_output();
        let mut reply = [0, 0, 0, 9, 101, 0, 0, 0, 0, 0, 0, 0, 0];
        session.receive(&reply).unwrap();
        assert!(session.reply_bytes > 0);
        assert_eq!(session.take_reply(ticket).unwrap(), Some(Ok(())));
        assert_eq!(session.reply_bytes, 0);
        let _ticket = session.request(calls::remove(&path)).unwrap();
        session.take_output();
        session.reply_bytes = REPLY_BYTES;
        reply[8] = 1;
        assert!(matches!(
            session.receive(&reply),
            Err(Error::LimitExceeded(Limit::ReplyBytes))
        ));
    }

    #[test]
    fn sending_between_fragments_cannot_make_an_early_reply_valid() {
        let reply = [0, 0, 0, 9, 101, 0, 0, 0, 0, 0, 0, 0, 0];
        for cut in 1..reply.len() {
            let mut session = Session::new();
            session.take_output();
            session.receive(&[0, 0, 0, 5, 2, 0, 0, 0, 3]).unwrap();
            let path = crate::RemotePath::new("p").unwrap();
            let ticket = session.request(calls::remove(&path)).unwrap();
            session.consume_output(session.output().len() - 1).unwrap();
            session.receive(&reply[..cut]).unwrap();
            session.take_output();
            session.receive(&[]).unwrap();
            assert!(matches!(
                session.receive(&reply[cut..]),
                Err(Error::Protocol {
                    violation: Violation::EarlyReply(Op::Remove),
                    ..
                })
            ));
            assert!(!session.is_usable());
            assert_eq!(session.take_reply(ticket).unwrap(), None);
        }
    }

    #[test]
    fn a_second_frame_in_the_same_input_gets_its_own_send_position() {
        let mut session = Session::new();
        session.take_output();
        session.receive(&[0, 0, 0, 5, 2, 0, 0, 0, 3]).unwrap();
        let path = crate::RemotePath::new("p").unwrap();
        let first = session.request(calls::remove(&path)).unwrap();
        session.take_output();
        session.receive(&[0, 0]).unwrap();
        let second = session.request(calls::remove(&path)).unwrap();
        session.take_output();
        let mut rest = vec![0, 9, 101, 0, 0, 0, 0, 0, 0, 0, 0];
        rest.extend_from_slice(&[0, 0, 0, 9, 101, 0, 0, 0, 1, 0, 0, 0, 0]);
        session.receive(&rest).unwrap();
        assert_eq!(session.take_reply(first).unwrap(), Some(Ok(())));
        assert_eq!(session.take_reply(second).unwrap(), Some(Ok(())));
    }

    #[test]
    fn a_broken_projection_is_an_internal_error_and_leaves_siblings_alone() {
        let mut session = Session::new();
        session.take_output();
        session.receive(&[0, 0, 0, 5, 2, 0, 0, 0, 3]).unwrap();
        let path = crate::RemotePath::new("p").unwrap();
        let mut broken = session.request(calls::stat(&path)).unwrap();
        let sibling = session.request(calls::stat(&path)).unwrap();
        session.take_output();
        for id in [0, 1] {
            session
                .receive(&[0, 0, 0, 9, 105, 0, 0, 0, id, 0, 0, 0, 0])
                .unwrap();
        }
        broken.project = |_| None;
        assert!(matches!(
            session.take_reply(broken),
            Err(Error::Internal(crate::InternalFault::ReplyType))
        ));
        assert_eq!(
            session.take_reply(sibling).unwrap(),
            Some(Ok(Attrs::default()))
        );
        assert_eq!(session.outstanding(), 0);
    }
}
