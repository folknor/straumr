//! The protocol as a state machine, with no I/O and no clock.
//!
//! A driver moves bytes: it writes what [`Session::output`] holds and passes
//! what it reads to [`Session::receive`]. Many requests can be outstanding at
//! once. Everything that must survive a cancelled operation is kept here: the
//! half-written output, the requests that still await a reply, and replies
//! nobody has collected.

mod call;
mod error;
mod link;
pub(crate) mod opening;
mod output;

use crate::limits::CLOSE_RESERVE;
pub use crate::limits::{MAX_OPEN_FILES, MAX_OUTSTANDING, REPLY_BYTES};
use crate::model::{Attrs, ByteCount, Limits, NameCount, RemotePath, RequestId};
use crate::model::{OutputBytes, ReplyCount, RequestCount, StatVfs, SymlinkTarget, WriteLength};
use crate::proto::{
    self, Decoder, Extension, Extensions, Message, Mismatch, Name, Op, Reply, Request, Status,
    StatusCode, Violation,
};
use crate::text::Hidden;
use call::Expect;
pub use call::{Call, Changes, Reads, Writes, calls};
use error::{Broken, decoded};
pub use error::{SessionError, SessionLimit};
pub(crate) use link::{Link, ReceiveError};
pub(crate) use opening::LimitNegotiation;
use opening::Opening;
pub(crate) use output::OutputPosition;
use output::{Account, End};
pub use output::{Arrival, Delivery, Misuse, OutputLog};
use std::collections::HashMap;
use std::fmt;

type Result<T> = std::result::Result<T, SessionError>;

pub(crate) use straumr_base::ids::SessionId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recipient {
    Caller,
    Abandoned,
    /// The query of the limits, which belongs to the opening.
    Session,
}

/// Names one request and its response type.
#[derive(Debug)]
pub struct Ticket<R> {
    number: RequestId,
    session: SessionId,
    end: OutputPosition,
    pub(crate) operation: Op,
    project: fn(Answer) -> Option<R>,
}
impl<R> Ticket<R> {
    /// Session and wire request number used for diagnostics. Numbers can
    /// recur after the wire counter wraps.
    pub fn request_id(&self) -> (SessionId, RequestId) {
        (self.session, self.number)
    }
}
impl<R> Copy for Ticket<R> {}
impl<R> Clone for Ticket<R> {
    fn clone(&self) -> Self {
        *self
    }
}

/// Session authority shared by operations valid on either handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundHandle(proto::RawHandle, SessionId);
impl BoundHandle {
    /// Exact bytes supplied by the server.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
    pub(crate) fn check(&self, id: SessionId) -> Result<()> {
        if self.1 == id {
            Ok(())
        } else {
            Err(SessionError::ForeignHandle)
        }
    }
}
macro_rules! handle {
    ($name:ident,$doc:literal) => {
        #[doc=$doc]
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name(BoundHandle);
        impl std::ops::Deref for $name {
            type Target = BoundHandle;
            fn deref(&self) -> &BoundHandle {
                &self.0
            }
        }
    };
}
handle!(FileHandle, "A file opened by a session.");
handle!(DirHandle, "A directory opened by a session.");
#[cfg(test)]
impl FileHandle {
    pub(crate) fn fixture(id: SessionId) -> Self {
        Self(BoundHandle(proto::RawHandle::raw(vec![1]), id))
    }
}

/// A reply checked against the original request.
#[derive(PartialEq, Eq)]
pub enum Answer {
    /// Successful completion with no response body.
    Done,
    /// An opened file.
    File(FileHandle),
    /// An opened directory.
    Directory(DirHandle),
    /// Bytes returned for a read, or the end of the file.
    Data(Option<Vec<u8>>),
    /// A directory listing batch, or the end of the directory.
    Name(Option<Vec<Name>>),
    /// The server's spelling of a path.
    RealPath(RemotePath),
    /// Contents of a symbolic link.
    ReadLink(SymlinkTarget),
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
            Self::Directory(handle) => f.debug_tuple("Directory").field(handle).finish(),
            Self::File(handle) => f.debug_tuple("File").field(handle).finish(),
            Self::Data(data) => f
                .debug_tuple("Data")
                .field(&data.as_ref().map(|bytes| Hidden(bytes.len())))
                .finish(),
            Self::Name(names) => f.debug_tuple("Name").field(names).finish(),
            Self::RealPath(path) => f
                .debug_tuple("RealPath")
                .field(&Hidden(path.as_bytes().len()))
                .finish(),
            Self::ReadLink(path) => f
                .debug_tuple("ReadLink")
                .field(&Hidden(path.as_bytes().len()))
                .finish(),
            Self::Attrs(attrs) => f.debug_tuple("Attrs").field(attrs).finish(),
            Self::StatVfs(stats) => f.debug_tuple("StatVfs").field(stats).finish(),
            Self::Limits(limits) => f.debug_tuple("Limits").field(limits).finish(),
        }
    }
}

#[derive(Debug)]
struct Pending {
    expect: Expect,
    recipient: Recipient,
    operation: Op,
    /// Where the request ends in all the bytes ever queued.
    end: OutputPosition,
}

enum Slot {
    Awaiting(Pending),
    Complete(Completion),
}

struct Completion {
    end: OutputPosition,
    outcome: std::result::Result<Answer, Status>,
}

impl Completion {
    fn bytes(&self) -> usize {
        size_of::<Self>()
            + match &self.outcome {
                Err(status) => status.message.len(),
                Ok(Answer::Directory(handle)) => handle.as_bytes().len(),
                Ok(Answer::File(handle)) => handle.as_bytes().len(),
                Ok(Answer::Data(Some(data))) => data.len(),
                Ok(Answer::RealPath(path)) => path.storage(),
                Ok(Answer::ReadLink(path)) => path.as_bytes().len(),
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

/// The client side of one SFTP connection. The caller owns all tickets and accounts for them.
pub struct Session {
    id: SessionId,
    /// A framing error consumes the decoder. Completed replies remain readable.
    decoder: Option<Decoder>,
    request_limit: usize,
    /// What the writer had done when the first byte of an unfinished frame arrived.
    partial_sent: Option<Arrival>,
    deferred: Option<Box<Message>>,
    output: Vec<u8>,
    written: usize,
    /// All bytes ever handed to the driver from `output`.
    sent: OutputPosition,
    account: Account,
    /// Once this is there, nothing more will be sent.
    ended_at: Option<End>,
    next_id: RequestId,
    slots: HashMap<RequestId, Slot>,
    awaiting: usize,
    reply_bytes: usize,
    /// Empty until the version of the server has come.
    extensions: Extensions,
    phase: Opening,
    completed: ReplyCount,
    /// The bytes of the opening message.
    opening: OutputPosition,
}

/// Without what is on its way in either direction.
impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("output", &Hidden(self.output.len()))
            .field("written", &self.written)
            .field("sent", &self.sent)
            .field("pending", &self.awaiting)
            .field("replies", &(self.slots.len() - self.awaiting))
            .field("completed", &self.completed)
            .field("ended", &!self.is_usable())
            .finish_non_exhaustive()
    }
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

/// The number for one more session. The first is one, and zero is none.
pub(crate) fn next_id() -> SessionId {
    SessionId::next()
}

impl Session {
    /// Give up on every request made so far.
    ///
    /// The server still carries them out, and their replies are still checked. A handle that
    /// comes back is closed. The query of the limits goes on, which nobody asked for.
    ///
    /// All of the handles that are here already are tried, also after one whose close does not
    /// fit the limits of the server. That is the error then, and the server keeps the handle
    /// until the connection ends.
    pub fn abandon_all(&mut self) -> Result<()> {
        let mut handles = Vec::new();
        self.slots.retain(|_, slot| match slot {
            Slot::Awaiting(pending) => {
                if pending.recipient == Recipient::Caller {
                    pending.recipient = Recipient::Abandoned;
                }
                true
            }
            Slot::Complete(reply) => {
                match std::mem::replace(&mut reply.outcome, Ok(Answer::Done)) {
                    Ok(Answer::File(h)) => handles.push(h.0),
                    Ok(Answer::Directory(h)) => handles.push(h.0),
                    _ => {}
                }
                false
            }
        });
        self.reply_bytes = 0;
        let mut result = Ok(());
        for handle in handles {
            result = result.and(self.close_abandoned(&handle));
        }
        result
    }

    /// Queue a call and take responsibility for its outcome. Replies that nobody has taken
    /// count against the limit of [`MAX_OUTSTANDING`] too.
    pub fn request<R, E>(&mut self, call: Call<'_, R, E>) -> Result<Ticket<R>> {
        if self.is_usable() && self.output_has_ended() {
            return Err(SessionError::OutputEnded);
        }
        self.admit(call)
    }

    /// Close an abandoned handle using the cleanup reserve. Once the output has ended there is
    /// nobody to ask for it, and the end of the connection closes the handle.
    pub fn close_abandoned(&mut self, handle: &BoundHandle) -> Result<()> {
        self.check_opened()?;
        if self.output_has_ended() {
            return handle.check(self.id);
        }
        // An uncollected reply can itself be a handle. Keep its slot until
        // it is taken or converted to a close by abandon_all.
        if self.slots.len() >= MAX_OUTSTANDING + CLOSE_RESERVE {
            return Err(SessionLimit::Cleanup(CLOSE_RESERVE).into());
        }
        let close = calls::close(handle);
        self.queue(&close, Recipient::Abandoned).map(drop)
    }

    /// A session whose opening message waits in [`Session::output`].
    pub fn new() -> Self {
        Self::numbered(next_id())
    }

    /// The same for a session whose number is known already, from [`next_id`].
    pub(crate) fn numbered(id: SessionId) -> Self {
        let output = proto::init();
        Self {
            request_limit: proto::MAX_PACKET,
            opening: OutputPosition::default().after(output.len()),
            id,
            decoder: Some(Decoder::default()),
            partial_sent: None,
            deferred: None,
            output,
            written: 0,
            sent: OutputPosition::default(),
            account: Account::Direct,
            ended_at: None,
            next_id: RequestId::default(),
            slots: HashMap::new(),
            awaiting: 0,
            reply_bytes: 0,
            extensions: Extensions::new(),
            phase: Opening::AwaitingVersion,
            completed: ReplyCount::default(),
        }
    }

    /// Process-wide session number shared by diagnostic events and
    /// [`SessionError::Protocol`] errors.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Whether the decoder can still accept input, even after [`Self::end_output`].
    pub fn is_usable(&self) -> bool {
        self.decoder.is_some()
    }

    /// Whether the version of the server has come. Its limits can still be missing.
    pub fn has_version(&self) -> bool {
        !matches!(self.phase, Opening::AwaitingVersion)
    }

    /// Whether opening completed, including any limits query, even if refused.
    /// This stays true after a receive failure or the end of output.
    /// [`Self::request`] checks those conditions separately.
    pub fn is_ready(&self) -> bool {
        self.limit_negotiation().is_some()
    }

    /// What came of the query of the limits, which the session makes by itself as soon as it
    /// has the version. `None` until the opening is over. This outlasts the session.
    pub fn limit_negotiation(&self) -> Option<&LimitNegotiation> {
        match &self.phase {
            Opening::Ready(outcome) => Some(outcome),
            Opening::AwaitingVersion | Opening::AwaitingLimits => None,
        }
    }

    /// The extensions the server listed, as name and data.
    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// Bytes to send to the server.
    pub fn output(&self) -> &[u8] {
        &self.output[self.written..]
    }

    /// Say that the first `count` bytes of [`Session::output`] were sent, or with an
    /// [`OutputLog`] that they are in the queue. An excessive count leaves the output unchanged.
    pub fn consume_output(&mut self, count: OutputBytes) -> Result<()> {
        if count.get() > self.output().len() {
            return Err(Misuse::OutputCount.into());
        }
        self.advance_output(count);
        Ok(())
    }

    // The drivers of this crate have bounded the count by the slice they copied or wrote.
    fn advance_output(&mut self, count: OutputBytes) {
        let count = count.get();
        assert!(count <= self.output().len());
        self.written += count;
        self.sent = self.sent.after(count);
        if self.written == self.output.len() {
            self.output.clear();
            self.written = 0;
        }
    }

    /// Take all of [`Session::output`]. The taker must send every byte, or with an
    /// [`OutputLog`] queue it.
    pub fn take_output(&mut self) -> Vec<u8> {
        self.sent = self.sent.after(self.output().len());
        self.output.drain(..self.written);
        self.written = 0;
        std::mem::take(&mut self.output)
    }

    /// Requests that still await a reply.
    pub fn outstanding(&self) -> RequestCount {
        RequestCount::new(self.awaiting)
    }

    /// Free ordinary request slots. Retained replies occupy slots until taken
    /// or abandoned. The cleanup reserve is unavailable to ordinary requests.
    pub fn remaining_capacity(&self) -> RequestCount {
        RequestCount::new(MAX_OUTSTANDING.saturating_sub(self.slots.len()))
    }

    /// Whether a reply is here that nobody has taken.
    pub(crate) fn has_replies(&self) -> bool {
        self.slots.len() != self.awaiting
    }

    /// Messages received so far, those of the opening included. A driver can tell progress by it.
    pub fn completed(&self) -> ReplyCount {
        self.completed
    }

    pub(crate) fn require_extension(&self, extension: Extension) -> Result<()> {
        if !self.extensions().supports(extension) {
            return Err(SessionError::Unsupported(extension));
        }
        Ok(())
    }

    fn check_opened(&self) -> Result<()> {
        if !self.is_usable() {
            return Err(SessionError::Ended);
        }
        if !self.is_ready() {
            return Err(SessionError::NotReady);
        }
        Ok(())
    }

    /// As [`Session::request`]. After the end of the output the request gets a ticket all the
    /// same, and [`Session::delivery`] says of it that it was not sent. A driver of this crate
    /// has the end of the connection to tell of then, and not this refusal.
    pub(crate) fn admit<R, E>(&mut self, call: Call<'_, R, E>) -> Result<Ticket<R>> {
        self.check_opened()?;
        if let Some(extension) = call.extension() {
            self.require_extension(extension)?;
        }
        if self.remaining_capacity().get() == 0 {
            return Err(SessionLimit::Outstanding(MAX_OUTSTANDING).into());
        }
        let (number, end) = self.queue(&call, Recipient::Caller)?;
        Ok(Ticket {
            number,
            session: self.id,
            end,
            operation: call.request.operation(),
            project: call.project,
        })
    }

    pub(crate) fn packet_limit(&self) -> usize {
        self.request_limit
    }

    /// Space for data in a WRITE after subtracting the header and handle from
    /// the request body budget. Returns zero if they exhaust it. Apply the
    /// separate advertised [`Limits::write`] bound as well.
    pub fn write_room(&self, file: &FileHandle) -> Result<WriteLength> {
        file.check(self.id)?;
        Ok(WriteLength::new(Request::write_room(
            self.request_limit,
            file.as_bytes().len(),
        )))
    }

    fn queue<R, E>(
        &mut self,
        call: &Call<'_, R, E>,
        recipient: Recipient,
    ) -> Result<(RequestId, OutputPosition)> {
        let request = &call.request;
        if let Some(owner) = call.owner {
            owner.check(self.id)?;
        }
        // Keep consumed bytes from accumulating if writes and requests interleave.
        if self.output.len() + proto::frame_len(proto::MAX_PACKET) > proto::OUTPUT_COMPACT_AT {
            self.output.drain(..self.written);
            self.written = 0;
        }
        let id = self.free_id();
        request.encode_bounded(id, &mut self.output, self.request_limit)?;
        let end = if self.output_has_ended() {
            self.output.clear();
            OutputPosition::NEVER
        } else {
            self.sent.after(self.output().len())
        };
        let pending = Pending {
            expect: call.expect,
            recipient,
            operation: request.operation(),
            end,
        };
        self.slots.insert(id, Slot::Awaiting(pending));
        self.awaiting += 1;
        Ok((id, end))
    }

    fn awaits_before(&self, sent: OutputPosition) -> bool {
        self.slots
            .values()
            .any(|slot| matches!(slot, Slot::Awaiting(pending) if pending.end <= sent))
    }

    /// Ids wrap around on a long connection, so skip any still in use.
    fn free_id(&mut self) -> RequestId {
        loop {
            let id = self.next_id;
            self.next_id = RequestId::new(self.next_id.get().wrapping_add(1));
            if !self.slots.contains_key(&id) {
                return id;
            }
        }
    }

    /// Process bytes from the server, for a driver without an [`OutputLog`].
    ///
    /// INIT or the corresponding request must have been handed over in full
    /// before the first fragment of a reply.
    /// Protocol and limit errors end the session. Completed replies remain
    /// available. [`SessionError::Misuse`] leaves the session unchanged.
    pub fn receive(&mut self, mut bytes: &[u8]) -> Result<()> {
        if self.account == Account::Logged {
            return Err(Misuse::Logged.into());
        }
        let arrival = Arrival::direct(self.id, self.sent);
        self.receive_checked(&mut bytes, &arrival)
    }

    /// As [`Session::receive`], for a driver with an [`OutputLog`]. `arrival` is that of the
    /// first of `bytes`, and says what had been written by then.
    ///
    /// On success, consumed bytes are removed from the front of `bytes`.
    /// If [`Session::is_deferred`] is true, call again once the write settles,
    /// with the same arrival and the remaining slice, even if empty.
    /// Do this before supplying newer input.
    pub fn receive_at(&mut self, bytes: &mut &[u8], arrival: &Arrival) -> Result<()> {
        if arrival.session() != self.id {
            return Err(Misuse::Foreign.into());
        }
        self.receive_checked(bytes, arrival)
    }

    fn receive_checked(&mut self, bytes: &mut &[u8], arrival: &Arrival) -> Result<()> {
        if !self.is_usable() {
            return Err(SessionError::Ended);
        }
        let result = self.receive_inner(bytes, arrival);
        if result.is_err() {
            self.decoder = None;
        }
        result.map_err(|broken| broken.in_session(self.id))
    }

    /// Whether a reply waits for the result of a write that was under way when it came. Only
    /// that says whether the request had been sent.
    pub fn is_deferred(&self) -> bool {
        self.deferred.is_some()
    }

    fn receive_inner(
        &mut self,
        bytes: &mut &[u8],
        arrival: &Arrival,
    ) -> std::result::Result<(), Broken> {
        if self.deferred.is_some()
            && self
                .partial_sent
                .as_ref()
                .is_some_and(Arrival::is_unresolved)
        {
            return Ok(());
        }
        while self.deferred.is_some() || !bytes.is_empty() {
            let first = self.partial_sent.take().unwrap_or_else(|| arrival.clone());
            let message = if let Some(saved) = self.deferred.take() {
                *saved
            } else {
                let Some(decoder) = &mut self.decoder else {
                    return Ok(());
                };
                if let Some(message) = decoder.next_message(bytes).map_err(decoded)? {
                    message
                } else {
                    self.partial_sent = Some(first);
                    break;
                }
            };
            // A blocked write must not delay answers to earlier requests.
            let end = match &message {
                Message::Version { .. } => self.opening,
                Message::Reply { id, .. } => match self.slots.get(id) {
                    Some(Slot::Awaiting(pending)) => pending.end,
                    _ => return Err(Violation::UnknownReply(*id).into()),
                },
            };
            let Some(sent) = first.sent(end) else {
                self.partial_sent = Some(first);
                self.deferred = Some(Box::new(message));
                break;
            };
            let sent = sent.min(self.sent);
            self.completed = ReplyCount::new(self.completed.get() + 1);
            match message {
                Message::Version {
                    version,
                    extensions,
                } => {
                    if self.has_version() {
                        return Err(Violation::SecondVersion.into());
                    }
                    if self.opening > sent {
                        return Err(Violation::EarlyVersion.into());
                    }
                    if version.get() != proto::kinds::PROTOCOL_VERSION {
                        return Err(Violation::Version(version).into());
                    }
                    self.extensions = extensions;
                    self.ask_for_limits()?;
                }
                Message::Reply { id, reply } => self.accept(id, reply, sent)?,
            }
        }
        Ok(())
    }

    /// The query is the first request of every session whose server has the extension.
    fn ask_for_limits(&mut self) -> std::result::Result<(), Broken> {
        self.phase = Opening::AwaitingLimits;
        let extension = Extension::LIMITS;
        if self.extensions.supports(extension) {
            // Without output the answer cannot come, and neither does the opening end.
            if !self.output_has_ended() {
                self.queue(&calls::limits(), Recipient::Session)
                    .map_err(|error| -> Broken {
                        unreachable!("an empty request fits every packet: {error}")
                    })?;
            }
        } else if self.extensions.get(extension.name.as_bytes()).is_some() {
            self.phase = Opening::Ready(LimitNegotiation::OtherVersion);
        } else {
            self.phase = Opening::Ready(LimitNegotiation::Absent);
        }
        Ok(())
    }

    fn accept(
        &mut self,
        id: RequestId,
        reply: Reply,
        sent: OutputPosition,
    ) -> std::result::Result<(), Broken> {
        let Some(Slot::Awaiting(pending)) = self.slots.get(&id) else {
            return Err(Violation::UnknownReply(id).into());
        };
        let operation = pending.operation;
        // What was handed over may still be on its way out, so this does not
        // prove that the server has the request. It keeps a server that answers
        // ahead from making the output grow without end.
        if pending.end > sent {
            return Err(Violation::EarlyReply(operation).into());
        }
        let mismatch = |why| Broken::from(Violation::UnfitReply(operation, why));
        let extension = |violation| mismatch(Mismatch::Extension(Box::new(violation)));
        let outcome = match reply {
            Reply::Status(status) => match (status.code, pending.expect) {
                (code, _) if code.client_only() => {
                    return Err(Violation::ClientStatus(operation, code).into());
                }
                (StatusCode::Ok, Expect::Status) => Ok(Answer::Done),
                (StatusCode::Ok, _) => return Err(mismatch(Mismatch::Kind)),
                (StatusCode::Eof, Expect::Data(_)) => Ok(Answer::Data(None)),
                (StatusCode::Eof, Expect::Name) => Ok(Answer::Name(None)),
                _ => Err(status),
            },
            reply => Ok(match (reply, pending.expect) {
                (Reply::Handle(h), Expect::File) => {
                    Answer::File(FileHandle(BoundHandle(h, self.id)))
                }
                (Reply::Handle(h), Expect::Directory) => {
                    Answer::Directory(DirHandle(BoundHandle(h, self.id)))
                }
                // OpenSSH also takes an empty READDIR batch as the end.
                (Reply::Name(names), Expect::Name) => {
                    Answer::Name((!names.is_empty()).then_some(names))
                }
                (Reply::Attrs(attrs), Expect::Attrs) => Answer::Attrs(attrs),
                (Reply::Name(mut names), Expect::RealPath | Expect::ReadLink)
                    if names.len() == 1 =>
                {
                    let path = RemotePath::from_server(names.remove(0).filename)
                        .map_err(|_| Violation::BadPath(operation))?;
                    if pending.expect == Expect::ReadLink {
                        Answer::ReadLink(SymlinkTarget::from_path(path))
                    } else {
                        Answer::RealPath(path)
                    }
                }
                (Reply::Extended(payload), Expect::StatVfs) => {
                    Answer::StatVfs(StatVfs::decode(&payload).map_err(extension)?)
                }
                (Reply::Extended(payload), Expect::Limits) => {
                    Answer::Limits(Limits::decode(&payload).map_err(extension)?)
                }
                (Reply::Data(data), Expect::Data(asked))
                    if !data.is_empty() && data.len() <= asked.get() as usize =>
                {
                    Answer::Data(Some(data))
                }
                (Reply::Name(names), Expect::RealPath | Expect::ReadLink) => {
                    return Err(mismatch(Mismatch::Names(NameCount::new(names.len()))));
                }
                (Reply::Data(data), Expect::Data(asked)) => {
                    return Err(mismatch(Mismatch::Data {
                        asked,
                        received: ByteCount::new(data.len() as u64),
                    }));
                }
                _ => return Err(mismatch(Mismatch::Kind)),
            }),
        };
        let recipient = pending.recipient;
        let abandoned = recipient != Recipient::Caller;
        let completion = Completion {
            end: pending.end,
            outcome,
        };
        if operation == Op::Close
            && let Err(status) = &completion.outcome
        {
            straumr_diagnostics::report!(crate::telemetry::Event::SftpCloseRefused {
                request: id,
                status: status.code,
                abandoned,
                session: self.id()
            });
        }
        if !abandoned {
            let bytes = completion.bytes();
            if bytes > REPLY_BYTES - self.reply_bytes {
                return Err(Broken::Limit(SessionLimit::ReplyBytes(REPLY_BYTES)));
            }
            self.reply_bytes += bytes;
        }
        self.awaiting -= 1;
        match recipient {
            Recipient::Caller => {
                self.slots.insert(id, Slot::Complete(completion));
            }
            Recipient::Session => {
                self.slots.remove(&id);
                // The query is advisory, so a refusal is an outcome like any other.
                let outcome = match completion.outcome {
                    Ok(Answer::Limits(limits)) => LimitNegotiation::Reported(limits),
                    Ok(_) => unreachable!("checked against the request"),
                    Err(status) => LimitNegotiation::Declined(status),
                };
                self.request_limit = outcome.reported().packet_budget();
                self.phase = Opening::Ready(outcome);
            }
            Recipient::Abandoned => {
                self.slots.remove(&id);
                self.discard_reply(completion)?;
            }
        }
        Ok(())
    }

    /// A close that does not fit, or finds no place, leaves a handle open that nobody can use.
    /// The bound on those is the session's own, and reaching it ends the session.
    fn discard_reply(&mut self, reply: Completion) -> std::result::Result<(), Broken> {
        let handle = match reply.outcome {
            Ok(Answer::Directory(DirHandle(handle)) | Answer::File(FileHandle(handle))) => handle,
            _ => return Ok(()),
        };
        self.close_abandoned(&handle).map_err(|error| match error {
            SessionError::Limit(limit) => Broken::Limit(limit),
            other => unreachable!("a close of our own handle: {other}"),
        })
    }

    /// Hand back the buffer of a [`Answer::Data`] once its bytes are used, so
    /// the decoder can reuse it for a later reply if its spare pool has room.
    pub fn recycle(&mut self, data: Vec<u8>) {
        if let Some(decoder) = &mut self.decoder {
            decoder.recycle(data);
        }
    }

    fn remove_reply<R>(&mut self, id: Ticket<R>) -> Option<std::result::Result<Answer, Status>> {
        if id.session != self.id
            || !matches!(self.slots.get(&id.number),Some(Slot::Complete(reply)) if reply.end==id.end)
        {
            return None;
        }
        let Slot::Complete(reply) = self.slots.remove(&id.number)? else {
            unreachable!()
        };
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
        let value = (id.project)(answer).ok_or(SessionError::ReplyType)?;
        Ok(Some(Ok(value)))
    }

    /// Whether the reply to `id` is here and is a refusal.
    pub(crate) fn was_refused<R>(&self, id: Ticket<R>) -> bool {
        id.session == self.id
            && matches!(self.slots.get(&id.number),Some(Slot::Complete(reply)) if reply.end==id.end && reply.outcome.is_err())
    }
}

#[cfg(test)]
mod tests;
