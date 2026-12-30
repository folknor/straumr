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
use crate::model::{AttrPatch, Attrs, Limits, StatVfs};
use std::collections::HashMap;

use crate::error::{Capability, Error, Limit, Op, Result, Violation};
use crate::proto::{
    self, Decoder, Extension, Extensions, Hidden, Message, Name, Reply, Request, Status, StatusCode,
};
use std::fmt;
use std::sync::{Arc, OnceLock};

/// A read can race the return of a single write. Keep its result independent
/// of subsequent writes, including retries of the very same bytes.
#[derive(Clone)]
pub(crate) struct Arrival {
    pub(crate) position: WriterPosition,
    pub(crate) offer: Option<Arc<OnceLock<OutputPosition>>>,
}

impl Arrival {
    pub(crate) fn known(confirmed: OutputPosition) -> Self {
        Self {
            position: WriterPosition::offering(confirmed, 0),
            offer: None,
        }
    }
    fn sent(&self, end: OutputPosition) -> Option<OutputPosition> {
        if end > self.position.confirmed
            && end <= self.position.possible
            && let Some(result) = &self.offer
        {
            return result.get().copied();
        }
        Some(self.position.confirmed)
    }
}

/// The writer can have handed the peer up to one more slice than it confirmed.
#[derive(Clone, Copy)]
pub(crate) struct WriterPosition {
    pub(crate) confirmed: OutputPosition,
    possible: OutputPosition,
}
impl WriterPosition {
    pub(crate) fn offering(confirmed: OutputPosition, bytes: usize) -> Self {
        Self {
            confirmed,
            possible: confirmed.after(bytes),
        }
    }
    #[cfg(all(test, unix))]
    pub(crate) fn possible(self) -> OutputPosition {
        self.possible
    }
}

pub(crate) use straumr_diagnostics::SessionId;

use crate::RequestId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recipient {
    Caller,
    Abandoned,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct OutputPosition(u64);
impl OutputPosition {
    pub(crate) fn after(self, bytes: usize) -> Self {
        Self(self.0 + bytes as u64)
    }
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
            Err(Error::ForeignHandle)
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

/// A request with no mutation receipt.
#[derive(Debug)]
pub enum Reads {}
/// A request accounted for by the change ledger.
#[derive(Debug)]
pub enum Changes {}
/// A write accounted for by the ledger or an upload checkpoint.
#[derive(Debug)]
pub enum Writes {}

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
    RealPath(crate::RemotePath),
    /// Contents of a symbolic link.
    ReadLink(crate::SymlinkTarget),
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

/// A request paired with its successful reply and accounting requirement.
/// Erasing the reply type preserves the effect.
///
/// ```compile_fail
/// use straumr_sftp::{RemotePath,session::{Call,calls}};
/// fn read_only(_:Call<'_,()>){}
/// read_only(calls::remove(&RemotePath::new("p").unwrap()));
/// ```
/// ```compile_fail
/// use straumr_sftp::{DirHandle,Offset,ReadLength,session::calls};
/// fn read(dir:&DirHandle){calls::read(dir,Offset::new(0),ReadLength::new(1));}
/// ```
/// ```compile_fail
/// use straumr_sftp::{FileHandle,session::calls};
/// fn list(file:&FileHandle){calls::read_dir(file);}
/// ```
/// ```compile_fail
/// use straumr_sftp::{proto::RawHandle,session::calls};
/// fn close(raw:&RawHandle){calls::close(raw);}
/// ```
#[derive(Debug)]
pub struct Call<'a, R, E = Reads> {
    effect: std::marker::PhantomData<E>,
    owner: Option<&'a BoundHandle>,
    request: Request<'a>,
    expect: Expect,
    project: fn(Answer) -> Option<R>,
}

impl<R, E> Copy for Call<'_, R, E> {}
impl<R, E> Clone for Call<'_, R, E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, R, E> Call<'a, R, E> {
    pub(crate) fn check_size(&self, session: &Managed) -> Result<()> {
        self.request
            .encode_bounded(RequestId::default(), &mut Vec::new(), session.request_limit)
    }

    /// Erase the result type for collections of different operations.
    pub fn erase(self) -> Call<'a, Answer, E> {
        Call {
            effect: std::marker::PhantomData,
            owner: self.owner,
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

impl<'a> Call<'a, (), Writes> {
    pub(crate) fn ledger(self) -> Call<'a, (), Changes> {
        Call {
            effect: std::marker::PhantomData,
            request: self.request,
            owner: self.owner,
            expect: self.expect,
            project: self.project,
        }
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
                effect: std::marker::PhantomData,
                owner: None,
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
                effect: std::marker::PhantomData,
                owner: None,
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
            -> Call<$lt:lifetime, $result:ty, $effect:ident>;
            $variant:ident $fields:tt => $kind:ident, $label:literal, $header:ident($tag:ident);
            $(receipt $receipt:ident $context:tt $init:tt;)?
        )*) => {$(
            #[$doc]
            pub fn $name $(<$lifetime>)? ($($arg: $ty),*) -> Call<$lt,$result,$effect> {
                define_calls!(@bind $variant $fields => $kind)
            }
        )*};
        // A bound argument cannot be passed straight to the wire codec.
        // Borrow the bytes and the authority together, before erasing the kind.
        (@bind $variant:ident { $h:ident $(,$rest:ident)* } => $kind:ident) => {
            define_calls!(@first $h, $h, $variant, {$($rest),*}, $kind)
        };
        (@first handle, $h:ident, $variant:ident, {$($rest:ident),*}, $kind:ident) => {{
            let bound: &BoundHandle = $h;
            let $h = &bound.0;
            let mut call = define_calls!(@call $variant {$h $(,$rest)*} => $kind);
            call.owner = Some(bound);
            call
        }};
        (@first $first:ident, $h:ident, $variant:ident, {$($rest:ident),*}, $kind:ident) => {
            define_calls!(@call $variant {$h $(,$rest)*} => $kind)
        };
        (@bind $variant:ident $fields:tt => $kind:ident) => {
            define_calls!(@call $variant $fields => $kind)
        };
        (@call Read $fields:tt => Data) => { typed!(Read $fields) };
        (@call Read $fields:tt => $kind:ident) => { compile_error!("Read requires bounded data") };
        (@call $variant:ident $fields:tt => $kind:ident) => {
            typed!(Request::$variant $fields, $kind)
        };
    }

    crate::proto::operations!(define_calls);
    /// Open for reading without creation or truncation.
    pub fn open_read<'a>(path: &'a RemotePath, attrs: &'a AttrPatch) -> Call<'a, FileHandle> {
        typed!(
            Request::Open {
                path,
                options: OpenOptions::read(),
                attrs
            },
            File
        )
    }
}
/// The reply a request may get, besides a status that reports a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Status,
    File,
    Directory,
    Data(crate::ReadLength),
    Name,
    RealPath,
    ReadLink,
    Attrs,
    StatVfs,
    Limits,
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

/// A standalone session. The caller owns all tickets and their accounting.
pub type Session = Engine<Manual>;
/// Standalone request accounting.
pub enum Manual {}
pub(crate) enum Tracked {}
pub(crate) type Managed = Engine<Tracked>;

/// The client side of one SFTP connection. Use Session for manual driving.
pub struct Engine<M> {
    mode: std::marker::PhantomData<M>,
    id: SessionId,
    /// A framing error consumes the decoder. Completed replies remain readable.
    decoder: Option<Decoder>,
    request_limit: usize,
    /// Output handed over when the first byte of an unfinished frame arrived.
    partial_sent: Option<Arrival>,
    deferred: Option<Box<Message>>,
    output: Vec<u8>,
    written: usize,
    /// All bytes ever handed to the driver from `output`.
    sent: OutputPosition,
    next_id: RequestId,
    slots: HashMap<RequestId, Slot>,
    awaiting: usize,
    reply_bytes: usize,
    extensions: Option<Extensions>,
    completed: crate::ReplyCount,
    /// The bytes of the opening message.
    opening: OutputPosition,
}

/// Without what is on its way in either direction.
impl<M> fmt::Debug for Engine<M> {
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

impl<M> Default for Engine<M> {
    fn default() -> Self {
        Self::new()
    }
}

/// The number for one more session. The first is one, and zero is none.
pub(crate) fn next_id() -> SessionId {
    SessionId::next()
}

/// Only a failed receive can supply the session error of a transport.
pub(crate) struct ReceiveError(Error);

impl ReceiveError {
    pub(crate) fn into_error(self) -> Error {
        self.0
    }
}

impl Session {
    /// Give up on every request made so far.
    ///
    /// The server still carries them out, and their replies are still checked.
    /// A handle that comes back is closed.
    pub fn abandon_all(&mut self) -> Result<()> {
        self.abandon()
    }

    /// Queue a call and take responsibility for its outcome.
    pub fn request<R, E>(&mut self, call: Call<'_, R, E>) -> Result<Ticket<R>> {
        self.enqueue(call)
    }
    /// Close an abandoned handle using the cleanup reserve.
    pub fn close_abandoned(&mut self, handle: &BoundHandle) -> Result<()> {
        self.discard(handle)
    }
}
impl Managed {
    pub(crate) fn abandon_all(&mut self, _: crate::change::Ledger) -> Result<()> {
        self.abandon()
    }

    pub(crate) fn request<R>(&mut self, call: Call<'_, R>) -> Result<Ticket<R>> {
        self.enqueue(call)
    }
    pub(crate) fn record(
        &mut self,
        _: crate::change::Ledger,
        call: Call<'_, Answer, Changes>,
    ) -> Result<Ticket<Answer>> {
        self.enqueue(call)
    }
    pub(crate) fn cleanup(&mut self, _: crate::change::Ledger, handle: &BoundHandle) -> Result<()> {
        self.discard(handle)
    }
    pub(crate) fn checkpoint(
        &mut self,
        _: crate::client::transfer::upload::CheckpointWrite,
        call: Call<'_, (), Writes>,
    ) -> Result<Ticket<()>> {
        self.enqueue(call)
    }
}
impl<M> Engine<M> {
    /// A session whose opening message waits in [`Session::output`].
    pub fn new() -> Self {
        Self::numbered(next_id())
    }

    /// The same for a session whose number is known already, from [`next_id`].
    pub(crate) fn numbered(id: SessionId) -> Self {
        let output = proto::init();
        Self {
            mode: std::marker::PhantomData,
            request_limit: proto::MAX_PACKET,
            opening: OutputPosition(output.len() as u64),
            id,
            decoder: Some(Decoder::default()),
            partial_sent: None,
            deferred: None,
            output,
            written: 0,
            sent: OutputPosition::default(),
            next_id: RequestId::default(),
            slots: HashMap::new(),
            awaiting: 0,
            reply_bytes: 0,
            extensions: None,
            completed: crate::ReplyCount::default(),
        }
    }

    /// The number of this session, which no other in the process has. The diagnostic events
    /// about it have the same, and so does [`Error::session`].
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Whether this session can continue exchanging messages.
    pub fn is_usable(&self) -> bool {
        self.decoder.is_some()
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
    pub fn consume_output(&mut self, count: crate::model::OutputBytes) -> Result<()> {
        if count.get() > self.output().len() {
            return Err(Error::Internal(crate::InternalFault::OutputCount));
        }
        self.advance_output(count);
        Ok(())
    }

    // Drivers already bound the count to the slice copied or successfully written.
    pub(crate) fn advance_output(&mut self, count: crate::model::OutputBytes) {
        let count = count.get();
        assert!(count <= self.output().len());
        self.written += count;
        self.sent = self.sent.after(count);
        if self.written == self.output.len() {
            self.output.clear();
            self.written = 0;
        }
    }

    /// Take all of [`Session::output`]. The taker must send every byte.
    pub fn take_output(&mut self) -> Vec<u8> {
        self.sent = self.sent.after(self.output().len());
        self.output.drain(..self.written);
        self.written = 0;
        std::mem::take(&mut self.output)
    }

    /// Requests that still await a reply.
    pub fn outstanding(&self) -> crate::model::RequestCount {
        crate::model::RequestCount::new(self.awaiting)
    }

    /// Free ordinary request slots. Retained replies occupy slots until taken
    /// or abandoned. The cleanup reserve is unavailable to ordinary requests.
    pub fn remaining_capacity(&self) -> crate::model::RequestCount {
        crate::model::RequestCount::new(MAX_OUTSTANDING.saturating_sub(self.used_slots()))
    }

    fn used_slots(&self) -> usize {
        self.slots.len()
    }

    /// Whether a reply is here that nobody has taken.
    pub(crate) fn has_replies(&self) -> bool {
        self.slots.len() != self.awaiting
    }

    /// Messages received so far. A driver can tell progress by it.
    pub fn completed(&self) -> crate::ReplyCount {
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
    fn enqueue<R, E>(&mut self, call: Call<'_, R, E>) -> Result<Ticket<R>> {
        if !self.is_usable() {
            return Err(Error::Disconnected);
        }
        if !self.is_ready() {
            return Err(Error::NotReady);
        }
        if let Some(extension) = call.extension() {
            self.require_extension(extension)?;
        }
        if self.remaining_capacity().get() == 0 {
            return Err(Error::LimitExceeded(Limit::Outstanding(
                crate::limits::MAX_OUTSTANDING,
            )));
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

    /// Build the close of a handle whose owner is gone.
    fn discard(&mut self, handle: &BoundHandle) -> Result<()> {
        if !self.is_usable() {
            return Err(Error::Disconnected);
        }
        if !self.is_ready() {
            return Err(Error::NotReady);
        }
        // An uncollected reply can itself be a handle. Keep its slot until
        // it is taken or converted to a close by abandon_all.
        if self.used_slots() >= MAX_OUTSTANDING + CLOSE_RESERVE {
            return Err(Error::LimitExceeded(Limit::Cleanup(
                crate::limits::CLOSE_RESERVE,
            )));
        }
        let close = calls::close(handle);
        self.queue(&close, Recipient::Abandoned).map(drop)
    }

    pub(crate) fn apply_limits(&mut self, limits: Limits) {
        self.request_limit = limits.packet_budget();
    }
    pub(crate) fn packet_limit(&self) -> usize {
        self.request_limit
    }
    pub(crate) fn write_room(&self, handle_len: usize) -> usize {
        Request::write_room(self.request_limit, handle_len)
    }

    fn queue<R, E>(
        &mut self,
        call: &Call<'_, R, E>,
        recipient: Recipient,
    ) -> Result<(RequestId, OutputPosition)> {
        let request = &call.request;
        let expect = call.expect;
        if let Some(owner) = call.owner {
            owner.check(self.id)?;
        }
        // Keep consumed bytes from accumulating if writes and requests interleave.
        if self.output.len() + proto::frame_len(proto::MAX_PACKET) > OUTPUT_COMPACT_AT {
            self.output.drain(..self.written);
            self.written = 0;
        }
        let id = self.free_id();
        request.encode_bounded(id, &mut self.output, self.request_limit)?;
        let end = self.sent.after(self.output().len());
        let pending = Pending {
            expect,
            recipient,
            operation: request.operation(),
            end,
        };
        self.slots.insert(id, Slot::Awaiting(pending));
        self.awaiting += 1;
        Ok((id, end))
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

    /// Process bytes from the server.
    ///
    /// INIT or the corresponding request must have been handed over in full
    /// before the first fragment of a reply.
    /// After an error the two sides no longer agree on the state of the
    /// connection, and the session refuses further input and requests.
    pub fn receive(&mut self, mut bytes: &[u8]) -> Result<()> {
        self.receive_checked(&mut bytes, &Arrival::known(self.sent))
    }

    pub(crate) fn receive_at(
        &mut self,
        bytes: &mut &[u8],
        arrival: &Arrival,
    ) -> std::result::Result<(), ReceiveError> {
        self.receive_checked(bytes, arrival).map_err(ReceiveError)
    }

    fn receive_checked(&mut self, bytes: &mut &[u8], arrival: &Arrival) -> Result<()> {
        if !self.is_usable() {
            return Err(Error::Disconnected);
        }
        let result = self
            .receive_inner(bytes, arrival)
            .map_err(|error| error.in_session(self.id()));
        if result.is_err() {
            self.decoder = None;
        }
        result
    }

    #[cfg(any(test, feature = "tokio"))]
    pub(crate) fn receive_input(&mut self, bytes: &[u8]) -> std::result::Result<(), ReceiveError> {
        self.receive(bytes).map_err(ReceiveError)
    }

    pub(crate) fn deferred(&self) -> bool {
        self.deferred.is_some()
    }

    fn receive_inner(&mut self, bytes: &mut &[u8], arrival: &Arrival) -> Result<()> {
        if self.deferred.is_some()
            && self
                .partial_sent
                .as_ref()
                .and_then(|first| first.offer.as_ref())
                .is_some_and(|offer| offer.get().is_none())
        {
            return Ok(());
        }
        while self.deferred.is_some() || !bytes.is_empty() {
            let first = self.partial_sent.take().unwrap_or_else(|| arrival.clone());
            let message = if let Some(saved) = self.deferred.take() {
                *saved
            } else if let Some(message) = self
                .decoder
                .as_mut()
                .ok_or(Error::Disconnected)?
                .next_message(bytes)?
            {
                message
            } else {
                self.partial_sent = Some(first);
                break;
            };
            // A blocked write must not delay answers to earlier requests.
            let end = match &message {
                Message::Version { .. } => self.opening,
                Message::Reply { id, .. } => match self.slots.get(id) {
                    Some(Slot::Awaiting(pending)) => pending.end,
                    _ => return Err(protocol(Violation::UnknownReply(*id))),
                },
            };
            let Some(sent) = first.sent(end) else {
                self.partial_sent = Some(first);
                self.deferred = Some(Box::new(message));
                break;
            };
            let sent = sent.min(self.sent);
            self.completed = crate::ReplyCount::new(self.completed.get() + 1);
            match message {
                Message::Version {
                    version,
                    extensions,
                } => {
                    if self.is_ready() {
                        return Err(protocol(Violation::SecondVersion));
                    }
                    if self.opening > sent {
                        return Err(protocol(Violation::EarlyVersion));
                    }
                    if version.get() != proto::kinds::PROTOCOL_VERSION {
                        return Err(protocol(Violation::Version(version)));
                    }
                    self.extensions = Some(extensions);
                }
                Message::Reply { id, reply } => self.accept(id, reply, sent)?,
            }
        }
        Ok(())
    }

    fn accept(&mut self, id: RequestId, reply: Reply, sent: OutputPosition) -> Result<()> {
        let Some(Slot::Awaiting(pending)) = self.slots.get(&id) else {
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
                    let path = crate::RemotePath::from_server(names.remove(0).filename)
                        .map_err(|_| protocol(Violation::BadPath(operation)))?;
                    if pending.expect == Expect::ReadLink {
                        Answer::ReadLink(crate::SymlinkTarget::from_path(path))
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
                    return Err(mismatch(Mismatch::Names(crate::model::NameCount::new(
                        names.len(),
                    ))));
                }
                (Reply::Data(data), Expect::Data(asked)) => {
                    return Err(mismatch(Mismatch::Data {
                        asked,
                        received: crate::ByteCount::new(data.len() as u64),
                    }));
                }
                _ => return Err(mismatch(Mismatch::Kind)),
            }),
        };
        let abandoned = pending.recipient == Recipient::Abandoned;
        let completion = Completion {
            end: pending.end,
            outcome,
        };
        if operation == Op::Close
            && let Err(status) = &completion.outcome
        {
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpCloseRefused {
                request: id.get(),
                status: status.code.as_raw(),
                abandoned,
                session: self.id()
            });
        }
        if !abandoned {
            let bytes = completion.bytes();
            if bytes > REPLY_BYTES - self.reply_bytes {
                return Err(Error::LimitExceeded(Limit::ReplyBytes(
                    crate::limits::REPLY_BYTES,
                )));
            }
            self.reply_bytes += bytes;
        }
        self.awaiting -= 1;
        if abandoned {
            self.slots.remove(&id);
            self.discard_reply(completion)?;
        } else {
            self.slots.insert(id, Slot::Complete(completion));
        }
        Ok(())
    }

    fn discard_reply(&mut self, reply: Completion) -> Result<()> {
        match reply.outcome {
            Ok(Answer::Directory(handle)) => self.discard(&handle),
            Ok(Answer::File(handle)) => self.discard(&handle),
            _ => Ok(()),
        }
    }

    /// Hand back the buffer of a [`Answer::Data`] once its bytes are used, so
    /// a later read reply is decoded into it rather than into a new one.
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
        id.session == self.id && id.end <= self.sent
    }

    /// Whether the server has been asked for something, in full, that it has not
    /// answered.
    pub(crate) fn awaits_reply(&self) -> bool {
        !self.is_ready() && self.opening <= self.sent
            || self
                .slots
                .values()
                .any(|slot| matches!(slot,Slot::Awaiting(pending) if pending.end<=self.sent))
    }

    /// Whether the reply to `id` is here and is a refusal.
    pub(crate) fn was_refused<R>(&self, id: Ticket<R>) -> bool {
        id.session == self.id
            && matches!(self.slots.get(&id.number),Some(Slot::Complete(reply)) if reply.end==id.end && reply.outcome.is_err())
    }

    fn abandon(&mut self) -> Result<()> {
        let mut handles = Vec::new();
        self.slots.retain(|_, slot| match slot {
            Slot::Awaiting(pending) => {
                pending.recipient = Recipient::Abandoned;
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
        for handle in handles {
            self.discard(&handle)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_positions_do_not_prove_a_foreign_ticket_was_sent() {
        let queue = || {
            let mut session = Session::new();
            session.take_output();
            session.receive(crate::driver::VERSION).unwrap();
            let path = crate::RemotePath::new("p").unwrap();
            let ticket = session.request(calls::remove(&path)).unwrap();
            assert!(!session.was_sent(ticket));
            session.take_output();
            (session, ticket)
        };
        let (session, own) = queue();
        let (_, foreign) = queue();
        assert!(session.was_sent(own));
        assert!(!session.was_sent(foreign));
    }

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
            Err(Error::LimitExceeded(Limit::ReplyBytes(
                crate::limits::REPLY_BYTES
            )))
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
            session
                .consume_output(crate::model::OutputBytes::new(session.output().len() - 1))
                .unwrap();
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
        assert_eq!(session.outstanding().get(), 0);
    }
}
