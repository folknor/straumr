//! The messages of SFTP version 3 (draft-ietf-secsh-filexfer-02) and of the
//! OpenSSH extensions, as bytes.
//!
//! The request and reply layouts come from plainwire-sftp-proto by Dan Habot;
//! see `NOTICE`. Validation here is strict: a message must be exactly as long
//! as its fields, because bytes left over mean the two sides disagree.

use super::kinds::{self as kind, *};
use super::{Extension, ExtensionRecord, Extensions, Status, StatusCode};
use crate::error::{Error, Result, Violation, protocol};
use crate::limits::SPARE_DATA;
pub use crate::limits::{MAX_HANDLE, MAX_PACKET};
use crate::model::{Attrs, FileType, Handle, Limits, Mode, OpenOptions, Owner, StatVfs, Times};
use crate::{ForeignText, Limit, Op, PathPair, RemotePath, SymlinkTarget};
use std::fmt;

/// The bytes of a message's length prefix.
pub(crate) const PREFIX: usize = std::mem::size_of::<u32>();

pub(crate) const fn frame_len(body: usize) -> usize {
    PREFIX + body
}

// Message type, request ID and length-prefixed handle.
pub(crate) const MAX_CLOSE_FRAME: usize =
    frame_len(1 + std::mem::size_of::<u32>() + frame_len(MAX_HANDLE));

impl Attrs {
    fn encode(&self, out: &mut RequestBody<'_>) -> Result<()> {
        let mut flags = 0;
        for (present, flag) in [
            (self.size.is_some(), ATTR_SIZE),
            (self.owner.is_some(), ATTR_UIDGID),
            (self.permissions.is_some(), ATTR_PERMISSIONS),
            (self.times.is_some(), ATTR_ACMODTIME),
            (self.extended.iter().len() != 0, ATTR_EXTENDED),
        ] {
            if present {
                flags |= flag;
            }
        }
        out.u32(flags)?;
        if let Some(size) = self.size {
            out.u64(size)?;
        }
        if let Some(Owner { uid, gid }) = self.owner {
            out.u32(uid)?;
            out.u32(gid)?;
        }
        if let Some(mode) = self.permissions {
            out.u32(mode.bits())?;
        }
        if let Some(Times { accessed, modified }) = self.times {
            out.u32(accessed)?;
            out.u32(modified)?;
        }
        if self.extended.iter().len() != 0 {
            out.length(self.extended.iter().len())?;
            for record in self.extended.iter() {
                out.bytes(&record.name)?;
                out.bytes(&record.data)?;
            }
        }
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let flags = r.u32()?;
        if flags & !ATTR_KNOWN != 0 {
            return Err(protocol(Violation::AttributeFlags(flags)));
        }
        let mut attrs = Self::default();
        if flags & ATTR_SIZE != 0 {
            attrs.size = Some(r.u64()?);
        }
        if flags & ATTR_UIDGID != 0 {
            attrs.owner = Some(Owner {
                uid: r.u32()?,
                gid: r.u32()?,
            });
        }
        if flags & ATTR_PERMISSIONS != 0 {
            let mode = r.u32()?;
            attrs.permissions = Some(Mode::new(mode));
            attrs.file_type = Some(FileType::from_mode(mode));
        }
        if flags & ATTR_ACMODTIME != 0 {
            attrs.times = Some(Times {
                accessed: r.u32()?,
                modified: r.u32()?,
            });
        }
        if flags & ATTR_EXTENDED != 0 {
            // Each pair takes at least eight bytes, so a false count runs out
            // of message before it costs anything.
            for _ in 0..r.u32()? {
                attrs.extended.push(ExtensionRecord {
                    name: r.bytes()?.to_vec(),
                    data: r.bytes()?.to_vec(),
                });
            }
        }
        Ok(attrs)
    }
}

// Give each new variant a row in `check_requests` in tests/suite/wire.rs. The
// compiler checks the encoder's match, but cannot spot a missing wire example.
/// A request from the client.
#[derive(Clone, Copy, PartialEq, Eq)]
#[expect(missing_docs, reason = "the fields are those of the protocol")]
#[non_exhaustive]
pub enum Request<'a> {
    Open {
        path: &'a RemotePath,
        options: OpenOptions,
        attrs: &'a Attrs,
    },
    Close {
        handle: &'a Handle,
    },
    Read {
        handle: &'a Handle,
        offset: u64,
        len: u32,
    },
    Write {
        handle: &'a Handle,
        offset: u64,
        data: &'a [u8],
    },
    Lstat {
        path: &'a RemotePath,
    },
    Fstat {
        handle: &'a Handle,
    },
    SetStat {
        path: &'a RemotePath,
        attrs: &'a Attrs,
    },
    FsetStat {
        handle: &'a Handle,
        attrs: &'a Attrs,
    },
    OpenDir {
        path: &'a RemotePath,
    },
    ReadDir {
        handle: &'a Handle,
    },
    Remove {
        path: &'a RemotePath,
    },
    Mkdir {
        path: &'a RemotePath,
        attrs: &'a Attrs,
    },
    Rmdir {
        path: &'a RemotePath,
    },
    RealPath {
        path: &'a RemotePath,
    },
    Stat {
        path: &'a RemotePath,
    },
    Rename(PathPair<'a>),
    ReadLink {
        path: &'a RemotePath,
    },
    /// Sent in the order OpenSSH expects, which is the reverse of the draft.
    Symlink {
        target: &'a SymlinkTarget,
        link: &'a RemotePath,
    },
    /// [`Extension::POSIX_RENAME`].
    PosixRename(PathPair<'a>),
    /// [`Extension::FSYNC`].
    Fsync {
        handle: &'a Handle,
    },
    /// [`Extension::STATVFS`].
    StatVfs {
        path: &'a RemotePath,
    },
    /// [`Extension::HARDLINK`].
    HardLink(PathPair<'a>),
    /// [`Extension::LIMITS`].
    Limits,
}

/// With paths and attributes, and the length alone of what is written.
impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = f.debug_struct(match self {
            Self::Open { .. } => "Open",
            Self::Close { .. } => "Close",
            Self::Read { .. } => "Read",
            Self::Write { .. } => "Write",
            Self::Lstat { .. } => "Lstat",
            Self::Fstat { .. } => "Fstat",
            Self::SetStat { .. } => "SetStat",
            Self::FsetStat { .. } => "FsetStat",
            Self::OpenDir { .. } => "OpenDir",
            Self::ReadDir { .. } => "ReadDir",
            Self::Remove { .. } => "Remove",
            Self::Mkdir { .. } => "Mkdir",
            Self::Rmdir { .. } => "Rmdir",
            Self::RealPath { .. } => "RealPath",
            Self::Stat { .. } => "Stat",
            Self::Rename(_) => "Rename",
            Self::ReadLink { .. } => "ReadLink",
            Self::Symlink { .. } => "Symlink",
            Self::PosixRename(_) => "PosixRename",
            Self::Fsync { .. } => "Fsync",
            Self::StatVfs { .. } => "StatVfs",
            Self::HardLink(_) => "HardLink",
            Self::Limits => "Limits",
        });
        match self {
            Self::Open {
                path,
                options,
                attrs,
            } => shown
                .field("path", path)
                .field("options", options)
                .field("attrs", attrs),
            Self::Read {
                handle,
                offset,
                len,
            } => shown
                .field("handle", handle)
                .field("offset", offset)
                .field("len", len),
            Self::Write {
                handle,
                offset,
                data,
            } => shown
                .field("handle", handle)
                .field("offset", offset)
                .field("data", &Hidden(data.len())),
            Self::SetStat { path, attrs } | Self::Mkdir { path, attrs } => {
                shown.field("path", path).field("attrs", attrs)
            }
            Self::FsetStat { handle, attrs } => shown.field("handle", handle).field("attrs", attrs),
            Self::Close { handle }
            | Self::Fstat { handle }
            | Self::ReadDir { handle }
            | Self::Fsync { handle } => shown.field("handle", handle),
            Self::Lstat { path }
            | Self::OpenDir { path }
            | Self::Remove { path }
            | Self::Rmdir { path }
            | Self::RealPath { path }
            | Self::Stat { path }
            | Self::ReadLink { path }
            | Self::StatVfs { path } => shown.field("path", path),
            Self::Rename(pair) | Self::PosixRename(pair) | Self::HardLink(pair) => {
                shown.field("from", &pair.from).field("to", &pair.to)
            }
            Self::Symlink { target, link } => shown.field("target", target).field("link", link),
            Self::Limits => &mut shown,
        }
        .finish()
    }
}

/// The length of what is in a file, in place of that.
pub(crate) struct Hidden(pub(crate) usize);

impl fmt::Debug for Hidden {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0)
    }
}

impl Request<'_> {
    /// The operation reported when the server refuses this request.
    pub fn operation(&self) -> Op {
        match self {
            Self::Open { .. } => Op::Open,
            Self::Close { .. } => Op::Close,
            Self::Read { .. } => Op::Read,
            Self::Write { .. } => Op::Write,
            Self::Lstat { .. } => Op::Lstat,
            Self::Fstat { .. } => Op::Fstat,
            Self::SetStat { .. } => Op::SetStat,
            Self::FsetStat { .. } => Op::FsetStat,
            Self::OpenDir { .. } => Op::OpenDir,
            Self::ReadDir { .. } => Op::ReadDir,
            Self::Remove { .. } => Op::Remove,
            Self::Mkdir { .. } => Op::Mkdir,
            Self::Rmdir { .. } => Op::Rmdir,
            Self::RealPath { .. } => Op::RealPath,
            Self::Stat { .. } => Op::Stat,
            Self::Rename(_) => Op::Rename,
            Self::ReadLink { .. } => Op::ReadLink,
            Self::Symlink { .. } => Op::Symlink,
            Self::PosixRename(_) => Op::PosixRename,
            Self::Fsync { .. } => Op::Fsync,
            Self::StatVfs { .. } => Op::StatVfs,
            Self::HardLink(_) => Op::HardLink,
            Self::Limits => Op::Limits,
        }
    }

    /// The extension the server must advertise before this request is queued.
    pub fn extension(&self) -> Option<Extension> {
        match self {
            Self::PosixRename(_) => Some(Extension::POSIX_RENAME),
            Self::HardLink(_) => Some(Extension::HARDLINK),
            Self::Fsync { .. } => Some(Extension::FSYNC),
            Self::StatVfs { .. } => Some(Extension::STATVFS),
            Self::Limits => Some(Extension::LIMITS),
            _ => None,
        }
    }

    /// Append this request, tagged with `id` and with its length prefix.
    ///
    /// On an error `out` is as it was before.
    pub fn encode(&self, id: u32, out: &mut Vec<u8>) -> Result<()> {
        let start = out.len();
        put_u32(out, 0);
        let mut body = RequestBody {
            out,
            remaining: MAX_PACKET,
        };
        if let Err(error) = self.encode_body(id, &mut body) {
            out.truncate(start);
            return Err(error);
        }
        let length = out.len() - start - PREFIX;
        // RequestBody enforces MAX_PACKET, which fits in the length prefix.
        let length = u32::try_from(length).unwrap_or(u32::MAX);
        out[start..start + PREFIX].copy_from_slice(&length.to_be_bytes());
        Ok(())
    }

    fn encode_body(&self, id: u32, out: &mut RequestBody<'_>) -> Result<()> {
        use Request as R;
        if let Some(extension) = self.extension() {
            out.head(kind::EXTENDED, id)?;
            out.bytes(extension.name.as_bytes())?;
        }
        match *self {
            R::Open {
                path,
                options,
                attrs,
            } => {
                out.head(kind::OPEN, id)?;
                out.bytes(path.as_bytes())?;
                out.u32(options.flags())?;
                attrs.encode(out)
            }
            R::Read {
                handle,
                offset,
                len,
            } => {
                out.head(kind::READ, id)?;
                out.bytes(handle.as_bytes())?;
                out.u64(offset)?;
                out.u32(len)?;
                Ok(())
            }
            R::Write {
                handle,
                offset,
                data,
            } => {
                out.head(kind::WRITE, id)?;
                out.bytes(handle.as_bytes())?;
                out.u64(offset)?;
                out.bytes(data)
            }
            R::SetStat { path, attrs } => {
                out.head(kind::SETSTAT, id)?;
                out.bytes(path.as_bytes())?;
                attrs.encode(out)
            }
            R::FsetStat { handle, attrs } => {
                out.head(kind::FSETSTAT, id)?;
                out.bytes(handle.as_bytes())?;
                attrs.encode(out)
            }
            R::Mkdir { path, attrs } => {
                out.head(kind::MKDIR, id)?;
                out.bytes(path.as_bytes())?;
                attrs.encode(out)
            }
            R::Close { handle } => {
                out.head(kind::CLOSE, id)?;
                out.bytes(handle.as_bytes())
            }
            R::Lstat { path } => {
                out.head(kind::LSTAT, id)?;
                out.bytes(path.as_bytes())
            }
            R::Fstat { handle } => {
                out.head(kind::FSTAT, id)?;
                out.bytes(handle.as_bytes())
            }
            R::OpenDir { path } => {
                out.head(kind::OPENDIR, id)?;
                out.bytes(path.as_bytes())
            }
            R::ReadDir { handle } => {
                out.head(kind::READDIR, id)?;
                out.bytes(handle.as_bytes())
            }
            R::Remove { path } => {
                out.head(kind::REMOVE, id)?;
                out.bytes(path.as_bytes())
            }
            R::Rmdir { path } => {
                out.head(kind::RMDIR, id)?;
                out.bytes(path.as_bytes())
            }
            R::RealPath { path } => {
                out.head(kind::REALPATH, id)?;
                out.bytes(path.as_bytes())
            }
            R::Stat { path } => {
                out.head(kind::STAT, id)?;
                out.bytes(path.as_bytes())
            }
            R::ReadLink { path } => {
                out.head(kind::READLINK, id)?;
                out.bytes(path.as_bytes())
            }
            R::Rename(PathPair { from, to }) => {
                out.head(kind::RENAME, id)?;
                out.bytes(from.as_bytes())?;
                out.bytes(to.as_bytes())
            }
            R::Symlink { target, link } => {
                out.head(kind::SYMLINK, id)?;
                out.bytes(target.as_bytes())?;
                out.bytes(link.as_bytes())
            }
            R::PosixRename(PathPair { from, to }) => {
                out.bytes(from.as_bytes())?;
                out.bytes(to.as_bytes())
            }
            R::HardLink(PathPair { from, to }) => {
                out.bytes(from.as_bytes())?;
                out.bytes(to.as_bytes())
            }
            R::Fsync { handle } => out.bytes(handle.as_bytes()),
            R::StatVfs { path } => out.bytes(path.as_bytes()),
            R::Limits => Ok(()),
        }
    }
}

/// The message a client opens the connection with.
pub fn init() -> Vec<u8> {
    let mut out = vec![0, 0, 0, 5, kind::INIT];
    put_u32(&mut out, PROTOCOL_VERSION);
    out
}

/// One entry in a [`Reply::Name`].
#[derive(Clone, PartialEq, Eq)]
pub struct Name {
    /// The name as the server sent it, unchecked.
    pub filename: Vec<u8>,
    /// The entry's attributes.
    pub attrs: Attrs,
}

impl std::fmt::Debug for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Name")
            .field("filename", &crate::proto::Hidden(self.filename.len()))
            .field("attrs", &self.attrs)
            .finish()
    }
}

/// A reply from the server.
#[derive(Clone, PartialEq, Eq)]
#[expect(missing_docs, reason = "the variants are those of the protocol")]
#[non_exhaustive]
pub enum Reply {
    Status(Status),
    Handle(Handle),
    Data(Vec<u8>),
    Name(Vec<Name>),
    Attrs(Attrs),
    /// The payload of an extended reply.
    Extended(Vec<u8>),
}

/// With the length alone of data.
impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(status) => f.debug_tuple("Status").field(status).finish(),
            Self::Handle(handle) => f.debug_tuple("Handle").field(handle).finish(),
            Self::Data(data) => f.debug_tuple("Data").field(&Hidden(data.len())).finish(),
            Self::Name(names) => f.debug_tuple("Name").field(names).finish(),
            Self::Attrs(attrs) => f.debug_tuple("Attrs").field(attrs).finish(),
            Self::Extended(data) => f
                .debug_tuple("Extended")
                .field(&Hidden(data.len()))
                .finish(),
        }
    }
}

/// A message from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Message {
    /// The answer to [`init`].
    Version {
        /// The version the server chose.
        version: u32,
        /// The extensions it offers, as name and data.
        extensions: Extensions,
    },
    /// The answer to the request with this id.
    Reply {
        /// The id of the request.
        id: u32,
        /// What the server said.
        reply: Reply,
    },
}

impl Message {
    /// Parse one message, given without its length prefix.
    pub fn decode(packet: &[u8]) -> Result<Self> {
        if !(1..=MAX_PACKET).contains(&packet.len()) {
            let length = u32::try_from(packet.len()).unwrap_or(u32::MAX);
            return Err(protocol(Violation::MessageLength(length)));
        }
        Self::decode_reusing(packet, &mut Vec::new())
    }

    /// [`decode`](Self::decode), with the bytes of a `DATA` reply copied
    /// into a buffer taken from `spare` if it holds one.
    fn decode_reusing(packet: &[u8], spare: &mut Vec<Vec<u8>>) -> Result<Self> {
        let mut r = Reader(packet);
        let kind = r.u8()?;
        if kind == kind::VERSION {
            let version = r.u32()?;
            let mut extensions = Extensions::new();
            while !r.0.is_empty() {
                extensions.push(ExtensionRecord {
                    name: r.bytes()?.to_vec(),
                    data: r.bytes()?.to_vec(),
                });
            }
            return Ok(Message::Version {
                version,
                extensions,
            });
        }
        if !(kind::STATUS..=kind::ATTRS).contains(&kind) && kind != kind::EXTENDED_REPLY {
            return Err(protocol(Violation::MessageType(kind)));
        }
        let id = r.u32()?;
        let reply = match kind {
            kind::STATUS => {
                let code = StatusCode::from_raw(r.u32()?);
                // Old servers leave out the language, or the text as well.
                let mut message = Vec::new();
                if !r.0.is_empty() {
                    message = r.bytes()?.to_vec();
                }
                if !r.0.is_empty() {
                    r.bytes()?;
                }
                Reply::Status(Status { code, message })
            }
            kind::HANDLE => {
                let handle = r.bytes()?;
                if handle.len() > MAX_HANDLE {
                    return Err(protocol(Violation::HandleTooLong));
                }
                Reply::Handle(Handle(handle.to_vec()))
            }
            kind::DATA => {
                let bytes = r.bytes()?;
                let mut data = spare.pop().unwrap_or_default();
                data.clear();
                data.extend_from_slice(bytes);
                Reply::Data(data)
            }
            kind::NAME => {
                let count = r.u32()?;
                let mut names = Vec::new();
                for _ in 0..count {
                    let filename = r.bytes()?.to_vec();
                    // The second string is an `ls -l` line, for display only.
                    r.bytes()?;
                    let attrs = Attrs::decode(&mut r)?;
                    names.push(Name { filename, attrs });
                }
                Reply::Name(names)
            }
            kind::ATTRS => Reply::Attrs(Attrs::decode(&mut r)?),
            _ => Reply::Extended(std::mem::take(&mut r.0).to_vec()),
        };
        r.finish()?;
        Ok(Message::Reply { id, reply })
    }
}

/// Cuts the byte stream from a server into messages, however it arrives.
///
/// A body that arrives in one piece is decoded where it lies. All that is
/// kept between calls is the start of one unfinished message, so there is no
/// consumed prefix whose removal would move the bytes after it.
#[derive(Default)]
pub struct Decoder {
    /// The length prefix of the message being read, or as much of it as has
    /// arrived, then the part of its body that came without the rest.
    partial: Vec<u8>,
    failed: bool,
    /// Spent `DATA` buffers, filled again by the next replies.
    spare: Vec<Vec<u8>>,
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("partial", &Hidden(self.partial.len()))
            .field("failed", &self.failed)
            .field("spare", &self.spare.len())
            .finish()
    }
}

impl Decoder {
    /// Take back the buffer of a [`Reply::Data`] once its bytes are used, to
    /// decode a later reply into instead of allocating one.
    pub fn recycle(&mut self, data: Vec<u8>) {
        if self.spare.len() < SPARE_DATA && data.capacity() <= MAX_PACKET {
            self.spare.push(data);
        }
    }

    /// The next message, taken off the front of the bytes received. `None`
    /// means that all of `input` is used and the next message needs more.
    ///
    /// A bad length is reported as soon as the prefix is in. An error is
    /// final, since a peer that broke the protocol once is not to be believed
    /// about where its next message starts: what is left of `input` means
    /// nothing, and every later call fails with [`Error::Disconnected`].
    pub fn next_message(&mut self, input: &mut &[u8]) -> Result<Option<Message>> {
        if self.failed {
            return Err(Error::Disconnected);
        }
        let result = self.take_message(input);
        self.failed = result.is_err();
        result
    }

    fn take_message(&mut self, input: &mut &[u8]) -> Result<Option<Message>> {
        if !self.fill(PREFIX, input) {
            return Ok(None);
        }
        let Some((prefix, _)) = self.partial.split_first_chunk() else {
            return Ok(None);
        };
        let length = message_length(*prefix, input)?;
        let message = if self.partial.len() == PREFIX
            && let Some((body, rest)) = input.split_at_checked(length)
        {
            *input = rest;
            Message::decode_reusing(body, &mut self.spare)?
        } else {
            if !self.fill(PREFIX + length, input) {
                return Ok(None);
            }
            Message::decode_reusing(&self.partial[PREFIX..], &mut self.spare)?
        };
        self.partial.clear();
        Ok(Some(message))
    }

    /// Move bytes over from `input` until `partial` holds at least `target`.
    /// False if they ran out first.
    fn fill(&mut self, target: usize, input: &mut &[u8]) -> bool {
        let missing = target.saturating_sub(self.partial.len());
        let (taken, rest) = input.split_at(missing.min(input.len()));
        self.partial.extend_from_slice(taken);
        *input = rest;
        taken.len() == missing
    }
}

/// The length a prefix announces. `rest` is what followed it, for the error.
fn message_length(prefix: [u8; PREFIX], rest: &[u8]) -> Result<usize> {
    let length = u32::from_be_bytes(prefix) as usize;
    if (1..=MAX_PACKET).contains(&length) {
        return Ok(length);
    }
    // A login script that prints text ends up here: its first four characters
    // are read as a length.
    if prefix
        .iter()
        .all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
    {
        let text = [
            &prefix,
            &rest[..rest.len().min(crate::limits::CAPTURE - PREFIX)],
        ]
        .concat();
        return Err(protocol(Violation::NotSftp(ForeignText::new(text))));
    }
    Err(protocol(Violation::MessageLength(u32::from_be_bytes(
        prefix,
    ))))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, tail) = self
            .0
            .split_first_chunk::<N>()
            .ok_or_else(|| protocol(Violation::Truncated))?;
        self.0 = tail;
        Ok(*head)
    }

    fn u8(&mut self) -> Result<u8> {
        self.array::<1>().map(|[byte]| byte)
    }

    fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_be_bytes)
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let length = self.u32()? as usize;
        let (head, tail) = self
            .0
            .split_at_checked(length)
            .ok_or_else(|| protocol(Violation::Truncated))?;
        self.0 = tail;
        Ok(head)
    }

    fn finish(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(protocol(Violation::TrailingBytes))
        }
    }
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

struct RequestBody<'a> {
    out: &'a mut Vec<u8>,
    remaining: usize,
}

impl RequestBody<'_> {
    fn reserve_bytes(&mut self, len: usize) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(len)
            .ok_or(Error::LimitExceeded(Limit::RequestTooLong))?;
        Ok(())
    }

    fn head(&mut self, kind: u8, id: u32) -> Result<()> {
        self.reserve_bytes(5)?;
        self.out.push(kind);
        put_u32(self.out, id);
        Ok(())
    }

    fn u32(&mut self, value: u32) -> Result<()> {
        self.reserve_bytes(4)?;
        put_u32(self.out, value);
        Ok(())
    }

    fn u64(&mut self, value: u64) -> Result<()> {
        self.reserve_bytes(8)?;
        self.out.extend_from_slice(&value.to_be_bytes());
        Ok(())
    }

    fn length(&mut self, len: usize) -> Result<()> {
        self.u32(u32::try_from(len).map_err(|_| Error::LimitExceeded(Limit::RequestTooLong))?)
    }

    fn bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.reserve_bytes(bytes.len())?;
        self.length(bytes.len())?;
        self.out.extend_from_slice(bytes);
        Ok(())
    }
}

impl Limits {
    /// Parse the payload of the reply to [`Request::Limits`].
    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut r = Reader(payload);
        let mut next = || r.u64().map(|value| (value != 0).then_some(value));
        let limits = Self {
            packet: next()?,
            read: next()?,
            write: next()?,
            handles: next()?,
        };
        r.finish()?;
        Ok(limits)
    }
}

impl StatVfs {
    /// Parse the payload of the reply to [`Request::StatVfs`].
    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut r = Reader(payload);
        let vfs = Self {
            block_size: r.u64()?,
            fragment_size: r.u64()?,
            blocks: r.u64()?,
            blocks_free: r.u64()?,
            blocks_available: r.u64()?,
            files: r.u64()?,
            files_free: r.u64()?,
            files_available: r.u64()?,
            filesystem_id: r.u64()?,
            flags: r.u64()?,
            max_name_length: r.u64()?,
        };
        r.finish()?;
        Ok(vfs)
    }
}
