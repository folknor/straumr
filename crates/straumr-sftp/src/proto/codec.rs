//! The messages of SFTP version 3 (draft-ietf-secsh-filexfer-02) and of the
//! OpenSSH extensions, as bytes.
//!
//! The request and reply layouts come from plainwire-sftp-proto by Dan Habot;
//! see `NOTICE`. Validation here is strict: a message must be exactly as long
//! as its fields, because bytes left over mean the two sides disagree.

use super::kinds::{self as kind, *};
use super::operation::Header;
use super::{
    DecodeError, Extension, ExtensionRecord, Extensions, Op, RequestTooLong, Status, StatusCode,
    Violation,
};
use crate::limits::{self, SPARE_DATA};
pub use crate::limits::{MAX_HANDLE, MAX_PACKET};
use crate::model::{AttrPatch, Attrs, FileType, Limits, Mode, OpenOptions, Owner, StatVfs, Times};
use crate::model::{PathPair, RemotePath, SymlinkTarget};
use crate::text::ForeignText;
pub(crate) use crate::text::Hidden;
use std::fmt;

/// Opaque bytes decoded from a HANDLE reply. No session authority.
#[derive(Clone, PartialEq, Eq)]
pub struct RawHandle(Vec<u8>);
impl RawHandle {
    pub(crate) fn raw(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
    /// Exact bytes supplied by the server.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
impl fmt::Debug for RawHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RawHandle")
            .field(&Hidden(self.0.len()))
            .finish()
    }
}

/// The bytes of a message's length prefix.
pub(crate) const PREFIX: usize = std::mem::size_of::<u32>();

pub(crate) const fn frame_len(body: usize) -> usize {
    PREFIX + body
}

// Message type, request ID and length-prefixed handle.
const HEADER: usize = 1 + size_of::<u32>();
const MAX_CLOSE_FRAME: usize = frame_len(HEADER + frame_len(MAX_HANDLE));
pub(crate) const fn write_header(handle_len: usize) -> usize {
    HEADER + frame_len(handle_len) + size_of::<u64>() + PREFIX
}

const WRITE_FRAMING: usize = frame_len(write_header(MAX_HANDLE));
/// Compact the consumed prefix when another maximum-size frame would cross this threshold.
/// Outstanding request slots and the per-frame encoder bound the queued bytes.
pub(crate) const OUTPUT_COMPACT_AT: usize =
    limits::MAX_OUTSTANDING * frame_len(MAX_PACKET) + limits::CLOSE_RESERVE * MAX_CLOSE_FRAME;
const _: () = assert!(WRITE_FRAMING + limits::UNSTATED_LIMIT as usize <= 34_000);
const _: () = assert!(MAX_PACKET <= u32::MAX as usize);
const _: () = assert!(write_header(MAX_HANDLE) == limits::WRITE_HEADER as usize);
const _: () = assert!(limits::CAPTURE >= PREFIX);
// A full default window of framed writes fits in the blocking send buffer.
const _: () = assert!(
    limits::DEFAULT_WINDOW as u64 * (limits::DEFAULT_CHUNK as u64 + WRITE_FRAMING as u64)
        <= limits::SEND_BUFFER as u64
);

mod metadata;
mod wire;
use wire::{Reader, RequestBody, put_u32};

// The wire suite sizes its independent examples from Op::ALL, checks
// uniqueness, and compares them with the typed session's emitted requests.
/// A request from the client.
#[derive(Clone, Copy, PartialEq, Eq)]
#[expect(missing_docs, reason = "the fields are those of the protocol")]
#[non_exhaustive]
pub enum Request<'a> {
    Open {
        path: &'a RemotePath,
        options: OpenOptions,
        attrs: &'a AttrPatch,
    },
    Close {
        handle: &'a RawHandle,
    },
    Read {
        handle: &'a RawHandle,
        offset: crate::model::Offset,
        len: crate::model::ReadLength,
    },
    Write {
        handle: &'a RawHandle,
        offset: crate::model::Offset,
        data: &'a [u8],
    },
    Lstat {
        path: &'a RemotePath,
    },
    Fstat {
        handle: &'a RawHandle,
    },
    SetStat {
        path: &'a RemotePath,
        attrs: &'a AttrPatch,
    },
    FsetStat {
        handle: &'a RawHandle,
        attrs: &'a AttrPatch,
    },
    OpenDir {
        path: &'a RemotePath,
    },
    ReadDir {
        handle: &'a RawHandle,
    },
    Remove {
        path: &'a RemotePath,
    },
    Mkdir {
        path: &'a RemotePath,
        attrs: &'a AttrPatch,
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
        handle: &'a RawHandle,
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

impl Request<'_> {
    /// The extension the server must advertise before this request is queued.
    pub fn extension(&self) -> Option<Extension> {
        match self.operation().header() {
            Header::Extension(extension) => Some(extension),
            Header::Standard(_) => None,
        }
    }

    /// Append this request, tagged with `id` and with its length prefix.
    ///
    /// On an error `out` is as it was before.
    pub fn encode(
        &self,
        id: crate::model::RequestId,
        out: &mut Vec<u8>,
    ) -> Result<(), RequestTooLong> {
        self.encode_bounded(id, out, MAX_PACKET)
    }

    /// The length field counts the body alone.
    pub(crate) fn encode_bounded(
        &self,
        id: crate::model::RequestId,
        out: &mut Vec<u8>,
        limit: usize,
    ) -> Result<(), RequestTooLong> {
        let start = out.len();
        put_u32(out, 0);
        let mut body = RequestBody {
            out,
            remaining: limit.min(MAX_PACKET),
            operation: self.operation(),
            limit: limit.min(MAX_PACKET),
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

    // Type, id, handle string, offset and data length.
    pub(crate) fn write_room(limit: usize, handle_len: usize) -> usize {
        limit.saturating_sub(write_header(handle_len))
    }

    fn encode_body(
        &self,
        id: crate::model::RequestId,
        out: &mut RequestBody<'_>,
    ) -> Result<(), RequestTooLong> {
        use Request as R;
        match self.operation().header() {
            Header::Standard(tag) => out.head(tag, id)?,
            Header::Extension(extension) => {
                out.head(kind::EXTENDED, id)?;
                out.bytes(extension.name.as_bytes())?;
            }
        }
        match *self {
            R::Open {
                path,
                options,
                attrs,
            } => {
                out.bytes(path.as_bytes())?;
                out.u32(options.flags())?;
                attrs.encode(out)
            }
            R::Read {
                handle,
                offset,
                len,
            } => {
                out.bytes(handle.as_bytes())?;
                out.u64(offset.get())?;
                out.u32(len.get())?;
                Ok(())
            }
            R::Write {
                handle,
                offset,
                data,
            } => {
                out.bytes(handle.as_bytes())?;
                out.u64(offset.get())?;
                out.bytes(data)
            }
            R::SetStat { path, attrs } => {
                out.bytes(path.as_bytes())?;
                attrs.encode(out)
            }
            R::FsetStat { handle, attrs } => {
                out.bytes(handle.as_bytes())?;
                attrs.encode(out)
            }
            R::Mkdir { path, attrs } => {
                out.bytes(path.as_bytes())?;
                attrs.encode(out)
            }
            R::Close { handle } => out.bytes(handle.as_bytes()),
            R::Lstat { path } => out.bytes(path.as_bytes()),
            R::Fstat { handle } => out.bytes(handle.as_bytes()),
            R::OpenDir { path } => out.bytes(path.as_bytes()),
            R::ReadDir { handle } => out.bytes(handle.as_bytes()),
            R::Remove { path } => out.bytes(path.as_bytes()),
            R::Rmdir { path } => out.bytes(path.as_bytes()),
            R::RealPath { path } => out.bytes(path.as_bytes()),
            R::Stat { path } => out.bytes(path.as_bytes()),
            R::ReadLink { path } => out.bytes(path.as_bytes()),
            R::Rename(PathPair { from, to }) => {
                out.bytes(from.as_bytes())?;
                out.bytes(to.as_bytes())
            }
            R::Symlink { target, link } => {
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
            .field("filename", &Hidden(self.filename.len()))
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
    Handle(RawHandle),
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
        version: crate::model::ProtocolVersion,
        /// The extensions it offers, as name and data.
        extensions: Extensions,
    },
    /// The answer to the request with this id.
    Reply {
        /// The id of the request.
        id: crate::model::RequestId,
        /// What the server said.
        reply: Reply,
    },
}

impl Message {
    /// Parse one message, given without its length prefix.
    pub fn decode(packet: &[u8]) -> Result<Self, Violation> {
        if !(1..=MAX_PACKET).contains(&packet.len()) {
            let length = u32::try_from(packet.len()).unwrap_or(u32::MAX);
            return Err(Violation::MessageLength(crate::model::MessageLength::new(
                length,
            )));
        }
        Self::decode_reusing(packet, &mut Vec::new())
    }

    /// [`decode`](Self::decode), with the bytes of a `DATA` reply copied
    /// into a buffer taken from `spare` if it holds one.
    fn decode_reusing(packet: &[u8], spare: &mut Vec<Vec<u8>>) -> Result<Self, Violation> {
        let mut r = Reader(packet);
        let kind = r.u8()?;
        if kind == kind::VERSION {
            let version = crate::model::ProtocolVersion::new(r.u32()?);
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
        enum Tag {
            Status,
            Handle,
            Data,
            Name,
            Attrs,
            Extended,
        }
        let tag = match kind {
            kind::STATUS => Tag::Status,
            kind::HANDLE => Tag::Handle,
            kind::DATA => Tag::Data,
            kind::NAME => Tag::Name,
            kind::ATTRS => Tag::Attrs,
            kind::EXTENDED_REPLY => Tag::Extended,
            _ => {
                return Err(Violation::MessageType(crate::model::MessageType::new(kind)));
            }
        };
        let id = crate::model::RequestId::new(r.u32()?);
        let reply = match tag {
            Tag::Status => {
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
            Tag::Handle => {
                let handle = r.bytes()?;
                if handle.len() > MAX_HANDLE {
                    return Err(Violation::HandleTooLong);
                }
                Reply::Handle(RawHandle::raw(handle.to_vec()))
            }
            Tag::Data => {
                let bytes = r.bytes()?;
                let mut data = spare.pop().unwrap_or_default();
                data.clear();
                data.extend_from_slice(bytes);
                Reply::Data(data)
            }
            Tag::Name => {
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
            Tag::Attrs => Reply::Attrs(Attrs::decode(&mut r)?),
            Tag::Extended => Reply::Extended(std::mem::take(&mut r.0).to_vec()),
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
    /// nothing. Every later call fails with [`DecodeError::Failed`] and takes none of it.
    pub fn next_message(&mut self, input: &mut &[u8]) -> Result<Option<Message>, DecodeError> {
        if self.failed {
            return Err(DecodeError::Failed);
        }
        let result = self.take_message(input);
        self.failed = result.is_err();
        result.map_err(DecodeError::Violation)
    }

    fn take_message(&mut self, input: &mut &[u8]) -> Result<Option<Message>, Violation> {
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
fn message_length(prefix: [u8; PREFIX], rest: &[u8]) -> Result<usize, Violation> {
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
        return Err(Violation::NotSftp(ForeignText::new(text)));
    }
    Err(Violation::MessageLength(crate::model::MessageLength::new(
        u32::from_be_bytes(prefix),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_largest_write_has_the_framing_it_is_sized_by() {
        let mut out = Vec::new();
        let data = vec![0; limits::MAX_CHUNK as usize];
        Request::Write {
            handle: &RawHandle::raw(vec![0; MAX_HANDLE]),
            offset: crate::model::Offset::default(),
            data: &data,
        }
        .encode(crate::model::RequestId::new(1), &mut out)
        .unwrap();
        assert_eq!(out.len(), WRITE_FRAMING + data.len());
    }
}
