//! The messages of SFTP version 3 (draft-ietf-secsh-filexfer-02) and of the
//! OpenSSH extensions, as bytes.
//!
//! The request and reply layouts come from plainwire-sftp-proto by Dan Habot;
//! see `NOTICE`. Validation here is strict: a message must be exactly as long
//! as its fields, because bytes left over mean the two sides disagree.

use std::time::{Duration, SystemTime};

pub use crate::error::Capability;
use crate::error::{Error, Result, sanitize_line};

/// The protocol version this crate speaks.
pub const VERSION: u32 = 3;

use crate::limits::SPARE_DATA;
pub use crate::limits::{MAX_HANDLE, MAX_PACKET};

#[doc(hidden)]
pub mod kind {
    pub const INIT: u8 = 1;
    pub const VERSION: u8 = 2;
    pub const OPEN: u8 = 3;
    pub const CLOSE: u8 = 4;
    pub const READ: u8 = 5;
    pub const WRITE: u8 = 6;
    pub const LSTAT: u8 = 7;
    pub const FSTAT: u8 = 8;
    pub const SETSTAT: u8 = 9;
    pub const FSETSTAT: u8 = 10;
    pub const OPENDIR: u8 = 11;
    pub const READDIR: u8 = 12;
    pub const REMOVE: u8 = 13;
    pub const MKDIR: u8 = 14;
    pub const RMDIR: u8 = 15;
    pub const REALPATH: u8 = 16;
    pub const STAT: u8 = 17;
    pub const RENAME: u8 = 18;
    pub const READLINK: u8 = 19;
    pub const SYMLINK: u8 = 20;
    pub const STATUS: u8 = 101;
    pub const HANDLE: u8 = 102;
    pub const DATA: u8 = 103;
    pub const NAME: u8 = 104;
    pub const ATTRS: u8 = 105;
    pub const EXTENDED: u8 = 200;
    pub const EXTENDED_REPLY: u8 = 201;
}

/// Flags for [`Request::Open`].
pub mod open {
    /// Open for reading.
    pub const READ: u32 = 0x01;
    /// Open for writing.
    pub const WRITE: u32 = 0x02;
    /// Write at the end of the file, whatever the offset.
    pub const APPEND: u32 = 0x04;
    /// Create the file if it does not exist.
    pub const CREATE: u32 = 0x08;
    /// Empty an existing file. Needs [`CREATE`].
    pub const TRUNCATE: u32 = 0x10;
    /// Fail if the file exists. Needs [`CREATE`].
    pub const EXCLUSIVE: u32 = 0x20;
}

/// The outcome code in an SFTP status reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatusCode {
    /// Success.
    Ok,
    /// The end of a file or of a listing.
    Eof,
    /// The path does not exist.
    NoSuchFile,
    /// Access was denied.
    PermissionDenied,
    /// Any failure without a code of its own.
    Failure,
    /// The server could not parse the request.
    BadMessage,
    /// A client-side code; a server should not send it.
    NoConnection,
    /// A client-side code; a server should not send it.
    ConnectionLost,
    /// The server does not implement the request.
    OpUnsupported,
    /// An unrecognized code, preserved as sent.
    Other(u32),
}

impl StatusCode {
    /// Decode a status code from its wire number.
    pub const fn from_raw(code: u32) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Eof,
            2 => Self::NoSuchFile,
            3 => Self::PermissionDenied,
            4 => Self::Failure,
            5 => Self::BadMessage,
            6 => Self::NoConnection,
            7 => Self::ConnectionLost,
            8 => Self::OpUnsupported,
            other => Self::Other(other),
        }
    }

    /// Return the wire number for this status code.
    pub const fn as_raw(self) -> u32 {
        match self {
            Self::Ok => 0,
            Self::Eof => 1,
            Self::NoSuchFile => 2,
            Self::PermissionDenied => 3,
            Self::Failure => 4,
            Self::BadMessage => 5,
            Self::NoConnection => 6,
            Self::ConnectionLost => 7,
            Self::OpUnsupported => 8,
            Self::Other(other) => other,
        }
    }

    /// Whether the server reported a missing path.
    pub const fn means_absent(self) -> bool {
        matches!(self, Self::NoSuchFile)
    }

    /// Whether the server explicitly reported an unsupported request.
    pub const fn means_unsupported(self) -> bool {
        matches!(self, Self::OpUnsupported)
    }
}

/// An SFTP extension and the advertisement version this crate supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension {
    /// Name sent on the wire.
    pub name: &'static str,
    /// Version expected in the server's advertisement.
    pub version: &'static [u8],
}

impl Extension {
    /// Rename that replaces the target.
    pub const POSIX_RENAME: Self = Self {
        name: "posix-rename@openssh.com",
        version: b"1",
    };
    /// Flush an open file to storage.
    pub const FSYNC: Self = Self {
        name: "fsync@openssh.com",
        version: b"1",
    };
    /// Space and inode counts of a file system.
    pub const STATVFS: Self = Self {
        name: "statvfs@openssh.com",
        version: b"2",
    };
    /// Create a hard link.
    pub const HARDLINK: Self = Self {
        name: "hardlink@openssh.com",
        version: b"1",
    };
    /// The server's size limits.
    pub const LIMITS: Self = Self {
        name: "limits@openssh.com",
        version: b"1",
    };
}

/// SFTP extension records in wire order. Repeated names are preserved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extensions(Vec<ExtensionRecord>);

/// An extension name and its opaque wire data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionRecord {
    /// The wire name.
    pub name: Vec<u8>,
    /// The wire data.
    pub data: Vec<u8>,
}

impl Extensions {
    /// An empty set of extension records.
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Append a record in wire order.
    pub fn push(&mut self, record: ExtensionRecord) {
        self.0.push(record);
    }

    /// Data in the first record with this name.
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.iter()
            .find(|record| record.name == name)
            .map(|record| record.data.as_slice())
    }

    /// Whether any record advertises this exact extension version.
    pub fn supports(&self, extension: Extension) -> bool {
        self.iter().any(|record| {
            record.name == extension.name.as_bytes() && record.data == extension.version
        })
    }

    /// Iterate over records in wire order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &ExtensionRecord> {
        self.0.iter()
    }

    fn read_record(&mut self, r: &mut Reader<'_>) -> Result<()> {
        self.push(ExtensionRecord {
            name: r.bytes()?.to_vec(),
            data: r.bytes()?.to_vec(),
        });
        Ok(())
    }
}

/// Numeric ownership of a remote file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    /// User ID.
    pub uid: u32,
    /// Group ID.
    pub gid: u32,
}

/// SFTP v3 timestamps in seconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Times {
    /// Last access time.
    pub accessed: u32,
    /// Last modification time.
    pub modified: u32,
}

impl Times {
    /// Last access time as a system time, if representable.
    pub fn accessed_at(self) -> Option<SystemTime> {
        SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(u64::from(self.accessed)))
    }

    /// Last modification time as a system time, if representable.
    pub fn modified_at(self) -> Option<SystemTime> {
        SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(u64::from(self.modified)))
    }
}

const ATTR_SIZE: u32 = 0x0000_0001;
const ATTR_UIDGID: u32 = 0x0000_0002;
const ATTR_PERMISSIONS: u32 = 0x0000_0004;
const ATTR_ACMODTIME: u32 = 0x0000_0008;
const ATTR_EXTENDED: u32 = 0x8000_0000;
const ATTR_KNOWN: u32 = ATTR_SIZE | ATTR_UIDGID | ATTR_PERMISSIONS | ATTR_ACMODTIME | ATTR_EXTENDED;

const S_IFMT: u32 = 0o170_000;
const S_IFLNK: u32 = 0o120_000;
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;

/// A file's attributes. The server may leave out any of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attrs {
    /// Size in bytes.
    pub size: Option<u64>,
    /// Numeric owner and group.
    pub owner: Option<Owner>,
    /// The file type and permission bits, as in `st_mode`.
    pub permissions: Option<u32>,
    /// Access and modification time in seconds since the Unix epoch.
    pub times: Option<Times>,
    /// Attributes named by extensions.
    pub extended: Extensions,
}

impl Attrs {
    /// Attributes holding only these permission bits.
    pub fn with_permissions(mode: u32) -> Self {
        Self {
            permissions: Some(mode),
            ..Self::default()
        }
    }

    /// Attributes holding only this size.
    pub fn with_size(size: u64) -> Self {
        Self {
            size: Some(size),
            ..Self::default()
        }
    }

    /// Modification time in seconds since the Unix epoch.
    pub fn mtime(&self) -> Option<u32> {
        self.times.map(|times| times.modified)
    }

    /// Whether this is a directory. False if the server did not say.
    pub fn is_dir(&self) -> bool {
        self.file_type() == Some(S_IFDIR)
    }

    /// Whether this is a regular file. False if the server did not say.
    pub fn is_file(&self) -> bool {
        self.file_type() == Some(S_IFREG)
    }

    /// Whether this is a symbolic link. False if the server did not say.
    pub fn is_symlink(&self) -> bool {
        self.file_type() == Some(S_IFLNK)
    }

    fn file_type(&self) -> Option<u32> {
        self.permissions.map(|mode| mode & S_IFMT)
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut flags = 0;
        for (present, flag) in [
            (self.size.is_some(), ATTR_SIZE),
            (self.owner.is_some(), ATTR_UIDGID),
            (self.permissions.is_some(), ATTR_PERMISSIONS),
            (self.times.is_some(), ATTR_ACMODTIME),
            (!self.extended.0.is_empty(), ATTR_EXTENDED),
        ] {
            if present {
                flags |= flag;
            }
        }
        put_u32(out, flags);
        if let Some(size) = self.size {
            put_u64(out, size);
        }
        if let Some(Owner { uid, gid }) = self.owner {
            put_u32(out, uid);
            put_u32(out, gid);
        }
        if let Some(mode) = self.permissions {
            put_u32(out, mode);
        }
        if let Some(Times { accessed, modified }) = self.times {
            put_u32(out, accessed);
            put_u32(out, modified);
        }
        if !self.extended.0.is_empty() {
            put_len(out, self.extended.0.len())?;
            for record in self.extended.iter() {
                put_bytes(out, &record.name)?;
                put_bytes(out, &record.data)?;
            }
        }
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let flags = r.u32()?;
        if flags & !ATTR_KNOWN != 0 {
            return Err(protocol(format!("unknown attribute flags {flags:#x}")));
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
            attrs.permissions = Some(r.u32()?);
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
                attrs.extended.read_record(r)?;
            }
        }
        Ok(attrs)
    }
}

/// A request from the client. Paths and handles are byte strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(missing_docs, reason = "the fields are those of the protocol")]
#[non_exhaustive]
pub enum Request<'a> {
    Open {
        path: &'a [u8],
        flags: u32,
        attrs: &'a Attrs,
    },
    Close {
        handle: &'a [u8],
    },
    Read {
        handle: &'a [u8],
        offset: u64,
        len: u32,
    },
    Write {
        handle: &'a [u8],
        offset: u64,
        data: &'a [u8],
    },
    Lstat {
        path: &'a [u8],
    },
    Fstat {
        handle: &'a [u8],
    },
    SetStat {
        path: &'a [u8],
        attrs: &'a Attrs,
    },
    FsetStat {
        handle: &'a [u8],
        attrs: &'a Attrs,
    },
    OpenDir {
        path: &'a [u8],
    },
    ReadDir {
        handle: &'a [u8],
    },
    Remove {
        path: &'a [u8],
    },
    Mkdir {
        path: &'a [u8],
        attrs: &'a Attrs,
    },
    Rmdir {
        path: &'a [u8],
    },
    RealPath {
        path: &'a [u8],
    },
    Stat {
        path: &'a [u8],
    },
    Rename {
        from: &'a [u8],
        to: &'a [u8],
    },
    ReadLink {
        path: &'a [u8],
    },
    /// Sent in the order OpenSSH expects, which is the reverse of the draft.
    Symlink {
        target: &'a [u8],
        link: &'a [u8],
    },
    /// [`Extension::POSIX_RENAME`].
    PosixRename {
        from: &'a [u8],
        to: &'a [u8],
    },
    /// [`Extension::FSYNC`].
    Fsync {
        handle: &'a [u8],
    },
    /// [`Extension::STATVFS`].
    StatVfs {
        path: &'a [u8],
    },
    /// [`Extension::HARDLINK`].
    HardLink {
        from: &'a [u8],
        to: &'a [u8],
    },
    /// [`Extension::LIMITS`].
    Limits,
}

impl Request<'_> {
    /// The extension the server must advertise before this request is queued.
    pub fn extension(&self) -> Option<Extension> {
        match self {
            Self::PosixRename { .. } => Some(Extension::POSIX_RENAME),
            Self::HardLink { .. } => Some(Extension::HARDLINK),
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
        let written = self.encode_body(id, out);
        let length = out.len() - start - 4;
        if written.is_err() || length > MAX_PACKET {
            out.truncate(start);
            return written.and(Err(Error::LimitExceeded("the request is too long")));
        }
        // MAX_PACKET is far below u32::MAX.
        out[start..start + 4]
            .copy_from_slice(&u32::try_from(length).unwrap_or(u32::MAX).to_be_bytes());
        Ok(())
    }

    fn encode_body(&self, id: u32, out: &mut Vec<u8>) -> Result<()> {
        use Request as R;
        if let Some(extension) = self.extension() {
            out.push(kind::EXTENDED);
            put_u32(out, id);
            put_bytes(out, extension.name.as_bytes())?;
        }
        let mut head = |kind: u8| {
            out.push(kind);
            put_u32(out, id);
        };
        match *self {
            R::Open { path, flags, attrs } => {
                head(kind::OPEN);
                put_path(out, path)?;
                put_u32(out, flags);
                attrs.encode(out)
            }
            R::Read {
                handle,
                offset,
                len,
            } => {
                head(kind::READ);
                put_bytes(out, handle)?;
                put_u64(out, offset);
                put_u32(out, len);
                Ok(())
            }
            R::Write {
                handle,
                offset,
                data,
            } => {
                head(kind::WRITE);
                put_bytes(out, handle)?;
                put_u64(out, offset);
                put_bytes(out, data)
            }
            R::SetStat { path, attrs } => {
                head(kind::SETSTAT);
                put_path(out, path)?;
                attrs.encode(out)
            }
            R::FsetStat { handle, attrs } => {
                head(kind::FSETSTAT);
                put_bytes(out, handle)?;
                attrs.encode(out)
            }
            R::Mkdir { path, attrs } => {
                head(kind::MKDIR);
                put_path(out, path)?;
                attrs.encode(out)
            }
            R::Close { handle } => {
                head(kind::CLOSE);
                put_bytes(out, handle)
            }
            R::Lstat { path } => {
                head(kind::LSTAT);
                put_path(out, path)
            }
            R::Fstat { handle } => {
                head(kind::FSTAT);
                put_bytes(out, handle)
            }
            R::OpenDir { path } => {
                head(kind::OPENDIR);
                put_path(out, path)
            }
            R::ReadDir { handle } => {
                head(kind::READDIR);
                put_bytes(out, handle)
            }
            R::Remove { path } => {
                head(kind::REMOVE);
                put_path(out, path)
            }
            R::Rmdir { path } => {
                head(kind::RMDIR);
                put_path(out, path)
            }
            R::RealPath { path } => {
                head(kind::REALPATH);
                put_path(out, path)
            }
            R::Stat { path } => {
                head(kind::STAT);
                put_path(out, path)
            }
            R::ReadLink { path } => {
                head(kind::READLINK);
                put_path(out, path)
            }
            R::Rename { from, to } => {
                head(kind::RENAME);
                put_path(out, from)?;
                put_path(out, to)
            }
            R::Symlink { target, link } => {
                head(kind::SYMLINK);
                put_path(out, target)?;
                put_path(out, link)
            }
            R::PosixRename { from, to } => {
                put_path(out, from)?;
                put_path(out, to)
            }
            R::HardLink { from, to } => {
                put_path(out, from)?;
                put_path(out, to)
            }
            R::Fsync { handle } => put_bytes(out, handle),
            R::StatVfs { path } => put_path(out, path),
            R::Limits => Ok(()),
        }
    }
}

/// The message a client opens the connection with.
pub fn init() -> Vec<u8> {
    let mut out = vec![0, 0, 0, 5, kind::INIT];
    put_u32(&mut out, VERSION);
    out
}

/// The outcome the server gives for a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The server's outcome code.
    pub code: StatusCode,
    /// The server's text, as sent.
    pub message: Vec<u8>,
}

/// One entry in a [`Reply::Name`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    /// The name as the server sent it, unchecked.
    pub filename: Vec<u8>,
    /// The entry's attributes.
    pub attrs: Attrs,
}

/// A reply from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(missing_docs, reason = "the variants are those of the protocol")]
#[non_exhaustive]
pub enum Reply {
    Status(Status),
    Handle(Vec<u8>),
    Data(Vec<u8>),
    Name(Vec<Name>),
    Attrs(Attrs),
    /// The payload of an extended reply.
    Extended(Vec<u8>),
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
                extensions.read_record(&mut r)?;
            }
            return Ok(Message::Version {
                version,
                extensions,
            });
        }
        if !(kind::STATUS..=kind::ATTRS).contains(&kind) && kind != kind::EXTENDED_REPLY {
            return Err(protocol(format!("unexpected message type {kind}")));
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
                    return Err(protocol("a handle is too long"));
                }
                Reply::Handle(handle.to_vec())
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

/// The server's limits. Zero on the wire means "not stated".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    /// The longest message it accepts.
    pub packet: Option<u64>,
    /// The longest read it answers in full.
    pub read: Option<u64>,
    /// The longest write it accepts.
    pub write: Option<u64>,
    /// How many handles may be open at once.
    pub handles: Option<u64>,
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

/// The state of a remote file system.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(missing_docs, reason = "the fields are those of statvfs(3)")]
pub struct StatVfs {
    pub block_size: u64,
    /// The unit of the three block counts.
    pub fragment_size: u64,
    pub blocks: u64,
    pub blocks_free: u64,
    /// Free blocks that an unprivileged user may take.
    pub blocks_available: u64,
    pub files: u64,
    pub files_free: u64,
    pub files_available: u64,
    pub filesystem_id: u64,
    pub flags: u64,
    pub max_name_length: u64,
}

impl StatVfs {
    /// Bytes an unprivileged user may still write.
    pub fn available_bytes(&self) -> u64 {
        self.blocks_available.saturating_mul(self.fragment_size)
    }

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

/// Cuts the byte stream from a server into messages, however it arrives.
#[derive(Debug, Default)]
pub struct Decoder {
    buffer: Vec<u8>,
    start: usize,
    /// Spent `DATA` buffers, filled again by the next replies.
    spare: Vec<Vec<u8>>,
}

impl Decoder {
    /// Take back the buffer of a [`Reply::Data`] once its bytes are used, to
    /// decode a later reply into instead of allocating one.
    pub fn recycle(&mut self, data: Vec<u8>) {
        if self.spare.len() < SPARE_DATA && data.capacity() <= MAX_PACKET {
            self.spare.push(data);
        }
    }

    /// Add bytes received.
    pub fn feed(&mut self, bytes: &[u8]) {
        if self.start > 0 {
            self.buffer.drain(..self.start);
            self.start = 0;
        }
        self.buffer.extend_from_slice(bytes);
    }

    /// The next complete message, or `None` until more bytes are fed.
    ///
    /// A bad length is reported as soon as the prefix is in.
    pub fn next_message(&mut self) -> Result<Option<Message>> {
        let pending = &self.buffer[self.start..];
        let Some((prefix, rest)) = pending.split_first_chunk::<4>() else {
            return Ok(None);
        };
        let length = u32::from_be_bytes(*prefix) as usize;
        if length == 0 || length > MAX_PACKET {
            // A login script that prints text ends up here: its first four
            // characters are read as a length.
            if prefix
                .iter()
                .all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
            {
                let text = &pending[..pending.len().min(120)];
                return Err(protocol(format!(
                    "the server sent text instead of SFTP: {}",
                    sanitize_line(text)
                )));
            }
            return Err(protocol(format!("bad message length {length}")));
        }
        let Some(packet) = rest.get(..length) else {
            return Ok(None);
        };
        let message = Message::decode_reusing(packet, &mut self.spare)?;
        self.start += 4 + length;
        Ok(Some(message))
    }
}

pub(crate) fn protocol(text: impl Into<String>) -> Error {
    Error::Protocol(text.into())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, tail) = self
            .0
            .split_first_chunk::<N>()
            .ok_or_else(|| protocol("a message ends early"))?;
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
            .ok_or_else(|| protocol("a message ends early"))?;
        self.0 = tail;
        Ok(head)
    }

    fn finish(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(protocol("a message has bytes left over"))
        }
    }
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_len(out: &mut Vec<u8>, length: usize) -> Result<()> {
    let length = u32::try_from(length)
        .map_err(|_| Error::LimitExceeded("a field of the request is too long"))?;
    put_u32(out, length);
    Ok(())
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    put_len(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}

pub(crate) fn check_path(path: &[u8]) -> Result<()> {
    if path.is_empty() {
        Err(Error::InvalidPath("it is empty"))
    } else if path.contains(&0) {
        Err(Error::InvalidPath("it holds a NUL byte"))
    } else {
        Ok(())
    }
}

fn put_path(out: &mut Vec<u8>, path: &[u8]) -> Result<()> {
    check_path(path)?;
    put_bytes(out, path)
}
